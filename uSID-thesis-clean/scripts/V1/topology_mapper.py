import re
import yaml
import json
from pathlib import Path


class TopologyMapper:
    def __init__(self, topology_file):
        self.topology_file = topology_file

    # ------------------------------------------------------------------ #
    # Loopback extraction                                                  #
    # ------------------------------------------------------------------ #

    def _parse_loopback_from_frr(self, node_name, configs_dir):
        """
        Read configs/<node>/frr.conf and extract the IPv6 address on
        'interface lo'.  Returns the address string (no prefix len) or None.
        """
        frr_conf = Path(configs_dir) / node_name / "frr.conf"
        if not frr_conf.exists():
            return None

        in_lo = False
        for line in frr_conf.read_text(encoding="utf-8").splitlines():
            if re.match(r"^interface\s+lo\b", line):
                in_lo = True
                continue
            if in_lo:
                if line.startswith("interface") or line.startswith("!"):
                    break  # left the lo block
                m = re.search(r"ipv6 address ([\da-fA-F:]+)/\d+", line)
                if m:
                    return m.group(1)
        return None

    def _build_loopback_map(self, nodes, topo_path):
        """
        Try three sources in order of preference:
          1. topology label:  node.labels.loopback
          2. frr.conf on disk (configs/ sibling of topology file)
          3. hardcoded fallback map (covers nodes not yet in either source)
        """
        FALLBACK_MAP = {
            "edge1":    "fc00:1000:11::1",
            "edge2":    "fc00:1000:12::1",
            "edge3":    "fc00:1000:13::1",
            "edge4":    "fc00:1000:10::1",
            "R1":       "fc00:1000:1::1",
            "R2":       "fc00:1000:2::1",
            "R3":       "fc00:1000:3::1",
            "R4":       "fc00:1000:4::1",
            "R5":       "fc00:1000:5::1",
            "R6":       "fc00:1000:6::1",
            "R7":       "fc00:1000:7::1",
            "R8":       "fc00:1000:8::1",
            "R9":       "fc00:1000:9::1",
            "ids1":     "fc00:1000:82::1",
            "ids2":     "fc00:1000:81::1",
            "ids3":     "fc00:1000:83::1",
            "firewall": "fc00:1000:99::1",
        }

        configs_dir = Path(topo_path).parent.parent / "configs"
        result = {}

        for node_name, node_data in nodes.items():
            # 1. topology label
            labels = (node_data or {}).get("labels", {}) or {}
            if "loopback" in labels:
                result[node_name] = labels["loopback"]
                continue

            # 2. frr.conf
            lo = self._parse_loopback_from_frr(node_name, configs_dir)
            if lo:
                result[node_name] = lo
                continue

            # 3. fallback
            result[node_name] = FALLBACK_MAP.get(node_name)  # None if unknown

        return result

    # ------------------------------------------------------------------ #
    # Role detection                                                       #
    # ------------------------------------------------------------------ #

    @staticmethod
    def _detect_role(node_name, labels):
        """
        Assign a role to each node so downstream components (path engine,
        SFC generator) can filter or classify without re-parsing names.

        Priority: explicit topology label > name prefix heuristic.
        To override, add to the topology YAML:
            R1:
              labels:
                role: core
        """
        # Explicit label wins
        if labels and "role" in labels:
            return labels["role"]

        n = node_name.lower()
        if re.match(r"^r\d+$", n):        return "core"
        if n.startswith("edge"):           return "edge"
        if n.startswith("ids"):            return "security"
        if n == "firewall":                return "security"
        if n.startswith("ce"):             return "pe"       # provider edge
        if n.startswith("sw"):             return "access"
        return "host"

    # ------------------------------------------------------------------ #
    # Physical link database                                               #
    # ------------------------------------------------------------------ #

    def _load_link_db(self, topo_data):
        """
        Extract the fiber_model section from the parsed topology YAML
        and return:
          - link_lookup:  {canonical_key -> link_props}   for fast merge
          - defaults:     global fiber defaults
          - bw_tiers:     bandwidth tier definitions

        canonical_key = "<->".join(sorted([ep1, ep2]))
        """
        db = topo_data.get("fiber_model", {})
        if not db:
            print("Info: no 'fiber_model' section in topology — "
                  "physical metadata will not be added to the graph.")
            return {}, {}, {}

        defaults = db.get("defaults", {})
        bw_tiers = db.get("bandwidth_tiers", {})
        quality_profiles = db.get("quality_profiles", {})

        lookup = {}
        for link in db.get("links", []):
            eps = link.get("endpoints", [])
            if len(eps) != 2:
                continue
            key = "<->".join(sorted(eps))

            tier = link.get("tier", "metro")
            bw = bw_tiers.get(tier, {})
            distance_km = link.get("distance_km", 0)
            us_per_km = defaults.get("propagation_us_per_km", 4.9)

            lookup[key] = {
                "distance_km":          distance_km,
                "tier":                 tier,
                "quality":              link.get("quality", "normal"),
                "capacity_gbps":        bw.get("real_gbps", 10),
                "lab_rate_mbps":        bw.get("lab_mbps", 100),
                "propagation_delay_ms": round(distance_km * us_per_km / 1000.0, 4),
            }

        return lookup, defaults, bw_tiers

    # ------------------------------------------------------------------ #
    # Graph construction                                                   #
    # ------------------------------------------------------------------ #

    def load_topology(self):
        with open(self.topology_file, encoding="utf-8") as f:
            docs = [d for d in yaml.safe_load_all(f) if d]
        merged = {}
        for doc in docs:
            merged.update(doc)
        return merged

    def build_graph(self):
        """
        Returns adjacency dict enriched with physical fiber metadata:
        {
          "R1": {
            "kind":      "linux",
            "loopback":  "fc00:1000:1::1",
            "neighbors": {
              "R2": [
                {
                  "link_id":              "R1:eth2<->R2:eth1",
                  "local_if":             "eth1",
                  "remote_if":            "eth2",
                  "distance_km":          90,
                  "tier":                 "core",
                  "quality":              "normal",
                  "capacity_gbps":        100,
                  "propagation_delay_ms": 0.441
                }
              ]
            }
          }
        }

        Physical metadata comes from the `fiber_model` section of the
        same topology YAML.  If the section is missing or a link has no
        entry, the link is still included but without the extra fields.

        Multiple parallel links between the same pair are stored as a list,
        so no link is silently overwritten.
        """
        topo = self.load_topology()

        nodes = topo.get("topology", {}).get("nodes", {}) or {}
        links = topo.get("topology", {}).get("links", []) or []

        loopback_map = self._build_loopback_map(nodes, self.topology_file)
        link_lookup, _, _ = self._load_link_db(topo)

        graph = {}
        for node_name, node_data in nodes.items():
            nd = node_data or {}
            labels = nd.get("labels", {}) or {}
            graph[node_name] = {
                "kind":      nd.get("kind", "unknown"),
                "role":      self._detect_role(node_name, labels),
                "loopback":  loopback_map.get(node_name),
                "neighbors": {},
            }

        enriched_count = 0

        for link in links:
            endpoints = link.get("endpoints")
            if not endpoints or len(endpoints) != 2:
                continue  # skip non-veth / malformed links

            ep1, ep2 = endpoints

            # Validate endpoint format before unpacking
            try:
                node1, if1 = ep1.split(":", 1)
                node2, if2 = ep2.split(":", 1)
            except ValueError:
                raise ValueError(
                    f"Malformed endpoint in topology: '{ep1}' or '{ep2}'. "
                    "Expected format: 'NodeName:ethX'"
                )

            # Warn and skip links that reference nodes not declared in nodes:
            if node1 not in graph or node2 not in graph:
                print(f"Warning: link references undeclared node(s): "
                      f"'{ep1}' <-> '{ep2}' — skipping")
                continue

            # Unique link ID per physical interface pair.
            # Sorting both full endpoints (node:if) keeps it direction-independent,
            # and including interface names avoids collision on parallel links.
            link_id = "<->".join(sorted([f"{node1}:{if1}", f"{node2}:{if2}"]))

            # ── Physical metadata from fiber_model section ──
            # Look up using the original endpoint strings (order-independent).
            db_key = "<->".join(sorted([ep1, ep2]))
            phys = link_lookup.get(db_key, {})
            if phys:
                enriched_count += 1

            # src_node/dst_node are included explicitly so the telemetry
            # collector never has to re-parse the link_id string.
            base = {"link_id": link_id, "src_node": node1, "dst_node": node2,
                    "local_if": if1, "remote_if": if2}
            base.update(phys)  # merge physical metadata

            # Reverse direction entry (swap src/dst, local/remote)
            base_rev = {"link_id": link_id, "src_node": node2, "dst_node": node1,
                        "local_if": if2, "remote_if": if1}
            base_rev.update(phys)

            graph[node1]["neighbors"].setdefault(node2, []).append(base)
            graph[node2]["neighbors"].setdefault(node1, []).append(base_rev)

        if link_lookup:
            print(f"Enriched {enriched_count} links with physical fiber metadata")

        return graph

    # ------------------------------------------------------------------ #
    # Output                                                               #
    # ------------------------------------------------------------------ #

    def save_graph(self, graph, output_file="data/topology_graph.json"):
        # Create output directory if it doesn't exist
        Path(output_file).parent.mkdir(parents=True, exist_ok=True)

        with open(output_file, "w") as f:
            json.dump(graph, f, indent=2)
        print(f"Graph saved -> {Path(output_file).resolve()}")


if __name__ == "__main__":
    project_root = Path(__file__).resolve().parents[2]
    workspace_root = Path(__file__).resolve().parents[3]

    topology_path = project_root / "topology" / "uSID.yml"
    output_path = workspace_root / "data" / "topology_graph.json"

    mapper = TopologyMapper(str(topology_path))
    graph = mapper.build_graph()

    mapper.save_graph(graph, str(output_path))
    print(json.dumps(graph, indent=2))
