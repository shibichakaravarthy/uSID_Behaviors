#!/usr/bin/env python3
import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

import yaml

# This script is used to generate the expected state of the network.
# It finds the root directory of your project.
REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
TOPOLOGY_FILE = REPOSITORY_ROOT / "topology" / "uSID.yml"

# uSID address arithmetic is shared with Phase 3 (single source of truth
# for carrier expansion and the End.uN shift — never duplicated).
sys.path.insert(0, str(REPOSITORY_ROOT / "scripts" / "phase3"))
import usid_math

# ── Design inputs (not derivable from configs) ───────────────────────────────
# Experiment identity: labels every dataset produced by validator/observer.
EXPERIMENT = {
    "scenario": "uSID Basic",
    "routing_protocol": "ISIS",
    "srv6_mode": "uSID",
    "locator_block": "fcbb:3000::/32",
    "traffic_profile": "ICMPv6",
    "capture_enabled": True,
}

# Node roles, per the platform chapter's inventory
# (4 PE, 6 leaf, 3 spine, 3 IDS + 1 firewall, 4 CE, 12 hosts, 4 bridges).
SPINES = {"R2", "R3", "R7"}


def role_of(node_name: str) -> str:
    """Classify a topology node into its network role.

    The role is derived purely from the node's name, following the
    naming convention of the topology file: "edge*" nodes are provider
    edges, "ce*" nodes are customer edges, "ids*" nodes are intrusion
    detection sensors, "sw*" nodes are Linux bridges, "R<number>" nodes
    are core routers (split into spine/leaf via the SPINES set), and
    anything else is treated as an end host.
    """
    if node_name.startswith("edge"):
        return "provider_edge"
    if node_name.startswith("ce"):
        return "customer_edge"
    if node_name.startswith("ids"):
        return "ids"
    if node_name == "firewall":
        return "firewall"
    if node_name.startswith("sw"):
        return "bridge"
    if re.fullmatch(r"R\d+", node_name):
        return "spine" if node_name in SPINES else "leaf"
    return "host"


# ── FRR config parsing ───────────────────────────────────────────────────────

def parse_frr_conf(config_path: Path) -> dict:
    """Parse an FRR configuration file into a structured dictionary.

    Walks the config line by line and extracts four things:
    the hostname, the IS-IS NET (network entity title), every interface
    block (IPv6 address plus whether IS-IS is enabled and/or passive on
    it), and the SRv6 locator definition (prefix, block length, node
    length, and behavior). Returns a dictionary with the keys
    "hostname", "net", "interfaces", and "locator".
    """
    parsed_config = {"hostname": None, "net": None, "interfaces": {}, "locator": None}
    current_interface = None
    inside_locator_block = False
    for raw_line in config_path.read_text().splitlines():
        line = raw_line.strip()
        match = re.match(r"hostname (\S+)", line)
        if match:
            parsed_config["hostname"] = match.group(1)
            continue
        match = re.match(r"interface (\S+)", line)
        if match:
            current_interface = {"isis": False, "isis_passive": False}
            parsed_config["interfaces"][match.group(1)] = current_interface
            continue
        if line in ("exit", "!"):
            current_interface = None
            inside_locator_block = False
            continue
        if current_interface is not None:
            match = re.match(r"ipv6 address (\S+)", line)
            if match:
                current_interface["ipv6"] = match.group(1)
            elif re.match(r"ipv6 router isis", line):
                current_interface["isis"] = True
            elif line == "isis passive":
                current_interface["isis_passive"] = True
            continue
        match = re.match(r"net (\S+)", line)
        if match:
            parsed_config["net"] = match.group(1)
            continue
        match = re.match(r"locator (\S+)", line)
        if match and "prefix" not in line:
            inside_locator_block = True
            continue
        if inside_locator_block:
            match = re.match(r"prefix (\S+) block-len (\d+) node-len (\d+)", line)
            if match:
                parsed_config["locator"] = {
                    "prefix": match.group(1),
                    "block_len": int(match.group(2)),
                    "node_len": int(match.group(3)),
                }
            elif re.match(r"behavior (\S+)", line) and parsed_config["locator"]:
                parsed_config["locator"]["behavior"] = line.split()[1]
                inside_locator_block = False
    return parsed_config


# ── Provisioning script parsing ──────────────────────────────────────────────

def _joined_lines(script_path: Path):
    """Yield logical lines from a shell script, folding backslash continuations.

    A shell command may be split across several physical lines with a
    trailing backslash; this generator merges those pieces back into a
    single logical line so that the route regexes can match the whole
    command in one pass.
    """
    continuation_buffer = ""
    for raw_line in script_path.read_text().splitlines():
        if raw_line.rstrip().endswith("\\"):
            continuation_buffer += raw_line.rstrip()[:-1] + " "
            continue
        yield continuation_buffer + raw_line
        continuation_buffer = ""
    if continuation_buffer:
        yield continuation_buffer


SEG6LOCAL_ROUTE_REGEX = re.compile(
    r"ip -6 route add (\S+)\s+encap seg6local action (End\.DX6|End flavors next-csid)"
    r"(?:\s+lblen (\d+))?(?:\s+nflen (\d+))?"
    r"(?:\s+nh6 (\S+))?\s+dev (\S+)(?:\s+metric (\d+))?"
)
SEG6_ENCAP_ROUTE_REGEX = re.compile(
    r"ip -6 route add (\S+)\s+encap seg6 mode (\S+)\s+segs (\S+)\s+dev (\S+)"
)


def parse_provisioning(script_path: Path) -> tuple[list, list]:
    """Extract LocalSIDs and SR-TE encap policies from a provisioning script.

    Scans a node's bash provisioning script for two kinds of "ip -6
    route add" commands: seg6local routes (which install LocalSIDs such
    as uN or End.DX6 behaviors) and seg6 encap routes (which install
    SR-TE steering policies with a segment list). Policy names are taken
    from the most recent bracketed tag seen in a comment line, e.g.
    "# [BASIC] ..." or "# [LOW-LATENCY][LL-1] ...". Routes wrapped in an
    "if" or suffixed with "|| true" are marked as conditional installs.
    Returns two lists: (localsids, policies).
    """
    localsids, policies = [], []
    policy_tag = None
    for logical_line in _joined_lines(script_path):
        stripped_line = logical_line.strip()
        if stripped_line.startswith("#"):
            # Remember the last policy tag seen in comments, e.g.
            # "# [BASIC] ..." or "# [LOW-LATENCY][LL-1] ...".
            comment_tags = re.findall(r"\[([A-Za-z]+-?\d*)\]", stripped_line)
            if comment_tags:
                policy_tag = comment_tags[-1]
            continue
        if "ip -6 route add" not in logical_line or "route del" in logical_line:
            continue
        is_conditional = (stripped_line.startswith("if ")
                          or stripped_line.endswith("|| true"))

        match = SEG6LOCAL_ROUTE_REGEX.search(logical_line)
        if match:
            (sid, action, locator_block_length, locator_node_length,
             next_hop_ipv6, device, metric) = match.groups()
            localsid_entry = {
                "sid": sid,
                "behavior": "uN" if action.startswith("End flavors") else "End.DX6",
                "interface": device,
                "install": "conditional" if is_conditional else "required",
            }
            if action.startswith("End flavors"):
                localsid_entry["lblen"] = (
                    int(locator_block_length) if locator_block_length else 32)
                localsid_entry["nflen"] = (
                    int(locator_node_length) if locator_node_length else 16)
            if next_hop_ipv6:
                localsid_entry["nh6"] = next_hop_ipv6
            if metric:
                localsid_entry["metric"] = int(metric)
            localsids.append(localsid_entry)
            continue

        match = SEG6_ENCAP_ROUTE_REGEX.search(logical_line)
        if match:
            prefix, mode, segments, device = match.groups()
            policies.append({
                "name": policy_tag or "UNTAGGED",
                "prefix": prefix,
                "mode": mode,
                "segments": segments.split(","),
                "dev": device,
            })
    return localsids, policies


# ── Topology parsing ─────────────────────────────────────────────────────────

def parse_host_exec(execution_commands: list) -> dict:
    """Derive a host's addressing from its topology "exec" commands.

    Hosts are plain Linux containers configured by exec lines in the
    topology file rather than by FRR. This reads those lines and pulls
    out the host's IPv6 address, the interface it is assigned to, and
    the default gateway. Returns a dictionary with the keys "ipv6",
    "interface", and "gateway" (each present only if found).
    """
    host_entry = {}
    for command in execution_commands:
        match = re.match(r"ip -6 addr add (\S+) dev (\S+)", command)
        if match:
            host_entry["ipv6"] = match.group(1)
            host_entry["interface"] = match.group(2)
        match = re.match(r"ip -6 route replace default via (\S+)", command)
        if match:
            host_entry["gateway"] = match.group(1)
    return host_entry


# ── Expected journey synthesis ───────────────────────────────────────────────
# For every SR-TE policy, execute the uSID program *on paper*: starting from
# the encapsulation DA (the uSID container), repeatedly longest-prefix-match
# the address against every LocalSID in the network (exactly what each
# router's FIB will do), apply that behavior's transformation (uN → 16-bit
# shift, End.DX6 → decapsulate), and record the resulting waypoint chain.
# Transit between consecutive waypoints is IGP business: all equal-cost
# shortest paths over the IS-IS adjacency graph are enumerated (unit metrics,
# as deployed), so ECMP legs list every acceptable alternative.

IPV6_HEADER_BYTES = 40
SRH_FIXED_BYTES = 8
SRH_SEGMENT_BYTES = 16
MAX_PROGRAM_STEPS = 16   # a /32 block carries at most 6 uSIDs; bound the walk


def _all_localsids(routers: dict) -> list[dict]:
    """Every LocalSID in the network, each tagged with its owning node."""
    return [{**localsid, "node": node_name}
            for node_name, router in routers.items()
            for localsid in router["localsids"]]


def _walk_usid_program(container: str, localsids: list[dict]) -> tuple[list, bool]:
    """Execute the uSID container on paper; return (waypoints, resolved)."""
    waypoints = []
    destination_address = container
    for _ in range(MAX_PROGRAM_STEPS):
        matched_sid = usid_math.longest_prefix_match(
            destination_address, [entry["sid"] for entry in localsids])
        if matched_sid is None:
            return waypoints, False
        entry = next(e for e in localsids if e["sid"] == matched_sid)
        waypoint = {"node": entry["node"], "behavior": entry["behavior"],
                    "matched_sid": entry["sid"], "install": entry["install"],
                    "da_in": destination_address}
        if entry["behavior"] == "uN":
            destination_address = usid_math.shift(
                destination_address, block_bits=entry.get("lblen", 32),
                shift_bits=entry.get("nflen", 16))
            waypoint["da_out"] = destination_address
            waypoints.append(waypoint)
        else:  # decapsulating behavior (End.DX6): the program terminates here
            waypoint["da_out"] = None
            if entry.get("nh6"):
                waypoint["nh6"] = entry["nh6"]
            waypoints.append(waypoint)
            return waypoints, True
    return waypoints, False


def _isis_graph(routers: dict) -> dict:
    """Adjacency sets from the derived IS-IS neighbor lists."""
    graph: dict[str, set] = {}
    for node_name, router in routers.items():
        graph.setdefault(node_name, set())
        for neighbor in router["isis_neighbors"]:
            graph[node_name].add(neighbor["neighbor"])
    return graph


def _all_shortest_paths(graph: dict, source: str, target: str,
                        limit: int = 8) -> list[list[str]]:
    """All equal-cost shortest paths source→target (unit metrics, BFS with
    predecessor sets). Returns lists of *intermediate* nodes only — an empty
    list means the nodes are directly adjacent."""
    from collections import deque
    if source == target:
        return [[]]
    distance = {source: 0}
    predecessors: dict[str, set] = {}
    queue = deque([source])
    while queue:
        node = queue.popleft()
        for neighbor in sorted(graph.get(node, ())):
            if neighbor not in distance:
                distance[neighbor] = distance[node] + 1
                predecessors[neighbor] = {node}
                queue.append(neighbor)
            elif distance[neighbor] == distance[node] + 1:
                predecessors[neighbor].add(node)
    if target not in distance:
        return []
    paths: list[list[str]] = []

    def backtrack(node: str, tail: list[str]):
        if len(paths) >= limit:
            return
        if node == source:
            paths.append(tail[:-1])   # drop the target: intermediates only
            return
        for predecessor in sorted(predecessors[node]):
            backtrack(predecessor, [node] + tail)

    backtrack(target, [])
    return paths


def _hosts_in_prefix(hosts: dict, prefix: str) -> list[str]:
    import ipaddress
    network = ipaddress.IPv6Network(prefix, strict=False)
    return sorted(
        name for name, spec in hosts.items()
        if "ipv6" in spec
        and ipaddress.IPv6Address(spec["ipv6"].split("/")[0]) in network)


def build_expected_journeys(routers: dict, hosts: dict) -> dict:
    """Synthesize the per-policy expected journey consumed by Phase 3.

    Each journey pins the SRv6 behavior waypoints (from the on-paper walk
    of the uSID program), enumerates the acceptable IGP transit
    alternatives between them, and derives the traffic plan (source and
    destination hosts) plus the capture-point list. The source host is
    taken from the counterpart policy's steered prefix — policies are
    deployed in pairs so each direction of one flow exercises one policy."""
    localsids = _all_localsids(routers)
    graph = _isis_graph(routers)

    policies = [{**policy, "headend": node_name}
                for node_name, router in routers.items()
                for policy in router["sr_policies"]]

    journeys = {}
    for policy in policies:
        journey_id = f"{policy['headend']}-{policy['name']}"
        container = policy["segments"][0]
        walked, resolved = _walk_usid_program(container, localsids)

        # traffic plan: destination inside the steered prefix; source from a
        # counterpart policy's prefix (fallback: any host outside this prefix)
        destination_hosts = _hosts_in_prefix(hosts, policy["prefix"])
        source_hosts = sorted({
            host
            for other in policies
            if other["headend"] != policy["headend"]
            for host in _hosts_in_prefix(hosts, other["prefix"])})
        if not source_hosts:
            source_hosts = sorted(set(hosts) - set(destination_hosts))
        traffic = None
        if destination_hosts and source_hosts:
            destination, source = destination_hosts[0], source_hosts[0]
            traffic = {
                "src_host": source,
                "src_addr": hosts[source]["ipv6"].split("/")[0],
                "dst_host": destination,
                "dst_addr": hosts[destination]["ipv6"].split("/")[0],
            }

        # behavior waypoint chain, headed by the encapsulation itself
        waypoints = [{"node": policy["headend"], "behavior": "H.Encaps",
                      "da_in": traffic["dst_addr"] if traffic else None,
                      "da_out": container}] + walked

        # IGP transit alternatives between consecutive waypoints
        transit_legs = []
        for here, there in zip(waypoints, waypoints[1:]):
            transit_legs.append({
                "from": here["node"], "to": there["node"],
                "paths": _all_shortest_paths(graph, here["node"], there["node"]),
            })

        capture_nodes = sorted(
            {waypoint["node"] for waypoint in waypoints}
            | {node for leg in transit_legs
               for path in leg["paths"] for node in path})

        # the unconstrained IGP shortest path headend→egress: the reference
        # the steered path's hop count and RTT are compared against
        egress = waypoints[-1]["node"]
        igp_paths = _all_shortest_paths(graph, policy["headend"], egress)
        igp_shortest = {
            "from": policy["headend"], "to": egress,
            "paths": igp_paths,
            # router hop count headend..egress inclusive
            "hops": (len(igp_paths[0]) + 2) if igp_paths else None,
        }

        srh_bytes = SRH_FIXED_BYTES + SRH_SEGMENT_BYTES * len(policy["segments"])
        behavior_count = len(waypoints)          # H.Encaps + uN shifts + decap
        shift_count = sum(1 for w in walked if w["behavior"] == "uN")
        journeys[journey_id] = {
            "policy": policy["name"],
            "headend": policy["headend"],
            "steered_prefix": policy["prefix"],
            "mode": policy["mode"],
            "segments": policy["segments"],
            "container": container,
            "usids": [usid_math.usid_hex(u)
                      for u in usid_math.usid_list(container)],
            "resolved": resolved,
            "waypoints": waypoints,
            "transit_legs": transit_legs,
            "igp_shortest": igp_shortest,
            "traffic": traffic,
            "capture_nodes": capture_nodes,
            "expected_overhead": {
                "encap_bytes": IPV6_HEADER_BYTES + srh_bytes,
                "srh_bytes": srh_bytes,
                "srh_segments": len(policy["segments"]),
                "usid_shifts": shift_count,
                "behaviors_executed": behavior_count,
                # the same explicit path as a classic (uncompressed) SRv6
                # segment list: one 128-bit SID per behavior hop in the SRH
                "uncompressed_equivalent_srh_bytes":
                    SRH_FIXED_BYTES + SRH_SEGMENT_BYTES * (behavior_count - 1),
            },
        }
    return journeys


def git_revision() -> str:
    """Return the current git commit hash of the repository.

    Used to stamp the generated expected_state.json with the exact
    source revision it was built from, so a dataset can always be traced
    back to the configs that produced it. Returns "unknown" if git is
    unavailable or the command fails.
    """
    try:
        return subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=REPOSITORY_ROOT, text=True
        ).strip()
    except Exception:
        return "unknown"


def build() -> dict:
    """Assemble the complete expected network state from all source files.

    This is the main aggregation step. It loads the topology YAML, then
    for every node: routers (nodes with an FRR config bind-mount) get
    their FRR config and provisioning script parsed into hostname,
    IS-IS NET, interfaces, SRv6 locator, LocalSIDs, SR-TE policies, and
    sysctls; bridges get their member interfaces; plain hosts get their
    addressing from exec lines. IS-IS adjacencies are then derived from
    the link list: a link counts as an adjacency only if both endpoint
    interfaces run IS-IS non-passively in their FRR configs. Returns the
    full dictionary that is serialized to expected_state.json.
    """
    with TOPOLOGY_FILE.open() as topology_file:
        topology_data = next(yaml.safe_load_all(topology_file))
    nodes = topology_data["topology"]["nodes"]
    links = [link["endpoints"] for link in topology_data["topology"]["links"]]
    default_sysctls = topology_data["topology"]["defaults"].get("sysctls", {})

    # interfaces attached to each node, from link endpoints
    node_interfaces: dict[str, list] = {}
    for endpoint_a, endpoint_b in links:
        for endpoint in (endpoint_a, endpoint_b):
            node_name, interface_name = endpoint.split(":")
            node_interfaces.setdefault(node_name, []).append(interface_name)

    routers, hosts, bridges, topology_nodes = {}, {}, {}, {}

    for node_name, node_spec in nodes.items():
        role = role_of(node_name)
        topology_nodes[node_name] = {
            "kind": node_spec.get("kind", "linux"),
            "image": node_spec["image"],
            "role": role,
            "interfaces": sorted(node_interfaces.get(node_name, [])),
        }
        bind_mounts = node_spec.get("binds", [])
        # Config is bind-mounted read-only to a .src path and copied to
        # /etc/frr/frr.conf inside the container (keeps the host inode owned
        # by the user); match on the destination containing the frr config.
        config_bind = next(
            (bind for bind in bind_mounts if "/etc/frr/frr.conf" in bind), None)

        if config_bind:  # FRR node → router
            config_path = (TOPOLOGY_FILE.parent / config_bind.split(":")[0]).resolve()
            frr_config = parse_frr_conf(config_path)
            script_bind = next(
                (bind for bind in bind_mounts
                 if "/deployment/usid/" in bind.split(":")[1]), None)
            localsids, policies = [], []
            script_relative_path = None
            if script_bind:
                script_path = (TOPOLOGY_FILE.parent / script_bind.split(":")[0]).resolve()
                script_relative_path = str(script_path.relative_to(REPOSITORY_ROOT))
                localsids, policies = parse_provisioning(script_path)
            sysctls = {**default_sysctls, **node_spec.get("sysctls", {})}
            routers[node_name] = {
                "role": role,
                "hostname": frr_config["hostname"],
                "config_file": str(config_path.relative_to(REPOSITORY_ROOT)),
                "provisioning_script": script_relative_path,
                "isis_net": frr_config["net"],
                "loopback": frr_config["interfaces"].get("lo", {}).get("ipv6"),
                "interfaces": {
                    interface_name: interface_data
                    for interface_name, interface_data
                    in frr_config["interfaces"].items() if interface_name != "lo"
                },
                "locator": frr_config["locator"],
                "isis_neighbors": [],  # filled below from links × configs
                "localsids": localsids,
                "sr_policies": policies,
                "sysctls": {key: str(value) for key, value in sysctls.items()},
            }
        elif role == "bridge":
            member_interfaces = [
                match.group(1)
                for command in node_spec.get("exec", [])
                if (match := re.match(r"ip link set (eth\d+) master br0", command))
            ]
            bridges[node_name] = {"bridge": "br0", "members": member_interfaces}
        else:
            hosts[node_name] = parse_host_exec(node_spec.get("exec", []))

    # IS-IS adjacencies: a link is an adjacency iff both endpoint interfaces
    # run IS-IS non-passively in their FRR configs (derived, never hand-kept).
    def isis_active(node_name, interface_name):
        """Return True if IS-IS runs non-passively on this router interface."""
        router = routers.get(node_name)
        if not router:
            return False
        interface_data = router["interfaces"].get(interface_name)
        return bool(interface_data and interface_data["isis"]
                    and not interface_data["isis_passive"])

    for endpoint_a, endpoint_b in links:
        node_a, interface_a = endpoint_a.split(":")
        node_b, interface_b = endpoint_b.split(":")
        if isis_active(node_a, interface_a) and isis_active(node_b, interface_b):
            routers[node_a]["isis_neighbors"].append(
                {"neighbor": node_b,
                 "local_interface": interface_a,
                 "neighbor_interface": interface_b})
            routers[node_b]["isis_neighbors"].append(
                {"neighbor": node_a,
                 "local_interface": interface_b,
                 "neighbor_interface": interface_a})
    for router in routers.values():
        router["isis_neighbors"].sort(
            key=lambda neighbor: (neighbor["neighbor"], neighbor["local_interface"]))

    return {
        "experiment": EXPERIMENT,
        "sources": {
            "topology": str(TOPOLOGY_FILE.relative_to(REPOSITORY_ROOT)),
            "git_revision": git_revision(),
        },
        "topology": {
            "name": topology_data["name"],
            "node_count": len(nodes),
            "link_count": len(links),
            "nodes": topology_nodes,
            "links": links,
        },
        "routers": routers,
        "hosts": hosts,
        "bridges": bridges,
        "expected_journeys": build_expected_journeys(routers, hosts),
    }


def main():
    """Command-line entry point: build the state and write it to JSON.

    Parses the optional -o/--output argument (default: expected_state.json
    next to this script), runs build(), writes the result as
    pretty-printed JSON, and prints a short summary of what was
    collected (node, link, adjacency, locator, LocalSID, and policy
    counts) so a wrong parse is visible at a glance.
    """
    argument_parser = argparse.ArgumentParser(description=__doc__)
    argument_parser.add_argument(
        "-o", "--output",
        default=str(Path(__file__).parent / "expected_state.json"))
    arguments = argument_parser.parse_args()

    state = build()
    Path(arguments.output).write_text(
        json.dumps(state, indent=2, sort_keys=False) + "\n")

    routers = state["routers"]
    total_localsids = sum(len(router["localsids"]) for router in routers.values())
    total_policies = sum(len(router["sr_policies"]) for router in routers.values())
    total_adjacencies = sum(
        len(router["isis_neighbors"]) for router in routers.values()) // 2
    print(f"expected_state.json written to {arguments.output}")
    print(f"  nodes: {state['topology']['node_count']} "
          f"(routers {len(routers)}, hosts {len(state['hosts'])}, "
          f"bridges {len(state['bridges'])})")
    print(f"  links: {state['topology']['link_count']}")
    print(f"  IS-IS adjacencies: {total_adjacencies}")
    print(f"  locators: {sum(1 for router in routers.values() if router['locator'])}")
    print(f"  LocalSIDs: {total_localsids}   SR-TE policies: {total_policies}")
    for journey_id, journey in state["expected_journeys"].items():
        chain = " → ".join(f"{w['node']}({w['behavior']})"
                           for w in journey["waypoints"])
        status = "resolved" if journey["resolved"] else "UNRESOLVED"
        print(f"  journey {journey_id}: {chain} [{status}]")
    return 0


if __name__ == "__main__":
    sys.exit(main())
