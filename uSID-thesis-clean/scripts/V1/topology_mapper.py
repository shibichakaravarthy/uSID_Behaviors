import yaml
import json
from pathlib import Path

# Loopback addresses derived from FRR interface lo configurations.
# Pattern: fc00:1000:<node-id>::1  (node-id matches the IS-IS NET and SRv6 locator).
LOOPBACK_MAP = {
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


class TopologyMapper:
    def __init__(self, topology_file):
        self.topology_file = topology_file

    def load_topology(self):
        with open(self.topology_file) as f:
            return yaml.safe_load(f)

    def build_graph(self):
        """
        Returns an adjacency dict:
        {
          "nodeA": {
            "kind": "...",
            "loopback": "fc00:1000:X::1" | null,
            "neighbors": {
              "nodeB": {"local_if": "eth1", "remote_if": "eth2"},
              ...
            }
          },
          ...
        }
        """
        topo = self.load_topology()
        graph = {}

        nodes = topo["topology"]["nodes"]
        for node_name, node_data in nodes.items():
            graph[node_name] = {
                "kind":      node_data.get("kind", "unknown"),
                "loopback":  LOOPBACK_MAP.get(node_name),
                "neighbors": {},
            }

        for link in topo["topology"]["links"]:
            ep1, ep2 = link["endpoints"]
            node1, if1 = ep1.split(":")
            node2, if2 = ep2.split(":")

            # Last link wins for duplicate pairs — no multi-link in this topology.
            graph[node1]["neighbors"][node2] = {"local_if": if1, "remote_if": if2}
            graph[node2]["neighbors"][node1] = {"local_if": if2, "remote_if": if1}

        return graph

    def save_graph(self, graph, output_file="data/topology_graph.json"):
        with open(output_file, "w") as f:
            json.dump(graph, f, indent=2)
        print(f"Graph saved -> {output_file}")


if __name__ == "__main__":
    # Topology file path relative to scripts/V1/ working directory.
    topology_path = Path(__file__).parent.parent.parent / "topology" / "uSID.yml"
    mapper = TopologyMapper(str(topology_path))
    graph = mapper.build_graph()
    mapper.save_graph(graph)
    print(json.dumps(graph, indent=2))
