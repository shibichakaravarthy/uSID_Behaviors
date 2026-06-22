import json
import heapq
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parents[3] / "data"

GRAPH_FILE  = DATA_DIR / "topology_graph.json"
SCORES_FILE = DATA_DIR / "link_scores.json"
PATH_FILE   = DATA_DIR / "best_paths.json"

# Fallback cost used when a node has no telemetry entry.
# 1.0 = normalized maximum (equivalent to 100 % loss / max RTT).
DEFAULT_COST = 1.0


class PathComputer:

    def __init__(self):
        self.graph  = self.load_graph()
        self.scores = self.load_scores()

    def load_graph(self):
        with open(GRAPH_FILE) as f:
            return json.load(f)

    def load_scores(self):
        with open(SCORES_FILE) as f:
            return json.load(f)

    def get_link_cost(self, _node1, node2):
        """
        Return the cost of traversing the link that ends at node2.
        Scores are keyed by node name (not "node1-node2" pairs), so use
        the destination node's health as the edge weight.  A score of 0
        means perfectly healthy; 1 means fully degraded.

        NOTE: Cost is purely telemetry-driven (RTT, loss, jitter, util).
        Physical distance is NOT included — it is already encoded in the
        measured RTT.  Distance is stored as metadata for thesis analysis.
        """
        entry = self.scores.get(node2)
        if entry is not None:
            return entry["score"]
        return DEFAULT_COST

    def _get_link_distance(self, node1, node2):
        """Return total fiber distance (km) between two neighbors, or 0."""
        neighbors = self.graph.get(node1, {}).get("neighbors", {}).get(node2, [])
        if neighbors:
            return neighbors[0].get("distance_km", 0)
        return 0

    def _get_link_metadata(self, node1, node2):
        """Return physical metadata for the link between two neighbors."""
        neighbors = self.graph.get(node1, {}).get("neighbors", {}).get(node2, [])
        if neighbors:
            entry = neighbors[0]
            return {
                "distance_km":          entry.get("distance_km", 0),
                "tier":                 entry.get("tier", ""),
                "quality":              entry.get("quality", ""),
                "capacity_gbps":        entry.get("capacity_gbps", 0),
                "propagation_delay_ms": entry.get("propagation_delay_ms", 0),
            }
        return {}

    def dijkstra(self, source, destination, weight_fn=None):
        """
        Shortest path using a pluggable weight function.
        Default: telemetry health score (get_link_cost).
        """
        if weight_fn is None:
            weight_fn = self.get_link_cost

        # Heap element: (accumulated_cost, tie-break_counter, node_name, path_so_far)
        # The counter prevents tuple comparison falling through to the path list.
        counter = 0
        pq = [(0.0, counter, source, [source])]
        visited = set()

        while pq:
            cost, _, node, path = heapq.heappop(pq)

            if node in visited:
                continue
            visited.add(node)

            if node == destination:
                return path, cost

            for neighbor in self.graph.get(node, {}).get("neighbors", {}):
                if neighbor in visited:
                    continue
                edge_cost = weight_fn(node, neighbor)
                counter += 1
                heapq.heappush(pq, (cost + edge_cost, counter, neighbor, path + [neighbor]))

        return None, float("inf")

    def _path_physical_summary(self, path):
        """Compute total distance and per-hop metadata for a path."""
        total_distance_km = 0
        total_propagation_ms = 0
        hops = []
        for i in range(len(path) - 1):
            meta = self._get_link_metadata(path[i], path[i + 1])
            total_distance_km += meta.get("distance_km", 0)
            total_propagation_ms += meta.get("propagation_delay_ms", 0)
            hops.append({
                "from": path[i],
                "to": path[i + 1],
                **meta,
            })
        return {
            "total_distance_km":          round(total_distance_km, 2),
            "total_propagation_delay_ms": round(total_propagation_ms, 4),
            "hops":                       hops,
        }

    def compute_path(self, ingress, egress):
        """Compute the best telemetry-driven path with physical metadata."""
        path, cost = self.dijkstra(ingress, egress)
        result = {
            "source":      ingress,
            "destination": egress,
            "path":        path,
            "cost":        round(cost, 4),
        }
        if path:
            result["physical"] = self._path_physical_summary(path)
        return result

    def compare_paths(self, ingress, egress):
        """
        Compare:
          1. Best telemetry path (live health score)
          2. Shortest physical path (minimum fiber distance)

        This comparison is a thesis contribution: it shows whether the
        telemetry-driven uSID controller selects differently from a
        static shortest-distance routing approach.
        """
        # 1. Telemetry-driven best path
        tele_path, tele_cost = self.dijkstra(ingress, egress)

        # 2. Shortest physical distance path
        def dist_weight(n1, n2):
            """Use fiber distance as edge weight for comparison."""
            return self._get_link_distance(n1, n2) or 999
        phys_path, phys_dist = self.dijkstra(ingress, egress, weight_fn=dist_weight)

        return {
            "source":      ingress,
            "destination": egress,
            "telemetry_path": {
                "path": tele_path,
                "cost": round(tele_cost, 4),
                **(self._path_physical_summary(tele_path) if tele_path else {}),
            },
            "shortest_physical_path": {
                "path": phys_path,
                "total_distance_km": round(phys_dist, 2) if phys_path else None,
                **(self._path_physical_summary(phys_path) if phys_path else {}),
            },
            "paths_differ": tele_path != phys_path,
        }

    def save(self, result):
        with open(PATH_FILE, "w") as f:
            json.dump(result, f, indent=2)


def run():
    pc = PathComputer()

    # Primary: compute best telemetry-driven path
    result = pc.compute_path("edge1", "edge4")
    pc.save(result)
    print(json.dumps(result, indent=2))

    # Thesis analysis: compare telemetry vs physical shortest
    print("\n--- Path Comparison (Telemetry vs Physical) ---")
    comparison = pc.compare_paths("edge1", "edge4")
    print(json.dumps(comparison, indent=2))

    # Save comparison alongside
    comp_file = DATA_DIR / "path_comparison.json"
    with open(comp_file, "w") as f:
        json.dump(comparison, f, indent=2)
    print(f"\nComparison saved -> {comp_file}")


if __name__ == "__main__":
    run()

