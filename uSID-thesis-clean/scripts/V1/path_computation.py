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
        """
        entry = self.scores.get(node2)
        if entry is not None:
            return entry["score"]
        return DEFAULT_COST

    def dijkstra(self, source, destination):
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
                edge_cost = self.get_link_cost(node, neighbor)
                counter += 1
                heapq.heappush(pq, (cost + edge_cost, counter, neighbor, path + [neighbor]))

        return None, float("inf")

    def compute_path(self, ingress, egress):
        path, cost = self.dijkstra(ingress, egress)
        return {
            "source":      ingress,
            "destination": egress,
            "path":        path,
            "cost":        round(cost, 4),
        }

    def save(self, result):
        with open(PATH_FILE, "w") as f:
            json.dump(result, f, indent=2)


def run():
    pc = PathComputer()
    result = pc.compute_path("edge1", "edge4")
    pc.save(result)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    run()
