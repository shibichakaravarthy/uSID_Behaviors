"""
Autonomous uSID Program Synthesis - V1 + V2 (Intent-Aware)
Telemetry-Driven uSID Program Generation

Pipeline:
    Telemetry -> Normalize -> Link Score (intent-weighted) -> Telemetry-Weighted
    Dijkstra -> Path Compression -> uSID Synthesis -> Policy Generation
    -> Observability Log (incl. compression ratio + reconfiguration counter)

This module does NOT select among predefined chains (Chain A/B/C). It observes
link telemetry, normalizes it against the observed value range, scores every
link using weights selected by traffic intent (voice/video/bulk), computes the
lowest-cost path with Dijkstra, compresses the path to the minimal SID set that
still forces traffic off the unweighted-shortest-path default, and synthesizes
the resulting uSID instruction live. Nothing about the output path is
hardcoded.
"""

import json
import heapq
from datetime import datetime, timezone

# ---------------------------------------------------------------------------
# Deployment Policy Engine — Tier-1 thesis feature
#
# Every node is classified as either "usid" (compressed micro-SID, encoded
# as 16-bit fields packed into one 128-bit container) or "normal" (standard
# SRv6 SID, requires its own full 128-bit SRH entry).  This separation is
# what makes the controller a *hybrid SRv6/uSID framework* rather than a
# pure-uSID selector, and what allows the thesis to demonstrate that both
# encoding modes can coexist and be programmed autonomously from telemetry.
#
# Changing a node's sid_type here instantly changes how every path through
# that node is encoded — no other code needs to change.
# ---------------------------------------------------------------------------

# The /32 block shared by all SRv6 locators in this lab.
USID_BLOCK = "fcbb:3000"

DEPLOYMENT_POLICY = {
    # ── SFC / inline service nodes (all uSID) ─────────────────────────────
    "ids1":     {"sid_type": "usid",   "node_id": "82",  "function": "uN"},
    "ids2":     {"sid_type": "usid",   "node_id": "81",  "function": "uN"},
    "ids3":     {"sid_type": "usid",   "node_id": "83",  "function": "uN"},
    "firewall": {"sid_type": "usid",   "node_id": "77",  "function": "uN"},
    # ── Leaf routers (uSID) ───────────────────────────────────────────────
    "R1":       {"sid_type": "usid",   "node_id": "1",   "function": "uN"},
    "R4":       {"sid_type": "usid",   "node_id": "4",   "function": "uN"},
    "R5":       {"sid_type": "usid",   "node_id": "5",   "function": "uN"},
    "R6":       {"sid_type": "usid",   "node_id": "6",   "function": "uN"},
    "R8":       {"sid_type": "usid",   "node_id": "8",   "function": "uN"},
    "R9":       {"sid_type": "usid",   "node_id": "9",   "function": "uN"},
    # ── Spine routers — NORMAL SID (thesis hybrid demonstration) ──────────
    # Setting R2/R3 as normal SRv6 shows the controller can steer traffic
    # through heterogeneous nodes: uSID access layer + SRv6 spine core.
    "R2":       {"sid_type": "normal", "node_id": "2",   "function": "End",
                 "full_sid": "fcbb:3000:2::1"},
    "R3":       {"sid_type": "normal", "node_id": "3",   "function": "End",
                 "full_sid": "fcbb:3000:3::1"},
    "R7":       {"sid_type": "usid",   "node_id": "7",   "function": "uN"},
    # ── Edge (PE) nodes — uSID with End.DX6 decap function ───────────────
    "edge4":    {"sid_type": "usid",   "node_id": "10",  "function": "End.DX6", "dx6_fn": "100"},
    "edge1":    {"sid_type": "usid",   "node_id": "11",  "function": "End.DX6", "dx6_fn": "100"},
    "edge2":    {"sid_type": "usid",   "node_id": "12",  "function": "End.DX6", "dx6_fn": "100"},
    "edge3":    {"sid_type": "usid",   "node_id": "13",  "function": "End.DX6", "dx6_fn": "100"},
}


def _build_sid_map():
    """Derive the legacy SID_MAP from DEPLOYMENT_POLICY for backward compat."""
    m = {}
    for node, dp in DEPLOYMENT_POLICY.items():
        if dp["sid_type"] == "usid":
            nid = dp["node_id"]
            fn  = dp.get("dx6_fn")
            m[node] = f"{nid}:{fn}" if fn else nid
        # normal-SID nodes are excluded: they need a full SRH entry, not a
        # 16-bit field, and are handled by synthesize_mixed_sid() instead.
    return m


SID_MAP = _build_sid_map()

# Metric bounds for normalization. These are *assumed operating ranges* for
# this lab topology, not magic constants tied to a specific weight choice.
# Document these in the thesis as the assumed telemetry envelope; in a real
# deployment they'd be derived from observed min/max over a sliding window
# (see historical-trend note below) rather than fixed here.
METRIC_BOUNDS = {
    "delay":  {"min": 0, "max": 100},   # ms
    "loss":   {"min": 0, "max": 5},     # %
    "util":   {"min": 0, "max": 100},   # %
    "jitter": {"min": 0, "max": 20},    # ms
}

# Intent profiles (V2): weights sum to 1.0 per profile, selected by traffic
# class rather than hardcoded globally. This is what turns the controller
# from "telemetry-driven path selection" into "intent-aware uSID synthesis":
# the same topology + same telemetry snapshot produces a different path
# depending on what the application declares it needs.
INTENT_PROFILES = {
    "VOICE": {       # delay/jitter-sensitive, tolerates some loss
        "delay": 0.5, "loss": 0.1, "util": 0.1, "jitter": 0.3,
    },
    "VIDEO": {       # loss-sensitive (artifacts), moderately delay-sensitive
        "delay": 0.25, "loss": 0.45, "util": 0.2, "jitter": 0.1,
    },
    "BULK": {        # throughput-sensitive, tolerates delay/jitter
        "delay": 0.1, "loss": 0.2, "util": 0.6, "jitter": 0.1,
    },
    "DEFAULT": {     # balanced, used when no intent is declared
        "delay": 0.35, "loss": 0.25, "util": 0.25, "jitter": 0.15,
    },
}

WEIGHTS = INTENT_PROFILES["DEFAULT"]  # kept for backward compatibility

# ---------------------------------------------------------------------------
# Node Telemetry (CPU / load) config
# ---------------------------------------------------------------------------

# Bounds for normalizing node-level metrics (e.g. CPU load %, queue depth).
# Same rationale as METRIC_BOUNDS: documented assumed envelope, not a magic
# number, and overridable via TelemetryHistory-style adaptation if needed
# later.
NODE_METRIC_BOUNDS = {
    "cpu": {"min": 0, "max": 100},      # %
}

# Weight applied to a node's normalized CPU penalty when added to the cost
# of any edge entering that node. Tunable like the other weights/costs in
# this module; documented here rather than hidden.
NODE_PENALTY_WEIGHT = 0.5


# ---------------------------------------------------------------------------
# Milestone 2: Historical Telemetry / Sliding-Window Adaptive Normalization
# ---------------------------------------------------------------------------

class TelemetryHistory:
    """
    Maintains a per-link sliding window of recent telemetry samples and
    derives min/max normalization bounds from observed history instead of
    fixed METRIC_BOUNDS. This is what turns the controller from a "static
    controller" (fixed assumed envelope) into an "adaptive controller"
    (learns the link's actual operating range over time).

    Falls back to METRIC_BOUNDS for any metric that doesn't yet have enough
    history (cold start), and falls back per-metric (not per-link) so a
    brand-new link doesn't silently use degenerate [0,0] bounds from a
    single sample.
    """

    def __init__(self, window_size=20, min_samples=5, static_bounds=METRIC_BOUNDS):
        self.window_size = window_size
        self.min_samples = min_samples
        self.static_bounds = static_bounds
        self.history = {}  # {(a,b): {"delay": deque, "loss": deque, ...}}

    def _key(self, a, b):
        # links are undirected; canonicalize key order
        return tuple(sorted((a, b)))

    def record(self, a, b, metrics):
        from collections import deque
        key = self._key(a, b)
        if key not in self.history:
            self.history[key] = {
                m: deque(maxlen=self.window_size) for m in self.static_bounds
            }
        for m in self.static_bounds:
            if m in metrics:
                self.history[key][m].append(metrics[m])

    def get_bounds(self, a, b):
        """
        Returns a METRIC_BOUNDS-shaped dict for this link, using observed
        min/max where enough samples exist, else the static fallback for
        that specific metric.
        """
        key = self._key(a, b)
        bounds = {}
        link_hist = self.history.get(key, {})
        for m, static in self.static_bounds.items():
            samples = link_hist.get(m)
            if samples is not None and len(samples) >= self.min_samples:
                lo, hi = min(samples), max(samples)
                if hi == lo:  # degenerate: no variation observed yet
                    bounds[m] = dict(static)
                else:
                    # pad the observed range slightly so the *current* sample
                    # (which may equal the new max/min) doesn't always
                    # normalize to exactly 0 or 1
                    pad = (hi - lo) * 0.1
                    bounds[m] = {"min": max(0, lo - pad), "max": hi + pad}
            else:
                bounds[m] = dict(static)
        return bounds

    def predict_metric(self, a, b, metric, horizon=1, min_samples=None):
        """
        Predict a metric's value `horizon` samples into the future using a
        simple ordinary-least-squares linear trend over the current window.
        This is deliberately NOT machine learning: it's a closed-form
        regression slope (y = m*x + c) extrapolated forward, so it has no
        training step, no hyperparameters to defend, and is fully
        explainable to an examiner. It captures the one thing the controller
        needs: "is this metric trending up (toward congestion) or stable?"

        Returns None if there isn't enough history to estimate a trend.
        """
        if min_samples is None:
            min_samples = self.min_samples
        key = self._key(a, b)
        samples = list(self.history.get(key, {}).get(metric, []))
        if len(samples) < min_samples:
            return None

        n = len(samples)
        xs = list(range(n))
        mean_x = sum(xs) / n
        mean_y = sum(samples) / n
        denom = sum((x - mean_x) ** 2 for x in xs)
        if denom == 0:
            return samples[-1]  # no variation in x (shouldn't happen), return last
        slope = sum((xs[i] - mean_x) * (samples[i] - mean_y) for i in range(n)) / denom
        intercept = mean_y - slope * mean_x
        predicted = slope * (n - 1 + horizon) + intercept
        return predicted

    def predict_link_metrics(self, a, b, horizon=1, clamp_non_negative=True):
        """
        Build a predicted telemetry dict for one link, extrapolating each
        metric `horizon` steps ahead. Metrics without enough history are
        omitted (caller falls back to current observed values for those).
        """
        predicted = {}
        for m in self.static_bounds:
            val = self.predict_metric(a, b, m, horizon)
            if val is not None:
                predicted[m] = max(0.0, val) if clamp_non_negative else val
        return predicted


# ---------------------------------------------------------------------------
# Deployment Policy Engine (class)
# ---------------------------------------------------------------------------

class DeploymentPolicyEngine:
    """
    The DP Engine is the architectural bridge between *what the network can do*
    (its SID capabilities per node) and *what the controller should produce*
    (a concrete SRH encoding).  By reading DEPLOYMENT_POLICY at synthesis time,
    the engine:
      - classifies each path hop as uSID or normal SRv6
      - decides whether to pack hops into a uSID container or insert a full SID
      - reports whether a path uses hybrid encoding (thesis key metric)
    Changing a node's sid_type in DEPLOYMENT_POLICY is sufficient to alter
    its encoding in every future path decision with no other code change needed.
    """

    def __init__(self, policy=None):
        self.policy = policy if policy is not None else DEPLOYMENT_POLICY

    def is_usid(self, node: str) -> bool:
        return self.policy.get(node, {}).get("sid_type") == "usid"

    def is_normal_sid(self, node: str) -> bool:
        return self.policy.get(node, {}).get("sid_type") == "normal"

    def node_id_field(self, node: str) -> str:
        """16-bit fields for uSID encoding (e.g. '4' or '10:100' for End.DX6)."""
        dp  = self.policy.get(node, {})
        nid = dp.get("node_id", "")
        fn  = dp.get("dx6_fn")
        return f"{nid}:{fn}" if fn else nid

    def full_sid(self, node: str) -> str | None:
        """Full 128-bit SRv6 SID for normal-SID nodes."""
        return self.policy.get(node, {}).get("full_sid")

    def classify_path(self, path: list, source: str) -> list:
        """Return [(node, 'usid'|'normal')] for every SID-bearing hop after source."""
        return [
            (n, self.policy[n]["sid_type"])
            for n in path
            if n != source and n in self.policy
        ]

    def has_mixed_encoding(self, path: list, source: str) -> bool:
        """True when the path uses both uSID and normal-SID nodes."""
        types = {t for _, t in self.classify_path(path, source)}
        return "usid" in types and "normal" in types

    def summary(self) -> dict:
        usid   = [n for n, dp in self.policy.items() if dp.get("sid_type") == "usid"]
        normal = [n for n, dp in self.policy.items() if dp.get("sid_type") == "normal"]
        return {"usid_nodes": usid, "normal_sid_nodes": normal,
                "usid_count": len(usid), "normal_count": len(normal)}


# Module-level singleton — override by passing dp_engine= to run_synthesis()
DP_ENGINE = DeploymentPolicyEngine()


# ---------------------------------------------------------------------------
# Step 1-2: Topology + Telemetry loading
# ---------------------------------------------------------------------------

def load_topology(path):
    with open(path, "r") as f:
        data = json.load(f)
    return data["nodes"], [tuple(link) for link in data["links"]]


def build_adjacency(nodes, links):
    adj = {n: [] for n in nodes}
    for a, b in links:
        adj[a].append(b)
        adj[b].append(a)
    return adj


def normalize_link_key(a, b, telemetry):
    """Telemetry dict keys are directional tuples; links are undirected."""
    if (a, b) in telemetry:
        return telemetry[(a, b)]
    if (b, a) in telemetry:
        return telemetry[(b, a)]
    raise KeyError(f"No telemetry for link {a}-{b}")


def build_predicted_telemetry(links, current_telemetry, history, horizon=1):
    """
    Produce a forward-looking telemetry snapshot: for each link, predict each
    metric `horizon` steps ahead from history, falling back to the current
    observed value for any metric without enough history to extrapolate.

    Routing on this predicted snapshot is "predictive uSID programming":
    the controller moves traffic off a link that is *trending* toward
    congestion before it actually saturates, instead of only reacting after
    the fact. Returns a telemetry dict in the same shape as the input.
    """
    predicted_telemetry = {}
    for a, b in links:
        try:
            current = normalize_link_key(a, b, current_telemetry)
        except KeyError:
            continue
        merged = dict(current)  # start from current observed values
        pred = history.predict_link_metrics(a, b, horizon) if history is not None else {}
        merged.update(pred)     # override with predictions where available
        predicted_telemetry[(a, b)] = merged
    return predicted_telemetry


# ---------------------------------------------------------------------------
# Step 3a: Metric Normalization
# ---------------------------------------------------------------------------

def normalize_metrics(metrics, bounds=METRIC_BOUNDS):
    """
    Min-max normalize each metric to [0, 1] against assumed operating bounds,
    so weights are combining like-scaled quantities instead of raw units
    (ms, %, ms again) with wildly different magnitudes. Values are clamped
    to [0, 1] in case a live reading exceeds the assumed bound.
    """
    normalized = {}
    for key in ("delay", "loss", "util", "jitter"):
        raw = metrics.get(key, 0)
        lo, hi = bounds[key]["min"], bounds[key]["max"]
        if hi == lo:
            normalized[key] = 0.0
            continue
        val = (raw - lo) / (hi - lo)
        normalized[key] = max(0.0, min(1.0, val))
    return normalized


# ---------------------------------------------------------------------------
# Step 3c: Node Telemetry / Node Health Penalty
# ---------------------------------------------------------------------------

def node_penalty(node, node_telemetry, node_weight=NODE_PENALTY_WEIGHT, bounds=NODE_METRIC_BOUNDS):
    """
    Returns the cost penalty contributed by a node's own health (currently
    CPU load) when traffic transits through it, independent of the quality
    of the link used to reach it. A link can be perfectly healthy while the
    router/service node behind it is overloaded (e.g. a firewall pinned at
    95% CPU); without this, the controller would route straight at it.

    node_telemetry: {node_name: {"cpu": value, ...}}. Nodes absent from
    node_telemetry are assumed healthy (penalty 0) so this is backward
    compatible with topologies/tests that don't supply node metrics.
    """
    if not node_telemetry or node not in node_telemetry:
        return 0.0
    metrics = node_telemetry[node]
    cpu = metrics.get("cpu", 0)
    lo, hi = bounds["cpu"]["min"], bounds["cpu"]["max"]
    if hi == lo:
        norm_cpu = 0.0
    else:
        norm_cpu = max(0.0, min(1.0, (cpu - lo) / (hi - lo)))
    return node_weight * norm_cpu


# ---------------------------------------------------------------------------
# Step 3b: Link Quality Calculation
# ---------------------------------------------------------------------------

def link_score(metrics, weights=WEIGHTS, bounds=METRIC_BOUNDS):
    """
    Lower score = better link condition. Operates on normalized [0,1] metric
    values, so the result is itself bounded in [0, 1] (assuming weights sum
    to 1.0), regardless of which intent profile supplied the weights.
    """
    norm = normalize_metrics(metrics, bounds)
    return (
        weights["delay"] * norm["delay"]
        + weights["loss"] * norm["loss"]
        + weights["util"] * norm["util"]
        + weights["jitter"] * norm["jitter"]
    )


# ---------------------------------------------------------------------------
# Step 5: Telemetry-Weighted Dijkstra
# ---------------------------------------------------------------------------

def telemetry_dijkstra(nodes, adj, telemetry, source, target, weights=WEIGHTS,
                        bounds=METRIC_BOUNDS, history=None, node_telemetry=None,
                        node_weight=NODE_PENALTY_WEIGHT):
    """
    history: optional TelemetryHistory instance. When provided, each link's
    normalization bounds are derived from that link's own observed sample
    window (adaptive) instead of the single global `bounds` (static).
    node_telemetry: optional {node: {"cpu": value}} dict. When provided,
    transiting through an overloaded node adds a cost penalty on top of the
    link score, so link health alone can't hide a saturated node behind it.
    The penalty is not applied to source/target since traffic always
    originates/terminates there regardless of their load.
    """
    dist = {n: float("inf") for n in nodes}
    prev = {n: None for n in nodes}
    dist[source] = 0
    pq = [(0, source)]
    visited = set()

    while pq:
        d, u = heapq.heappop(pq)
        if u in visited:
            continue
        visited.add(u)
        if u == target:
            break
        for v in adj[u]:
            metrics = normalize_link_key(u, v, telemetry)
            link_bounds = history.get_bounds(u, v) if history is not None else bounds
            w = link_score(metrics, weights, link_bounds)
            if v != target:
                w += node_penalty(v, node_telemetry, node_weight)
            nd = d + w
            if nd < dist[v]:
                dist[v] = nd
                prev[v] = u
                heapq.heappush(pq, (nd, v))

    if dist[target] == float("inf"):
        return None, float("inf")

    path = []
    node = target
    while node is not None:
        path.append(node)
        node = prev[node]
    path.reverse()
    return path, dist[target]


def k_shortest_paths(nodes, adj, telemetry, source, target, k=3, weights=WEIGHTS,
                      bounds=METRIC_BOUNDS, history=None, node_telemetry=None,
                      node_weight=NODE_PENALTY_WEIGHT):
    """
    Yen's algorithm for the k loopless shortest paths by telemetry-weighted
    cost. Returns a list of (path, network_cost) tuples, sorted ascending by
    cost, with at most k entries (fewer if the graph doesn't have k distinct
    loopless paths).

    This is what lets the controller compare Path A / Path B / Path C on a
    combined utility (network cost + uSID overhead + stability) instead of
    only ever seeing the single Dijkstra-optimal route, which is the
    research-level upgrade over plain single-path Dijkstra.
    """
    first_path, first_cost = telemetry_dijkstra(
        nodes, adj, telemetry, source, target, weights, bounds, history,
        node_telemetry, node_weight,
    )
    if first_path is None:
        return []

    A = [(first_path, first_cost)]   # accepted shortest paths
    B = []                            # candidate heap: (cost, path)

    for _ in range(1, k):
        prev_path = A[-1][0]
        for i in range(len(prev_path) - 1):
            spur_node = prev_path[i]
            root_path = prev_path[:i + 1]

            removed_edges = []  # (u, v) pairs to exclude this iteration
            for path, _ in A:
                if len(path) > i and path[:i + 1] == root_path:
                    u, v = path[i], path[i + 1]
                    removed_edges.append((u, v))

            # build a pruned adjacency: drop the removed edges, and drop all
            # nodes already in root_path (except the spur node itself) so
            # the spur search can't loop back into the root.
            pruned_adj = {n: list(adj[n]) for n in nodes}
            for u, v in removed_edges:
                if v in pruned_adj.get(u, []):
                    pruned_adj[u].remove(v)
                if u in pruned_adj.get(v, []):
                    pruned_adj[v].remove(u)

            blocked = set(root_path[:-1])  # everything in root path except spur node
            pruned_nodes = [n for n in nodes if n not in blocked]
            for n in list(pruned_adj.keys()):
                pruned_adj[n] = [v for v in pruned_adj[n] if v not in blocked]

            spur_path, spur_cost = telemetry_dijkstra(
                pruned_nodes, pruned_adj, telemetry, spur_node, target,
                weights, bounds, history, node_telemetry, node_weight,
            )
            if spur_path is None:
                continue

            total_path = root_path[:-1] + spur_path
            if total_path in [p for p, _ in A] or total_path in [p for _, p in B]:
                continue

            # recompute total cost over the *original* (unpruned) graph for
            # the full stitched path, for an apples-to-apples comparison
            total_cost = _path_cost(total_path, telemetry, weights, bounds, history,
                                     node_telemetry, node_weight, target)
            B.append((total_cost, total_path))

        if not B:
            break
        B.sort(key=lambda x: x[0])
        next_cost, next_path = B.pop(0)
        A.append((next_path, next_cost))

    return A


def _path_cost(path, telemetry, weights, bounds, history, node_telemetry, node_weight, target):
    """Recompute the telemetry-weighted cost of an explicit path (used by
    k_shortest_paths to score stitched root+spur paths consistently)."""
    total = 0.0
    for i in range(len(path) - 1):
        u, v = path[i], path[i + 1]
        metrics = normalize_link_key(u, v, telemetry)
        link_bounds = history.get_bounds(u, v) if history is not None else bounds
        total += link_score(metrics, weights, link_bounds)
        if v != target:
            total += node_penalty(v, node_telemetry, node_weight)
    return total


def k_best_paths_cost(nodes, adj, telemetry, source, target, exclude_node, weights=WEIGHTS,
                       bounds=METRIC_BOUNDS, history=None, node_telemetry=None,
                       node_weight=NODE_PENALTY_WEIGHT):
    """Used for confidence: best path cost when one node is removed from the graph,
    as a cheap proxy for 'next best alternative'."""
    pruned_nodes = [n for n in nodes if n != exclude_node]
    pruned_adj = {n: [v for v in adj[n] if v != exclude_node] for n in pruned_nodes}
    return telemetry_dijkstra(pruned_nodes, pruned_adj, telemetry, source, target,
                               weights, bounds, history, node_telemetry, node_weight)


# ---------------------------------------------------------------------------
# Step 7: Path Compression / Pruning
# ---------------------------------------------------------------------------

def _bfs_shortest(adj, a, b):
    from collections import deque
    q = deque([[a]])
    seen = {a}
    while q:
        p = q.popleft()
        last = p[-1]
        if last == b:
            return p
        for nxt in adj[last]:
            if nxt not in seen:
                seen.add(nxt)
                q.append(p + [nxt])
    return None


def compress_path(path, adj):
    """
    Build the list of hops that must be explicitly encoded in the uSID SRH.

    For the uSID-lab topology, every transit router and the egress PE must be
    explicitly listed: each node processes its own uSID using the 'next-csid'
    End behavior, which shifts the active segment forward. Dropping a node
    from the list would cause traffic to follow the unweighted IGP default
    instead of the telemetry-selected route.

    The source node (path[0]) is EXCLUDED — it performs seg6 encap and never
    encodes itself in the SRH it creates.  All other SID-carrying nodes in the
    path, including the egress PE (End.DX6), are kept verbatim.

    The 'adj' argument is retained for API compatibility with k_shortest_paths
    callers but is unused in this implementation.
    """
    source_node = path[0] if path else None
    # Keep display node for the source, then all SID hops in order
    sid_hops = [n for n in path if n in SID_MAP and n != source_node]
    return [source_node] + sid_hops if source_node else sid_hops


# ---------------------------------------------------------------------------
# Step 6: uSID / Mixed-SID Synthesis
# ---------------------------------------------------------------------------

def synthesize_mixed_sid(path: list, source: str, dp_engine=None) -> list:
    """
    Build the *ordered segment list* for an SRH that may span both uSID and
    normal SRv6 nodes (hybrid encoding — Tier-1 thesis feature).

    Consecutive uSID hops are packed into a single 128-bit container:
        fcbb:3000:<id1>:<id2>:...::
    A normal-SID hop breaks the current container (flush it as one SRH entry)
    and inserts its own full 128-bit SID as a separate entry.  When the next
    uSID run resumes, a new container is started.

    Example — path [ids1, R4, R2(normal), R6, firewall, edge4]:
        segs: ['fcbb:3000:82:4::',
               'fcbb:3000:2::1',          ← normal SID breaks the container
               'fcbb:3000:6:77:10:100::']

    Returns a list of strings to pass to 'encap seg6 mode encap segs'.
    An empty list means no SID-bearing hops were found.
    """
    if dp_engine is None:
        dp_engine = DP_ENGINE

    segments: list = []       # finished SRH entries
    usid_buf: list = []       # in-progress uSID container fields

    for node in path:
        if node == source:
            continue
        if not dp_engine.policy.get(node):
            continue   # non-SID display node — skip

        if dp_engine.is_usid(node):
            usid_buf.append(dp_engine.node_id_field(node))
        else:  # normal SRv6 SID
            if usid_buf:  # flush current uSID container
                segments.append(USID_BLOCK + ":" + ":".join(usid_buf) + "::")
                usid_buf = []
            fsid = dp_engine.full_sid(node)
            if fsid:
                segments.append(fsid)

    if usid_buf:  # flush trailing uSID container
        segments.append(USID_BLOCK + ":" + ":".join(usid_buf) + "::")

    return segments


def synthesize_usid(compressed_path):
    """
    Builds the compressed uSID IPv6 address from the path's SID-carrying
    hops.  Uses USID_BLOCK (fcbb:3000) as the /32 block prefix.  Each node's
    SID_MAP entry may contain one or more colon-separated 16-bit fields
    (e.g. edge4 = "10:100" for node-id + End.DX6 function).

    The source node (compressed_path[0]) is always skipped — it is the
    encapsulating PE and never encodes itself in the SRH it creates.
    Only transit nodes and the egress node (End.DX6) appear in the list.
    """
    # Skip the source node; include all subsequent SID-carrying hops
    source = compressed_path[0] if compressed_path else None
    router_hops = [n for n in compressed_path if n in SID_MAP and n != source]
    if not router_hops:
        return None
    parts = [SID_MAP[hop] for hop in router_hops]
    return USID_BLOCK + ":" + ":".join(parts) + "::"


# ---------------------------------------------------------------------------
# Milestone 3a: uSID Overhead Cost
# ---------------------------------------------------------------------------

# Cost contributed per additional SID in the encoded uSID list, in the same
# normalized [0,1]-ish units as link_score, so it's commensurable with
# network cost. This is a tunable knob, like the intent-profile weights —
# documented as such rather than hidden as a magic number.
USID_OVERHEAD_PER_SID = 0.05


def usid_overhead_cost(compressed_path, per_sid_cost=USID_OVERHEAD_PER_SID):
    """
    Cost contribution from the size of the synthesized uSID instruction
    itself (SRH overhead), independent of network telemetry. Used to compare
    competing candidate paths on a combined "network cost + uSID overhead"
    basis rather than network cost alone, directly reflecting the uSID
    research motivation of minimizing segment list length.

    Note: this does NOT change which path Dijkstra finds (overhead can only
    be known after compression, which itself depends on the path), so it is
    a post-hoc decision-support score for comparing the selected path
    against the alternative computed for the confidence metric — not a
    per-edge Dijkstra weight.
    """
    num_sids = len([n for n in compressed_path if n in SID_MAP])
    return num_sids * per_sid_cost


def combined_score(network_cost, compressed_path, per_sid_cost=USID_OVERHEAD_PER_SID):
    return network_cost + usid_overhead_cost(compressed_path, per_sid_cost)


def compute_srh_stats(mixed_segments: list, compressed_path: list,
                      full_path: list, source: str) -> dict:
    """
    Compute SRH byte overhead and compare against classical SRv6 alternatives.
    This directly supports the thesis claim: uSID reduces SRH overhead versus
    standard SRv6 by packing multiple 16-bit node-IDs into a single 128-bit
    segment, so N hops may require only 1-2 SRH entries instead of N.

    SRH structure (RFC 8754):
      - Fixed header:  8 bytes
      - Per segment:  16 bytes (one IPv6 address)

    Comparison table:
      ┌─────────────────────────────┬────────────┐
      │ Method                      │ SRH bytes  │
      ├─────────────────────────────┼────────────┤
      │ Classical SRv6 (one SID/hop)│ 8+16*hops  │
      │ This path (mixed SID/uSID)  │ 8+16*segs  │
      │ Pure uSID (single container)│ 8+16       │
      └─────────────────────────────┴────────────┘
    """
    SRH_BASE   = 8   # bytes — fixed SRH header (RFC 8754 §2)
    BYTES_PER  = 16  # bytes — one IPv6 segment entry

    # SID-bearing hops AFTER the source node
    sid_hops = [n for n in full_path if n != source and n in SID_MAP]
    normal_srh_bytes = SRH_BASE + BYTES_PER * len(sid_hops)  # one SID per hop

    # Actual encoding: mixed segments (could be fewer entries than hops)
    n_segs = len(mixed_segments) if mixed_segments else 1
    actual_srh_bytes = SRH_BASE + BYTES_PER * n_segs

    # Theoretical minimum: everything in one uSID container (baseline claim)
    min_srh_bytes = SRH_BASE + BYTES_PER

    saving_vs_normal = normal_srh_bytes - actual_srh_bytes
    saving_pct = round(saving_vs_normal / normal_srh_bytes * 100, 1) if normal_srh_bytes > 0 else 0.0

    return {
        "srh_segments":          n_segs,
        "sid_hops_in_path":      len(sid_hops),
        "usid_container_bytes":  actual_srh_bytes,
        "classical_srv6_bytes":  normal_srh_bytes,
        "min_possible_bytes":    min_srh_bytes,
        "saving_vs_classical_bytes": saving_vs_normal,
        "saving_vs_classical_pct":   saving_pct,
        "comparison_table": {
            "classical_SRv6":   f"{normal_srh_bytes}B  (8 + 16×{len(sid_hops)} hops)",
            "this_path":        f"{actual_srh_bytes}B  (8 + 16×{n_segs} segments)",
            "pure_uSID_ideal":  f"{min_srh_bytes}B   (8 + 16×1 container)",
        },
    }


def explain_path(compressed_path: list, source: str, telemetry: dict,
                 weights: dict, bounds: dict, history=None,
                 node_telemetry: dict = None) -> dict:
    """
    Per-hop score breakdown for thesis defense: shows exactly WHY the
    controller selected this path and which metric dominated the decision.

    Returns:
      per_link      — per-(A,B) score contributions
      dominant_cost — which metric contributed most overall
      rejection_hints — links where a single metric spiked past 0.5
    """
    per_link = {}
    total_delay = total_loss = total_util = total_jitter = 0.0
    rejections = []


    for i in range(len(compressed_path) - 1):
        a, b = compressed_path[i], compressed_path[i + 1]
        metrics = normalize_link_key(a, b, telemetry)
        link_bounds = history.get_bounds(a, b) if history else bounds

        nm = normalize_metrics(metrics, link_bounds)
        d_c = nm["delay"]   * weights.get("delay",   0)
        l_c = nm["loss"]    * weights.get("loss",    0)
        u_c = nm["util"]    * weights.get("util",    0)
        j_c = nm["jitter"]  * weights.get("jitter",  0)
        hop_total = d_c + l_c + u_c + j_c

        per_link[f"{a}→{b}"] = {
            "raw_delay_ms":  metrics.get("delay",  0),
            "raw_loss_pct":  metrics.get("loss",   0),
            "raw_util_pct":  metrics.get("util",   0),
            "raw_jitter_ms": metrics.get("jitter", 0),
            "norm_delay":    round(nm["delay"],  3),
            "norm_loss":     round(nm["loss"],   3),
            "norm_util":     round(nm["util"],   3),
            "norm_jitter":   round(nm["jitter"], 3),
            "weighted_delay":   round(d_c, 4),
            "weighted_loss":    round(l_c, 4),
            "weighted_util":    round(u_c, 4),
            "weighted_jitter":  round(j_c, 4),
            "hop_score":        round(hop_total, 4),
        }
        total_delay += d_c; total_loss += l_c
        total_util  += u_c; total_jitter += j_c

        if nm["delay"] > 0.5:
            rejections.append(f"{a}→{b}: delay={metrics.get('delay',0):.1f}ms "
                               f"(norm={nm['delay']:.2f})")
        if nm["loss"] > 0.5:
            rejections.append(f"{a}→{b}: loss={metrics.get('loss',0):.1f}% "
                               f"(norm={nm['loss']:.2f})")
        if nm["util"] > 0.5:
            rejections.append(f"{a}→{b}: util={metrics.get('util',0):.0f}% "
                               f"(norm={nm['util']:.2f})")

    # Node penalties
    node_scores = {}
    if node_telemetry:
        for n in compressed_path[1:]:
            if n in node_telemetry:
                cpu = node_telemetry[n].get("cpu", 0)
                norm_cpu = min(1.0, cpu / NODE_METRIC_BOUNDS["cpu"]["max"])
                node_scores[n] = {"cpu": cpu, "norm_cpu": round(norm_cpu, 3),
                                  "penalty": round(norm_cpu * NODE_PENALTY_WEIGHT, 4)}

    scores = {"delay": total_delay, "loss": total_loss,
              "util": total_util,  "jitter": total_jitter}
    dominant = max(scores, key=scores.get)

    return {
        "per_link":         per_link,
        "total_delay_cost": round(total_delay,  4),
        "total_loss_cost":  round(total_loss,   4),
        "total_util_cost":  round(total_util,   4),
        "total_jitter_cost":round(total_jitter, 4),
        "dominant_cost_metric": dominant,
        "node_penalties":   node_scores,
        "high_cost_hints":  rejections,  # Wireshark / defense talking points
    }



# ---------------------------------------------------------------------------
# Policy generation (deployable instruction)
# ---------------------------------------------------------------------------

def generate_policy(usid, dest_prefix="fc00:1000:1213::/64", egress_dev="eth2"):
    """Generate the Linux ip-route command that installs the synthesized uSID policy.
    Defaults match the uSID-lab topology:
      dest_prefix — server subnet (webserver/backup-server/cloudserver)
      egress_dev  — eth2 is the SFC uplink on all three ingress edge nodes
    """
    return (
        f"ip -6 route replace {dest_prefix} "
        f"encap seg6 mode encap segs {usid} dev {egress_dev}"
    )


# ---------------------------------------------------------------------------
# Confidence metric
# ---------------------------------------------------------------------------

def compute_confidence(path, path_score, nodes, adj, telemetry, source, target, weights=WEIGHTS,
                        bounds=METRIC_BOUNDS, history=None, node_telemetry=None,
                        node_weight=NODE_PENALTY_WEIGHT):
    """
    Confidence = how much better the selected path is vs. the best available
    alternative route. The alternative is computed by excluding a node along
    the selected path and re-running shortest path; we try excluding each
    intermediate node in turn and use the first exclusion that still yields
    a connected alternative. This finds the actual fork point where a
    competing route diverges, rather than assuming it's always the node
    adjacent to source (which is often a forced single-link gateway with no
    fan-out, and would trivially disconnect the graph if excluded).
    """
    candidates = path[1:-1]  # all intermediate hops are exclusion candidates

    for excluded in candidates:
        alt_path, alt_score = k_best_paths_cost(nodes, adj, telemetry, source, target, excluded,
                                                  weights, bounds, history, node_telemetry, node_weight)
        if alt_score != float("inf") and alt_path is not None:
            if alt_score == 0:
                return 100.0, (alt_path, alt_score)
            confidence = round((1 - (path_score / alt_score)) * 100, 1)
            confidence = max(0.0, min(100.0, confidence))
            return confidence, (alt_path, alt_score)

    # no exclusion produced a connected alternative (selected path is the
    # only route to the target)
    return 100.0, None


# ---------------------------------------------------------------------------
# Milestone 3b: Path Stability Tracker
# ---------------------------------------------------------------------------

class PathStabilityTracker:
    """
    Tracks how often the *compressed path* (the actual forwarding route, as
    opposed to just the uSID string) changes across successive runs, giving
    a path-flap count and a stability index = 1 - (flaps / total_runs).
    Distinct from ReconfigurationTracker, which counts uSID-string changes;
    a path flap always implies a reconfiguration, but tracking both lets the
    thesis show "telemetry variation vs. path changes" as a stability graph,
    as opposed to just counting deployments.
    """

    def __init__(self):
        self.last_path = None
        self.flap_count = 0
        self.total_runs = 0

    def record(self, compressed_path):
        self.total_runs += 1
        path_tuple = tuple(compressed_path)
        flapped = self.last_path is not None and path_tuple != self.last_path
        if flapped:
            self.flap_count += 1
        self.last_path = path_tuple
        return flapped

    @property
    def stability_index(self):
        if self.total_runs == 0:
            return 1.0
        return round(1 - (self.flap_count / self.total_runs), 4)


# ---------------------------------------------------------------------------
# Reconfiguration Counter
# ---------------------------------------------------------------------------

class ReconfigurationTracker:
    """
    Tracks how many times the controller has actually changed the deployed
    uSID program across successive synthesis runs. This is the concrete,
    measurable evidence of autonomous SRv6 network programmability: not "a
    path was computed" but "the network reprogrammed itself N times in
    response to telemetry change."
    """

    def __init__(self):
        self.last_usid = None
        self.reconfiguration_count = 0
        self.total_runs = 0

    def record(self, usid):
        self.total_runs += 1
        changed = self.last_usid is not None and usid != self.last_usid
        if changed:
            self.reconfiguration_count += 1
        self.last_usid = usid
        return changed


# ---------------------------------------------------------------------------
# Path Hysteresis Filter — Tier-2 thesis feature
# ---------------------------------------------------------------------------

class PathHysteresisFilter:
    """
    Prevents path flapping by suppressing switches that offer less than
    SWITCH_THRESHOLD_PCT improvement in combined score.  This is a standard
    real-world controller feature: without it, two nearly-equivalent paths
    oscillate whenever telemetry noise pushes the score marginally below the
    current path's value.

    Also applies a RECONFIGURATION_PENALTY to the score of any *new* path
    (one that differs from the currently deployed path), making the total
    utility function:
        U = network_cost + uSID_overhead + reconfig_penalty_if_switching
    """

    def __init__(self, threshold_pct: float = 15.0,
                 reconfig_penalty: float = 0.10):
        self.threshold       = threshold_pct / 100.0
        self.reconfig_penalty = reconfig_penalty
        self.current_path    = None
        self.current_score   = None
        self.suppressed_count = 0
        self.switch_count     = 0

    def adjusted_score(self, path: list, raw_score: float) -> float:
        """Add reconfiguration penalty if `path` differs from current."""
        if self.current_path is not None and list(path) != self.current_path:
            return raw_score + self.reconfig_penalty
        return raw_score

    def should_switch(self, new_path: list, new_score: float) -> bool:
        """
        Returns True if the controller should actually deploy new_path.
        Returns False to suppress the change (hysteresis active).
        """
        if self.current_path is None:          # first run — always accept
            return True
        if list(new_path) == self.current_path:  # same path — no switch
            return False
        if self.current_score in (None, 0.0):    # no baseline — accept
            return True
        improvement = (self.current_score - new_score) / abs(self.current_score)
        if improvement >= self.threshold:
            return True
        self.suppressed_count += 1
        return False

    def commit(self, path: list, score: float):
        """Record that path was deployed.  Call after should_switch() → True."""
        self.current_path  = list(path)
        self.current_score = score
        self.switch_count += 1


# ---------------------------------------------------------------------------
# Reaction Time Tracker — Tier-2 thesis feature
# ---------------------------------------------------------------------------

class ReactionTimeTracker:
    """
    Measures the three-phase controller reaction time:
      Phase 1 (decision_latency_ms):  telemetry detected → path computed
      Phase 2 (install_latency_ms):   path computed → policy installed in kernel
      Phase 3 (total_reaction_ms):    end-to-end — what the examiner cares about

    These are the primary performance KPIs for an autonomous SRv6 controller.
    Record a JSON log of every event so they can be plotted in the thesis.
    """

    def __init__(self):
        self.records: list = []
        self._t_telemetry = None
        self._t_decision  = None

    def mark_telemetry(self):
        """Call when new telemetry data is read from latest.json."""
        self._t_telemetry = datetime.now(timezone.utc)
        return self._t_telemetry

    def mark_decision(self):
        """Call immediately after run_synthesis() returns."""
        self._t_decision = datetime.now(timezone.utc)
        return self._t_decision

    def mark_installed(self, usid: str = "", path: list = None) -> dict | None:
        """Call after docker exec / ip route replace succeeds."""
        t_install = datetime.now(timezone.utc)
        if self._t_telemetry is None or self._t_decision is None:
            return None
        dec_ms  = (self._t_decision  - self._t_telemetry).total_seconds() * 1000
        inst_ms = (t_install         - self._t_decision).total_seconds()  * 1000
        tot_ms  = (t_install         - self._t_telemetry).total_seconds() * 1000
        record = {
            "telemetry_ts":       self._t_telemetry.isoformat(),
            "decision_ts":        self._t_decision.isoformat(),
            "install_ts":         t_install.isoformat(),
            "decision_latency_ms":  round(dec_ms,  2),
            "install_latency_ms":   round(inst_ms, 2),
            "total_reaction_ms":    round(tot_ms,  2),
            "usid":  usid,
            "path":  path or [],
        }
        self.records.append(record)
        return record

    @property
    def avg_total_ms(self) -> float:
        if not self.records:
            return 0.0
        return round(sum(r["total_reaction_ms"]    for r in self.records) / len(self.records), 2)

    @property
    def avg_decision_ms(self) -> float:
        if not self.records:
            return 0.0
        return round(sum(r["decision_latency_ms"] for r in self.records) / len(self.records), 2)

    @property
    def avg_install_ms(self) -> float:
        if not self.records:
            return 0.0
        return round(sum(r["install_latency_ms"]  for r in self.records) / len(self.records), 2)

    def print_summary(self):
        n = len(self.records)
        if n == 0:
            print("ReactionTimeTracker: no records yet")
            return
        print(f"Reaction Time ({n} events):")
        print(f"  Avg decision latency:    {self.avg_decision_ms} ms")
        print(f"  Avg install latency:     {self.avg_install_ms} ms")
        print(f"  Avg total reaction time: {self.avg_total_ms} ms")


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------

def run_synthesis(topology_path, telemetry, source, target, intent="DEFAULT",
                   bounds=METRIC_BOUNDS, label="", tracker=None,
                   history=None, stability_tracker=None,
                   per_sid_cost=USID_OVERHEAD_PER_SID,
                   node_telemetry=None, node_weight=NODE_PENALTY_WEIGHT,
                   k_candidates=1, predictive=False, horizon=1,
                   dp_engine=None, hysteresis=None, reaction_tracker=None):
    """
    history: optional TelemetryHistory. If provided, every link's telemetry
    in this run is recorded into it, and Dijkstra uses adaptive per-link
    bounds derived from observed history instead of the static `bounds`.
    stability_tracker: optional PathStabilityTracker for path-flap counting.
    node_telemetry: optional {node: {"cpu": value}} for node-health penalty.
    k_candidates: if >1, computes the k loopless shortest paths by network
    cost and selects among them by combined utility (network cost + uSID
    overhead after compression), rather than always taking the single
    Dijkstra-optimal path by network cost alone. This is what lets a
    slightly-higher-network-cost path win if it compresses to a much
    shorter uSID list. Candidate details are included in the result for
    thesis-figure use (Path A/B/C comparison table).
    predictive: if True (and history is available), the controller routes on
    a *forecast* of telemetry `horizon` steps ahead (linear trend per link)
    instead of the current snapshot, moving traffic off links trending
    toward congestion before they saturate ("predictive uSID programming").
    """
    weights = INTENT_PROFILES.get(intent, INTENT_PROFILES["DEFAULT"])

    nodes, links = load_topology(topology_path)
    adj = build_adjacency(nodes, links)

    # Record the *current* observed telemetry into history first, so the
    # prediction below includes this sample in its trend.
    if history is not None:
        for a, b in links:
            try:
                m = normalize_link_key(a, b, telemetry)
            except KeyError:
                continue
            history.record(a, b, m)

    # Choose which telemetry the routing decision is made on.
    routing_telemetry = telemetry
    predicted_used = False
    if predictive and history is not None:
        routing_telemetry = build_predicted_telemetry(links, telemetry, history, horizon)
        predicted_used = True

    candidates_raw = k_shortest_paths(
        nodes, adj, routing_telemetry, source, target, k=max(1, k_candidates),
        weights=weights, bounds=bounds, history=history,
        node_telemetry=node_telemetry, node_weight=node_weight,
    )
    if not candidates_raw:
        print(f"[{label}] No path found from {source} to {target}.")
        return None

    # Evaluate every candidate on combined utility (network cost + uSID
    # overhead post-compression), and select the best.
    evaluated = []
    for cand_path, cand_net_cost in candidates_raw:
        cand_compressed = compress_path(cand_path, adj)
        cand_usid = synthesize_usid(cand_compressed)
        cand_overhead = usid_overhead_cost(cand_compressed, per_sid_cost)
        cand_utility = cand_net_cost + cand_overhead
        evaluated.append({
            "raw_path": cand_path,
            "compressed_path": cand_compressed,
            "usid": cand_usid,
            "network_cost": round(cand_net_cost, 4),
            "usid_overhead_cost": round(cand_overhead, 4),
            "combined_score": round(cand_utility, 4),
        })
    evaluated.sort(key=lambda c: c["combined_score"])
    chosen = evaluated[0]

    path = chosen["raw_path"]
    score = chosen["network_cost"]
    compressed = chosen["compressed_path"]
    usid = chosen["usid"]
    overhead_cost = chosen["usid_overhead_cost"]
    total_combined_score = chosen["combined_score"]
    policy = generate_policy(usid) if usid else None

    # ── Mixed SID encoding (Tier-1 thesis feature) ───────────────────────
    _dp = dp_engine if dp_engine is not None else DP_ENGINE
    mixed_segs  = synthesize_mixed_sid(compressed, source, _dp)
    is_mixed    = _dp.has_mixed_encoding(compressed, source)
    encoding    = "mixed" if is_mixed else ("usid" if usid else "normal")
    mixed_policy = None
    if mixed_segs:
        segs_str = ",".join(mixed_segs)
        dest_p   = "fc00:1000:1213::/64"
        dev_p    = "eth2"
        mixed_policy = f"ip -6 route replace {dest_p} encap seg6 mode encap segs {segs_str} dev {dev_p}"

    # ── Hysteresis filter (Tier-2 thesis feature) ──────────────────────
    hysteresis_suppressed = False
    if hysteresis is not None:
        adj_score = hysteresis.adjusted_score(compressed, total_combined_score)
        if hysteresis.should_switch(compressed, adj_score):
            hysteresis.commit(compressed, adj_score)
        else:
            hysteresis_suppressed = True

    confidence, alt = compute_confidence(path, score, nodes, adj, routing_telemetry, source, target,
                                          weights, bounds, history, node_telemetry, node_weight)

    raw_hops = len([n for n in path if n in SID_MAP])
    compressed_hops = len([n for n in compressed if n in SID_MAP])
    compression_ratio = (
        round((1 - (compressed_hops / raw_hops)) * 100, 1) if raw_hops > 0 else 0.0
    )

    reconfigured = tracker.record(usid) if tracker is not None else None
    flapped = stability_tracker.record(compressed) if stability_tracker is not None else None

    # ── Reaction time: mark decision timestamp ─────────────────────────
    if reaction_tracker is not None:
        reaction_tracker.mark_decision()

    result = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "scenario": label,
        "intent": intent,
        "raw_path": path,
        "compressed_path": compressed,
        "usid": usid,
        "usid_length": compressed_hops,
        "raw_hops": raw_hops,
        "compressed_hops": compressed_hops,
        "compression_ratio_percent": compression_ratio,
        "policy_command": policy,
        # ── SRH Overhead Statistics (thesis comparison table) ──────────────
        "srh_stats": compute_srh_stats(mixed_segs, compressed, path, source),
        # ── Path Explanation (examiner-facing) ─────────────────────────────
        "path_explanation": explain_path(
            compressed, source, routing_telemetry, weights, bounds, history, node_telemetry
        ),

        # ── Tier-1: Mixed SID / Deployment Policy fields ───────────────
        "encoding_type":  encoding,
        "mixed_segments": mixed_segs,
        "mixed_policy":   mixed_policy,
        "deployment_policy_summary": _dp.summary(),
        # ── Tier-2: Hysteresis ────────────────────────────────────
        "hysteresis_suppressed": hysteresis_suppressed,
        "hysteresis_suppressed_count": hysteresis.suppressed_count if hysteresis else None,
        "hysteresis_switch_count":     hysteresis.switch_count     if hysteresis else None,
        # ── Existing fields ────────────────────────────────────────
        "network_cost": round(score, 4),
        "usid_overhead_cost": round(overhead_cost, 4),
        "combined_score": total_combined_score,
        "alternative_score": round(alt[1], 4) if alt else None,
        "alternative_path": alt[0] if alt else None,
        "confidence_percent": confidence,
        "reconfigured": reconfigured,
        "total_reconfigurations": tracker.reconfiguration_count if tracker is not None else None,
        "path_flapped": flapped,
        "path_stability_index": stability_tracker.stability_index if stability_tracker is not None else None,
        "adaptive_normalization": history is not None,
        "node_telemetry_applied": node_telemetry is not None,
        "predictive_routing": predicted_used,
        "prediction_horizon": horizon if predicted_used else None,
        "candidates_evaluated": evaluated if k_candidates > 1 else None,
    }

    print(f"\n=== {label or 'Synthesis Result'} (intent={intent}) ===")
    if predicted_used:
        print(f"[Predictive mode: routing on telemetry forecast {horizon} step(s) ahead]")
    if k_candidates > 1:
        print(f"Evaluated {len(evaluated)} candidate path(s):")
        for idx, c in enumerate(evaluated):
            marker = " <= selected" if c is chosen else ""
            print(f"   [{idx}] net={c['network_cost']:.4f} overhead={c['usid_overhead_cost']:.4f} "
                  f"combined={c['combined_score']:.4f}  {' -> '.join(c['raw_path'])}{marker}")
    print("A. Computed Path:")
    print("   " + " -> ".join(result["raw_path"]))
    if compressed != path:
        print("   Compressed:  " + " -> ".join(compressed))
    print(f"\nB. SID Encoding  [{encoding.upper()}]:")
    if is_mixed:
        print("   Mixed SRH segments (hybrid uSID + normal SRv6):")
        for i, seg in enumerate(mixed_segs):
            print(f"     seg[{i}] = {seg}")
    else:
        print(f"   {usid}")
    print("\nC. Generated Policy:")
    print(f"   {mixed_policy or policy}")
    # SRH overhead comparison table
    srh = result["srh_stats"]
    print(f"\nD. SRH Overhead:")
    print(f"   Classical SRv6 : {srh['comparison_table']['classical_SRv6']}")
    print(f"   This path      : {srh['comparison_table']['this_path']}")
    print(f"   Pure uSID ideal: {srh['comparison_table']['pure_uSID_ideal']}")
    print(f"   Saving vs. classical: {srh['saving_vs_classical_bytes']}B "
          f"({srh['saving_vs_classical_pct']}%)")
    # Path explanation summary
    exp = result["path_explanation"]
    print(f"\nE. Path Explanation (dominant cost: {exp['dominant_cost_metric'].upper()}):")
    for link, s in exp["per_link"].items():
        print(f"   {link}: delay={s['raw_delay_ms']}ms loss={s['raw_loss_pct']}% "
              f"util={s['raw_util_pct']}% → score={s['hop_score']}")
    if exp["high_cost_hints"]:
        print("   ⚠ High-cost links:")
        for h in exp["high_cost_hints"]:
            print(f"     {h}")

    if hysteresis_suppressed:
        print("[HYSTERESIS] Path change SUPPRESSED — improvement below threshold, keeping current path")
    elif hysteresis is not None:
        print(f"[HYSTERESIS] Switch accepted  |  Switches: {hysteresis.switch_count}  |  "
              f"Suppressed: {hysteresis.suppressed_count}")
    print(f"\nNetwork Cost: {result['network_cost']}  |  uSID Overhead: {result['usid_overhead_cost']}  "
          f"|  Combined: {result['combined_score']}")
    print(f"Confidence: {result['confidence_percent']}%"
          + (f"  (alt: {' -> '.join(alt[0])} @ {result['alternative_score']})" if alt else ""))
    print(f"Compression: {raw_hops} -> {compressed_hops} hops "
          f"({compression_ratio}% reduction)")
    if tracker is not None:
        print(f"Reconfigured this run: {reconfigured}  |  "
              f"Total reconfigurations: {tracker.reconfiguration_count} / {tracker.total_runs} runs")
    if stability_tracker is not None:
        print(f"Path flapped this run: {flapped}  |  "
              f"Stability index: {stability_tracker.stability_index} "
              f"({stability_tracker.flap_count} flaps / {stability_tracker.total_runs} runs)")
    print(json.dumps(result, indent=2))

    return result


# ---------------------------------------------------------------------------
# Scenario-based experiment — real uSID-lab topology
# ---------------------------------------------------------------------------

if __name__ == "__main__":

    tracker = ReconfigurationTracker()
    stability_tracker = PathStabilityTracker()

    # Real uSID-lab: edge1 → ids1 → (R1|R4) → (R2|R3|R7) → (R6|R8) → firewall → edge4
    TOPO = "data/topology.json"

    # Baseline: all links healthy — spine R7 (lowest delay) should win
    base = {
        ("edge1", "ids1"):     {"delay": 1,  "loss": 0.0, "util": 5,  "jitter": 0.5},
        ("ids1",  "R1"):       {"delay": 1,  "loss": 0.0, "util": 5,  "jitter": 0.5},
        ("ids1",  "R4"):       {"delay": 1,  "loss": 0.0, "util": 5,  "jitter": 0.5},
        ("R1",   "R2"):        {"delay": 8,  "loss": 0.1, "util": 20, "jitter": 1},
        ("R1",   "R3"):        {"delay": 9,  "loss": 0.1, "util": 22, "jitter": 1},
        ("R1",   "R7"):        {"delay": 5,  "loss": 0.0, "util": 15, "jitter": 0.5},
        ("R4",   "R2"):        {"delay": 8,  "loss": 0.1, "util": 20, "jitter": 1},
        ("R4",   "R3"):        {"delay": 9,  "loss": 0.1, "util": 22, "jitter": 1},
        ("R4",   "R7"):        {"delay": 5,  "loss": 0.0, "util": 15, "jitter": 0.5},
        ("R5",   "R2"):        {"delay": 8,  "loss": 0.1, "util": 20, "jitter": 1},
        ("R5",   "R3"):        {"delay": 9,  "loss": 0.1, "util": 22, "jitter": 1},
        ("R5",   "R7"):        {"delay": 5,  "loss": 0.0, "util": 15, "jitter": 0.5},
        ("R5",   "ids3"):      {"delay": 1,  "loss": 0.0, "util": 5,  "jitter": 0.5},
        ("ids3", "edge3"):     {"delay": 1,  "loss": 0.0, "util": 5,  "jitter": 0.5},
        ("R9",   "R2"):        {"delay": 8,  "loss": 0.1, "util": 20, "jitter": 1},
        ("R9",   "R3"):        {"delay": 9,  "loss": 0.1, "util": 22, "jitter": 1},
        ("R9",   "R7"):        {"delay": 5,  "loss": 0.0, "util": 15, "jitter": 0.5},
        ("R9",   "ids2"):      {"delay": 1,  "loss": 0.0, "util": 5,  "jitter": 0.5},
        ("ids2", "edge2"):     {"delay": 1,  "loss": 0.0, "util": 5,  "jitter": 0.5},
        ("R6",   "R2"):        {"delay": 7,  "loss": 0.0, "util": 18, "jitter": 0.5},
        ("R6",   "R3"):        {"delay": 8,  "loss": 0.0, "util": 20, "jitter": 0.5},
        ("R6",   "R7"):        {"delay": 5,  "loss": 0.0, "util": 12, "jitter": 0.5},
        ("R8",   "R2"):        {"delay": 7,  "loss": 0.0, "util": 18, "jitter": 0.5},
        ("R8",   "R3"):        {"delay": 8,  "loss": 0.0, "util": 20, "jitter": 0.5},
        ("R8",   "R7"):        {"delay": 5,  "loss": 0.0, "util": 12, "jitter": 0.5},
        ("R6",   "firewall"):  {"delay": 2,  "loss": 0.0, "util": 10, "jitter": 0.5},
        ("R8",   "firewall"):  {"delay": 2,  "loss": 0.0, "util": 10, "jitter": 0.5},
        ("firewall", "edge4"): {"delay": 2,  "loss": 0.0, "util": 10, "jitter": 0.5},
    }

    # Scenario 1: Healthy — R7 spine wins
    run_synthesis(TOPO, base, source="edge1", target="edge4", intent="DEFAULT",
                  label="Scenario 1: Baseline (R7 spine)", tracker=tracker)

    # Scenario 2: R7 congested — controller reroutes via R2 spine
    c_r7 = {**base,
            ("R4", "R7"): {"delay": 60, "loss": 3.0, "util": 95, "jitter": 8},
            ("R1", "R7"): {"delay": 60, "loss": 3.0, "util": 95, "jitter": 8}}
    run_synthesis(TOPO, c_r7, source="edge1", target="edge4", intent="DEFAULT",
                  label="Scenario 2: R7 Congested (R2 spine)", tracker=tracker)

    # V2 Intent: R7 low-delay but lossy; R2 higher-delay but clean
    loss_v_delay = {**base,
                    ("R4", "R7"): {"delay": 4,  "loss": 1.8,  "util": 15, "jitter": 0.5},
                    ("R4", "R2"): {"delay": 12, "loss": 0.02, "util": 20, "jitter": 1}}
    for intent in ("VOICE", "VIDEO", "BULK"):
        run_synthesis(TOPO, loss_v_delay, source="edge1", target="edge4", intent=intent,
                      label=f"Intent Demo ({intent})", tracker=tracker)

    # --- Milestone 2 demonstration: sliding-window adaptive normalization ---
    # Feed the controller a sequence of     # Milestone 2: Adaptive normalization — warm up R4-R7 link, then bump delay
    history = TelemetryHistory(window_size=20, min_samples=5)
    print("\n" + "=" * 60)
    print("Milestone 2: Adaptive Normalization (R4-R7 link)")
    print("=" * 60)
    import random; random.seed(42)
    for i in range(8):
        s = {**base, ("R4", "R7"): {"delay": 4 + random.random(), "loss": 0.0, "util": 14, "jitter": 0.5}}
        run_synthesis(TOPO, s, source="edge1", target="edge4", intent="DEFAULT",
                      label=f"Warm-Up {i+1}", tracker=tracker,
                      history=history, stability_tracker=stability_tracker)

    bumped = {**base, ("R4", "R7"): {"delay": 12, "loss": 0.0, "util": 14, "jitter": 0.5}}
    ab = history.get_bounds("R4", "R7")
    print(f"Static  delay norm: {normalize_metrics(bumped[('R4','R7')], METRIC_BOUNDS)['delay']:.3f}  (0-100ms)")
    print(f"Adaptive delay norm: {normalize_metrics(bumped[('R4','R7')], ab)['delay']:.3f}  "
          f"(learned {ab['delay']['min']:.1f}-{ab['delay']['max']:.1f}ms)")
    run_synthesis(TOPO, bumped, source="edge1", target="edge4", intent="DEFAULT",
                  label="Adaptive: R4-R7 delay bump to 12ms",
                  tracker=tracker, history=history, stability_tracker=stability_tracker)

    # Milestone 3: Stability under oscillating R7 congestion
    print("\n" + "=" * 60)
    print("Milestone 3: Path Stability (Oscillating R7 Congestion)")
    print("=" * 60)
    for i in range(6):
        snap = c_r7 if i % 2 == 0 else base
        run_synthesis(TOPO, snap, source="edge1", target="edge4", intent="DEFAULT",
                      label=f"Oscillation {i+1}",
                      tracker=tracker, stability_tracker=stability_tracker)
    print(f"\nFinal Stability: {stability_tracker.stability_index} "
          f"({stability_tracker.flap_count}/{stability_tracker.total_runs})")

    # K-Shortest: R7 vs R2 on combined utility
    print("\n" + "=" * 60)
    print("K-Shortest (k=2): R7 vs R2 spine comparison")
    print("=" * 60)
    run_synthesis(TOPO, base, source="edge1", target="edge4", intent="DEFAULT",
                  label="K-Shortest (k=2)", tracker=tracker, k_candidates=2)

    # Node telemetry: firewall overloaded — avoid it, use R8 exit-leaf if possible
    print("\n" + "=" * 60)
    print("Node Telemetry: firewall at 95% CPU")
    print("=" * 60)
    run_synthesis(TOPO, base, source="edge1", target="edge4", intent="DEFAULT",
                  label="Node Telemetry: firewall 95% CPU",
                  tracker=tracker, node_telemetry={"firewall": {"cpu": 95}}, k_candidates=2)

    # Predictive: rising utilization on R4-R7
    print("\n" + "=" * 60)
    print("Predictive uSID: Reactive vs Forecast (Rising R4-R7 Utilization)")
    print("=" * 60)
    pred_history = TelemetryHistory(window_size=20, min_samples=5)
    final_snap = None
    for d, u in [(5, 15), (5, 22), (5, 29), (5, 36), (5, 43)]:
        final_snap = {**base, ("R4", "R7"): {"delay": d, "loss": 0.0, "util": u, "jitter": 0.5}}
        for a, b in load_topology(TOPO)[1]:
            try:
                pred_history.record(a, b, normalize_link_key(a, b, final_snap))
            except KeyError:
                pass

    print("\n--- Reactive (current telemetry) ---")
    run_synthesis(TOPO, final_snap, source="edge1", target="edge4", intent="DEFAULT",
                  label="Reactive @ rising util", tracker=tracker, k_candidates=2)
    print("\n--- Predictive (3-step forecast) ---")
    run_synthesis(TOPO, final_snap, source="edge1", target="edge4", intent="DEFAULT",
                  label="Predictive @ rising util (horizon=3)",
                  tracker=tracker, history=pred_history, k_candidates=2,
                  predictive=True, horizon=3)
