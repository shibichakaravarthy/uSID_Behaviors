# metrics.py – central Prometheus metrics for the SRv6/uSID controller

# pyrefly: ignore [missing-import]
from prometheus_client import Gauge, Counter, start_http_server

# ---------------------------------------------------------------------------
# Telemetry layer — the collector writes these every round.
# ---------------------------------------------------------------------------

# Path metrics: one series per (source, target, mode, path_type, path_id).
# path_id disambiguates candidate paths that share a path_type.
PATH_LABELS = ["source", "target", "mode", "path_type", "path_id"]

# Link metrics: one series per directed link, per mode.
LINK_LABELS = ["node", "neighbor", "interface", "mode"]

RTT_GAUGE = Gauge(
    "srv6_rtt_ms",
    "Average RTT in milliseconds",
    PATH_LABELS,
)
JITTER_GAUGE = Gauge(
    "srv6_jitter_ms",
    "RTT standard deviation (jitter proxy)",
    PATH_LABELS,
)
LOSS_GAUGE = Gauge(
    "srv6_loss_pct",
    "Packet loss percentage",
    PATH_LABELS,
)
UTIL_GAUGE = Gauge(
    "srv6_link_utilization_pct",
    "Link utilization percentage",
    LINK_LABELS,
)
CAPACITY_GAUGE = Gauge(
    "srv6_link_capacity_gbps",
    "Physical link capacity in Gbps (from fiber model)",
    LINK_LABELS,
)

# ---------------------------------------------------------------------------
# Controller layer — parked here, unused until these modules exist:
#   policy_updater.py / usid_synthesizer.py / link_scoring.py
# Defining an unused Gauge costs nothing at runtime; rewriting later does.
# ---------------------------------------------------------------------------

POLICY_LABELS = ["source", "target", "path_id"]

USID_COUNT_GAUGE = Gauge(
    "srv6_usid_count",
    "Number of encoded uSIDs in the active path",
    POLICY_LABELS,
)
HOP_COUNT_GAUGE = Gauge(
    "srv6_hop_count",
    "Hop count to target",
    POLICY_LABELS,
)
HEADER_OVERHEAD_GAUGE = Gauge(
    "srv6_header_overhead_bytes",
    "Estimated SRH+IPv6 header overhead in bytes for the active SID list "
    "(Tulumello et al. 2020 formula)",
    POLICY_LABELS,
)
COMPRESSION_RATIO_GAUGE = Gauge(
    "srv6_compression_ratio_pct",
    "Percent reduction in header overhead vs. an equivalent Normal-SID-only list",
    POLICY_LABELS,
)
HEALTH_SCORE_GAUGE = Gauge(
    "srv6_health_score",
    "Heuristic composite health score (lower = healthier)",
    POLICY_LABELS,
)
NODE_STATE_GAUGE = Gauge(
    "srv6_node_state",
    "0=UP, 1=DEGRADED, 2=DOWN",
    POLICY_LABELS,
)

# Counters (controller layer). Keyed by target only — the dimensions they
# count over (mode, path, SID list) can't be labels or they'd defeat the count.
POLICY_CHANGES_COUNTER = Counter(
    "srv6_policy_changes_total",
    "Number of times this node's (mode, path_id) policy changed",
    ["target"],
)
FAILOVERS_COUNTER = Counter(
    "srv6_failovers_total",
    "Number of times this node transitioned into DOWN state",
    ["target"],
)
RECOVERIES_COUNTER = Counter(
    "srv6_recoveries_total",
    "Number of times this node transitioned from DOWN/DEGRADED back to UP",
    ["target"],
)
SID_LIST_CHANGES_COUNTER = Counter(
    "srv6_sid_list_changes_total",
    "Number of times this node's active SID list changed",
    ["target"],
)
SERVICE_CHAIN_CHANGES_COUNTER = Counter(
    "srv6_service_chain_changes_total",
    "Number of times this node's active service chain changed",
    ["target"],
)


# Exporter starter (called once by the main script)
def start_exporter(port: int = 8000):
    start_http_server(port)