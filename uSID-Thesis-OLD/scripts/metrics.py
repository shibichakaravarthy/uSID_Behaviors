# metrics.py – central Prometheus metrics for the SRv6/uSID controller

# pyrefly: ignore [missing-import]
from prometheus_client import Gauge, Counter, start_http_server

LABELS = ["target", "mode", "path_id"]

# Core telemetry gauges
RTT_GAUGE = Gauge("srv6_rtt_ms", "Average RTT in milliseconds", LABELS)
JITTER_GAUGE = Gauge("srv6_jitter_ms", "RTT standard deviation (jitter proxy)", LABELS)
LOSS_GAUGE = Gauge("srv6_loss_pct", "Packet loss percentage", LABELS)
UTIL_GAUGE = Gauge("srv6_utilization_pct", "Interface utilization percentage", LABELS)
USID_COUNT_GAUGE = Gauge("srv6_usid_count", "Number of encoded uSIDs in the active path", LABELS)
HOP_COUNT_GAUGE = Gauge("srv6_hop_count", "Hop count to target", LABELS)
MODE_GAUGE = Gauge("srv6_mode_state", "0 = compressed, 1 = explicit", LABELS)

# Additional gauges
SID_REACHABILITY_GAUGE = Gauge(
    "srv6_sid_reachability",
    "1 if the address in 'sid' answered a ping, else 0. This is a reachability check, NOT path verification",
    LABELS,
)
HEADER_OVERHEAD_GAUGE = Gauge(
    "srv6_header_overhead_bytes",
    "Estimated SRH+IPv6 header overhead in bytes for the active SID list (Tulumello et al. 2020 formula)",
    LABELS,
)
COMPRESSION_RATIO_GAUGE = Gauge(
    "srv6_compression_ratio_pct",
    "Percent reduction in header overhead vs. an equivalent Normal-SID-only list, for the same usid_count",
    LABELS,
)
SID_COUNT_MISMATCH_GAUGE = Gauge(
    "srv6_sid_count_mismatch",
    "1 if usid_count != len(sid_list) this round, else 0",
    LABELS,
)
HEALTH_SCORE_GAUGE = Gauge(
    "srv6_health_score",
    "Heuristic composite health score (lower = healthier)",
    LABELS,
)
NODE_STATE_GAUGE = Gauge(
    "srv6_node_state",
    "0=UP, 1=DEGRADED, 2=DOWN",
    LABELS,
)

# Counters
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
