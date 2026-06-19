# constants.py – shared constants for the SRv6/uSID controller

# Intent weight tables (deterministic, thesis‑friendly)
INTENT_WEIGHTS = {
    "VOICE": {
        "delay": 0.50,
        "loss": 0.10,
        "util": 0.10,
        "jitter": 0.30,
    },
    "VIDEO": {
        "delay": 0.25,
        "loss": 0.45,
        "util": 0.20,
        "jitter": 0.10,
    },
    "BULK": {
        "delay": 0.10,
        "loss": 0.20,
        "util": 0.60,
        "jitter": 0.10,
    },
    "DEFAULT": {
        "delay": 0.35,
        "loss": 0.25,
        "util": 0.25,
        "jitter": 0.15,
    },
}

# Ping / measurement defaults
PING_COUNT = 10
PING_INTERVAL_SEC = 0.2
PING_TIMEOUT_SEC = 30
SID_PING_COUNT = 3
SID_PING_TIMEOUT_SEC = 10

# Loop intervals
LOOP_INTERVAL_SEC = 5
HOP_COUNT_INTERVAL_SEC = 60

# Health thresholds
DEGRADED_LOSS_PCT = 20.0
DEGRADED_RTT_MS = 100.0
DOWN_LOSS_PCT = 100.0

# Health score weights (heuristic)
HEALTH_WEIGHT_RTT = 0.4
HEALTH_WEIGHT_JITTER = 0.2
HEALTH_WEIGHT_LOSS = 5.0
HEALTH_WEIGHT_UTIL = 0.1

# Header‑overhead formula constants (from Tulumello et al. 2020)
IPV6_HEADER_BYTES = 40
SRH_FIXED_BYTES = 8
FULL_SID_BYTES = 16
USID_LOCATOR_BLOCK_BITS = 32
USID_NODE_FUNCTION_BITS = 16
