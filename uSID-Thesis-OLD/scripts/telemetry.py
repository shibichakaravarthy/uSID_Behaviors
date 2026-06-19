"""
telemetry.py — Lightweight telemetry collector for ANY uSID / SRv6 topology.

WHAT THIS FILE DOES (in plain words):
  1. It pings a list of network nodes (you give it the list — any topology).
  2. For each node it measures: RTT (delay), jitter (delay variation),
     packet loss, optionally interface utilization and hop count.
  3. It ALSO checks SID reachability, in the spirit of RFC 9259: instead
     of only pinging a node's loopback, it pings the node's SID address.
     IMPORTANT — be precise about what this proves and doesn't prove:
     it confirms that address answers a ping. It does NOT confirm which
     physical/logical hops the packet traversed to get there, and it does
     NOT confirm the SID is what the DP engine actually programmed at
     that node (see SID HANDLING below — the SID values here are
     currently placeholders). Treat this as "is this locator/SID address
     alive", not "did the packet take the intended SRv6 path." Real
     hop-by-hop path verification would need traceroute-to-SID or
     in-situ OAM — see the TODO in ping_sid_reachability() below.
  4. It computes the SRH header overhead for whatever policy mode is
     currently ACTIVE on each node (compressed vs explicit — keyed on
     the live `mode` field, not a static per-node property, since mode
     can change every round), using the encapsulation-size formula from
     Tulumello et al. 2020 (CNSM), so you get a real, citable overhead
     number instead of a guess.
  5. It derives a coarse UP/DEGRADED/DOWN health state and a numeric
     health score per node, and counts policy changes, failovers, AND
     recoveries (DOWN/DEGRADED -> UP) over time, appending each observed
     transition to an event log.
  6. It saves all of this as a JSON file (for your own scripts / selector.py)
     and pushes the same numbers to Prometheus for live Grafana graphs.
  7. If selector.py chooses to report them, it will ALSO pass through and
     track changes to the active SID list and active service chain per
     node (optional "sid_list" / "service_chain" fields in policy.json —
     see module docstring further down). Telemetry never invents these
     values; if selector.py doesn't provide them, these fields stay None
     and no related events fire.

WHAT THIS FILE DOES *NOT* DO (on purpose):
  It does NOT decide which uSID mode ("compressed" vs "explicit") is active,
  which path_id is in use, or how many uSIDs are in the chain. Those are
  POLICY decisions, not MEASUREMENTS, and they belong to a separate brain:

      telemetry.py      -> only MEASURES the network (this file)
      selector.py        -> only DECIDES the policy (mode / path_id / usid_count)
      policy_updater.py  -> only APPLIES that decision to the routers

  Why this split matters: if telemetry.py also owned "mode", you'd have to
  edit telemetry.py every time the policy logic changes — mixing two jobs
  in one file. Keeping them separate means selector.py can change its mind
  every 5 seconds without ever touching this file.

  This also means telemetry.py does NOT decide *why* a policy changed
  ("RTT spike", "firewall overloaded", etc). It can only report a "reason"
  string if selector.py chooses to write one into the policy file — see
  REASON HANDLING below. Telemetry never invents a reason on its own,
  because it has no visibility into selector.py's decision logic, and
  fabricating one here would blur the boundary the whole architecture is
  built around.

  HOW THE TWO FILES TALK TO EACH OTHER:
  selector.py writes its current decision into a small JSON file
  (POLICY_FILE, see CONFIG below), shaped like this:

      {
        "default": {
          "mode": "compressed",
          "path_id": "ingress",
          "usid_count": 2,
          "reason": "baseline"
        },
        "R9": {
          "mode": "explicit",
          "path_id": "fw-ids-mon",
          "usid_count": 5,
          "reason": "rtt_threshold_exceeded",
          "sid_list": ["fcbb:3000:1::", "fcbb:3000:9::", "fcbb:3000:81::"],
          "service_chain": ["ids2", "firewall"]
        }
      }

  "reason", "sid_list", and "service_chain" are all OPTIONAL. If
  selector.py doesn't write them, telemetry.py fills in safe defaults
  ("unspecified" / None / None respectively) — it never crashes and
  never fabricates a SID list, chain, or justification it wasn't given.
  Once present, telemetry.py will store them in each Snapshot and log a
  SID_LIST_CHANGE / SERVICE_CHAIN_CHANGE event (see EVENTS FILE below)
  whenever they change between rounds — but it relies entirely on
  selector.py to supply real values; this file does not derive them.

  telemetry.py reads this file before every measurement round and looks up
  each node's policy by name, falling back to "default" if a node has no
  specific entry. If the file doesn't exist yet (selector.py not started),
  telemetry.py just uses safe placeholder values and keeps measuring —
  it never crashes because of a missing policy file.

ABOUT "sid_reachability" (NOT path verification — read this carefully):
  RFC 9259 ("OAM in SRv6") describes pinging a specific SID — not just a
  node's loopback — to confirm that SID answers. This file does that: for
  nodes where a SID is known (see SID HANDLING below), it sends a second,
  separate ping at the SID address and records whether it answered, in the
  field `sid_reachability`.

  WHAT THIS IS:  a liveness/reachability check on one address.
  WHAT THIS IS NOT:  proof that traffic traversed the intended SRv6 path,
  or proof the SID pinged is the SID the DP engine actually programmed.

  Earlier drafts of this file called this "path verification" and named
  the field `sid_reachable` in a way that read as a stronger claim than
  the data supports. Renamed deliberately to `sid_reachability` to avoid
  overstating this in front of examiners. If you want an actual claim
  about path traversal, you need hop-by-hop confirmation — see the TODO
  in ping_sid_reachability() below for where to add traceroute-to-SID or
  in-situ OAM.

SID HANDLING — IMPORTANT, READ THIS:
  This file does NOT have access to your DP engine's real SID construction
  functions (they live in selector.py / your DP code, not here). Each
  TARGETS entry carries a "sid" field, but the two sid_types are NOT
  equally trustworthy:

    sid_type == "normal":
      A real Normal SRv6 SID for a single End/uN function is genuinely
      just "<locator>::<function-arg>". The placeholder "<locator>::1"
      used below is a reasonable approximation of a real End SID for
      these nodes, modulo your actual function/argument numbering.

    sid_type == "usid":
      A real compressed uSID address can pack MULTIPLE micro-segments
      into one 128-bit address (e.g. fcbb:3000:2:3:6:8::), not just the
      single node identifier "<locator>::1" used as a placeholder here.
      Pinging "<locator>::1" for these nodes only checks that the node's
      OWN locator block is alive and routed — it does NOT exercise or
      confirm any specific compressed SID list. For this reason, results
      for sid_type=="usid" nodes are reported as locator-level
      reachability, not SID-level reachability — see the distinction
      made explicit in ping_sid_reachability() and the Snapshot fields
      below.

  TODO(you): once your DP engine's SID construction functions are
  available, replace the placeholder "sid" values below (or better, call
  your real builder function to populate them) — this matters most for
  uSID nodes, where the current placeholder under-represents what's
  actually being tested.

HOW TO ADAPT THIS TO YOUR OWN TOPOLOGY:
  You only ever need to touch the "CONFIG" section below. Nothing else.
  Everything under "DO NOT NEED TO EDIT BELOW THIS LINE" is generic code
  that reads whatever you put in CONFIG and just runs it.
"""

import subprocess
import re
import json
import time
import logging
from dataclasses import dataclass, asdict, field
from datetime import datetime, timezone
from pathlib import Path
# pyrefly: ignore [missing-import]
from constants import *
from metrics import *


# =============================================================================
#  CONFIG  —  uSID Lab Topology
# =============================================================================
#
# TARGETS lists every node that telemetry.py will ping each measurement round.
# All addresses are IS-IS-advertised loopback (/128) addresses assigned in
# the FRR config files under configs/uSID/.  Only edit this section when
# your topology changes.
#
# Address schema used in this lab:
#   Loopback  : fc00:1000:<node-id>::1/128
#   uSID block: fcbb:3000:<node-id>::/48  (block-len 32, node-len 16)
#
# Field meanings:
#   "interface"    : uplink eth name for utilization sampling, or None.
#   "measure_hops" : True only for nodes where a traceroute-style hop
#                     count is worth the ~10s/node it costs.
#   "locator"      : this node's SRv6/uSID locator block, e.g.
#                     "fcbb:3000:11::". Used to (a) derive a placeholder
#                     SID for path verification and (b) is informational
#                     for header-overhead reporting. Set to None for
#                     end-hosts that don't own a locator.
#   "sid"          : the address pinged for RFC-9259-style reachability
#                     checking (NOT path verification — see module
#                     docstring). PLACEHOLDER: derived as locator + "1".
#                     For sid_type=="normal" this approximates a real End
#                     SID; for sid_type=="usid" it is only a locator-level
#                     check (see SID HANDLING in module docstring) until
#                     replaced with your real DP-engine-derived SID.
#   "sid_type"     : "normal" or "usid" — describes what KIND of SID this
#                     node nominally has, used only to set sid_scope
#                     ("node" vs "locator") for the SID-reachability check
#                     (see ping_sid_reachability()). NOT used for header
#                     overhead anymore — overhead is keyed on the ACTIVE
#                     policy `mode` from policy.json (compressed/explicit),
#                     since mode can change every round while sid_type is
#                     fixed here at config time. Set to None for end-hosts.
# -----------------------------------------------------------------------

TARGETS = [

    # -------------------------------------------------------------------------
    # Edge / PE nodes  (ingress + egress of the uSID domain)
    # -------------------------------------------------------------------------
    {
        "name": "edge1",
        "address": "fc00:1000:11::1",
        "interface": "eth2",
        "measure_hops": True,
        "locator": "fcbb:3000:11::",
        "sid": "fcbb:3000:11::1",   # TODO(you): replace with real SID builder output
        "sid_type": "normal",
    },
    {
        "name": "edge2",
        "address": "fc00:1000:12::1",
        "interface": "eth2",
        "measure_hops": False,
        "locator": "fcbb:3000:12::",
        "sid": "fcbb:3000:12::1",
        "sid_type": "normal",
    },
    {
        "name": "edge3",
        "address": "fc00:1000:13::1",
        "interface": "eth2",
        "measure_hops": False,
        "locator": "fcbb:3000:13::",
        "sid": "fcbb:3000:13::1",
        "sid_type": "normal",
    },
    {
        "name": "edge4",
        "address": "fc00:1000:10::1",
        "interface": "eth1",
        "measure_hops": False,
        "locator": "fcbb:3000:10::",
        "sid": "fcbb:3000:10::1",
        "sid_type": "normal",
    },

    # -------------------------------------------------------------------------
    # Spine routers  (R2, R3, R7 — Clos fabric core, 3-way redundancy)
    # -------------------------------------------------------------------------
    {
        "name": "R2",
        "address": "fc00:1000:2::1",
        "interface": None,
        "measure_hops": False,
        "locator": "fcbb:3000:2::",
        "sid": "fcbb:3000:2::1",
        "sid_type": "usid",
    },
    {
        "name": "R3",
        "address": "fc00:1000:3::1",
        "interface": None,
        "measure_hops": False,
        "locator": "fcbb:3000:3::",
        "sid": "fcbb:3000:3::1",
        "sid_type": "usid",
    },
    {
        "name": "R7",
        "address": "fc00:1000:7::1",
        "interface": None,
        "measure_hops": False,
        "locator": "fcbb:3000:7::",
        "sid": "fcbb:3000:7::1",
        "sid_type": "usid",
    },

    # -------------------------------------------------------------------------
    # Leaf routers  (R1, R4, R5, R6, R8, R9 — attach edge/SFC/servers)
    # -------------------------------------------------------------------------
    {
        "name": "R1",
        "address": "fc00:1000:1::1",
        "interface": None,
        "measure_hops": False,
        "locator": "fcbb:3000:1::",
        "sid": "fcbb:3000:1::1",
        "sid_type": "usid",
    },
    {
        "name": "R4",
        "address": "fc00:1000:4::1",
        "interface": None,
        "measure_hops": False,
        "locator": "fcbb:3000:4::",
        "sid": "fcbb:3000:4::1",
        "sid_type": "usid",
    },
    {
        "name": "R5",
        "address": "fc00:1000:5::1",
        "interface": None,
        "measure_hops": False,
        "locator": "fcbb:3000:5::",
        "sid": "fcbb:3000:5::1",
        "sid_type": "usid",
    },
    {
        "name": "R6",
        "address": "fc00:1000:6::1",
        "interface": None,
        "measure_hops": False,
        "locator": "fcbb:3000:6::",
        "sid": "fcbb:3000:6::1",
        "sid_type": "usid",
    },
    {
        "name": "R8",
        "address": "fc00:1000:8::1",
        "interface": None,
        "measure_hops": False,
        "locator": "fcbb:3000:8::",
        "sid": "fcbb:3000:8::1",
        "sid_type": "usid",
    },
    {
        "name": "R9",
        "address": "fc00:1000:9::1",
        "interface": None,
        "measure_hops": False,
        "locator": "fcbb:3000:9::",
        "sid": "fcbb:3000:9::1",
        "sid_type": "usid",
    },

    # -------------------------------------------------------------------------
    # Service Function Chain nodes  (IDS1/2/3 + firewall)
    # -------------------------------------------------------------------------
    {
        "name": "ids1",
        "address": "fc00:1000:82::1",
        "interface": None,
        "measure_hops": False,
        "locator": "fcbb:3000:82::",
        "sid": "fcbb:3000:82::1",
        "sid_type": "normal",
    },
    {
        "name": "ids2",
        "address": "fc00:1000:81::1",
        "interface": None,
        "measure_hops": False,
        "locator": "fcbb:3000:81::",
        "sid": "fcbb:3000:81::1",
        "sid_type": "normal",
    },
    {
        "name": "ids3",
        "address": "fc00:1000:83::1",
        "interface": None,
        "measure_hops": False,
        "locator": "fcbb:3000:83::",
        "sid": "fcbb:3000:83::1",
        "sid_type": "normal",
    },
    {
        # Note: original file's comment says locator fcbb:3000:77::/48
        # despite loopback being ...99::1 — preserved as-is from source,
        # flagging the mismatch rather than silently "fixing" it.
        "name": "firewall",
        "address": "fc00:1000:99::1",
        "interface": None,
        "measure_hops": False,
        "locator": "fcbb:3000:77::",
        "sid": "fcbb:3000:77::1",
        "sid_type": "normal",
    },

    # -------------------------------------------------------------------------
    # End-hosts  (clients / servers) — no locator, no SID, path verification
    # naturally skipped for these (they don't originate/terminate SR policy).
    # -------------------------------------------------------------------------
    {"name": "client1", "address": "fc00:1000:1101::10", "interface": None,
     "measure_hops": False, "locator": None, "sid": None, "sid_type": None},
    {"name": "client2", "address": "fc00:1000:1101::20", "interface": None,
     "measure_hops": False, "locator": None, "sid": None, "sid_type": None},
    {"name": "client3", "address": "fc00:1000:1101::30", "interface": None,
     "measure_hops": False, "locator": None, "sid": None, "sid_type": None},
    {"name": "webserver", "address": "fc00:1000:1213::10", "interface": None,
     "measure_hops": False, "locator": None, "sid": None, "sid_type": None},
    {"name": "backup-server", "address": "fc00:1000:1213::20", "interface": None,
     "measure_hops": False, "locator": None, "sid": None, "sid_type": None},
    {"name": "cloudserver", "address": "fc00:1000:1213::30", "interface": None,
     "measure_hops": False, "locator": None, "sid": None, "sid_type": None},
    {"name": "it1", "address": "fc00:1000:2209::10", "interface": None,
     "measure_hops": False, "locator": None, "sid": None, "sid_type": None},
    {"name": "it2", "address": "fc00:1000:2209::20", "interface": None,
     "measure_hops": False, "locator": None, "sid": None, "sid_type": None},
    {"name": "it3", "address": "fc00:1000:2209::30", "interface": None,
     "measure_hops": False, "locator": None, "sid": None, "sid_type": None},
    {"name": "rd1", "address": "fc00:1000:2210::10", "interface": None,
     "measure_hops": False, "locator": None, "sid": None, "sid_type": None},
    {"name": "rd2", "address": "fc00:1000:2210::20", "interface": None,
     "measure_hops": False, "locator": None, "sid": None, "sid_type": None},
    {"name": "rd3", "address": "fc00:1000:2210::30", "interface": None,
     "measure_hops": False, "locator": None, "sid": None, "sid_type": None},
]

# How many ping packets to send per measurement round, and how far apart.
from constants import *
from metrics import *

# =============================================================================
#  DO NOT NEED TO EDIT BELOW THIS LINE
# =============================================================================

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger(__name__)

DATA_DIR = Path(__file__).parent / "data"
DATA_DIR.mkdir(exist_ok=True)

DEFAULT_POLICY = {
    "mode": "unknown", "path_id": "default", "usid_count": 0,
    "reason": "unspecified", "sid_list": None, "service_chain": None,
}

# Metrics are defined centrally in scripts/metrics.py

STATE_TO_INT = {"UP": 0, "DEGRADED": 1, "DOWN": 2}

# In-memory history used only to detect *changes* between rounds (policy
# flips, state transitions). This is process-local and resets on restart —
# it is NOT a substitute for a real time-series store. Grafana/Prometheus
# is still the source of truth for historical analysis; this dict just lets
# us increment counters at the moment a change happens.
_last_policy_by_node: dict = {}
_last_state_by_node: dict = {}
_last_sid_list_by_node: dict = {}
_last_service_chain_by_node: dict = {}


@dataclass
class Snapshot:
    """One measurement result for one node, at one point in time."""
    timestamp: str
    target: str
    mode: str
    path_id: str
    rtt_ms: float
    jitter_ms: float
    loss_pct: float
    utilization_pct: float = 0.0
    usid_count: int = 0
    hop_count: int = 0
    reason: str = "unspecified"
    sid_list: list = None         # passthrough only — populated iff selector.py provides it in policy.json
    service_chain: list = None    # passthrough only — populated iff selector.py provides it in policy.json
    sid_count_mismatch: bool = None  # True/False if sid_list present and checked, None if sid_list absent

    # --- new fields ---
    sid: str = None
    sid_reachability: bool = None       # None = not checked (no SID configured for this node)
    sid_scope: str = None                # "node" (sid_type=='normal', approximates real End SID)
                                          # or "locator" (sid_type=='usid', placeholder only checks
                                          # the locator block, NOT a real compressed SID list)
    sid_type: str = None                # "normal" or "usid", informational
    header_overhead_bytes: float = None
    compression_ratio_pct: float = None
    health_score: float = None
    state: str = "UP"

    def push_to_prometheus(self):
        labels = {"target": self.target, "mode": self.mode, "path_id": self.path_id}
        RTT_GAUGE.labels(**labels).set(self.rtt_ms)
        JITTER_GAUGE.labels(**labels).set(self.jitter_ms)
        LOSS_GAUGE.labels(**labels).set(self.loss_pct)
        UTIL_GAUGE.labels(**labels).set(self.utilization_pct)
        USID_COUNT_GAUGE.labels(**labels).set(self.usid_count)
        HOP_COUNT_GAUGE.labels(**labels).set(self.hop_count)
        MODE_GAUGE.labels(**labels).set(1 if self.mode == "explicit" else 0)

        if self.sid_reachability is not None:
            SID_REACHABILITY_GAUGE.labels(**labels).set(1 if self.sid_reachability else 0)
        if self.header_overhead_bytes is not None:
            HEADER_OVERHEAD_GAUGE.labels(**labels).set(self.header_overhead_bytes)
        if self.compression_ratio_pct is not None:
            COMPRESSION_RATIO_GAUGE.labels(**labels).set(self.compression_ratio_pct)
        if self.sid_count_mismatch is not None:
            SID_COUNT_MISMATCH_GAUGE.labels(**labels).set(1 if self.sid_count_mismatch else 0)
        if self.health_score is not None:
            HEALTH_SCORE_GAUGE.labels(**labels).set(self.health_score)
        NODE_STATE_GAUGE.labels(**labels).set(STATE_TO_INT.get(self.state, 0))


def load_policy() -> dict:
    """Reads the policy file written by selector.py. Never crashes if missing/broken."""
    policy_path = DATA_DIR / POLICY_FILE
    if not policy_path.exists():
        return {}
    try:
        with open(policy_path) as f:
            return json.load(f)
    except (json.JSONDecodeError, OSError) as e:
        log.warning("could not read policy file %s: %s — using defaults", policy_path, e)
        return {}


def policy_for_node(all_policies: dict, node_name: str) -> dict:
    """
    Looks up policy for a node, falling back to 'default', then DEFAULT_POLICY.

    "sid_list" and "service_chain" are OPTIONAL fields selector.py can
    write into policy.json once it has them (see module docstring). They
    are filled in with None here ONLY to guarantee the keys exist for
    downstream code — telemetry never invents a SID list or chain on its
    own. Example shapes, if/when selector.py provides them:

        "sid_list": ["fcbb:3000:1::", "fcbb:3000:2::", "fcbb:3000:6::"]
        "service_chain": ["ids1", "firewall"]
    """
    policy = all_policies.get(node_name) or all_policies.get("default") or DEFAULT_POLICY
    # Fill in optional fields if selector.py didn't provide them — never
    # fabricate content, just make the keys reliably present so
    # downstream code doesn't KeyError.
    defaults = {"reason": "unspecified", "sid_list": None, "service_chain": None}
    for key, default_value in defaults.items():
        if key not in policy:
            policy = {**policy, key: default_value}
    return policy


# Process-local cache of the last counter reading per interface, so
# utilization is computed as a delta against the PREVIOUS round instead
# of blocking with time.sleep() inside every round. This removes the
# per-node 0.5s stall entirely (it used to add 0.5s x interface_count to
# every loop iteration, which drifts the LOOP_INTERVAL_SEC cadence as the
# topology grows). Trade-off: the very first round after startup has no
# prior sample to diff against, so it reports 0.0 for every interface —
# utilization becomes meaningful starting on the second round.
_iface_counter_cache: dict = {}  # interface -> (epoch_seconds, rx_bytes, tx_bytes)


def get_interface_utilization(interface: str) -> float:
    """
    Reads interface utilization % as a delta against the last time this
    function was called for the same interface — no sleeping. Returns 0.0
    if unreadable (common for veth/containerlab interfaces that don't
    expose a real /sys/class/net/<if>/speed) or on the first call for a
    given interface (no previous sample yet to diff against).
    """
    stat_path = Path(f"/sys/class/net/{interface}/statistics")
    speed_path = Path(f"/sys/class/net/{interface}/speed")
    now = time.time()
    try:
        speed_mbps = float(speed_path.read_text().strip())
        if speed_mbps <= 0:
            return 0.0
        rx_now = int((stat_path / "rx_bytes").read_text().strip())
        tx_now = int((stat_path / "tx_bytes").read_text().strip())
    except (FileNotFoundError, ValueError, OSError) as e:
        log.warning("utilization read failed for interface %s: %s", interface, e)
        return 0.0

    previous = _iface_counter_cache.get(interface)
    _iface_counter_cache[interface] = (now, rx_now, tx_now)

    if previous is None:
        return 0.0  # no prior sample yet — first round for this interface

    prev_time, rx_prev, tx_prev = previous
    elapsed = now - prev_time
    if elapsed <= 0:
        return 0.0

    bytes_per_sec = ((rx_now - rx_prev) + (tx_now - tx_prev)) / elapsed
    bits_per_sec = bytes_per_sec * 8
    capacity_bps = speed_mbps * 1_000_000
    return round(min(100.0, (bits_per_sec / capacity_bps) * 100.0), 2)



def get_hop_count(address: str, timeout: int = 10) -> int:
    """Counts hops via tracepath6/traceroute6. Returns 0 if unmeasurable."""
    for cmd in (["tracepath6", address], ["traceroute6", "-n", address]):
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            hop_lines = [line for line in result.stdout.splitlines() if re.match(r"^\s*\d+[:\s]", line)]
            if hop_lines:
                last_hop = re.match(r"^\s*(\d+)", hop_lines[-1])
                if last_hop:
                    return int(last_hop.group(1))
        except (subprocess.TimeoutExpired, FileNotFoundError):
            continue
    log.warning("hop count unavailable for %s", address)
    return 0


# Process-local cache so hop counts are only refreshed every
# HOP_COUNT_INTERVAL_SEC, not every LOOP_INTERVAL_SEC.
_hop_count_cache: dict = {}  # name -> (last_measured_epoch, hop_count)


def get_hop_count_throttled(node_name: str, address: str) -> int:
    now = time.time()
    cached = _hop_count_cache.get(node_name)
    if cached and (now - cached[0]) < HOP_COUNT_INTERVAL_SEC:
        return cached[1]
    hops = get_hop_count(address)
    _hop_count_cache[node_name] = (now, hops)
    return hops


def ping_sid_reachability(sid: str, sid_type: str) -> tuple:
    """
    Pings the address in `sid` and reports whether it answered. Returns
    (reachable: bool|None, scope: str|None).

    IMPORTANT — what this is and isn't:
      - It checks reachability of ONE address. It does NOT confirm
        hop-by-hop path traversal (that needs traceroute-to-SID or
        in-situ OAM — see TODO below).
      - For sid_type == "normal", `scope` is "node": the placeholder SID
        approximates a real End SID for that node, so this is a
        reasonably direct node-level check.
      - For sid_type == "usid", `scope` is "locator": the placeholder SID
        only exercises the node's locator block, not any specific
        compressed multi-segment SID, so a positive result here means
        "this node's locator is alive," not "this compressed SID list
        works." Don't conflate the two in your results chapter.

    TODO(you): if you need an actual path-traversal claim, extend this
    with a traceroute6-to-SID call (analogous to get_hop_count()) and
    compare the observed hop sequence against the SID list the DP engine
    intended to install. That would justify the term "path verification";
    a single ping by itself does not.
    """
    if not sid:
        return None, None
    scope = "node" if sid_type == "normal" else "locator" if sid_type == "usid" else None
    cmd = ["ping", "-6", "-c", str(SID_PING_COUNT), address_safe(sid)]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=SID_PING_TIMEOUT_SEC)
        loss_match = re.search(r"(\d+(?:\.\d+)?)% packet loss", result.stdout)
        if loss_match:
            return float(loss_match.group(1)) < 100.0, scope
        return result.returncode == 0, scope
    except (subprocess.TimeoutExpired, FileNotFoundError) as e:
        log.warning("SID reachability ping failed for %s: %s", sid, e)
        return False, scope


def address_safe(addr: str) -> str:
    """Defensive no-op passthrough — kept as a single seam in case address
    normalization (e.g. stripping prefix length) is needed later."""
    return addr.split("/")[0]


def compute_header_overhead(usid_count: int, mode: str) -> tuple:
    """
    Computes (header_overhead_bytes, compression_ratio_pct) for a SID list
    of length `usid_count`, using the formula from:

        A. Tulumello et al., "Micro SIDs: a solution for Efficient
        Representation of Segment IDs in SRv6 Networks", CNSM 2020.

    IMPORTANT — this is keyed on `mode` (the CURRENTLY ACTIVE policy from
    policy.json: "compressed" or "explicit"), NOT on a node's static
    `sid_type` from TARGETS. An earlier version of this file used
    `sid_type`, which is wrong: `sid_type` is fixed at config time, but
    selector.py can flip a node between compressed and explicit policy
    every round. Keying overhead on the static `sid_type` would silently
    report the wrong number on any round where the active mode disagreed
    with the node's nominal type (e.g. edge1 configured sid_type="normal"
    but selector.py puts it on a compressed policy this round) — exactly
    the kind of mismatch that would undermine a thesis figure comparing
    overhead against policy state.

    mode == "explicit"   -> treated as the uncompressed/Normal-SID case:
        E(SL) = 40                          if SL == 1
        E(SL) = 40 + 8 + (SL - 1) * 16       otherwise
        (40 = IPv6 header, 8 = fixed SRH, 16 = one full 128-bit SID)

    mode == "compressed" -> treated as the uSID case:
        Container capacity C = floor((128 - locator_block_bits) / node_function_bits)
        Compressed length L = ceil(SL / C)
        Then apply the SAME E(SL) formula above, substituting L for SL.

    compression_ratio_pct is computed relative to an equivalent
    "explicit" list of the SAME usid_count, so it directly answers your
    thesis question: "how much overhead did uSID save vs. the naive
    Normal-SID-only baseline, for the same number of hops, RIGHT NOW
    given the policy actually in effect?"

    Returns (None, None) if usid_count <= 0 or mode isn't one of the two
    recognized values (e.g. "unknown" from DEFAULT_POLICY, or no active
    policy yet) — never fabricates a number.
    """
    if not usid_count or usid_count <= 0 or mode not in ("explicit", "compressed"):
        return None, None

    def encapsulation_size(sl: int) -> float:
        if sl <= 1:
            return float(IPV6_HEADER_BYTES)
        return float(IPV6_HEADER_BYTES + SRH_FIXED_BYTES + (sl - 1) * FULL_SID_BYTES)

    baseline_overhead = encapsulation_size(usid_count)  # explicit/Normal-SID-only, same hop count

    if mode == "explicit":
        overhead = baseline_overhead
    else:  # "compressed"
        container_capacity = (128 - USID_LOCATOR_BLOCK_BITS) // USID_NODE_FUNCTION_BITS
        if container_capacity <= 0:
            log.warning("invalid uSID container capacity (check USID_*_BITS config); skipping overhead calc")
            return None, None
        compressed_len = -(-usid_count // container_capacity)  # ceil division, no float rounding surprises
        overhead = encapsulation_size(compressed_len)

    compression_ratio_pct = round(100.0 * (1.0 - (overhead / baseline_overhead)), 2) if baseline_overhead > 0 else 0.0
    return round(overhead, 2), compression_ratio_pct


def check_sid_count_consistency(usid_count: int, sid_list: list) -> bool:
    """
    Returns True if `usid_count` and `len(sid_list)` agree, False if they
    disagree, or None if `sid_list` wasn't supplied this round (nothing to
    check against).

    WHY THIS IS A WARNING/FLAG, NOT AN EVENT BY DEFAULT: usid_count and
    sid_list both come from policy.json, written by selector.py. If
    selector.py updates them non-atomically (e.g. writes the new
    usid_count one tick before the new sid_list), a mismatch can appear
    for exactly one round during a legitimate transition, then resolve
    itself — that's a write-ordering artifact, not a bug worth recording
    permanently in events.jsonl. This function logs every mismatch it
    sees (so nothing is silently hidden) and the caller stores the result
    in the Snapshot every round (so it's visible in your data if you want
    to dig into it), but it deliberately does NOT escalate every single
    mismatch into a thesis-evidence event. If you find sustained/repeated
    mismatches across many consecutive rounds for the same node, THAT is
    worth investigating as a real selector.py bug — grep your saved
    snapshots for sid_count_mismatch=True runs longer than 1-2 rounds.
    """
    if sid_list is None:
        return None
    consistent = len(sid_list) == usid_count
    if not consistent:
        log.warning(
            "usid_count/sid_list mismatch: usid_count=%d but len(sid_list)=%d (sid_list=%s)",
            usid_count, len(sid_list), sid_list,
        )
    return consistent


def compute_health(rtt_ms: float, jitter_ms: float, loss_pct: float, utilization_pct: float) -> tuple:
    """
    Returns (state, health_score).

    state thresholds (DEGRADED_LOSS_PCT / DEGRADED_RTT_MS / DOWN_LOSS_PCT)
    and health_score weights (HEALTH_WEIGHT_*) are heuristics defined in
    CONFIG, not derived from a standard. They are intentionally exposed as
    named constants up top so they're easy to find, justify, and tune —
    rather than buried as magic numbers here.
    """
    if loss_pct >= DOWN_LOSS_PCT:
        state = "DOWN"
    elif loss_pct > DEGRADED_LOSS_PCT or rtt_ms > DEGRADED_RTT_MS:
        state = "DEGRADED"
    else:
        state = "UP"

    health_score = round(
        rtt_ms * HEALTH_WEIGHT_RTT
        + jitter_ms * HEALTH_WEIGHT_JITTER
        + loss_pct * HEALTH_WEIGHT_LOSS
        + utilization_pct * HEALTH_WEIGHT_UTIL,
        2,
    )
    return state, health_score


def append_event(event: dict):
    """
    Appends one JSON object as a line to EVENTS_FILENAME (JSON Lines format,
    so it's append-friendly and safe to tail/parse incrementally — no
    read-modify-write-whole-file race like a single JSON array would have).

    This is for events telemetry can HONESTLY observe — a measured value
    crossed a threshold, or a policy field changed between two rounds.
    It is NOT for events telemetry has to infer or guess at (e.g. "why"
    something changed, or which service chain was active) — those need
    selector.py to report them directly into policy.json (e.g. the
    optional "reason" field), and this function will pass that through
    verbatim if present, never inventing a replacement.
    """
    event = {"time": datetime.now(timezone.utc).isoformat(), **event}
    events_path = DATA_DIR / EVENTS_FILENAME
    try:
        with open(events_path, "a") as f:
            f.write(json.dumps(event) + "\n")
    except OSError as e:
        log.warning("could not append event to %s: %s", events_path, e)


def track_changes(node_name: str, policy: dict, state: str):
    """
    Compares this round's policy/state against the last round's, for THIS
    node, increments Prometheus counters on change, and appends a record
    to EVENTS_FILENAME. Purely observational — telemetry does not decide
    policy or invent a cause; it only records that field X changed from
    A to B at time T, plus whatever "reason" selector.py already supplied
    in policy.json for this round (if any).

    Event types this can emit (all in EVENTS_FILENAME):
      POLICY_CHANGE        - (mode, path_id) changed
      STATE_CHANGE          - generic: state changed at all (any -> any),
                               catches early symptoms like UP -> DEGRADED
                               that FAILOVER/RECOVERY alone would miss
      FAILOVER               - specific: state changed (not DOWN) -> DOWN
      RECOVERY                - specific: state changed (DOWN/DEGRADED) -> UP
      SID_LIST_CHANGE       - sid_list changed (only if selector.py supplies it)
      SERVICE_CHAIN_CHANGE  - service_chain changed (only if selector.py supplies it)
    """
    policy_key = (policy.get("mode"), policy.get("path_id"))
    prev_policy_key = _last_policy_by_node.get(node_name)
    if prev_policy_key is not None and prev_policy_key != policy_key:
        POLICY_CHANGES_COUNTER.labels(target=node_name).inc()
        log.info("policy change detected for %s: %s -> %s", node_name, prev_policy_key, policy_key)
        append_event({
            "event": "POLICY_CHANGE",
            "node": node_name,
            "old_mode": prev_policy_key[0],
            "old_path_id": prev_policy_key[1],
            "new_mode": policy_key[0],
            "new_path_id": policy_key[1],
            "reason": policy.get("reason", "unspecified"),  # passthrough only, never fabricated
        })
    _last_policy_by_node[node_name] = policy_key

    prev_state = _last_state_by_node.get(node_name)

    # Generic catch-all: fires on ANY state transition, including ones the
    # more specific FAILOVER/RECOVERY events below don't cover (e.g.
    # UP -> DEGRADED, which is often the first visible symptom of trouble
    # and is useful as an early marker on a Grafana timeline even though
    # it isn't a full failover).
    if prev_state is not None and prev_state != state:
        append_event({
            "event": "STATE_CHANGE",
            "node": node_name,
            "old_state": prev_state,
            "new_state": state,
        })

    if prev_state is not None and prev_state != "DOWN" and state == "DOWN":
        FAILOVERS_COUNTER.labels(target=node_name).inc()
        log.info("failover detected for %s: %s -> DOWN", node_name, prev_state)
        append_event({
            "event": "FAILOVER",
            "node": node_name,
            "old_state": prev_state,
            "new_state": state,
        })
    elif prev_state in ("DOWN", "DEGRADED") and state == "UP":
        RECOVERIES_COUNTER.labels(target=node_name).inc()
        log.info("recovery detected for %s: %s -> UP", node_name, prev_state)
        append_event({
            "event": "RECOVERY",
            "node": node_name,
            "old_state": prev_state,
            "new_state": state,
        })
    _last_state_by_node[node_name] = state

    # --- sid_list / service_chain change tracking ---
    # Strictly passthrough: only fires if selector.py actually supplied a
    # non-None value for the field in policy.json. If selector.py hasn't
    # implemented this yet, both stay None every round, nothing fires,
    # and nothing is fabricated.
    sid_list = policy.get("sid_list")
    prev_sid_list = _last_sid_list_by_node.get(node_name)
    if sid_list is not None and prev_sid_list is not None and sid_list != prev_sid_list:
        SID_LIST_CHANGES_COUNTER.labels(target=node_name).inc()
        log.info("SID list change detected for %s: %s -> %s", node_name, prev_sid_list, sid_list)
        append_event({
            "event": "SID_LIST_CHANGE",
            "node": node_name,
            "old_sid_list": prev_sid_list,
            "new_sid_list": sid_list,
            "reason": policy.get("reason", "unspecified"),
        })
    if sid_list is not None:
        _last_sid_list_by_node[node_name] = sid_list

    service_chain = policy.get("service_chain")
    prev_service_chain = _last_service_chain_by_node.get(node_name)
    if service_chain is not None and prev_service_chain is not None and service_chain != prev_service_chain:
        SERVICE_CHAIN_CHANGES_COUNTER.labels(target=node_name).inc()
        log.info("service chain change detected for %s: %s -> %s", node_name, prev_service_chain, service_chain)
        append_event({
            "event": "SERVICE_CHAIN_CHANGE",
            "node": node_name,
            "old_service_chain": prev_service_chain,
            "new_service_chain": service_chain,
            "reason": policy.get("reason", "unspecified"),
        })
    if service_chain is not None:
        _last_service_chain_by_node[node_name] = service_chain


def ping_target(node: dict, policy: dict) -> Snapshot:
    """Pings ONE node and returns a fully populated Snapshot."""
    name = node["name"]
    address = node["address"]
    interface = node.get("interface")
    measure_hops = node.get("measure_hops", False)
    sid = node.get("sid")
    sid_type = node.get("sid_type")

    mode = policy["mode"]
    path_id = policy["path_id"]
    usid_count = policy["usid_count"]
    reason = policy.get("reason", "unspecified")
    sid_list = policy.get("sid_list")            # passthrough only, see policy_for_node()
    service_chain = policy.get("service_chain")  # passthrough only, see policy_for_node()

    ts = datetime.now(timezone.utc).isoformat()
    cmd = ["ping", "-6", "-c", str(PING_COUNT), "-i", str(PING_INTERVAL_SEC), address]

    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=PING_TIMEOUT_SEC)
        stdout = result.stdout
        if result.returncode != 0:
            log.warning("ping returned an error for %s (%s): %s", name, address, stdout[:200])
    except subprocess.TimeoutExpired:
        log.warning("ping timed out for %s (%s)", name, address)
        snap = Snapshot(ts, name, mode, path_id, 9999.0, 9999.0, 100.0, usid_count=usid_count,
                         reason=reason, sid_list=sid_list, service_chain=service_chain)
        snap.state, snap.health_score = compute_health(9999.0, 9999.0, 100.0, 0.0)
        track_changes(name, policy, snap.state)
        snap.push_to_prometheus()
        return snap
    except FileNotFoundError:
        log.error("'ping' command not found — install iputils-ping")
        snap = Snapshot(ts, name, mode, path_id, 9999.0, 9999.0, 100.0, usid_count=usid_count,
                         reason=reason, sid_list=sid_list, service_chain=service_chain)
        snap.state, snap.health_score = compute_health(9999.0, 9999.0, 100.0, 0.0)
        track_changes(name, policy, snap.state)
        snap.push_to_prometheus()
        return snap

    # --- packet loss ---
    loss_pct = 100.0
    loss_match = re.search(r"(\d+(?:\.\d+)?)% packet loss", stdout)
    if loss_match:
        loss_pct = float(loss_match.group(1))
    else:
        log.warning("could not read loss%% for %s; raw ping output:\n%s", name, stdout[:300])

    # --- RTT / jitter (handles iputils and busybox formats) ---
    rtt_ms = 9999.0
    jitter_ms = 9999.0
    rtt_match = re.search(r"rtt min/avg/max/mdev = [\d.]+/([\d.]+)/[\d.]+/([\d.]+) ms", stdout)
    if rtt_match:
        rtt_ms = float(rtt_match.group(1))
        jitter_ms = float(rtt_match.group(2))
    else:
        rtt_match2 = re.search(r"round-trip min/avg/max = ([\d.]+)/([\d.]+)/([\d.]+) ms", stdout)
        if rtt_match2:
            rtt_min = float(rtt_match2.group(1))
            rtt_ms = float(rtt_match2.group(2))
            rtt_max = float(rtt_match2.group(3))
            jitter_ms = round((rtt_max - rtt_min) / 2.0, 3)
        elif loss_pct < 100.0:
            log.warning("ping succeeded but RTT line could not be parsed for %s; raw output:\n%s", name, stdout[:300])

    utilization_pct = get_interface_utilization(interface) if interface else 0.0
    hop_count = get_hop_count_throttled(name, address) if measure_hops else 0

    # --- SID reachability check (NOT path verification, see module docstring),
    #     header overhead (provenance caveat below), and health ---
    sid_reachability, sid_scope = ping_sid_reachability(sid, sid_type) if sid else (None, None)

    # NOTE on usid_count provenance: header overhead is computed from
    # `usid_count` as reported by selector.py's policy.json, keyed by the
    # ACTIVE `mode` for this round (not the node's static sid_type — see
    # compute_header_overhead docstring for why that distinction matters).
    # The overhead FORMULA itself is correct (it already converts logical
    # waypoint count to compressed container count before applying the
    # encapsulation-size formula). What is NOT independently verified
    # here is whether `usid_count` itself reflects the real active SID
    # list, since telemetry.py has no access to the DP engine's actual
    # SID list — it only has whatever selector.py chose to report. If
    # selector.py's usid_count is wrong or stale, the overhead number
    # below inherits that error. UPDATE: this is now partially checked —
    # see check_sid_count_consistency() below — but only when selector.py
    # supplies sid_list; until then there's nothing to cross-check against
    # and usid_count is still trusted at face value.
    header_overhead_bytes, compression_ratio_pct = compute_header_overhead(usid_count, mode)
    sid_count_mismatch = check_sid_count_consistency(usid_count, sid_list)
    state, health_score = compute_health(rtt_ms, jitter_ms, loss_pct, utilization_pct)
    track_changes(name, policy, state)

    snap = Snapshot(
        timestamp=ts,
        target=name,
        mode=mode,
        path_id=path_id,
        rtt_ms=rtt_ms,
        jitter_ms=jitter_ms,
        loss_pct=loss_pct,
        utilization_pct=utilization_pct,
        usid_count=usid_count,
        hop_count=hop_count,
        reason=reason,
        sid_list=sid_list,
        service_chain=service_chain,
        sid_count_mismatch=sid_count_mismatch,
        sid=sid,
        sid_reachability=sid_reachability,
        sid_scope=sid_scope,
        sid_type=sid_type,
        header_overhead_bytes=header_overhead_bytes,
        compression_ratio_pct=compression_ratio_pct,
        health_score=health_score,
        state=state,
    )
    snap.push_to_prometheus()
    log.info(
        "Snapshot: %-10s mode=%-10s path=%-12s usids=%d rtt=%6.1fms jitter=%6.1fms loss=%5.1f%% "
        "util=%5.1f%% hops=%d sid_reach=%s(%s) overhead=%sB comp=%s%% mismatch=%s state=%s score=%s",
        name, mode, path_id, usid_count, rtt_ms, jitter_ms, loss_pct, utilization_pct, hop_count,
        sid_reachability, sid_scope, header_overhead_bytes, compression_ratio_pct, sid_count_mismatch,
        state, health_score,
    )
    return snap


def collect_one_round() -> list:
    """Pings every node listed in TARGETS, once each, using the freshest policy file."""
    all_policies = load_policy()
    snapshots = []
    for node in TARGETS:
        policy = policy_for_node(all_policies, node["name"])
        snapshots.append(ping_target(node, policy))
    return snapshots


def save_snapshots(snapshots: list, filename: str = OUTPUT_FILENAME):
    """Saves snapshots to JSON atomically (write temp, then rename)."""
    out_path = DATA_DIR / filename
    tmp_path = out_path.with_suffix(out_path.suffix + ".tmp")
    with open(tmp_path, "w") as f:
        json.dump([asdict(s) for s in snapshots], f, indent=2)
    tmp_path.replace(out_path)
    log.info("Saved %d snapshots -> %s", len(snapshots), out_path)


def load_latest(filename: str = OUTPUT_FILENAME) -> list:
    out_path = DATA_DIR / filename
    if not out_path.exists():
        return []
    with open(out_path) as f:
        return json.load(f)


def synthetic_snapshot(name: str, rtt: float, jitter: float, loss: float,
                        mode: str = "compressed", path_id: str = "default",
                        usid_count: int = 0, sid_type: str = "usid") -> Snapshot:
    """Creates a fake snapshot without pinging anything — for dashboard/testing."""
    header_overhead_bytes, compression_ratio_pct = compute_header_overhead(usid_count, mode)
    state, health_score = compute_health(rtt, jitter, loss, 0.0)
    snap = Snapshot(
        timestamp=datetime.now(timezone.utc).isoformat(),
        target=name, mode=mode, path_id=path_id,
        rtt_ms=rtt, jitter_ms=jitter, loss_pct=loss, usid_count=usid_count,
        sid_type=sid_type, header_overhead_bytes=header_overhead_bytes,
        compression_ratio_pct=compression_ratio_pct, state=state, health_score=health_score,
    )
    snap.push_to_prometheus()
    return snap


def run_forever():
    """Starts the Prometheus exporter, then measures every node forever."""
    start_http_server(PROMETHEUS_PORT)
    log.info("Prometheus metrics available at http://localhost:%d/metrics", PROMETHEUS_PORT)
    log.info("Monitoring %d node(s): %s", len(TARGETS), [t["name"] for t in TARGETS])
    log.info("Reading policy from: %s (written by selector.py)", DATA_DIR / POLICY_FILE)
    node_scope_count = len([t for t in TARGETS if t.get("sid") and t.get("sid_type") == "normal"])
    locator_scope_count = len([t for t in TARGETS if t.get("sid") and t.get("sid_type") == "usid"])
    log.info(
        "SID reachability checks active: %d node-scope (Normal), %d locator-scope (uSID placeholder) "
        "— NOT path verification, see module docstring",
        node_scope_count, locator_scope_count,
    )
    log.info("Observed policy/failover transitions will be appended to: %s", DATA_DIR / EVENTS_FILENAME)

    try:
        while True:
            snapshots = collect_one_round()
            save_snapshots(snapshots)
            time.sleep(LOOP_INTERVAL_SEC)
    except KeyboardInterrupt:
        log.info("Stopped by user.")


if __name__ == "__main__":
    run_forever()