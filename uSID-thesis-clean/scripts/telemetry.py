"""
telemetry.py — Lightweight telemetry collector for ANY uSID / SRv6 topology.

WHAT THIS FILE DOES (in plain words):
  1. It pings a list of network nodes (you give it the list — any topology).
  2. For each node it measures: RTT (delay), jitter (delay variation),
     packet loss, optionally interface utilization and hop count.
  3. It saves all of this as a JSON file (for your own scripts / selector.py).
  4. It ALSO pushes the same numbers to Prometheus, so Grafana can draw
     LIVE graphs of your network while your topology is running.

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

  HOW THE TWO FILES TALK TO EACH OTHER:
  selector.py writes its current decision into a small JSON file
  (POLICY_FILE, see CONFIG below), shaped like this:

      {
        "default": {
          "mode": "compressed",
          "path_id": "ingress",
          "usid_count": 2
        },
        "R9": {
          "mode": "explicit",
          "path_id": "fw-ids-mon",
          "usid_count": 5
        }
      }

  telemetry.py reads this file before every measurement round and looks up
  each node's policy by name, falling back to "default" if a node has no
  specific entry. If the file doesn't exist yet (selector.py not started),
  telemetry.py just uses safe placeholder values and keeps measuring —
  it never crashes because of a missing policy file.

HOW TO ADAPT THIS TO YOUR OWN TOPOLOGY:
  You only ever need to touch the "CONFIG" section below. Nothing else.
  Everything under "DO NOT NEED TO EDIT BELOW THIS LINE" is generic code
  that reads whatever you put in CONFIG and just runs it.

  This means: if next month your topology changes from 9 nodes to 20 nodes,
  or from a hairpin design to a full mesh, you just rewrite the TARGETS
  list and re-run the script. No other line of code needs to change.
"""

import subprocess
import re
import json
import time
import logging
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from pathlib import Path
# pyrefly: ignore [missing-import]
from prometheus_client import Gauge, start_http_server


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
# Monitoring philosophy:
#   - "interface"    : set to the uplink eth name if you want utilization
#                      sampled for that node (reads /sys/class/net/).  Set
#                      to None for nodes where this is not meaningful (e.g.
#                      end-hosts or nodes you don't own).
#   - "measure_hops": True only for edge1 (ingress) because hop counts
#                      add ~10 s per node due to traceroute — enabling it
#                      everywhere would make the loop too slow.
# -----------------------------------------------------------------------

TARGETS = [

    # -------------------------------------------------------------------------
    # Edge / PE nodes  (ingress + egress of the uSID domain)
    # -------------------------------------------------------------------------
    {
        # Ingress PE for the client-side (client1/2/3 → fabric)
        # Loopback: fc00:1000:11::1   uSID locator: fcbb:3000:11::/48
        "name": "edge1",
        "address": "fc00:1000:11::1",
        "interface": "eth2",   # eth2 faces ids1 (SFC uplink into fabric)
        "measure_hops": True,  # ingress node — hop count is the most useful here
    },
    {
        # Ingress PE for the IT-side (it1/2/3 → fabric)
        # Loopback: fc00:1000:12::1   uSID locator: fcbb:3000:12::/48
        "name": "edge2",
        "address": "fc00:1000:12::1",
        "interface": "eth2",   # eth2 faces ids2
        "measure_hops": False,
    },
    {
        # Ingress PE for the R&D-side (rd1/2/3 → fabric)
        # Loopback: fc00:1000:13::1   uSID locator: fcbb:3000:13::/48
        "name": "edge3",
        "address": "fc00:1000:13::1",
        "interface": "eth2",   # eth2 faces ids3
        "measure_hops": False,
    },
    {
        # Egress PE toward servers (webserver / backup-server / cloudserver)
        # Loopback: fc00:1000:10::1   uSID locator: fcbb:3000:10::/48
        "name": "edge4",
        "address": "fc00:1000:10::1",
        "interface": "eth1",   # eth1 faces firewall (exit side of SFC)
        "measure_hops": False,
    },

    # -------------------------------------------------------------------------
    # Spine routers  (R2, R3, R7 — Clos fabric core, 3-way redundancy)
    # -------------------------------------------------------------------------
    {
        # Spine 1 — connected to all leaf rows
        # Loopback: fc00:1000:2::1   uSID locator: fcbb:3000:2::/48
        "name": "R2",
        "address": "fc00:1000:2::1",
        "interface": None,
        "measure_hops": False,
    },
    {
        # Spine 2
        # Loopback: fc00:1000:3::1   uSID locator: fcbb:3000:3::/48
        "name": "R3",
        "address": "fc00:1000:3::1",
        "interface": None,
        "measure_hops": False,
    },
    {
        # Spine 3
        # Loopback: fc00:1000:7::1   uSID locator: fcbb:3000:7::/48
        "name": "R7",
        "address": "fc00:1000:7::1",
        "interface": None,
        "measure_hops": False,
    },

    # -------------------------------------------------------------------------
    # Leaf routers  (R1, R4, R5, R6, R8, R9 — attach edge/SFC/servers)
    # -------------------------------------------------------------------------
    {
        # Leaf under edge1/ids1 (client-side ingress)
        # Loopback: fc00:1000:1::1   uSID locator: fcbb:3000:1::/48
        "name": "R1",
        "address": "fc00:1000:1::1",
        "interface": None,
        "measure_hops": False,
    },
    {
        # Leaf under edge1/ids1 (client-side ingress, alternate path)
        # Loopback: fc00:1000:4::1   uSID locator: fcbb:3000:4::/48
        "name": "R4",
        "address": "fc00:1000:4::1",
        "interface": None,
        "measure_hops": False,
    },
    {
        # Leaf under edge3/ids3 (R&D-side ingress)
        # Loopback: fc00:1000:5::1   uSID locator: fcbb:3000:5::/48
        "name": "R5",
        "address": "fc00:1000:5::1",
        "interface": None,
        "measure_hops": False,
    },
    {
        # Leaf toward firewall (exit path)
        # Loopback: fc00:1000:6::1   uSID locator: fcbb:3000:6::/48
        "name": "R6",
        "address": "fc00:1000:6::1",
        "interface": None,
        "measure_hops": False,
    },
    {
        # Leaf toward firewall (exit path, redundant)
        # Loopback: fc00:1000:8::1   uSID locator: fcbb:3000:8::/48
        "name": "R8",
        "address": "fc00:1000:8::1",
        "interface": None,
        "measure_hops": False,
    },
    {
        # Leaf under edge2/ids2 (IT-side ingress)
        # Loopback: fc00:1000:9::1   uSID locator: fcbb:3000:9::/48
        "name": "R9",
        "address": "fc00:1000:9::1",
        "interface": None,
        "measure_hops": False,
    },

    # -------------------------------------------------------------------------
    # Service Function Chain nodes  (IDS1/2/3 + firewall)
    # -------------------------------------------------------------------------
    {
        # IDS1 — inline between edge1 and R1/R4 (client-side SFC)
        # Loopback: fc00:1000:82::1   uSID locator: fcbb:3000:82::/48
        "name": "ids1",
        "address": "fc00:1000:82::1",
        "interface": None,
        "measure_hops": False,
    },
    {
        # IDS2 — inline between R9 and edge2 (IT-side SFC)
        # Loopback: fc00:1000:81::1   uSID locator: fcbb:3000:81::/48
        "name": "ids2",
        "address": "fc00:1000:81::1",
        "interface": None,
        "measure_hops": False,
    },
    {
        # IDS3 — inline between R5 and edge3 (R&D-side SFC)
        # Loopback: fc00:1000:83::1   uSID locator: fcbb:3000:83::/48
        "name": "ids3",
        "address": "fc00:1000:83::1",
        "interface": None,
        "measure_hops": False,
    },
    {
        # Firewall — exit SFC between R6/R8 and edge4
        # Loopback: fc00:1000:99::1   uSID locator: fcbb:3000:77::/48
        "name": "firewall",
        "address": "fc00:1000:99::1",
        "interface": None,
        "measure_hops": False,
    },

    # -------------------------------------------------------------------------
    # End-hosts  (clients / servers)
    # Monitor these to detect loss/delay at the application edge.
    # No interface utilization (hosts don't expose /sys/class/net/ speed).
    # -------------------------------------------------------------------------
    {
        # Client-side subnet A (client1)
        "name": "client1",
        "address": "fc00:1000:1101::10",
        "interface": None,
        "measure_hops": False,
    },
    {
        # Client-side subnet A (client2)
        "name": "client2",
        "address": "fc00:1000:1101::20",
        "interface": None,
        "measure_hops": False,
    },
    {
        # Client-side subnet A (client3)
        "name": "client3",
        "address": "fc00:1000:1101::30",
        "interface": None,
        "measure_hops": False,
    },
    {
        # Primary web server
        "name": "webserver",
        "address": "fc00:1000:1213::10",
        "interface": None,
        "measure_hops": False,
    },
    {
        # Backup / failover server
        "name": "backup-server",
        "address": "fc00:1000:1213::20",
        "interface": None,
        "measure_hops": False,
    },
    {
        # Cloud server
        "name": "cloudserver",
        "address": "fc00:1000:1213::30",
        "interface": None,
        "measure_hops": False,
    },
    {
        # IT-department host 1
        "name": "it1",
        "address": "fc00:1000:2209::10",
        "interface": None,
        "measure_hops": False,
    },
    {
        # IT-department host 2
        "name": "it2",
        "address": "fc00:1000:2209::20",
        "interface": None,
        "measure_hops": False,
    },
    {
        # IT-department host 3
        "name": "it3",
        "address": "fc00:1000:2209::30",
        "interface": None,
        "measure_hops": False,
    },
    {
        # R&D host 1
        "name": "rd1",
        "address": "fc00:1000:2210::10",
        "interface": None,
        "measure_hops": False,
    },
    {
        # R&D host 2
        "name": "rd2",
        "address": "fc00:1000:2210::20",
        "interface": None,
        "measure_hops": False,
    },
    {
        # R&D host 3
        "name": "rd3",
        "address": "fc00:1000:2210::30",
        "interface": None,
        "measure_hops": False,
    },
]

# How many ping packets to send per measurement round, and how far apart.
PING_COUNT = 10          # number of pings per node, per round
PING_INTERVAL_SEC = 0.2  # seconds between individual pings (0.2 is a safe default)
PING_TIMEOUT_SEC = 30    # give up on a single ping command after this many seconds

# How often to repeat the whole measurement cycle when running continuously
# (this is what makes Grafana graphs move live).
LOOP_INTERVAL_SEC = 5

# Where to save the JSON snapshot file (telemetry's own output).
OUTPUT_FILENAME = "latest.json"

# Where to READ policy decisions FROM. This file is owned/written by
# selector.py, not by this script. telemetry.py only ever reads it.
POLICY_FILE = "policy.json"

# Which local port Prometheus should scrape metrics from.
# You will point Prometheus's config at http://<this-machine>:PROMETHEUS_PORT/metrics
PROMETHEUS_PORT = 8000

# =============================================================================
#  DO NOT NEED TO EDIT BELOW THIS LINE
#  (Generic engine — reads TARGETS above and does the work for any topology)
# =============================================================================

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger(__name__)

DATA_DIR = Path(__file__).parent / "data"
DATA_DIR.mkdir(exist_ok=True)

# Safe placeholder policy used only if POLICY_FILE doesn't exist yet
# (e.g. you're running telemetry.py before selector.py exists at all).
DEFAULT_POLICY = {"mode": "unknown", "path_id": "default", "usid_count": 0}

# ---------------------------------------------------------------------------
# Prometheus "Gauges" are just live numbers that Prometheus can scrape.
# We label every gauge by target/mode/path_id so Grafana can filter and
# split graphs by any of those, regardless of how many nodes you have.
# ---------------------------------------------------------------------------
LABELS = ["target", "mode", "path_id"]

RTT_GAUGE = Gauge("srv6_rtt_ms", "Average RTT in milliseconds", LABELS)
JITTER_GAUGE = Gauge("srv6_jitter_ms", "RTT standard deviation (jitter proxy)", LABELS)
LOSS_GAUGE = Gauge("srv6_loss_pct", "Packet loss percentage", LABELS)
UTIL_GAUGE = Gauge("srv6_utilization_pct", "Interface utilization percentage", LABELS)
USID_COUNT_GAUGE = Gauge("srv6_usid_count", "Number of encoded uSIDs in the active path", LABELS)
HOP_COUNT_GAUGE = Gauge("srv6_hop_count", "Hop count to target", LABELS)

# A separate, simple 0/1 gauge that turns the mode into a clean timeline
# in Grafana: a flat line at 0 means "compressed", a flat line at 1 means
# "explicit", and a step up/down visually proves the policy switched.
# This is intentionally separate from srv6_usid_count, which is a count,
# not a binary state — Grafana's "State Timeline" panel wants a 0/1 series.
MODE_GAUGE = Gauge("srv6_mode_state", "0 = compressed, 1 = explicit", LABELS)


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

    def push_to_prometheus(self):
        """Send this snapshot's numbers to Prometheus so Grafana can plot them live."""
        labels = {"target": self.target, "mode": self.mode, "path_id": self.path_id}
        RTT_GAUGE.labels(**labels).set(self.rtt_ms)
        JITTER_GAUGE.labels(**labels).set(self.jitter_ms)
        LOSS_GAUGE.labels(**labels).set(self.loss_pct)
        UTIL_GAUGE.labels(**labels).set(self.utilization_pct)
        USID_COUNT_GAUGE.labels(**labels).set(self.usid_count)
        HOP_COUNT_GAUGE.labels(**labels).set(self.hop_count)
        MODE_GAUGE.labels(**labels).set(1 if self.mode == "explicit" else 0)


def load_policy() -> dict:
    """
    Reads the policy file written by selector.py.

    Expected shape (selector.py writes this, telemetry.py only reads it):
        {
          "default": {"mode": "compressed", "path_id": "ingress", "usid_count": 2},
          "R9":      {"mode": "explicit",  "path_id": "fw-ids-mon", "usid_count": 5}
        }

    If the file is missing or broken, this returns an empty dict and every
    node simply falls back to DEFAULT_POLICY — telemetry never crashes
    because selector.py hasn't started yet or wrote bad JSON.
    """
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
    Looks up the policy for one specific node by name. If selector.py hasn't
    given this exact node a policy, falls back to the "default" entry. If
    even that's missing, falls back to DEFAULT_POLICY (never crashes).
    """
    return all_policies.get(node_name) or all_policies.get("default") or DEFAULT_POLICY


def get_interface_utilization(interface: str) -> float:
    """
    Reads how busy a network interface is, as a percentage of its link speed.
    Works on any Linux interface name (eth0, eth1, veth..., etc) — just pass
    the name in the "interface" field of a TARGETS entry.
    Returns 0.0 if the interface doesn't exist or speed can't be read
    (this is normal for many virtual/container interfaces).
    """
    stat_path = Path(f"/sys/class/net/{interface}/statistics")
    speed_path = Path(f"/sys/class/net/{interface}/speed")
    try:
        speed_mbps = float(speed_path.read_text().strip())
        if speed_mbps <= 0:
            return 0.0
        rx1 = int((stat_path / "rx_bytes").read_text().strip())
        tx1 = int((stat_path / "tx_bytes").read_text().strip())
        time.sleep(0.5)  # short sampling window to compute a rate
        rx2 = int((stat_path / "rx_bytes").read_text().strip())
        tx2 = int((stat_path / "tx_bytes").read_text().strip())
    except (FileNotFoundError, ValueError, OSError) as e:
        log.warning("utilization read failed for interface %s: %s", interface, e)
        return 0.0

    bytes_per_sec = (rx2 - rx1 + tx2 - tx1) / 0.5
    bits_per_sec = bytes_per_sec * 8
    capacity_bps = speed_mbps * 1_000_000
    return round(min(100.0, (bits_per_sec / capacity_bps) * 100.0), 2)


def get_hop_count(address: str, timeout: int = 10) -> int:
    """
    Counts how many hops it takes to reach 'address', using whichever of
    tracepath6 / traceroute6 is available. Works for any address you pass —
    no topology-specific code needed.
    Returns 0 if it can't be measured (treated as "unknown", not "bad").
    """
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


def ping_target(node: dict, policy: dict) -> Snapshot:
    """
    Pings ONE node (described by a dict from TARGETS) and returns a Snapshot.
    'policy' is this node's mode/path_id/usid_count, already looked up by
    the caller from the policy file — ping_target() itself never reads
    files, it just measures and labels the result with what it's given.
    """
    name = node["name"]
    address = node["address"]
    interface = node.get("interface")
    measure_hops = node.get("measure_hops", False)

    mode = policy["mode"]
    path_id = policy["path_id"]
    usid_count = policy["usid_count"]

    ts = datetime.now(timezone.utc).isoformat()
    cmd = ["ping", "-6", "-c", str(PING_COUNT), "-i", str(PING_INTERVAL_SEC), address]

    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=PING_TIMEOUT_SEC)
        stdout = result.stdout
        if result.returncode != 0:
            log.warning("ping returned an error for %s (%s): %s", name, address, stdout[:200])
    except subprocess.TimeoutExpired:
        log.warning("ping timed out for %s (%s)", name, address)
        return Snapshot(ts, name, mode, path_id, 9999.0, 9999.0, 100.0, usid_count=usid_count)
    except FileNotFoundError:
        log.error("'ping' command not found — install iputils-ping")
        return Snapshot(ts, name, mode, path_id, 9999.0, 9999.0, 100.0, usid_count=usid_count)

    # --- extract packet loss % from ping's text output ---
    loss_pct = 100.0
    loss_match = re.search(r"(\d+(?:\.\d+)?)% packet loss", stdout)
    if loss_match:
        loss_pct = float(loss_match.group(1))
    else:
        log.warning("could not read loss%% for %s; raw ping output:\n%s", name, stdout[:300])

    # --- extract average RTT and jitter (mdev) from ping's text output ---
    # Handles two formats:
    #   Linux iputils : "rtt min/avg/max/mdev = X/Y/Z/W ms"
    #   Alpine busybox: "round-trip min/avg/max = X/Y/Z ms"  (no mdev)
    rtt_ms = 9999.0
    jitter_ms = 9999.0

    # Linux iputils format (has mdev = jitter)
    rtt_match = re.search(
        r"rtt min/avg/max/mdev = [\d.]+/([\d.]+)/[\d.]+/([\d.]+) ms", stdout
    )
    if rtt_match:
        rtt_ms = float(rtt_match.group(1))
        jitter_ms = float(rtt_match.group(2))
    else:
        # Alpine/busybox format: round-trip min/avg/max = X/Y/Z ms
        rtt_match2 = re.search(
            r"round-trip min/avg/max = ([\d.]+)/([\d.]+)/([\d.]+) ms", stdout
        )
        if rtt_match2:
            rtt_min = float(rtt_match2.group(1))
            rtt_ms  = float(rtt_match2.group(2))
            rtt_max = float(rtt_match2.group(3))
            # Estimate jitter as half of the min-max spread (no mdev available)
            jitter_ms = round((rtt_max - rtt_min) / 2.0, 3)
        elif loss_pct < 100.0:
            log.warning(
                "ping succeeded but RTT line could not be parsed for %s; raw output:\n%s",
                name, stdout[:300]
            )

    utilization_pct = get_interface_utilization(interface) if interface else 0.0
    hop_count = get_hop_count(address) if measure_hops else 0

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
    )
    snap.push_to_prometheus()
    log.info(
        "Snapshot: %-10s mode=%-10s path=%-12s usids=%d rtt=%6.1fms jitter=%6.1fms loss=%5.1f%% util=%5.1f%% hops=%d",
        name, mode, path_id, usid_count, rtt_ms, jitter_ms, loss_pct, utilization_pct, hop_count,
    )
    return snap


def collect_one_round() -> list:
    """
    Pings every node listed in TARGETS, once each.
    Re-reads the policy file fresh at the start of the round, so if
    selector.py changed the mode a second ago, this round picks it up
    immediately. Because it just loops over TARGETS, adding/removing
    nodes in the CONFIG section automatically changes what this function
    measures — no edits needed here.
    """
    all_policies = load_policy()
    snapshots = []
    for node in TARGETS:
        policy = policy_for_node(all_policies, node["name"])
        snapshots.append(ping_target(node, policy))
    return snapshots


def save_snapshots(snapshots: list, filename: str = OUTPUT_FILENAME):
    """
    Saves snapshots to a JSON file, safely (write to a temp file first,
    then rename — so a crash mid-write never leaves a half-written file
    for selector.py to choke on).
    """
    out_path = DATA_DIR / filename
    tmp_path = out_path.with_suffix(out_path.suffix + ".tmp")
    with open(tmp_path, "w") as f:
        json.dump([asdict(s) for s in snapshots], f, indent=2)
    tmp_path.replace(out_path)
    log.info("Saved %d snapshots -> %s", len(snapshots), out_path)


def load_latest(filename: str = OUTPUT_FILENAME) -> list:
    """Loads the most recently saved snapshot JSON file, if it exists."""
    out_path = DATA_DIR / filename
    if not out_path.exists():
        return []
    with open(out_path) as f:
        return json.load(f)


def synthetic_snapshot(name: str, rtt: float, jitter: float, loss: float,
                        mode: str = "compressed", path_id: str = "default",
                        usid_count: int = 0) -> Snapshot:
    """
    Creates a fake snapshot without pinging anything — useful for testing
    your Grafana dashboard or selector.py before your topology is even up.
    """
    snap = Snapshot(
        timestamp=datetime.now(timezone.utc).isoformat(),
        target=name, mode=mode, path_id=path_id,
        rtt_ms=rtt, jitter_ms=jitter, loss_pct=loss, usid_count=usid_count,
    )
    snap.push_to_prometheus()
    return snap


def run_forever():
    """
    Main loop: starts the Prometheus exporter, then repeatedly measures
    every node in TARGETS, forever, until you press Ctrl+C.
    This is what keeps your Grafana graphs moving in real time.
    """
    start_http_server(PROMETHEUS_PORT)
    log.info("Prometheus metrics available at http://localhost:%d/metrics", PROMETHEUS_PORT)
    log.info("Monitoring %d node(s): %s", len(TARGETS), [t["name"] for t in TARGETS])
    log.info("Reading policy from: %s (written by selector.py)", DATA_DIR / POLICY_FILE)

    try:
        while True:
            snapshots = collect_one_round()
            save_snapshots(snapshots)
            time.sleep(LOOP_INTERVAL_SEC)
    except KeyboardInterrupt:
        log.info("Stopped by user.")


if __name__ == "__main__":
    run_forever()