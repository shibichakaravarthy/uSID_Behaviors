import json

# Helps to Reads environment variables.
import os
# Used to extract values from ping output.
import re
# Helps to record and control the time intervals.
import time
# Used to run external commands like linux commands such as ping and docker exec
import subprocess
# Used for logging the events.
import logging
# Used to parallelly execute multiple tasks. 
# It is used to run multiple ping probes at the same time, which speeds up the collection process.
from concurrent.futures import ThreadPoolExecutor, as_completed
# Helps to manage file system paths.
from pathlib import Path
# Used to record the current time.
from datetime import datetime
# Allows creation of simple data containers.
from dataclasses import dataclass, asdict

# Importing the prometheus metrics.
from metrics import (
    RTT_GAUGE,
    JITTER_GAUGE,
    LOSS_GAUGE,
    UTIL_GAUGE,
    CAPACITY_GAUGE,
    start_exporter,
)
# Sets the path to the directory where the telemetry data will be stored.
DATA_DIR = Path(__file__).resolve().parents[3] / "data"
# Sets the path to the topology graph JSON file.
GRAPH_FILE = DATA_DIR / "topology_graph.json"
# Sets the path to the telemetry paths JSON file.
PATH_FILE = DATA_DIR / "telemetry_paths.json"   # edge->edge matrix
# Sets the path to the telemetry links JSON file.
LINK_FILE = DATA_DIR / "telemetry_links.json"   # per-link utilization

# Run telemetry collection every 30 seconds
LOOP_INTERVAL = 30
# Number of ping probes to send
PING_COUNT = 3        # 3 probes is enough for RTT/jitter/loss estimation

# Seconds to wait for each reply (-W)
PING_WAIT = 1     
# seconds between the two rx_bytes reads
SAMPLE_WINDOW = 1  # Used for utilization.

LAB_NAME = "uSID-lab"

# parallel probes; bounded to avoid overwhelming docker daemon
MAX_WORKERS = 8

# Prometheus label.
METRIC_MODE = "usid"


PATH_TYPE = "edge_to_edge"   # telemetry dimension; future: srv6_policy / ecmp / usid

# Default IGP policy_id used for probes when no policy is installed.
DEFAULT_POLICY_ID = "igp"    # probes follow the IGP path until policy_updater installs routes
DEFAULT_LINK_SPEED_MBPS = int(os.getenv("USID_LINK_SPEED_MBPS", "100"))

# Ingress PEs. Each measures the network from its own forwarding namespace,
# giving an independent source->dest view (a full traffic matrix).
EDGE_NODES = ["edge1", "edge2", "edge3", "edge4"]

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
)
log = logging.getLogger(__name__)


@dataclass
class PathSnapshot:
    """Source->dest path quality, measured from the ingress PE's own netns.

    NOTE: today this follows the IGP shortest path. Once policy_updater pushes
    `encap seg6` routes, the probe will follow the installed SRv6 policy. Add a
    `policy_id` field here when per-policy validation is needed.
    """
    timestamp: str # Stores when measurement happened.
    source: str # The ingress PE from which the probe is sent.
    destination: str # The egress PE to which the probe is sent.
    policy_id: str        # "igp" today; set to the SRv6 policy id once probing follows policies
    rtt_ms: float # Round-trip time in milliseconds.
    jitter_ms: float # Jitter in milliseconds.
    loss_pct: float # Packet loss percentage.


@dataclass
class LinkSnapshot:
    """Utilization of a directed link (node -> neighbor) on `interface`.

    `link_id` is the canonical undirected id (sorted endpoints) so the two
    directions of the same physical link collapse to one entry downstream.
    """
    timestamp: str # Stores when measurement happened.
    node: str # The node from which the measurement is taken.
    neighbor: str # The neighbor to which the measurement is taken.
    interface: str # The interface on which the measurement is taken.
    link_id: str # The canonical undirected id (sorted endpoints) so the two directions of the same physical link collapse to one entry downstream.
    speed_mbps: int # Link speed in Megabits per second.
    rx_utilization_pct: float # Receive utilization percentage.
    tx_utilization_pct: float # Transmit utilization percentage.
    utilization_pct: float # max(rx, tx) — congestion can be one-directional
    # Physical fiber metadata (from fiber_model section via topology_graph.json)
    distance_km: float = 0.0 # Simulated fiber run length.
    tier: str = "" # Link tier: access, metro, core, wan, sfc.
    quality: str = "" # Link quality class: premium, normal, degraded.
    capacity_gbps: float = 0.0 # Real-world transceiver capacity.


class TelemetryCollector:
    """Collects telemetry data from the network topology."""

    def __init__(self):
        self._speed_cache = {}   # (node, iface) -> Mbps; speed rarely changes

    # ---- topology ---------------------------------------------------------

    def load_graph(self):
        """Load the topology graph (dict keyed by node name)."""
        with open(GRAPH_FILE) as f:
            return json.load(f)

    # ---- path probing (RTT / jitter / loss) -------------------------------

    def ping_node(self, address, source):
        """Ping `address` from inside the `source` container (its own netns =
        its own SRv6 forwarding view). Returns (rtt_ms, jitter_ms, loss_pct)."""
        container = f"clab-{LAB_NAME}-{source}"
        cmd = [
            "docker", "exec", container,
            "ping", "-6",
            "-c", str(PING_COUNT),
            "-W", str(PING_WAIT),
            address,
        ]
        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=PING_COUNT * PING_WAIT + 5,
            )
            output = result.stdout

            loss, rtt, jitter = 100.0, 9999.0, 9999.0

            loss_match = re.search(r"(\d+(?:\.\d+)?)% packet loss", output)
            if loss_match:
                loss = float(loss_match.group(1))

            # Busybox (Alpine/FRR): "round-trip min/avg/max = X/X/X ms"
            # GNU iproute2:         "rtt min/avg/max/mdev = X/X/X/X ms"
            rtt_match = re.search(
                r"(?:rtt|round-trip) min/avg/max(?:/mdev)? = "
                r"([\d.]+)/([\d.]+)/([\d.]+)(?:/([\d.]+))? ms",
                output,
            )
            if rtt_match:
                rtt = float(rtt_match.group(2))          # avg
                mdev = rtt_match.group(4)                # mdev (GNU only)
                if mdev:
                    jitter = float(mdev)
                else:
                    # busybox has no mdev: estimate as (max - min) / 2
                    jitter = (float(rtt_match.group(3)) - float(rtt_match.group(1))) / 2.0

            return rtt, jitter, loss

        except subprocess.TimeoutExpired:
            log.warning("Ping %s->%s timed out", source, address)
            return 9999.0, 9999.0, 100.0
        except Exception as e:
            log.warning("Ping %s->%s failed: %s", source, address, e)
            return 9999.0, 9999.0, 100.0

    def _probe_path(self, source, dest_node, dest_addr, ts):
        """One ingress->egress pair. Runs in its own thread."""
        rtt, jitter, loss = self.ping_node(dest_addr, source=source)
        return PathSnapshot(
            timestamp=ts,
            source=source,
            destination=dest_node,
            policy_id=DEFAULT_POLICY_ID,
            rtt_ms=rtt,
            jitter_ms=jitter,
            loss_pct=loss,
        )

    def collect_paths(self, ts):
        """Build the edge->edge traffic matrix in parallel."""
        graph = self.load_graph()
        # Egress targets = edge nodes with a reachable loopback.
        edges = {
            n: graph[n]["loopback"]
            for n in EDGE_NODES
            if n in graph and graph[n].get("loopback")
        }

        # All ordered (source, dest) pairs, excluding self-probes.
        pairs = [
            (src, dst, addr)
            for src in edges
            for dst, addr in edges.items()
            if src != dst
        ]

        snapshots = []
        with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
            futures = {
                pool.submit(self._probe_path, src, dst, addr, ts): (src, dst)
                for src, dst, addr in pairs
            }
            for future in as_completed(futures):
                src, dst = futures[future]
                try:
                    snap = future.result()
                except Exception as e:
                    log.error("Probe %s->%s failed: %s", src, dst, e)
                    continue

                labels = dict(
                    source=snap.source,
                    target=snap.destination,
                    mode=METRIC_MODE,
                    path_type=PATH_TYPE,
                    path_id=snap.policy_id,
                )
                LOSS_GAUGE.labels(**labels).set(snap.loss_pct)
                if snap.loss_pct < 100:
                    RTT_GAUGE.labels(**labels).set(snap.rtt_ms)
                    JITTER_GAUGE.labels(**labels).set(snap.jitter_ms)
                snapshots.append(snap)

        return snapshots

    # ---- link utilization (per directed link) -----------------------------

    def _read_counters(self, node, interface):
        """(rx_bytes, tx_bytes) for one interface inside a container.
        Returns (int, int) or (None, None)."""
        try:
            r = subprocess.run(
                ["docker", "exec", f"clab-{LAB_NAME}-{node}", "sh", "-c",
                 f"cat /sys/class/net/{interface}/statistics/rx_bytes "
                 f"/sys/class/net/{interface}/statistics/tx_bytes"],
                capture_output=True, text=True, timeout=5,
            )
            rx, tx = r.stdout.split()
            return int(rx), int(tx)
        except Exception as e:
            log.debug("counters unavailable for %s/%s: %s", node, interface, e)
            return None, None

    def _read_speed(self, node, interface, graph_entry=None):
        """Link capacity in Mbps.

        Priority order:
          1. capacity_gbps from enriched topology graph (from fiber_model).
          2. tc qdisc tbf rate on the interface (set by startup scripts).
          3. USID_LINK_SPEED_MBPS env-var fallback (default 100).
        Cached: capacity does not change mid-experiment.
        """
        key = (node, interface)
        if key in self._speed_cache:
            return self._speed_cache[key]

        # 1. Physical model capacity (lab_rate_mbps = scaled-down tc rate)
        if graph_entry and graph_entry.get("lab_rate_mbps"):
            speed = graph_entry["lab_rate_mbps"]
        else:
            # 2. Probe tc for tbf rate
            speed = self._read_tc_rate(node, interface)
            if speed is None:
                # 3. Env-var fallback
                speed = DEFAULT_LINK_SPEED_MBPS

        self._speed_cache[key] = speed
        return speed

    # tc tbf output: "... rate 100Mbit burst ..."  or "rate 50Mbit" etc.
    _TC_RATE_RE = re.compile(r"\brate\s+(\d+(?:\.\d+)?)(K|M|G)?bit\b", re.IGNORECASE)
    _TC_UNIT = {"k": 1e-3, "m": 1.0, "g": 1e3}

    def _read_tc_rate(self, node, interface):
        """Return the tbf rate configured on `interface` inside `node`, or None."""
        try:
            r = subprocess.run(
                ["docker", "exec", f"clab-{LAB_NAME}-{node}",
                 "tc", "qdisc", "show", "dev", interface],
                capture_output=True, text=True, timeout=5,
            )
            m = self._TC_RATE_RE.search(r.stdout)
            if m:
                val, unit = float(m.group(1)), (m.group(2) or "M").lower()
                return round(val * self._TC_UNIT.get(unit, 1.0), 3)
        except Exception:
            pass
        return None

    def collect_links(self, ts):
        """Utilization on every data-plane link, sampled with a SINGLE shared
        1s window: read all counters, sleep once, read all again, compute
        deltas. Scales to many interfaces without N concurrent sleeps.
        Skips eth0 (clab management)."""
        graph = self.load_graph()

        # (node, neighbor, interface, graph_entry) for every data-plane link end.
        targets = []
        for node, data in graph.items():
            for nbr_name, link_entries in data.get("neighbors", {}).items():
                for entry in link_entries:
                    iface = entry.get("local_if")
                    if iface and iface != "eth0":
                        targets.append((node, nbr_name, iface, entry))

        def read_all():
            counters = {}   # (node, iface) -> (rx, tx)
            with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
                futs = {
                    pool.submit(self._read_counters, node, iface): (node, iface)
                    for node, _, iface, _ in targets
                }
                for fut in as_completed(futs):
                    counters[futs[fut]] = fut.result()
            return counters

        c0 = read_all()
        time.sleep(SAMPLE_WINDOW)
        c1 = read_all()

        def util_pct(delta_bytes, speed_mbps):
            return round(min(max(delta_bytes * 8 / (speed_mbps * 1e6) / SAMPLE_WINDOW * 100.0, 0.0), 100.0), 2)

        snapshots = []
        for node, nbr_name, iface, graph_entry in targets:
            (rx0, tx0) = c0.get((node, iface), (None, None))
            (rx1, tx1) = c1.get((node, iface), (None, None))
            speed_mbps = self._read_speed(node, iface, graph_entry=graph_entry)

            if None in (rx0, tx0, rx1, tx1):
                rx_util = tx_util = 0.0
            else:
                rx_util = util_pct(rx1 - rx0, speed_mbps)
                tx_util = util_pct(tx1 - tx0, speed_mbps)
            util = max(rx_util, tx_util)   # one-directional congestion shows here

            link_id = "--".join(sorted([node, nbr_name]))  # canonical undirected id

            # Physical fiber metadata from enriched graph
            distance_km = graph_entry.get("distance_km", 0.0)
            tier = graph_entry.get("tier", "")
            quality_class = graph_entry.get("quality", "")
            capacity_gbps = graph_entry.get("capacity_gbps", 0.0)

            snap = LinkSnapshot(
                timestamp=ts,
                node=node,
                neighbor=nbr_name,
                interface=iface,
                link_id=link_id,
                speed_mbps=speed_mbps,
                rx_utilization_pct=rx_util,
                tx_utilization_pct=tx_util,
                utilization_pct=util,
                distance_km=distance_km,
                tier=tier,
                quality=quality_class,
                capacity_gbps=capacity_gbps,
            )

            labels = dict(
                node=snap.node,
                neighbor=snap.neighbor,
                interface=snap.interface,
                mode=METRIC_MODE,
            )
            UTIL_GAUGE.labels(**labels).set(snap.utilization_pct)
            if capacity_gbps > 0:
                CAPACITY_GAUGE.labels(**labels).set(capacity_gbps)
            snapshots.append(snap)

        return snapshots

    # ---- persistence ------------------------------------------------------

    def save(self, snapshots, path):
        with open(path, "w") as f:
            json.dump([asdict(s) for s in snapshots], f, indent=2)


def run():
    start_exporter(8000)
    log.info("Prometheus metrics available at http://localhost:8000/metrics")
    collector = TelemetryCollector()
    while True:
        t0 = time.monotonic()

        cycle_ts = datetime.now().isoformat()   # one timestamp for the whole cycle
        paths = collector.collect_paths(cycle_ts)
        links = collector.collect_links(cycle_ts)
        collector.save(paths, PATH_FILE)
        collector.save(links, LINK_FILE)

        elapsed = time.monotonic() - t0
        log.info(
            "paths=%d (reachable=%d unreachable=%d)  links=%d  in %.1fs",
            len(paths),
            sum(1 for s in paths if s.loss_pct < 100),
            sum(1 for s in paths if s.loss_pct == 100),
            len(links),
            elapsed,
        )
        # Keep a true cadence: subtract collection time from the sleep.
        time.sleep(max(0, LOOP_INTERVAL - elapsed))


if __name__ == "__main__":
    run()