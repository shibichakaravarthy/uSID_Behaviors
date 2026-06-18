import json
import re
import time
import subprocess
import logging
from concurrent.futures import ThreadPoolExecutor, as_completed

from pathlib import Path
from datetime import datetime
from dataclasses import dataclass, asdict

from metrics import (
    RTT_GAUGE,
    JITTER_GAUGE,
    LOSS_GAUGE,
    UTIL_GAUGE,
    start_exporter,
)

DATA_DIR = Path("data")
GRAPH_FILE = DATA_DIR / "topology_graph.json"
OUTPUT_FILE = DATA_DIR / "telemetry.json"

LOOP_INTERVAL = 30
PING_COUNT = 3        # 3 probes is enough for RTT/jitter/loss estimation
PING_WAIT = 1         # seconds to wait for each reply (-W)
LAB_NAME = "uSID-lab"
PING_SOURCE = "edge1"  # container that issues pings — ingress PE, IS-IS sees all nodes
MAX_WORKERS = 8        # parallel pings; bounded to avoid overwhelming docker daemon
METRIC_MODE = "usid"
METRIC_PATH_ID = "default"

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
)
log = logging.getLogger(__name__)


@dataclass
class TelemetrySnapshot:
    timestamp: str
    node: str
    rtt_ms: float
    jitter_ms: float
    loss_pct: float
    utilization_pct: float


class TelemetryCollector:

    def load_graph(self):
        with open(GRAPH_FILE) as f:
            return json.load(f)

    def ping_node(self, address):
        """Issue pings from inside the PING_SOURCE container (correct network namespace)."""
        container = f"clab-{LAB_NAME}-{PING_SOURCE}"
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
                timeout=PING_COUNT * PING_WAIT + 5,  # tight per-node timeout
            )
            output = result.stdout

            loss = 100.0
            rtt = 9999.0
            jitter = 9999.0

            loss_match = re.search(r"(\d+(?:\.\d+)?)% packet loss", output)
            if loss_match:
                loss = float(loss_match.group(1))

            # Busybox ping (Alpine/FRR containers): "round-trip min/avg/max = X/X/X ms"
            # GNU iproute2 ping:                   "rtt min/avg/max/mdev = X/X/X/X ms"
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
                    # Estimate jitter as (max - min) / 2 for busybox ping
                    jitter = (float(rtt_match.group(3)) - float(rtt_match.group(1))) / 2.0

            return rtt, jitter, loss

        except subprocess.TimeoutExpired:
            log.warning("Ping to %s timed out", address)
            return 9999.0, 9999.0, 100.0
        except Exception as e:
            log.warning("Ping to %s failed: %s", address, e)
            return 9999.0, 9999.0, 100.0

    def _probe_node(self, node, data):
        """Collect all metrics for one node — runs in its own thread."""
        address = data.get("loopback")
        if not address:
            return None

        rtt, jitter, loss = self.ping_node(address)

        neighbors = data.get("neighbors", {})
        sample_if = None
        if neighbors:
            first_neighbor = next(iter(neighbors))
            sample_if = neighbors[first_neighbor].get("local_if")
        util = self.get_utilization(node, sample_if)

        return TelemetrySnapshot(
            timestamp=datetime.now().isoformat(),
            node=node,
            rtt_ms=rtt,
            jitter_ms=jitter,
            loss_pct=loss,
            utilization_pct=util,
        )

    def get_utilization(self, container_name, interface):
        """
        Sample rx_bytes over 1 second inside the container and normalize against
        the interface speed.  Returns a percentage in [0.0, 100.0].
        """
        if not interface:
            return 0.0

        def read_rx(iface):
            r = subprocess.run(
                ["docker", "exec", f"clab-{LAB_NAME}-{container_name}",
                 "cat", f"/sys/class/net/{iface}/statistics/rx_bytes"],
                capture_output=True, text=True, timeout=5,
            )
            return int(r.stdout.strip())

        def read_speed(iface):
            r = subprocess.run(
                ["docker", "exec", f"clab-{LAB_NAME}-{container_name}",
                 "cat", f"/sys/class/net/{iface}/speed"],
                capture_output=True, text=True, timeout=5,
            )
            val = int(r.stdout.strip())
            return val if val > 0 else 10000  # virtual ifaces return -1

        try:
            rx1 = read_rx(interface)
            time.sleep(1)
            rx2 = read_rx(interface)
            speed_mbps = read_speed(interface)
            util = (rx2 - rx1) * 8 / (speed_mbps * 1e6) * 100.0
            return round(min(util, 100.0), 2)
        except Exception as e:
            log.debug("Utilization unavailable for %s/%s: %s", container_name, interface, e)
            return 0.0

    def collect(self):
        graph = self.load_graph()
        srvc_nodes = {n: d for n, d in graph.items() if d.get("loopback")}

        snapshots = []
        # Probe all nodes in parallel so one slow/unreachable node
        # does not block the rest.  Collection time = slowest node, not sum.
        with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
            futures = {
                pool.submit(self._probe_node, node, data): node
                for node, data in srvc_nodes.items()
            }
            for future in as_completed(futures):
                node = futures[future]
                try:
                    snapshot = future.result()
                except Exception as e:
                    log.error("Probe failed for %s: %s", node, e)
                    snapshot = None

                if snapshot is None:
                    continue

                labels = dict(target=snapshot.node, mode=METRIC_MODE, path_id=METRIC_PATH_ID)
                RTT_GAUGE.labels(**labels).set(snapshot.rtt_ms)
                JITTER_GAUGE.labels(**labels).set(snapshot.jitter_ms)
                LOSS_GAUGE.labels(**labels).set(snapshot.loss_pct)
                UTIL_GAUGE.labels(**labels).set(snapshot.utilization_pct)

                snapshots.append(snapshot)

        return snapshots

    def save(self, snapshots):
        with open(OUTPUT_FILE, "w") as f:
            json.dump([asdict(s) for s in snapshots], f, indent=2)


def run():
    start_exporter(8000)
    log.info("Prometheus metrics available at http://localhost:8000/metrics")
    collector = TelemetryCollector()
    while True:
        t0 = time.monotonic()
        snapshots = collector.collect()
        collector.save(snapshots)
        elapsed = time.monotonic() - t0
        log.info(
            "Collected %d nodes in %.1fs  |  reachable: %d  |  unreachable: %d",
            len(snapshots),
            elapsed,
            sum(1 for s in snapshots if s.loss_pct < 100),
            sum(1 for s in snapshots if s.loss_pct == 100),
        )
        time.sleep(LOOP_INTERVAL)


if __name__ == "__main__":
    run()
