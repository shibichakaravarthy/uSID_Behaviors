#!/usr/bin/env python3
"""Per-node resource monitor for Containerlab/FRR SRv6 experiments.

Discovers every running Containerlab container (via the ``containerlab``
Docker label), then samples CPU, memory, network, block I/O and process
counts for each node while a policy is exercised. Host-level CPU/RAM is
recorded alongside so node cost can be read against total load.

Sampling uses one long-lived Docker *stats stream* per container, read on a
background thread. The daemon pushes a fresh datapoint roughly once a second
and each thread keeps only the latest one; the writer loop then snapshots all
nodes at the configured interval. That keeps the cost flat as nodes are added
-- unlike one-shot ``stats`` calls, which block ~1-2s each and would serialise
badly across 10-20 routers.

Outputs a human-readable .txt log and a tidy .csv (one row per node per
sample, host columns repeated) for later plotting in Python/Excel/MATLAB/R.

Usage:
    ./resource_monitor.py                       # monitor until Ctrl+C
    ./resource_monitor.py --interval 0.5        # faster sampling
    ./resource_monitor.py --duration 120        # stop after 120 s
    ./resource_monitor.py --lab uSID-lab        # restrict to one lab
    ./resource_monitor.py --filter R1,R2,edge1  # only these nodes
"""

import argparse
import csv
import signal
import sys
import threading
import time
from datetime import datetime
from pathlib import Path

try:
    # pyrefly: ignore [missing-import]
    import docker
    # pyrefly: ignore [missing-import]
    from docker.errors import DockerException
except ImportError as e:
    print(f"Docker SDK for Python is required (pip install docker). Error: {e}",
          file=sys.stderr)
    sys.exit(1)

try:
    # pyrefly: ignore [missing-import]
    import psutil
except ImportError as e:
    print(f"psutil is required (pip install psutil). Error: {e}", file=sys.stderr)
    sys.exit(1)


SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_OUTPUT_DIR = SCRIPT_DIR / "resource"

# Containerlab stamps this label on every node it starts; its value is the
# lab name (e.g. "uSID-lab").
CLAB_LABEL = "containerlab"
CLAB_NODE_NAME_LABEL = "clab-node-name"
CLAB_NODE_KIND_LABEL = "clab-node-kind"

MB = 1024.0 * 1024.0
GB = 1024.0 * 1024.0 * 1024.0

# How often the container list is re-scanned, in seconds. Picks up nodes that
# are restarted or added mid-experiment without polling docker every sample.
REDISCOVER_INTERVAL = 10.0

# Back-off applied before re-attaching a stats stream that dropped out.
STREAM_RETRY_DELAY = 2.0

CSV_FIELDS = [
    "timestamp",
    "node",
    "clab_node",
    "kind",
    "status",
    "cpu_percent",
    "mem_used_mb",
    "mem_limit_mb",
    "mem_percent",
    "cpus_assigned",
    "net_rx_bytes",
    "net_tx_bytes",
    "blk_read_bytes",
    "blk_write_bytes",
    "processes",
    "host_cpu_percent",
    "host_mem_total_mb",
    "host_mem_used_mb",
    "host_mem_available_mb",
]


# ==========================================
# Sample containers
# ==========================================
class NodeSample:
    """One decoded stats datapoint for a single container."""

    __slots__ = ("cpu_percent", "mem_used", "mem_limit", "mem_percent",
                 "net_rx", "net_tx", "blk_read", "blk_write", "processes",
                 "collected_at")

    def __init__(self, cpu_percent, mem_used, mem_limit, mem_percent,
                 net_rx, net_tx, blk_read, blk_write, processes):
        self.cpu_percent = cpu_percent
        self.mem_used = mem_used
        self.mem_limit = mem_limit
        self.mem_percent = mem_percent
        self.net_rx = net_rx
        self.net_tx = net_tx
        self.blk_read = blk_read
        self.blk_write = blk_write
        self.processes = processes
        self.collected_at = time.monotonic()


class HostSample:
    """Host-level CPU and RAM at one instant."""

    __slots__ = ("cpu_percent", "mem_total", "mem_used", "mem_available")

    def __init__(self, cpu_percent, mem_total, mem_used, mem_available):
        self.cpu_percent = cpu_percent
        self.mem_total = mem_total
        self.mem_used = mem_used
        self.mem_available = mem_available


# ==========================================
# Stats decoding
# ==========================================
def _cpu_percent(raw):
    """Docker's CPU formula: container delta over system delta, scaled by cores.

    Returns None on the first frame of a stream, where ``precpu_stats`` is
    still zeroed and the delta would be meaningless.
    """
    cpu = raw.get("cpu_stats") or {}
    pre = raw.get("precpu_stats") or {}
    cpu_usage = cpu.get("cpu_usage") or {}
    pre_usage = pre.get("cpu_usage") or {}

    total = cpu_usage.get("total_usage")
    pre_total = pre_usage.get("total_usage")
    system = cpu.get("system_cpu_usage")
    pre_system = pre.get("system_cpu_usage")

    if None in (total, pre_total, system, pre_system) or not pre_system:
        return None

    cpu_delta = total - pre_total
    system_delta = system - pre_system
    if system_delta <= 0 or cpu_delta < 0:
        return 0.0

    # online_cpus is absent on older daemons; percpu_usage length is the
    # documented fallback.
    online = cpu.get("online_cpus") or len(cpu_usage.get("percpu_usage") or [])
    if not online:
        online = psutil.cpu_count() or 1

    return (cpu_delta / system_delta) * online * 100.0


def _memory(raw):
    """Working-set memory, matching what ``docker stats`` reports.

    Page cache is excluded: ``inactive_file`` on cgroup v2, ``cache`` on v1.
    """
    mem = raw.get("memory_stats") or {}
    usage = mem.get("usage")
    limit = mem.get("limit") or 0
    if usage is None:
        return 0.0, float(limit), 0.0

    detail = mem.get("stats") or {}
    cache = detail.get("inactive_file")
    if cache is None:
        cache = detail.get("total_inactive_file")
    if cache is None:
        cache = detail.get("cache", 0)

    used = max(float(usage) - float(cache or 0), 0.0)
    percent = (used / float(limit) * 100.0) if limit else 0.0
    return used, float(limit), percent


def _network(raw):
    """Cumulative RX/TX summed over every interface in the container."""
    rx = tx = 0
    for iface in (raw.get("networks") or {}).values():
        rx += iface.get("rx_bytes", 0)
        tx += iface.get("tx_bytes", 0)
    return rx, tx


def _block_io(raw):
    """Cumulative block read/write bytes.

    Empty on some cgroup v2 setups where the daemon cannot read io.stat; the
    caller then simply records zeros.
    """
    read = write = 0
    blkio = raw.get("blkio_stats") or {}
    for entry in (blkio.get("io_service_bytes_recursive") or []):
        op = (entry.get("op") or "").lower()
        value = entry.get("value", 0)
        if op == "read":
            read += value
        elif op == "write":
            write += value
    return read, write


def decode_stats(raw):
    """Turn one raw Docker stats frame into a NodeSample, or None if unusable."""
    cpu = _cpu_percent(raw)
    if cpu is None:
        return None

    mem_used, mem_limit, mem_percent = _memory(raw)
    rx, tx = _network(raw)
    blk_read, blk_write = _block_io(raw)
    processes = (raw.get("pids_stats") or {}).get("current")

    return NodeSample(cpu, mem_used, mem_limit, mem_percent,
                      rx, tx, blk_read, blk_write, processes)


def cpus_assigned(container):
    """CPU allowance from the container's HostConfig.

    Containerlab leaves nodes uncapped by default, in which case the node may
    use every host core and that count is reported.
    """
    host_config = (container.attrs or {}).get("HostConfig") or {}

    nano = host_config.get("NanoCpus") or 0
    if nano:
        return round(nano / 1e9, 2)

    quota = host_config.get("CpuQuota") or 0
    period = host_config.get("CpuPeriod") or 0
    if quota > 0 and period > 0:
        return round(quota / period, 2)

    cpuset = host_config.get("CpusetCpus") or ""
    if cpuset:
        count = 0
        for chunk in cpuset.split(","):
            chunk = chunk.strip()
            if not chunk:
                continue
            if "-" in chunk:
                lo, _, hi = chunk.partition("-")
                try:
                    count += int(hi) - int(lo) + 1
                except ValueError:
                    continue
            else:
                count += 1
        if count:
            return float(count)

    return float(psutil.cpu_count() or 0)


# ==========================================
# Per-container stats worker
# ==========================================
class StatsWorker(threading.Thread):
    """Holds one open stats stream for a container and caches the latest sample.

    The Docker daemon emits roughly one frame per second per stream. Reading
    happens here so the writer loop never blocks on network I/O, which is what
    keeps the monitor cheap across 10-20 nodes.
    """

    def __init__(self, container, stop_event):
        super().__init__(name=f"stats-{container.name}", daemon=True)
        self.container = container
        self.name_ = container.name
        labels = (container.attrs or {}).get("Config", {}).get("Labels") or {}
        self.clab_node = labels.get(CLAB_NODE_NAME_LABEL, container.name)
        self.kind = labels.get(CLAB_NODE_KIND_LABEL, "")
        self.cpus = cpus_assigned(container)

        self._stop_event = stop_event
        self._lock = threading.Lock()
        self._sample = None
        self._status = container.status
        self._stream = None

    # -- reader thread ----------------------------------------------------
    def run(self):
        while not self._stop_event.is_set():
            try:
                self._stream = self.container.stats(stream=True, decode=True)
                for raw in self._stream:
                    if self._stop_event.is_set():
                        return
                    sample = decode_stats(raw)
                    if sample is not None:
                        with self._lock:
                            self._sample = sample
                            self._status = "running"
                # Stream ended cleanly: the container stopped.
                self._mark("exited")
            except (DockerException, OSError, ValueError):
                # Daemon hiccup, container removed mid-read, or a truncated
                # frame. Fall through to the back-off and try to re-attach.
                self._mark("unreachable")
            except Exception:
                self._mark("error")

            if self._stop_event.wait(STREAM_RETRY_DELAY):
                return
            # Refresh the handle so a restarted container re-attaches cleanly.
            try:
                self.container.reload()
            except (DockerException, OSError):
                pass

    def _mark(self, status):
        with self._lock:
            self._status = status

    # -- writer side ------------------------------------------------------
    def snapshot(self):
        """Latest cached sample plus current status. Never blocks on Docker."""
        with self._lock:
            return self._sample, self._status

    def close(self):
        """Best-effort teardown of the underlying HTTP response."""
        stream = self._stream
        if stream is None:
            return
        try:
            stream.close()
        except Exception:
            pass


# ==========================================
# Output writers
# ==========================================
def _fmt_bytes_mb(value):
    return f"{value / MB:.2f} MB"


def _fmt_bytes_gb(value):
    return f"{value / GB:.2f} GB"


class TextWriter:
    """Human-readable sectioned log."""

    SEP = "=" * 56
    SUB = "-" * 40

    def __init__(self, path):
        self.path = path
        self.handle = path.open("w", encoding="utf-8")
        self.handle.write(f"Containerlab resource monitor - started {_now_str()}\n")

    def write_sample(self, stamp, host, rows):
        w = self.handle.write
        w(f"\n{self.SEP}\n")
        w(f"Timestamp: {stamp}\n")
        w(f"{self.SEP}\n\n")

        w("HOST\n")
        w(f"{self.SUB}\n")
        w(f"{'CPU Usage':<19}: {host.cpu_percent:.1f} %\n")
        w(f"{'Total Memory':<19}: {_fmt_bytes_gb(host.mem_total)}\n")
        w(f"{'Used Memory':<19}: {_fmt_bytes_gb(host.mem_used)}\n")
        w(f"{'Available Memory':<19}: {_fmt_bytes_gb(host.mem_available)}\n")

        for row in rows:
            w(f"\nNODE: {row['node']}\n")
            w(f"{self.SUB}\n")
            if row["cpu_percent"] == "":
                w(f"{'Status':<19}: {row['status']} (no stats available)\n")
                continue
            w(f"{'CPU Usage':<19}: {row['cpu_percent']} %\n")
            w(f"{'Memory Used':<19}: {float(row['mem_used_mb']):.1f} MB\n")
            w(f"{'Memory Limit':<19}: {float(row['mem_limit_mb']):.1f} MB\n")
            w(f"{'Memory Usage':<19}: {row['mem_percent']} %\n")
            w(f"{'CPU Assigned':<19}: {row['cpus_assigned']}\n")
            w(f"{'Network RX':<19}: {_fmt_bytes_mb(row['net_rx_bytes'])}\n")
            w(f"{'Network TX':<19}: {_fmt_bytes_mb(row['net_tx_bytes'])}\n")
            w(f"{'Block Read':<19}: {_fmt_bytes_mb(row['blk_read_bytes'])}\n")
            w(f"{'Block Write':<19}: {_fmt_bytes_mb(row['blk_write_bytes'])}\n")
            processes = row["processes"]
            w(f"{'Processes':<19}: {processes if processes != '' else 'n/a'}\n")
            w(f"{'Status':<19}: {row['status']}\n")

        self.handle.flush()

    def write_summary(self, stats, samples, started, ended):
        """Per-node aggregates appended once, when monitoring stops."""
        w = self.handle.write
        w(f"\n{self.SEP}\n")
        w("SUMMARY\n")
        w(f"{self.SEP}\n\n")
        w(f"{'Started':<19}: {started}\n")
        w(f"{'Ended':<19}: {ended}\n")
        w(f"{'Samples':<19}: {samples}\n")

        if not stats:
            w("\nNo node samples were collected.\n")
            self.handle.flush()
            return

        w(f"\n{'NODE':<28}{'CPU avg':>9}{'CPU max':>9}"
          f"{'MEM avg':>11}{'MEM max':>11}\n")
        w(f"{self.SUB}{'-' * 28}\n")
        for node in sorted(stats):
            acc = stats[node]
            n = acc["count"] or 1
            w(f"{node:<28}"
              f"{acc['cpu_sum'] / n:>8.1f}%"
              f"{acc['cpu_max']:>8.1f}%"
              f"{acc['mem_sum'] / n / MB:>8.1f}MB"
              f"{acc['mem_max'] / MB:>8.1f}MB\n")
        self.handle.flush()

    def close(self):
        try:
            self.handle.close()
        except Exception:
            pass


class CsvWriter:
    """Tidy one-row-per-node-per-sample CSV; host columns repeat on each row."""

    def __init__(self, path):
        self.path = path
        self.handle = path.open("w", newline="", encoding="utf-8")
        self.writer = csv.DictWriter(self.handle, fieldnames=CSV_FIELDS)
        self.writer.writeheader()

    def write_rows(self, rows):
        self.writer.writerows(rows)
        self.handle.flush()

    def close(self):
        try:
            self.handle.close()
        except Exception:
            pass


# ==========================================
# Monitor
# ==========================================
def _now_str():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


class ResourceMonitor:
    """Discovers Containerlab nodes and drives the sampling loop."""

    def __init__(self, interval=1.0, duration=None, lab=None, node_filter=None,
                 output_dir=DEFAULT_OUTPUT_DIR, prefix=None, quiet=False,
                 write_text=True, write_csv=True):
        self.interval = interval
        self.duration = duration
        self.lab = lab
        self.node_filter = set(node_filter or [])
        self.output_dir = Path(output_dir)
        self.prefix = prefix or "resource"
        self.quiet = quiet
        self.write_text = write_text
        self.write_csv = write_csv

        self.client = None
        self.workers = {}          # container id -> StatsWorker
        self.stop_event = threading.Event()
        self.text_writer = None
        self.csv_writer = None
        self.samples = 0
        self.node_stats = {}       # node name -> running aggregates

    # -- setup ------------------------------------------------------------
    def connect(self):
        """Open the Docker connection, failing with an actionable message."""
        try:
            self.client = docker.from_env()
            self.client.ping()
        except DockerException as e:
            raise SystemExit(
                f"Cannot reach the Docker daemon: {e}\n"
                "Check that Docker is running and that this user is in the "
                "'docker' group (or re-run with sudo)."
            )

    def discover(self):
        """List running Containerlab containers, honouring --lab/--filter."""
        filters = {"status": "running", "label": CLAB_LABEL}
        if self.lab:
            filters["label"] = f"{CLAB_LABEL}={self.lab}"
        try:
            containers = self.client.containers.list(filters=filters)
        except DockerException as e:
            print(f"[warn] container discovery failed: {e}", file=sys.stderr)
            return []

        if not self.node_filter:
            return containers

        selected = []
        for c in containers:
            labels = (c.attrs or {}).get("Config", {}).get("Labels") or {}
            short = labels.get(CLAB_NODE_NAME_LABEL, "")
            if c.name in self.node_filter or short in self.node_filter:
                selected.append(c)
        return selected

    def sync_workers(self):
        """Start workers for new containers, drop those that disappeared."""
        containers = self.discover()
        seen = set()

        for container in containers:
            seen.add(container.id)
            if container.id in self.workers:
                continue
            worker = StatsWorker(container, self.stop_event)
            self.workers[container.id] = worker
            worker.start()
            if not self.quiet:
                print(f"[+] monitoring {container.name}")

        for cid in list(self.workers):
            if cid not in seen:
                worker = self.workers.pop(cid)
                worker.close()
                if not self.quiet:
                    print(f"[-] {worker.name_} is no longer running")

    def open_outputs(self):
        """Create the output directory and open the run's files."""
        try:
            self.output_dir.mkdir(parents=True, exist_ok=True)
        except OSError as e:
            raise SystemExit(f"Cannot create output directory "
                             f"{self.output_dir}: {e}")

        run_id = datetime.now().strftime("%Y%m%d_%H%M%S")
        if self.write_text:
            path = self.output_dir / f"{self.prefix}_{run_id}.txt"
            self.text_writer = TextWriter(path)
        if self.write_csv:
            path = self.output_dir / f"{self.prefix}_{run_id}.csv"
            self.csv_writer = CsvWriter(path)

    # -- sampling ---------------------------------------------------------
    @staticmethod
    def host_sample():
        """Host CPU/RAM. cpu_percent(None) measures since the previous call."""
        mem = psutil.virtual_memory()
        return HostSample(psutil.cpu_percent(interval=None),
                          float(mem.total), float(mem.used),
                          float(mem.available))

    def build_rows(self, stamp, host):
        """One CSV-shaped dict per monitored node, sorted by name."""
        rows = []
        for worker in sorted(self.workers.values(), key=lambda w: w.name_):
            sample, status = worker.snapshot()
            row = {
                "timestamp": stamp,
                "node": worker.name_,
                "clab_node": worker.clab_node,
                "kind": worker.kind,
                "status": status,
                "cpu_percent": "",
                "mem_used_mb": "",
                "mem_limit_mb": "",
                "mem_percent": "",
                "cpus_assigned": worker.cpus,
                "net_rx_bytes": "",
                "net_tx_bytes": "",
                "blk_read_bytes": "",
                "blk_write_bytes": "",
                "processes": "",
                "host_cpu_percent": round(host.cpu_percent, 2),
                "host_mem_total_mb": round(host.mem_total / MB, 2),
                "host_mem_used_mb": round(host.mem_used / MB, 2),
                "host_mem_available_mb": round(host.mem_available / MB, 2),
            }
            if sample is not None:
                row.update({
                    "cpu_percent": round(sample.cpu_percent, 2),
                    "mem_used_mb": round(sample.mem_used / MB, 2),
                    "mem_limit_mb": round(sample.mem_limit / MB, 2),
                    "mem_percent": round(sample.mem_percent, 2),
                    "net_rx_bytes": sample.net_rx,
                    "net_tx_bytes": sample.net_tx,
                    "blk_read_bytes": sample.blk_read,
                    "blk_write_bytes": sample.blk_write,
                    "processes": sample.processes
                    if sample.processes is not None else "",
                })
                self._accumulate(worker.name_, sample)
            rows.append(row)
        return rows

    def _accumulate(self, node, sample):
        acc = self.node_stats.setdefault(
            node, {"count": 0, "cpu_sum": 0.0, "cpu_max": 0.0,
                   "mem_sum": 0.0, "mem_max": 0.0})
        acc["count"] += 1
        acc["cpu_sum"] += sample.cpu_percent
        acc["cpu_max"] = max(acc["cpu_max"], sample.cpu_percent)
        acc["mem_sum"] += sample.mem_used
        acc["mem_max"] = max(acc["mem_max"], sample.mem_used)

    def wait_for_samples(self, timeout=5.0):
        """Block until every worker has a usable sample, or the timeout lapses.

        A stats stream's first frame has no CPU delta, so the second frame --
        about a second later -- is the earliest real datapoint. Waiting for it
        keeps the first written sample from being a row of blanks.
        """
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            pending = [w for w in self.workers.values()
                       if w.snapshot()[0] is None]
            if not pending:
                return True
            if self.stop_event.wait(0.1):
                return False
        return False

    # -- main loop --------------------------------------------------------
    def run(self):
        self.connect()
        self.open_outputs()
        self.sync_workers()

        if not self.workers:
            scope = f"label '{CLAB_LABEL}={self.lab}'" if self.lab \
                else f"label '{CLAB_LABEL}'"
            if self.node_filter:
                scope += f", names {sorted(self.node_filter)}"
            print(f"No running Containerlab containers matched {scope}. "
                  "Is the lab deployed?", file=sys.stderr)
            self.shutdown()
            return 1

        # Prime psutil so the first CPU reading is a real delta, then let the
        # stats streams settle so sample 1 carries actual numbers.
        psutil.cpu_percent(interval=None)
        if not self.quiet:
            print("Waiting for stats streams...")
        if not self.wait_for_samples() and not self.quiet:
            stale = [w.name_ for w in self.workers.values()
                     if w.snapshot()[0] is None]
            print(f"[warn] no stats yet from: {', '.join(sorted(stale))}")

        started = _now_str()
        start = time.monotonic()
        next_tick = start
        last_discover = start

        if not self.quiet:
            targets = ", ".join(str(p) for p in (
                self.text_writer.path if self.text_writer else None,
                self.csv_writer.path if self.csv_writer else None) if p)
            print(f"Sampling {len(self.workers)} node(s) every "
                  f"{self.interval:g}s -> {targets}")
            print("Press Ctrl+C to stop.\n")

        try:
            while not self.stop_event.is_set():
                now = time.monotonic()
                if self.duration is not None and now - start >= self.duration:
                    break

                stamp = _now_str()
                host = self.host_sample()
                rows = self.build_rows(stamp, host)

                if self.text_writer:
                    self.text_writer.write_sample(stamp, host, rows)
                if self.csv_writer:
                    self.csv_writer.write_rows(rows)
                self.samples += 1

                if not self.quiet:
                    print(f"\r[{stamp}] sample {self.samples} | "
                          f"{len(rows)} nodes | host CPU "
                          f"{host.cpu_percent:5.1f}%", end="", flush=True)

                if now - last_discover >= REDISCOVER_INTERVAL:
                    self.sync_workers()
                    last_discover = now

                # Absolute deadlines keep the cadence from drifting with the
                # cost of each write.
                next_tick += self.interval
                sleep_for = next_tick - time.monotonic()
                if sleep_for <= 0:
                    next_tick = time.monotonic()
                    continue
                if self.stop_event.wait(sleep_for):
                    break
        except KeyboardInterrupt:
            # Reached only if a signal handler is not installed.
            pass
        finally:
            ended = _now_str()
            if not self.quiet:
                print()
            if self.text_writer:
                self.text_writer.write_summary(self.node_stats, self.samples,
                                               started, ended)
            self.shutdown()

        if not self.quiet:
            print(f"Collected {self.samples} sample(s).")
            if self.text_writer:
                print(f"  text : {self.text_writer.path}")
            if self.csv_writer:
                print(f"  csv  : {self.csv_writer.path}")
        return 0

    def shutdown(self):
        """Stop the workers and close every file handle exactly once."""
        self.stop_event.set()

        for worker in self.workers.values():
            worker.close()
        for worker in self.workers.values():
            worker.join(timeout=1.0)

        if self.text_writer:
            self.text_writer.close()
        if self.csv_writer:
            self.csv_writer.close()
        if self.client is not None:
            try:
                self.client.close()
            except Exception:
                pass


# ==========================================
# Entry point
# ==========================================
def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description="Monitor CPU/memory/network/IO of Containerlab nodes "
                    "during an SRv6 experiment.")
    parser.add_argument("-i", "--interval", type=float, default=1.0,
                        help="seconds between samples (default: 1.0). Docker "
                             "emits stats at ~1 Hz, so intervals below 1s "
                             "repeat the last frame's container values while "
                             "host metrics stay fresh")
    parser.add_argument("-d", "--duration", type=float, default=None,
                        help="stop after N seconds (default: run until Ctrl+C)")
    parser.add_argument("-l", "--lab", default=None,
                        help="restrict to one Containerlab lab name, "
                             "e.g. uSID-lab")
    parser.add_argument("-f", "--filter", default=None,
                        help="comma-separated node names to monitor; accepts "
                             "either the short clab name (R1) or the full "
                             "container name (clab-uSID-lab-R1)")
    parser.add_argument("-o", "--output-dir", default=DEFAULT_OUTPUT_DIR,
                        type=Path,
                        help=f"output directory (default: {DEFAULT_OUTPUT_DIR})")
    parser.add_argument("-p", "--prefix", default="resource",
                        help="output filename prefix (default: resource)")
    parser.add_argument("--no-text", action="store_true",
                        help="skip the human-readable .txt output")
    parser.add_argument("--no-csv", action="store_true",
                        help="skip the .csv output")
    parser.add_argument("-q", "--quiet", action="store_true",
                        help="suppress progress output on stdout")

    args = parser.parse_args(argv)
    if args.interval <= 0:
        parser.error("--interval must be greater than 0")
    if args.duration is not None and args.duration <= 0:
        parser.error("--duration must be greater than 0")
    if args.no_text and args.no_csv:
        parser.error("--no-text and --no-csv cannot both be given")
    return args


def main(argv=None):
    args = parse_args(argv)

    node_filter = None
    if args.filter:
        node_filter = [n.strip() for n in args.filter.split(",") if n.strip()]

    monitor = ResourceMonitor(
        interval=args.interval,
        duration=args.duration,
        lab=args.lab,
        node_filter=node_filter,
        output_dir=args.output_dir,
        prefix=args.prefix,
        quiet=args.quiet,
        write_text=not args.no_text,
        write_csv=not args.no_csv,
    )

    # Ctrl+C and `kill` both unwind through the normal loop exit so the
    # summary is written and every file is closed cleanly.
    def handle_signal(signum, _frame):
        if not monitor.quiet:
            print(f"\nReceived {signal.Signals(signum).name}, stopping...")
        monitor.stop_event.set()

    signal.signal(signal.SIGINT, handle_signal)
    signal.signal(signal.SIGTERM, handle_signal)

    return monitor.run()


if __name__ == "__main__":
    sys.exit(main())
