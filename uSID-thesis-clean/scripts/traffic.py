"""Traffic execution for the experiment framework.

Runs ping from inside the source container, parses RTT average and packet
loss, and optionally captures a pcap from that same container during the
run.  ALWAYS reports an explicit status so a failed exec or unresolvable
host is visible rather than silently surfacing as rtt=None/loss=None.

Returns observational numbers only (RTT, loss).  The caller decides what
they mean -- per the thesis re-scoping these are NOT defensible performance
claims on a single-host Containerlab, so they never gate the verdict.
"""

import re
import subprocess
import time
from pathlib import Path


_LOSS_RE = re.compile(r"(\d+(?:\.\d+)?)% packet loss")
_RTT_RE = re.compile(r"=\s*[\d.]+/([\d.]+)/[\d.]+")  # min/avg/max -> avg

_REMOTE_PCAP = "/tmp/exp_capture.pcap"


def run_traffic(traffic_items, out_dir=None):
    """Run a list of traffic items.  Today only 'ping' is supported.

    out_dir: Path (or str) of the experiment output directory; passed
    through to run_ping so capture files land in the right place.
    """
    results = []
    for item in traffic_items:
        kind = item.get("type")
        if kind == "ping":
            results.append(run_ping(item, out_dir))
        else:
            results.append({"type": kind, "status": "SKIPPED",
                            "reason": f"unsupported traffic type {kind!r}"})
    return results


def run_ping(cfg, out_dir=None):
    container = cfg["from"]
    target = cfg["target"]
    count = str(cfg.get("count", 10))
    interval = str(cfg.get("interval_s", 0.2))
    cap_cfg = cfg.get("capture")

    base = {"type": "ping", "target": target, "count": int(count)}

    # Start packet capture before the ping so no packets are missed.
    # capture.container defaults to the ping source; filter is an optional BPF expr.
    cap_proc = None
    cap_container = None
    if cap_cfg and out_dir is not None:
        cap_container = cap_cfg.get("container", container)
        iface         = cap_cfg.get("interface", "eth1")
        bpf_filter    = cap_cfg.get("filter")
        cap_proc = _start_capture(cap_container, iface, bpf_filter)

    cmd = ["docker", "exec", container,
           "ping", "-6", "-c", count, "-i", interval, target]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    raw = proc.stdout + proc.stderr

    # Stop capture and pull the pcap out before we do anything else.
    if cap_proc is not None:
        _stop_capture(cap_proc, cap_container, Path(out_dir) / "packets.pcap")

    if proc.returncode != 0:
        return {**base, "status": "FAIL",
                "reason": (proc.stderr or proc.stdout).strip()[:500],
                "rtt_avg_ms": _parse_rtt_avg(raw),
                "packet_loss_pct": _parse_loss(raw)}

    rtt = _parse_rtt_avg(raw)
    loss = _parse_loss(raw)

    if rtt is None and loss is None:
        return {**base, "status": "FAIL",
                "reason": "could not parse ping summary",
                "rtt_avg_ms": None, "packet_loss_pct": None}

    return {**base, "status": "PASS",
            "rtt_avg_ms": rtt, "packet_loss_pct": loss}


# ---------------------------------------------------------------------------
# Packet capture helpers
# ---------------------------------------------------------------------------

def _start_capture(container, iface, bpf_filter=None):
    """Launch a packet capture inside container in the background; return Popen.

    Prefers tcpdump; falls back to tshark if tcpdump is absent.
    Both write a standard pcap file so _stop_capture is unchanged.
    """
    has_tcpdump = subprocess.run(
        ["docker", "exec", container, "which", "tcpdump"],
        capture_output=True).returncode == 0

    if has_tcpdump:
        cmd = ["docker", "exec", container,
               "tcpdump", "-U", "-i", iface, "-w", _REMOTE_PCAP]
        if bpf_filter:
            cmd.append(bpf_filter)
    else:
        # tshark: -f for BPF capture filter, -w for pcap output
        cmd = ["docker", "exec", container,
               "tshark", "-i", iface, "-w", _REMOTE_PCAP]
        if bpf_filter:
            cmd += ["-f", bpf_filter]

    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.5)  # give the capture process time to open the interface
    return proc


def _stop_capture(proc, container, local_path):
    """Signal the capture process to flush and write the pcap to local_path.

    Kills both tcpdump and tshark (whichever is running) so this works
    regardless of which tool _start_capture chose.

    Uses 'docker exec cat' instead of 'docker cp' because Containerlab
    bind-mounts startup scripts as files into the container overlay,
    which causes docker cp to fail with "not a directory".
    """
    subprocess.run(["docker", "exec", container, "pkill", "-SIGINT", "tcpdump"],
                   capture_output=True)
    subprocess.run(["docker", "exec", container, "pkill", "-SIGINT", "tshark"],
                   capture_output=True)
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
    time.sleep(0.2)  # let the container fs sync the file
    result = subprocess.run(
        ["docker", "exec", container, "cat", _REMOTE_PCAP],
        capture_output=True)
    if result.returncode == 0 and result.stdout:
        with open(local_path, "wb") as fh:
            fh.write(result.stdout)


# ---------------------------------------------------------------------------
# Parsers
# ---------------------------------------------------------------------------

def _parse_loss(text):
    m = _LOSS_RE.search(text)
    return float(m.group(1)) if m else None


def _parse_rtt_avg(text):
    m = _RTT_RE.search(text)
    return float(m.group(1)) if m else None
