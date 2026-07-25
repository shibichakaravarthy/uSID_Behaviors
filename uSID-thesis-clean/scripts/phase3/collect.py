"""collect.py — Traffic Generation + Runtime Data Collection.

For every expected journey this module (a) arms tcpdump sidecars on every
data interface of every capture node named by the journey plus the two
traffic endpoints, (b) snapshots read-only router state as run evidence
(never verification), (c) drives ordinary ICMPv6 probe traffic from the
journey's source host — the uSID program is exercised by the network
itself, Phase 3 never crafts SRv6 headers — plus repeated traceroutes,
an optional iperf3 run, and an IGP baseline ping (headend router →
egress-PE loopback, a destination no policy steers, so it measures the
plain IS-IS path the SR-TE policy is compared against), and (d) collects
the pcaps and writes a collection manifest.

Everything downstream of this module works offline from raw/ — reruns and
figure tweaks never need the lab again.

Traffic and capture are one module because they must be temporally
coordinated: the captures bracket the probe window.

Fail-soft rule: a capture point or optional tool that fails is recorded in
the manifest and skipped; only a probe that produces no traffic at all is
fatal (there would be nothing to observe).
"""

import json
import re
import subprocess
import time
from pathlib import Path

from common import (LAB_PREFIX, SIDECAR_IMAGE, SIDECAR_PREFIX, log,
                    node_exec, provenance, stamp, try_run, vtysh,
                    write_json)
from knowledge import interfaces_of

PING_LINE = re.compile(r"icmp_seq=(\d+) ttl=(\d+) time=([\d.]+) ms")
PING_STATS = re.compile(
    r"(\d+) packets transmitted, (\d+) (?:packets )?received.*?"
    r"([\d.]+)% packet loss", re.S)
RTT_LINE = re.compile(
    r"(?:rtt|round-trip) min/avg/max/(?:mdev|stddev) = "
    r"([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+) ms")

# ICMPv6 payload sizes for the RTT-vs-packet-size sweep. 1024 and 1500
# exceed what the 1500 B veth MTU can carry once the 40 B IPv6 header,
# 8 B ICMPv6 header and the SRv6 encapsulation are added, so those
# probes are source-fragmented — that behaviour is part of the
# observation, not an error.
PACKET_SIZES = [64, 256, 512, 1024, 1500]


class CaptureSet:
    """tcpdump sidecars over a set of node:iface points (netshoot containers
    attached to the lab node's network namespace — the FRR images carry no
    tcpdump). One pcap per interface: which interface actually carried the
    packet is itself an observation, and per-interface Ethernet captures
    keep the Phase 2 dissector applicable (no cooked-mode headers)."""

    def __init__(self, points: list[str]):
        self.points = points
        self.names: dict[str, str] = {}
        self.meta: dict = {"points": points, "captures": {}}

    def start(self):
        for point in self.points:
            node, iface = point.split(":")
            name = f"{SIDECAR_PREFIX}{node}-{iface}"
            subprocess.run(["docker", "rm", "-f", name],
                           capture_output=True)          # clear stale sidecar
            rc, out = try_run(
                ["docker", "run", "-d", "--name", name,
                 "--network", f"container:{LAB_PREFIX}{node}",
                 SIDECAR_IMAGE,
                 "tcpdump", "-i", iface, "-s", "0", "--immediate-mode",
                 "-w", "/cap.pcap", "ip6"])
            if rc == 0:
                self.names[point] = name
                self.meta["captures"][point] = {"started": stamp(node)}
            else:
                self.meta["captures"][point] = {"error": out.strip()}
        log.info("collect: %d/%d capture points armed",
                 len(self.names), len(self.points))
        time.sleep(2)                # let tcpdump attach before traffic

    def stop_and_collect(self, pcap_dir: Path) -> dict:
        time.sleep(2)                # drain in-flight packets
        pcap_dir.mkdir(parents=True, exist_ok=True)
        for name in self.names.values():
            try_run(["docker", "kill", "-s", "INT", name])   # flush + exit
        pcaps = {}
        for point, name in self.names.items():
            for _ in range(20):
                rc, state = try_run(["docker", "inspect", "-f",
                                     "{{.State.Running}}", name])
                if state.strip() == "false":
                    break
                time.sleep(0.5)
            node, iface = point.split(":")
            dest = pcap_dir / f"{node}_{iface}.pcap"
            rc, out = try_run(["docker", "cp", f"{name}:/cap.pcap", str(dest)])
            try_run(["docker", "rm", name])
            if rc == 0:
                pcaps[point] = dest.name
                self.meta["captures"][point]["stopped"] = stamp(node)
                self.meta["captures"][point]["file"] = dest.name
            else:
                self.meta["captures"][point]["error"] = out.strip()
        log.info("collect: %d pcaps collected", len(pcaps))
        return pcaps


def parse_ping(out: str) -> dict:
    """Structured view of ping output; the raw text stays in raw/ too."""
    rec = {"replies": [{"seq": int(m.group(1)), "ttl": int(m.group(2)),
                        "rtt_ms": float(m.group(3))}
                       for m in PING_LINE.finditer(out)]}
    m = PING_STATS.search(out)
    if m:
        rec.update(transmitted=int(m.group(1)), received=int(m.group(2)),
                   loss_pct=float(m.group(3)))
    m = RTT_LINE.search(out)
    if m:
        rec["rtt_ms"] = {"min": float(m.group(1)), "avg": float(m.group(2)),
                         "max": float(m.group(3)), "mdev": float(m.group(4))}
    return rec


def _snapshot(nodes: list[str], out_dir: Path):
    """Read-only per-router evidence: which seg6 state was installed at
    execution time. Raw context for the thesis appendix — NOT consumed by
    Phase 4 (never verification, never analysis)."""
    for node in nodes:
        rec = {"stamp": stamp(node)}
        rc, out = vtysh(node, "show segment-routing srv6 locator")
        if rc == 0:
            rec["srv6_locator"] = out
        rc, out = node_exec(node, ["ip", "-6", "route", "show"])
        if rc == 0:
            rec["seg6_routes"] = [l for l in out.splitlines() if "seg6" in l]
        rc, out = node_exec(node, ["ip", "-j", "-s", "link", "show"])
        if rc == 0:
            try:
                rec["interfaces"] = {
                    i["ifname"]: {k: i["stats64"][d]["packets"]
                                  for k, d in (("rx_packets", "rx"),
                                               ("tx_packets", "tx"))}
                    for i in json.loads(out) if "stats64" in i}
            except (ValueError, KeyError):
                pass
        write_json(out_dir / f"{node}.json", rec)


def _capture_points(state: dict, journey: dict) -> list[str]:
    """Every data interface of every capture node named by the journey,
    plus the two traffic endpoints (end-to-end evidence)."""
    nodes = list(journey["capture_nodes"])
    for endpoint in ("src_host", "dst_host"):
        node = journey["traffic"][endpoint]
        if node not in nodes:
            nodes.append(node)
    return [f"{node}:{iface}"
            for node in nodes for iface in interfaces_of(state, node)]


def collect_journey(state: dict, journey_id: str, raw_dir: Path,
                    count: int = 30, interval: float = 0.2,
                    iperf: bool = False, traceroute_runs: int = 3) -> dict:
    """Run the full collection sequence for one journey; returns and
    writes its manifest."""
    journey = state["expected_journeys"][journey_id]
    traffic = journey["traffic"]
    jdir = raw_dir / journey_id
    jdir.mkdir(parents=True, exist_ok=True)

    manifest = {"provenance": provenance("collect.py", journey=journey_id),
                "journey": journey_id, "traffic": traffic,
                "offered": count, "interval_s": interval}

    points = _capture_points(state, journey)
    captures = CaptureSet(points)
    captures.start()
    _snapshot(journey["capture_nodes"], jdir / "snapshots")

    # ── probe traffic: ordinary ICMPv6 echo through the deployed policy ──
    log.info("collect[%s]: %d ICMPv6 echos %s → %s", journey_id, count,
             traffic["src_host"], traffic["dst_addr"])
    manifest["probe_started"] = stamp(traffic["src_host"])
    rc, out = node_exec(
        traffic["src_host"],
        ["ping", "-6", "-n", "-c", str(count), "-i", str(interval),
         "-W", "3", traffic["dst_addr"]],
        timeout=int(count * (interval + 3) + 30))
    (jdir / "ping.txt").write_text(out)
    manifest["ping"] = {"rc": rc, **parse_ping(out)}
    if not manifest["ping"].get("transmitted"):
        raise RuntimeError(f"{journey_id}: probe produced no traffic — "
                           "nothing to observe")

    manifest["ping_tests"] = []
    for size in PACKET_SIZES:
        rc, out = node_exec(
            traffic["src_host"],
            ["ping", "-6", "-n", "-s", str(size), "-c", str(count),
             "-i", str(interval), "-W", "3", traffic["dst_addr"]],
            timeout=int(count * (interval + 3) + 30))
        (jdir / f"ping_{size}.txt").write_text(out)
        manifest["ping_tests"].append({
            "packet_size": size,
            "rc": rc,
            **parse_ping(out)
        })

    manifest["probe_finished"] = stamp(traffic["src_host"])

    # traceroute: raw path cross-check for the appendix — NOT consumed by
    # Phase 4 (the observed path comes from the pcaps, not traceroute).
    traces = []
    for i in range(traceroute_runs):
        rc, out = node_exec(traffic["src_host"],
                            ["traceroute", "-6", "-n", "-q", "1", "-w", "2",
                             traffic["dst_addr"]], timeout=120)
        traces.append({"run": i + 1, "rc": rc, "raw": out})
    (jdir / "traceroute.txt").write_text(
        "\n".join(t["raw"] for t in traces))
    manifest["traceroute_runs"] = traceroute_runs

    if iperf:
        # MSS clamped so the 64 B SRv6 encapsulation fits inside the
        # 1500 B veth MTU: full-size segments are otherwise blackholed
        # (1500 + 64 > MTU) and TCP throughput measures 0.
        mss = 1360
        node_exec(traffic["dst_host"], ["pkill", "iperf3"])
        try_run(["docker", "exec", "-d", LAB_PREFIX + traffic["dst_host"],
                 "iperf3", "-s"])
        time.sleep(1)
        rc, out = node_exec(traffic["src_host"],
                            ["iperf3", "-c", traffic["dst_addr"], "-J",
                             "-t", "5", "-M", str(mss)], timeout=60)
        node_exec(traffic["dst_host"], ["pkill", "iperf3"])
        if rc == 0:
            (jdir / "iperf.json").write_text(out)
        manifest["iperf"] = {
            "rc": rc, "mss_clamp": mss,
            "note": ("MSS clamped to fit the SRv6 encapsulation within "
                     "the 1500 B MTU; unclamped TCP blackholes")}

    manifest["pcaps"] = captures.stop_and_collect(jdir / "pcaps")
    # capture_meta: per-point provenance for the appendix — NOT consumed by
    # Phase 4 (observe.py globs the pcaps directly).
    manifest["capture_meta"] = captures.meta

    # ── IGP baseline: headend → egress-PE loopback (unsteered) ──────────
    # No policy steers PE loopbacks, so this ping follows the plain IS-IS
    # shortest path — the reference the SR-TE path's RTT is scored against.
    egress = journey["waypoints"][-1]["node"]
    loopback = (state["routers"][egress].get("loopback") or "").split("/")[0]
    if loopback:
        rc, out = node_exec(journey["headend"],
                            ["ping", "-6", "-n", "-c", str(min(count, 20)),
                             "-i", str(interval), "-W", "3", loopback],
                            timeout=int(count * (interval + 3) + 30))
        (jdir / "baseline_ping.txt").write_text(out)
        manifest["baseline"] = {"from": journey["headend"], "to": loopback,
                                "rc": rc, **parse_ping(out)}
        if manifest["baseline"].get("received") == 0:
            # A known property of this lab, not a collection failure: the
            # firewall's forward chain drops every non-SRv6 transit packet,
            # so an unsteered end-to-end IGP baseline cannot exist here.
            manifest["baseline"]["note"] = (
                "unreachable — the SRv6-only firewall forwards only "
                "SRv6-encapsulated transit, so the unsteered IGP baseline "
                "is unmeasurable in this topology by design; RTT/jitter "
                "composite scores are excluded for this journey")
            log.warning("collect[%s]: IGP baseline unreachable (SRv6-only "
                        "firewall) — documented in manifest", journey_id)

    write_json(jdir / "collection_manifest.json", manifest)
    return manifest


def collect(state: dict, raw_dir: Path, journey_ids: list[str],
            count: int = 30, interval: float = 0.2,
            iperf: bool = False) -> dict:
    """Collection entry point: one sequential session per journey (so each
    journey's captures contain exactly one probe window)."""
    manifests = {}
    for journey_id in journey_ids:
        manifests[journey_id] = collect_journey(
            state, journey_id, raw_dir, count=count, interval=interval,
            iperf=iperf)
    return manifests
