#!/usr/bin/env python3
"""observer.py — Phase 4: observation infrastructure validation.

Exercises the capture/dissection toolchain over the canary path defined in
expected_state.json (observation section) and audits field exposure at three
levels, per the platform-validation chapter:

    capture level      probe packets appear at every observation point,
                       with monotonic timestamps per capture host
    dissection level   tshark decodes outer IPv6 + SRH fields (routing
                       type 4, Segments Left, Last Entry, segment list)
    programmatic level a fully independent pure-Python pcap/SRH parser
                       (implemented below, no external dependencies) must
                       agree with tshark field-for-field

plus a negative control: ordinary non-SRv6 IPv6 traffic must yield zero
SRH fields from both tools.

Captures run in netshoot sidecar containers attached to each capture node's
network namespace (`docker run --network container:<node>`): the FRR images
carry no tcpdump, and the sidecar approach gives every observation point an
identical capture toolchain. Full snap length (-s 0) — no field can be lost
to truncation.

No conclusion about SRv6 behaviour is drawn here; packets only exercise the
instruments.

Usage:  python3 observer.py [--count 5] [--output-dir DIR]
"""

import argparse
import csv
import ipaddress
import json
import re
import struct
import subprocess
import sys
import time
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from validator import Check, PASS, FAIL, SKIP, ERROR

SIDECAR_IMAGE = "nicolaka/netshoot"
SIDECAR_PREFIX = "obs4-"


# ═════════════ programmatic extraction: pure-Python pcap/SRH parser ═════════
# Independent of tshark/libpcap dissection logic by construction: this reads
# the pcap byte stream directly with stdlib struct/ipaddress only.

def parse_pcap(path: Path) -> list[dict]:
    """One dict per packet: timestamps, outer/inner IPv6 fields, SRH fields.

    Semantics deliberately mirror `tshark -E occurrence=a`: multi-instance
    fields (ipv6.src/dst/nxt of outer and encapsulated headers) are lists in
    wire order, as are SRH segment addresses.
    """
    data = path.read_bytes()
    magic = data[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian, ns = "<", magic[0] == 0x4D
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian, ns = ">", magic[3] == 0x4D
    else:
        raise ValueError(f"{path}: not a pcap file")
    linktype = struct.unpack(endian + "I", data[20:24])[0]
    if linktype != 1:  # LINKTYPE_ETHERNET
        raise ValueError(f"{path}: unsupported linktype {linktype}")

    packets, off, frame = [], 24, 0
    while off + 16 <= len(data):
        ts_s, ts_f, caplen, origlen = struct.unpack(
            endian + "IIII", data[off:off + 16])
        off += 16
        pkt = data[off:off + caplen]
        off += caplen
        frame += 1
        if caplen < origlen:
            packets.append({"frame": frame, "truncated": True})
            continue
        if len(pkt) < 14 or pkt[12:14] != b"\x86\xdd":  # not IPv6
            continue
        rec = {
            "frame": frame,
            "time": ts_s + ts_f / (1e9 if ns else 1e6),
            "truncated": False,
            "src": [], "dst": [], "nxt": [],
            "rt_type": None, "segleft": None, "last_entry": None,
            "segments": [], "icmpv6_type": None,
        }
        _parse_ipv6(pkt[14:], rec)
        packets.append(rec)
    return packets


def _parse_ipv6(b: bytes, rec: dict):
    """Parse one IPv6 header plus its extension chain, recursing into
    IPv6-in-IPv6 encapsulation (Next Header 41)."""
    if len(b) < 40 or b[0] >> 4 != 6:
        return
    nxt = b[6]
    rec["src"].append(str(ipaddress.IPv6Address(b[8:24])))
    rec["dst"].append(str(ipaddress.IPv6Address(b[24:40])))
    rec["nxt"].append(nxt)
    payload = b[40:]
    while True:
        if nxt == 43:  # Routing header
            if len(payload) < 4:
                return
            hdrlen = (payload[1] + 1) * 8
            rec["rt_type"] = payload[2]
            rec["segleft"] = payload[3]
            if payload[2] == 4 and len(payload) >= 8:  # SRH (RFC 8754)
                rec["last_entry"] = payload[4]
                seg_bytes = payload[8:hdrlen]
                rec["segments"] = [
                    str(ipaddress.IPv6Address(seg_bytes[i:i + 16]))
                    for i in range(0, len(seg_bytes) - 15, 16)]
            nxt, payload = payload[0], payload[hdrlen:]
        elif nxt in (0, 60):  # Hop-by-Hop / Destination Options
            if len(payload) < 2:
                return
            hdrlen = (payload[1] + 1) * 8
            nxt, payload = payload[0], payload[hdrlen:]
        elif nxt == 41:  # IPv6-in-IPv6
            _parse_ipv6(payload, rec)
            return
        elif nxt == 58:  # ICMPv6
            if payload:
                rec["icmpv6_type"] = payload[0]
            return
        else:
            return


# ═════════════════════════ docker plumbing ══════════════════════════════════

def run(argv, timeout=60, check=True):
    p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    if check and p.returncode != 0:
        raise RuntimeError(f"{' '.join(argv)}: {p.stderr.strip()}")
    return p.stdout


class CaptureSet:
    """tcpdump sidecars attached to the capture nodes' network namespaces."""

    def __init__(self, lab_prefix: str, points: list[str]):
        self.lab_prefix = lab_prefix
        self.points = points
        self.names = {}

    def start(self):
        for point in self.points:
            node, iface = point.split(":")
            name = f"{SIDECAR_PREFIX}{node}-{iface}"
            subprocess.run(["docker", "rm", "-f", name],
                           capture_output=True)  # clear stale sidecar
            run(["docker", "run", "-d", "--name", name,
                 "--network", f"container:{self.lab_prefix}{node}",
                 SIDECAR_IMAGE,
                 "tcpdump", "-i", iface, "-s", "0", "--immediate-mode",
                 "-w", "/cap.pcap", "ip6"])
            self.names[point] = name
        time.sleep(2)  # let tcpdump attach before probes flow

    def stop_and_collect(self, outdir: Path) -> dict[str, Path]:
        time.sleep(2)  # drain in-flight packets
        pcaps = {}
        for point, name in self.names.items():
            run(["docker", "kill", "-s", "INT", name])  # flush + exit
        for point, name in self.names.items():
            for _ in range(20):
                state = run(["docker", "inspect", "-f",
                             "{{.State.Running}}", name]).strip()
                if state == "false":
                    break
                time.sleep(0.5)
            dest = outdir / f"{point.replace(':', '_')}.pcap"
            run(["docker", "cp", f"{name}:/cap.pcap", str(dest)])
            run(["docker", "rm", name])
            pcaps[point] = dest
        return pcaps


TSHARK_FIELDS = [
    "frame.number", "frame.time_epoch",
    "ipv6.src", "ipv6.dst", "ipv6.nxt",
    "ipv6.routing.type", "ipv6.routing.segleft",
    "ipv6.routing.srh.last_entry", "ipv6.routing.srh.addr",
    "icmpv6.type",
]


def tshark_extract(pcap: Path) -> list[dict]:
    """Dissect via netshoot's tshark; one dict per IPv6 packet, multi-value
    fields comma-joined by tshark (occurrence=a) then split into lists."""
    argv = ["docker", "run", "--rm",
            "-v", f"{pcap.parent.resolve()}:/pcaps:ro",
            SIDECAR_IMAGE, "tshark", "-r", f"/pcaps/{pcap.name}",
            "-T", "fields", "-E", "separator=;", "-E", "occurrence=a"]
    for f in TSHARK_FIELDS:
        argv += ["-e", f]
    rows = []
    for line in run(argv, timeout=120).splitlines():
        v = line.split(";")
        if len(v) != len(TSHARK_FIELDS) or not v[2]:
            continue  # non-IPv6 frame
        rows.append({
            "frame": int(v[0]),
            "time": float(v[1]),
            "src": v[2].split(","),
            "dst": v[3].split(","),
            "nxt": [int(x) for x in v[4].split(",") if x],
            "rt_type": int(v[5]) if v[5] else None,
            "segleft": int(v[6]) if v[6] else (0 if v[5] else None),
            "last_entry": int(v[7]) if v[7] else (0 if v[5] else None),
            "segments": v[8].split(",") if v[8] else [],
            "icmpv6_type": int(v[9].split(",")[0]) if v[9] else None,
        })
    return rows


# ═════════════════════════════ the audit ════════════════════════════════════

class Observer:
    def __init__(self, spec: dict, count: int):
        self.spec = spec
        self.count = count
        self.obs = spec["observation"]
        self.lab_prefix = f"clab-{spec['topology']['name']}-"
        self.checks: list[Check] = []

    def add(self, check, node, desc, expected, observed, result):
        self.checks.append(Check(4, check, node, desc,
                                 str(expected), str(observed), result))

    def node_exec(self, node, *argv):
        return run(["docker", "exec", self.lab_prefix + node] + list(argv),
                   check=False)

    # ── traffic ──────────────────────────────────────────────────────────

    def send_canary_probes(self):
        cp = self.obs["canary_path"]
        dst = cp["dst_prefix"].split("/")[0]
        out = self.node_exec(cp["src_host"], "ping", "-6",
                             "-c", str(self.count), "-i", "0.3", dst)
        m = re.search(r"(\d+) received", out) or \
            re.search(r"(\d+) packets received", out)
        got = int(m.group(1)) if m else 0
        self.add("4.0-canary-traffic", cp["src_host"],
                 f"ICMPv6 probes {cp['src_host']} -> {cp['dst_host']}",
                 f"{self.count} replies", f"{got} replies",
                 PASS if got == self.count else FAIL)

    def send_negative_probes(self, point: str):
        """Plain (non-SRv6) ICMPv6 across a capture-point link: ping the
        global address of the neighbour on that interface."""
        node, iface = point.split(":")
        peer_addr = None
        for a, b in self.spec["topology"]["links"]:
            for me, other in ((a, b), (b, a)):
                if me == point:
                    on, oi = other.split(":")
                    r = self.spec["routers"].get(on)
                    if r and r["interfaces"].get(oi, {}).get("ipv6"):
                        peer_addr = r["interfaces"][oi]["ipv6"].split("/")[0]
        if not peer_addr:
            raise RuntimeError(f"no addressed peer found for {point}")
        self.node_exec(node, "ping", "-6", "-c", "3", "-i", "0.3", peer_addr)
        return peer_addr

    # ── audit levels ─────────────────────────────────────────────────────

    def audit_capture_level(self, point, py_pkts):
        cp = self.obs["canary_path"]
        inner_dst = cp["dst_prefix"].split("/")[0]
        probes = [p for p in py_pkts if not p.get("truncated")
                  and p.get("icmpv6_type") == 128
                  and inner_dst in p["dst"]]
        self.add("4.1-capture-presence", point,
                 "canary echo requests captured",
                 f">= {self.count}", len(probes),
                 PASS if len(probes) >= self.count else FAIL)
        truncated = [p["frame"] for p in py_pkts if p.get("truncated")]
        self.add("4.1-no-truncation", point,
                 "full snap length (no truncated frames)",
                 "0 truncated", f"{len(truncated)} truncated",
                 PASS if not truncated else FAIL)
        times = [p["time"] for p in py_pkts if "time" in p]
        mono = all(t1 <= t2 for t1, t2 in zip(times, times[1:]))
        self.add("4.2-timestamps-monotonic", point,
                 "capture timestamps monotonic",
                 "non-decreasing", "ok" if mono else "out-of-order frames",
                 PASS if mono else FAIL)
        return probes

    def audit_dissection_level(self, point, ts_pkts, srh_expected: bool):
        srh_pkts = [p for p in ts_pkts if 43 in p["nxt"]]
        if srh_expected:
            ok = len(srh_pkts) >= self.count
            self.add("4.3-srh-observed", point,
                     "SRv6 packets present at observation point",
                     f">= {self.count}", len(srh_pkts),
                     PASS if ok else FAIL)
            bad = []
            for p in srh_pkts:
                if not (p["rt_type"] == 4 and p["segleft"] is not None
                        and p["last_entry"] is not None and p["segments"]
                        and p["src"] and p["dst"]):
                    bad.append(p["frame"])
            self.add("4.3-field-exposure", point,
                     "SRH fields (type 4, SL, LE, segment list) decoded "
                     "for every SRv6 packet",
                     "all decoded",
                     "all decoded" if not bad else f"frames {bad}",
                     PASS if not bad else FAIL)
        else:
            self.add("4.3-post-decap", point,
                     "decapsulated probes carry no routing header",
                     "0 SRH packets", len(srh_pkts),
                     PASS if not srh_pkts else FAIL)
        return srh_pkts

    def audit_toolchain_agreement(self, point, py_pkts, ts_pkts):
        py = {p["frame"]: p for p in py_pkts if not p.get("truncated")}
        ts = {p["frame"]: p for p in ts_pkts}
        mismatches = []
        for frame in sorted(set(py) & set(ts)):
            a, b = py[frame], ts[frame]
            for field in ("src", "dst", "nxt", "rt_type", "segleft",
                          "last_entry", "segments", "icmpv6_type"):
                if _canon(a.get(field)) != _canon(b.get(field)):
                    mismatches.append(
                        f"frame {frame} {field}: "
                        f"py={a.get(field)} tshark={b.get(field)}")
        only = set(py) ^ set(ts)
        if only:
            mismatches.append(f"frames seen by one tool only: {sorted(only)}")
        self.add("4.4-toolchain-agreement", point,
                 f"python extractor vs tshark over {len(set(py) & set(ts))} "
                 "packets", "identical fields",
                 "identical" if not mismatches else "; ".join(mismatches[:4]),
                 PASS if not mismatches else FAIL)

    def audit_negative_control(self, point, py_pkts, ts_pkts):
        echoes = [p for p in py_pkts if p.get("icmpv6_type") in (128, 129)]
        self.add("4.5-negative-traffic", point,
                 "plain ICMPv6 present in negative-control capture",
                 ">= 3 echo packets", len(echoes),
                 PASS if len(echoes) >= 3 else FAIL)
        for tool, pkts in (("python", py_pkts), ("tshark", ts_pkts)):
            srh = [p["frame"] for p in pkts
                   if p.get("rt_type") is not None or p.get("segments")]
            self.add("4.5-negative-control", point,
                     f"{tool} reports no SRH fields on non-SRv6 traffic",
                     "0 SRH packets", f"{len(srh)}",
                     PASS if not srh else FAIL)


def _canon(v):
    """Field values normalised for cross-tool comparison (address text
    compression may differ)."""
    if isinstance(v, list):
        return [_canon(x) for x in v]
    if isinstance(v, str):
        try:
            return str(ipaddress.IPv6Address(v))
        except ValueError:
            return v
    return v


def write_field_audit(path: Path, rows: list[dict]):
    cols = ["point", "tool", "frame", "time", "src", "dst", "nxt",
            "rt_type", "segleft", "last_entry", "segments", "icmpv6_type"]
    with path.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        for r in rows:
            w.writerow({c: (" ".join(map(str, r[c]))
                            if isinstance(r.get(c), list) else r.get(c, ""))
                        for c in cols})


def main():
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--spec", default=str(Path(__file__).parent /
                                          "expected_state.json"))
    ap.add_argument("--count", type=int, default=5,
                    help="number of canary probe packets")
    ap.add_argument("--output-dir", default=None)
    args = ap.parse_args()

    spec = json.loads(Path(args.spec).read_text())
    outdir = Path(args.output_dir) if args.output_dir else (
        Path(__file__).parent / "results" /
        datetime.now(timezone.utc).strftime("observation_%Y%m%dT%H%M%SZ"))
    (outdir / "pcaps").mkdir(parents=True, exist_ok=True)

    obs = Observer(spec, args.count)
    points = spec["observation"]["capture_points"]
    post_decap = points[-1]  # egress-PE server-side interface

    # ── canary run: capture at all points while probes traverse the path ─
    print(f"Phase 4 — canary capture on {len(points)} points "
          f"({args.count} probes)")
    caps = CaptureSet(obs.lab_prefix, points)
    caps.start()
    obs.send_canary_probes()
    pcaps = caps.stop_and_collect(outdir / "pcaps")

    audit_rows = []
    t0 = time.time()
    for point, pcap in pcaps.items():
        py_pkts = parse_pcap(pcap)
        ts_pkts = tshark_extract(pcap)
        obs.audit_capture_level(point, py_pkts)
        obs.audit_dissection_level(point, ts_pkts,
                                   srh_expected=(point != post_decap))
        obs.audit_toolchain_agreement(point, py_pkts, ts_pkts)
        for tool, pkts in (("python", py_pkts), ("tshark", ts_pkts)):
            for p in pkts:
                if not p.get("truncated"):
                    audit_rows.append({"point": point, "tool": tool, **p})

    # ── negative control: plain IPv6 on the first capture point ─────────
    neg_point = points[0]
    print(f"  negative control on {neg_point}")
    neg = CaptureSet(obs.lab_prefix, [neg_point])
    neg.start()
    obs.send_negative_probes(neg_point)
    neg_dir = outdir / "pcaps" / "negative"
    neg_dir.mkdir(exist_ok=True)
    neg_pcaps = neg.stop_and_collect(neg_dir)
    for point, pcap in neg_pcaps.items():
        py_pkts = parse_pcap(pcap)
        ts_pkts = tshark_extract(pcap)
        obs.audit_negative_control(point, py_pkts, ts_pkts)

    # ── report ───────────────────────────────────────────────────────────
    write_field_audit(outdir / "field_audit.csv", audit_rows)
    summary = {s: sum(1 for c in obs.checks if c.result == s)
               for s in (PASS, FAIL, SKIP, ERROR)}
    report = {
        "phase": 4,
        "title": "Observation infrastructure validation",
        "spec_git_revision": spec["sources"]["git_revision"],
        "executed_utc": datetime.now(timezone.utc).isoformat(),
        "canary_path": spec["observation"]["canary_path"],
        "probe_count": args.count,
        "summary": summary,
        "accepted": summary[FAIL] == 0 and summary[ERROR] == 0,
        "checks": [asdict(c) for c in obs.checks],
    }
    (outdir / "phase4_report.json").write_text(
        json.dumps(report, indent=2) + "\n")

    verdict = "ACCEPTED" if report["accepted"] else "FAILED"
    print(f"  {verdict}: {summary[PASS]} pass, {summary[FAIL]} fail, "
          f"{summary[SKIP]} skip, {summary[ERROR]} error")
    for c in obs.checks:
        if c.result in (FAIL, ERROR):
            print(f"    {c.result} {c.check} [{c.node}] {c.description}\n"
                  f"         expected: {c.expected}\n"
                  f"         observed: {c.observed}")
    print(f"Artifacts written to {outdir}")
    return 0 if report["accepted"] else 1


if __name__ == "__main__":
    sys.exit(main())
