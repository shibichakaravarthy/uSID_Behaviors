#!/usr/bin/env python3
"""observer.py — observation-infrastructure validation over stored PCAPs.

Packet generation and capture belong exclusively to
`scripts/final/packet_capture.py`. This module creates no captures and
writes no PCAPs: it reads the PCAPs that module produced and audits the
observation toolchain over them at three levels, per the
platform-validation chapter:

    capture level      probe packets appear at every observation point,
                       frames are untruncated, and timestamps are
                       monotonic per capture host
    dissection level   tshark decodes outer IPv6 + SRH fields (routing
                       type 4, Segments Left, Last Entry, segment list)
    programmatic level a fully independent pure-Python pcap/SRH parser
                       (implemented below, no external dependencies)
                       must agree with tshark field-for-field

plus a negative control: ordinary non-SRv6 IPv6 traffic must yield zero
SRH fields from both tools.

The audited point set is exactly the captured point set. Capture points
are read from the Phase 1 observation plan using the same rules as
`packet_capture.py`, with no filtering: a point that was captured but not
audited would be an unobserved gap in the evidence, so any divergence
between plan and stored PCAPs is reported as a failure rather than
skipped. Nothing is re-derived here from SR policies, locators or
topology. PCAP files are located by the naming contract of
`packet_capture.py` (`{node}_{interface}.pcap`).

No conclusion about SRv6 behaviour is drawn here; the packets only
exercise the instruments.

Usage:
    python3 observer.py --pcap-dir DIR [--plan observation_plan.json]
                        [--output-dir DIR] [--count 20]
"""

from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import struct
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

# Graceful fallback so the module can be exercised standalone; the real
# validator.Check is authoritative when the package is importable.
try:
    from validator import Check, PASS, FAIL, SKIP, ERROR
except ImportError:  # pragma: no cover - exercised only outside the repo
    PASS, FAIL, SKIP, ERROR = "PASS", "FAIL", "SKIP", "ERROR"

    @dataclass
    class Check:  # type: ignore[no-redef]
        phase: int
        check: str
        node: str
        desc: str
        expected: str
        observed: str
        result: str

SIDECAR_IMAGE = "nicolaka/netshoot"
PHASE = 4

# Journeys whose plan entry carries this flag are the non-SRv6 negative
# control: their traffic must never be encapsulated, so both tools must
# report zero SRH fields at every point the journey touches.
NEGATIVE_CONTROL_KEY = "negative_control"

# Points at which probes are observed *after* decapsulation, and therefore
# legitimately carry no routing header.
POST_DECAP_KEY = "post_decap"

# Points that may legitimately carry no traffic (unselected ECMP branches).
# Capture-presence is reported as SKIP there instead of FAIL; every other
# check still applies to whatever was captured.
OPTIONAL_KEY = "optional"


# ═════════════ programmatic extraction: pure-Python pcap/SRH parser ═════════
# Independent of tshark/libpcap dissection logic by construction: this reads
# the pcap byte stream directly with stdlib struct/ipaddress only.

def parse_pcap(path: Path) -> list[dict[str, Any]]:
    """One dict per packet: timestamps, outer/inner IPv6 fields, SRH fields.

    Semantics deliberately mirror `tshark -E occurrence=a`: multi-instance
    fields (ipv6.src/dst/nxt of outer and encapsulated headers) are lists in
    wire order, as are SRH segment addresses.
    """
    data = path.read_bytes()
    if len(data) < 24:
        raise ValueError(f"{path}: shorter than a pcap file header")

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

    packets: list[dict[str, Any]] = []
    off, frame = 24, 0
    while off + 16 <= len(data):
        ts_s, ts_f, caplen, origlen = struct.unpack(
            endian + "IIII", data[off:off + 16])
        off += 16
        if off + caplen > len(data):
            break  # trailing partial record: stop rather than mis-parse
        pkt = data[off:off + caplen]
        off += caplen
        frame += 1

        if caplen < origlen:
            packets.append({"frame": frame, "truncated": True})
            continue
        if len(pkt) < 14 or pkt[12:14] != b"\x86\xdd":  # not IPv6
            continue

        rec: dict[str, Any] = {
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


def _parse_ipv6(b: bytes, rec: dict[str, Any]) -> None:
    """Parse one IPv6 header plus its extension chain, recursing into
    IPv6-in-IPv6 encapsulation (Next Header 41).

    Every extension-header length is bounds-checked against the remaining
    payload before it is consumed, so a malformed or clipped capture stops
    the walk instead of producing fabricated fields.
    """
    if len(b) < 40 or (b[0] >> 4) != 6:
        return

    nxt = b[6]
    rec["src"].append(str(ipaddress.IPv6Address(b[8:24])))
    rec["dst"].append(str(ipaddress.IPv6Address(b[24:40])))
    rec["nxt"].append(nxt)
    payload = b[40:]

    while payload:
        if nxt == 43:  # Routing header
            if len(payload) < 4:
                return
            hdrlen = (payload[1] + 1) * 8
            if len(payload) < hdrlen:
                return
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
            if len(payload) < hdrlen:
                return
            nxt, payload = payload[0], payload[hdrlen:]

        elif nxt == 41:  # IPv6-in-IPv6
            _parse_ipv6(payload, rec)
            return

        elif nxt == 58:  # ICMPv6
            rec["icmpv6_type"] = payload[0]
            return

        else:
            return


# ═════════════════════════ dissection via tshark ════════════════════════════

def run_subprocess(argv: list[str], timeout: int = 60,
                   check: bool = True) -> str:
    p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    if check and p.returncode != 0:
        raise RuntimeError(
            f"command failed: {' '.join(argv)}: {p.stderr.strip()}")
    return p.stdout


TSHARK_FIELDS = [
    "frame.number", "frame.time_epoch",
    "ipv6.src", "ipv6.dst", "ipv6.nxt",
    "ipv6.routing.type", "ipv6.routing.segleft",
    "ipv6.routing.srh.last_entry", "ipv6.routing.srh.addr",
    "icmpv6.type",
]


def tshark_extract(pcap: Path) -> list[dict[str, Any]]:
    """Dissect via netshoot's tshark; one dict per IPv6 packet, multi-value
    fields comma-joined by tshark (occurrence=a) then split into lists."""
    argv = ["docker", "run", "--rm",
            "-v", f"{pcap.parent.resolve()}:/pcaps:ro",
            SIDECAR_IMAGE, "tshark", "-r", f"/pcaps/{pcap.name}",
            "-T", "fields", "-E", "separator=;", "-E", "occurrence=a"]
    for field in TSHARK_FIELDS:
        argv += ["-e", field]

    rows = []
    for line in run_subprocess(argv, timeout=120).splitlines():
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


def preflight_tshark() -> None:
    """Fail closed if the dissection toolchain is unavailable, rather than
    reporting every observation point as an error."""
    try:
        run_subprocess(
            ["docker", "run", "--rm", SIDECAR_IMAGE, "tshark", "-v"],
            timeout=120)
    except (OSError, subprocess.SubprocessError, RuntimeError) as exc:
        raise RuntimeError(
            f"tshark unavailable in {SIDECAR_IMAGE}: {exc}") from exc


# ═══════════ observation plan: capture points and expected traffic ══════════

def load_plan(path: Path) -> dict:
    if not path.exists():
        raise RuntimeError(f"observation plan not found: {path}")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"invalid JSON in observation plan: {path}") from exc


def iter_journeys(plan: dict) -> list[dict]:
    """Normalise `journeys` to a list of dicts, each carrying an `id`.

    Mirrors packet_capture.py so both modules read the same plan shape.
    """
    journeys = plan.get("journeys", [])
    if isinstance(journeys, dict):
        out = []
        for journey_id, journey in journeys.items():
            entry = dict(journey)
            entry.setdefault("id", journey_id)
            out.append(entry)
        return out
    if isinstance(journeys, list):
        return journeys
    raise RuntimeError("observation plan 'journeys' must be a list or dict")


def journey_points(journey: dict) -> list[str]:
    """Capture points ('node:interface') declared for one journey.

    The same two plan shapes packet_capture.py accepts, in the same order of
    precedence and with no filtering, so the audited point set is identical
    to the captured point set. Restricting this to policy waypoints would
    leave captured points unexamined — ECMP transit candidates in
    particular — and would silently produce an empty audit for any plan that
    does not carry waypoint metadata.
    """
    seen: set[str] = set()
    points: list[str] = []

    if journey.get("nodes"):
        for node in journey["nodes"]:
            point = f"{node['name']}:{node['interface']}"
            if point not in seen:
                seen.add(point)
                points.append(point)
        return points

    if journey.get("capture_points"):
        for capture_point in journey["capture_points"]:
            node_name = capture_point["node"]
            for direction in ("ingress_interfaces", "egress_interfaces"):
                for iface in capture_point.get(direction, []):
                    point = f"{node_name}:{iface}"
                    if point not in seen:
                        seen.add(point)
                        points.append(point)
        return points

    raise RuntimeError(
        f"journey '{journey.get('id', '<unknown>')}' declares no capture "
        "points")


def _flagged_points(journey: dict, key: str) -> set[str]:
    """Points whose plan entry carries a boolean flag.

    Absence of the flag is never treated as permission: callers fold these
    conjunctively so an unflagged journey through a point restores the
    stricter expectation.
    """
    points: set[str] = set()
    for node in journey.get("nodes", []):
        if node.get(key):
            points.add(f"{node['name']}:{node['interface']}")
    for capture_point in journey.get("capture_points", []):
        if not capture_point.get(key):
            continue
        node_name = capture_point["node"]
        for direction in ("ingress_interfaces", "egress_interfaces"):
            for iface in capture_point.get(direction, []):
                points.add(f"{node_name}:{iface}")
    return points


def journey_traffic(journey: dict) -> tuple[str, str]:
    """(src_host, dst_addr) for one journey, as packet_capture.py pinged."""
    traffic = journey.get("traffic") or {}
    src_host, dst_addr = traffic.get("src_host"), traffic.get("dst_addr")
    if not src_host or not dst_addr:
        raise RuntimeError(
            f"journey '{journey.get('id', '<unknown>')}' is missing "
            "traffic.src_host or traffic.dst_addr")
    return src_host, dst_addr


def build_point_plan(journeys: list[dict]) -> dict[str, dict]:
    """Fold the journeys into one record per capture point.

    Each record carries the destination addresses whose probes should be
    visible there, and three flags. The flags are AND-ed across journeys:
    one encapsulated journey through a point makes an SRH mandatory there,
    and one mandatory journey makes traffic mandatory, regardless of what
    the other journeys declare.
    """
    plan: dict[str, dict] = {}
    for journey in journeys:
        journey_id = journey.get("id", "<unknown>")
        _, dst_addr = journey_traffic(journey)
        negative = bool(journey.get(NEGATIVE_CONTROL_KEY))
        decap_points = _flagged_points(journey, POST_DECAP_KEY)
        optional_points = _flagged_points(journey, OPTIONAL_KEY)

        for point in journey_points(journey):
            record = plan.setdefault(point, {
                "journeys": [],
                "dst_addrs": [],
                "post_decap": True,
                "negative_control": True,
                "optional": True,
            })
            record["journeys"].append(journey_id)
            if dst_addr not in record["dst_addrs"]:
                record["dst_addrs"].append(dst_addr)
            record["post_decap"] &= point in decap_points
            record["negative_control"] &= negative
            record["optional"] &= point in optional_points
    return plan


# ═══════════════════════ PCAPs produced by packet_capture ═══════════════════

def locate_pcaps(pcap_dir: Path) -> dict[str, Path]:
    """Map 'node:interface' -> pcap path.

    Uses the naming contract of packet_capture.py's CaptureInterface:
    `{node}_{interface}.pcap`. Interface names may contain underscores;
    node names may not, so the split is on the first separator only.
    """
    if not pcap_dir.is_dir():
        raise RuntimeError(f"PCAP directory not found: {pcap_dir}")
    found: dict[str, Path] = {}
    for path in sorted(pcap_dir.glob("*.pcap")):
        node, sep, interface = path.stem.partition("_")
        if sep and interface:
            found[f"{node}:{interface}"] = path
    if not found:
        raise RuntimeError(f"no PCAP files in {pcap_dir}")
    return found


# ═════════════════════════════ the audit ════════════════════════════════════

class Observer:
    """Audits the observation toolchain over stored captures."""

    def __init__(self, point_plan: dict[str, dict], count: int):
        self.point_plan = point_plan
        self.count = count
        self.checks: list[Check] = []
        self.rows: list[dict[str, Any]] = []

    def add(self, check: str, node: str, desc: str,
            expected: Any, observed: Any, result: str) -> None:
        self.checks.append(Check(PHASE, check, node, desc,
                                 str(expected), str(observed), result))

    # ── capture level ────────────────────────────────────────────────────

    def audit_capture_level(self, point: str,
                            py_pkts: list[dict]) -> list[dict]:
        """Probes present, nothing truncated, timestamps monotonic.

        Probes are matched on the journey's destination host address. That
        address is present in `dst` both before encapsulation and after,
        because the parser recurses through Next Header 41 and appends the
        inner header's addresses in wire order. It is deliberately not
        matched against `segments`, which carry uSID values from a different
        address space and can never equal a host address; such a clause
        would be dead code masquerading as a widened match.
        """
        record = self.point_plan[point]
        dst_addrs = record["dst_addrs"]
        probes = [p for p in py_pkts
                  if not p.get("truncated")
                  and p.get("icmpv6_type") == 128
                  and any(a in p["dst"] for a in dst_addrs)]

        if record["optional"] and not probes:
            self.add("4.1-capture-presence", point,
                     "planned echo requests captured "
                     "(point declared optional)",
                     f">= {self.count}", "0 (unselected branch)", SKIP)
        else:
            self.add("4.1-capture-presence", point,
                     "planned echo requests captured",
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

    # ── dissection level ─────────────────────────────────────────────────

    def audit_dissection_level(self, point: str, ts_pkts: list[dict],
                               srh_expected: bool) -> list[dict]:
        """tshark exposes every SRH field, or none where none should exist."""
        record = self.point_plan[point]
        srh_pkts = [p for p in ts_pkts if 43 in p["nxt"]]

        if srh_expected:
            if record["optional"] and not srh_pkts:
                self.add("4.3-srh-observed", point,
                         "SRv6 packets present at observation point "
                         "(point declared optional)",
                         f">= {self.count}", "0 (unselected branch)", SKIP)
            else:
                self.add("4.3-srh-observed", point,
                         "SRv6 packets present at observation point",
                         f">= {self.count}", len(srh_pkts),
                         PASS if len(srh_pkts) >= self.count else FAIL)

            bad = [p["frame"] for p in srh_pkts
                   if not (p["rt_type"] == 4
                           and p["segleft"] is not None
                           and p["last_entry"] is not None
                           and p["segments"] and p["src"] and p["dst"])]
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

    # ── programmatic level ───────────────────────────────────────────────

    def audit_toolchain_agreement(self, point: str, py_pkts: list[dict],
                                  ts_pkts: list[dict]) -> None:
        """The independent parser and tshark must agree field-for-field."""
        py = {p["frame"]: p for p in py_pkts if not p.get("truncated")}
        ts = {p["frame"]: p for p in ts_pkts}
        common = sorted(set(py) & set(ts))

        mismatches = []
        for frame in common:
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

        if not common and not only:
            self.add("4.4-toolchain-agreement", point,
                     "python extractor vs tshark",
                     "compared packets", "no IPv6 packets to compare", SKIP)
            return

        self.add("4.4-toolchain-agreement", point,
                 f"python extractor vs tshark over {len(common)} packets",
                 "identical fields",
                 "identical" if not mismatches else "; ".join(mismatches[:4]),
                 PASS if not mismatches else FAIL)

    # ── negative control ─────────────────────────────────────────────────

    def audit_negative_control(self, point: str, py_pkts: list[dict],
                               ts_pkts: list[dict]) -> None:
        """Non-SRv6 traffic must yield zero SRH fields from both tools."""
        echoes = [p for p in py_pkts if p.get("icmpv6_type") in (128, 129)]
        self.add("4.5-negative-traffic", point,
                 "plain ICMPv6 present in negative-control capture",
                 f">= {self.count} echo packets", len(echoes),
                 PASS if len(echoes) >= self.count else FAIL)
        for tool, pkts in (("python", py_pkts), ("tshark", ts_pkts)):
            srh = [p["frame"] for p in pkts
                   if p.get("rt_type") is not None or p.get("segments")]
            self.add("4.5-negative-control", point,
                     f"{tool} reports no SRH fields on non-SRv6 traffic",
                     "0 SRH packets", len(srh),
                     PASS if not srh else FAIL)


def _canon(v: Any) -> Any:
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


# ═════════════════════════════ reporting ════════════════════════════════════

FIELD_AUDIT_COLUMNS = [
    "point", "tool", "frame", "time", "src", "dst", "nxt",
    "rt_type", "segleft", "last_entry", "segments", "icmpv6_type",
]


def write_field_audit(path: Path, rows: list[dict]) -> None:
    with path.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=FIELD_AUDIT_COLUMNS)
        w.writeheader()
        for r in rows:
            w.writerow({c: (" ".join(map(str, r[c]))
                            if isinstance(r.get(c), list) else r.get(c, ""))
                        for c in FIELD_AUDIT_COLUMNS})


def write_checks(path: Path, checks: list[Check]) -> None:
    path.write_text(json.dumps([asdict(c) for c in checks], indent=2),
                    encoding="utf-8")


def print_summary(output_dir: Path, point_plan: dict,
                  checks: list[Check]) -> None:
    tally = {r: sum(1 for c in checks if c.result == r)
             for r in (PASS, FAIL, SKIP, ERROR)}
    status = "PASS" if not (tally[FAIL] or tally[ERROR]) else "FAIL"

    print("=" * 60)
    print("Observation Toolchain Audit")
    print("=" * 60)
    print(f"Output Folder            : {output_dir}")
    print(f"Observation Points       : {len(point_plan)}")
    print(f"Checks Executed          : {len(checks)}")
    print(f"Pass / Fail / Skip / Err : "
          f"{tally[PASS]} / {tally[FAIL]} / {tally[SKIP]} / {tally[ERROR]}")
    print(f"Audit Status             : {status}")
    print("=" * 60)

    for check in checks:
        if check.result in (FAIL, ERROR):
            print(f"{check.result:<6} {check.node:<22} {check.check}")
            print(f"       expected={check.expected} "
                  f"observed={check.observed}")
    if tally[FAIL] or tally[ERROR]:
        print("=" * 60)


# ═══════════════════════════════ entrypoint ═════════════════════════════════

def audit(pcap_dir: Path, plan_path: Path, count: int) -> Observer:
    plan = load_plan(plan_path)
    journeys = iter_journeys(plan)
    if not journeys:
        raise RuntimeError("no journeys in observation plan")

    point_plan = build_point_plan(journeys)
    if not point_plan:
        raise RuntimeError(
            "the observation plan yielded no capture points; refusing to "
            "report a vacuous pass")

    pcaps = locate_pcaps(pcap_dir)
    observer = Observer(point_plan, count)

    # Plan/PCAP divergence is evidence of a broken pipeline, not noise: a
    # planned point with no capture is an unobserved gap, and a stored PCAP
    # outside the plan means the capture run and this audit disagree about
    # what the experiment was. Both fail.
    for point in sorted(set(point_plan) - set(pcaps)):
        observer.add("4.0-pcap-present", point,
                     "planned capture point has a stored PCAP",
                     "PCAP present", "no PCAP found", FAIL)

    for point in sorted(set(pcaps) - set(point_plan)):
        observer.add("4.0-pcap-planned", point,
                     "stored PCAP corresponds to a planned capture point",
                     "point in plan", "not in observation plan", FAIL)

    for point in sorted(set(point_plan) & set(pcaps)):
        pcap = pcaps[point]
        try:
            py_pkts = parse_pcap(pcap)
            ts_pkts = tshark_extract(pcap)
        except (ValueError, OSError, RuntimeError,
                subprocess.SubprocessError) as exc:
            observer.add("4.0-pcap-readable", point,
                         "PCAP readable by both tools",
                         "parsed", str(exc), ERROR)
            continue

        record = point_plan[point]
        if record["negative_control"]:
            observer.audit_negative_control(point, py_pkts, ts_pkts)
        else:
            observer.audit_capture_level(point, py_pkts)
            observer.audit_dissection_level(
                point, ts_pkts, srh_expected=not record["post_decap"])
        observer.audit_toolchain_agreement(point, py_pkts, ts_pkts)

        for tool, pkts in (("python", py_pkts), ("tshark", ts_pkts)):
            for pkt in pkts:
                observer.rows.append({**pkt, "point": point, "tool": tool})

    return observer


def parse_args() -> argparse.Namespace:
    script_dir = Path(__file__).resolve().parent
    repo_root = (script_dir.parents[1]
                 if len(script_dir.parents) > 1 else script_dir)
    phase1 = repo_root / "scripts" / "phase1"

    ap = argparse.ArgumentParser(
        description="Audit the SRv6 observation toolchain over stored PCAPs. "
                    "Creates no captures and writes no PCAPs.")
    ap.add_argument("--pcap-dir",
                    default=str(phase1 / "results" / "observation_packets"
                                / "pcaps"),
                    help="Directory of PCAPs written by packet_capture.py.")
    ap.add_argument("--plan", default=str(phase1 / "observation_plan.json"),
                    help="Phase 1 observation plan.")
    ap.add_argument("--output-dir",
                    default=str(phase1 / "results" / "observation_audit"),
                    help="Directory for the audit outputs.")
    ap.add_argument("--count", type=int, default=20,
                    help="Echo requests expected per observation point.")
    return ap.parse_args()


def main() -> int:
    args = parse_args()
    try:
        preflight_tshark()
        observer = audit(Path(args.pcap_dir).resolve(),
                         Path(args.plan).resolve(),
                         args.count)
    except (RuntimeError, OSError, subprocess.SubprocessError,
            TimeoutError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    output_dir = Path(args.output_dir).resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    write_field_audit(output_dir / "field_audit.csv", observer.rows)
    write_checks(output_dir / "observer_checks.json", observer.checks)
    print_summary(output_dir, observer.point_plan, observer.checks)

    return 1 if any(c.result in (FAIL, ERROR) for c in observer.checks) else 0


if __name__ == "__main__":
    sys.exit(main())