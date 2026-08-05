#!/usr/bin/env python3

import argparse
import csv
import ipaddress
import json
import shutil
import struct
import subprocess
import sys
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from validator import Check, PASS, FAIL, SKIP, ERROR

HERE = Path(__file__).resolve().parent

SIDECAR_IMAGE = "nicolaka/netshoot"

TSHARK_TIMEOUT = 300

ACTIVITY = "Observation Qualification"
OBJECTIVE = "Observation infrastructure produces trustworthy evidence"
# Check identifiers are prefixed 'O' for this activity, as the validator's are
# prefixed A/B/C for its stages. A single scheme across Phase 1 replaces the
# earlier numeric prefix, which collided with the research phase numbers.
ACTIVITY_ID = "O"

# Wire constants: IPv6 next-header values (RFC 8200), the SRH routing type
# (RFC 8754) and the ICMPv6 echo types (RFC 4443).
HOPOPT, IPV6_ROUTE, IPV6_ENCAP, ICMPV6, DSTOPTS = 0, 43, 41, 58, 60
EXTENSION_HEADERS = (HOPOPT, IPV6_ROUTE, DSTOPTS)   # same length encoding
SRH_ROUTING_TYPE = 4
ECHO_TYPES = (128, 129)
ETHERTYPE_IPV6 = b"\x86\xdd"

# A local SID whose behaviour removes the outer header leaves no SRH on the
# interface behind it. Matching the RFC 8986 decapsulation families (End.DX*,
# End.DT*, and their uSID spellings uDX*/uDT*) rather than one behaviour name
# keeps this correct for a lab that uses a different decapsulating SID.
DECAP_MARKERS = ("DX", "DT")


# ---------------------------------------------------------------- pcap parser
# Written with stdlib only, so it shares no code with tshark. If the two
# agree on every field, a bug would have to exist in both independently.

def new_record(frame, time, truncated):
    """One row of extracted fields, in the shape both tools report."""
    return {
        "frame": frame,
        "time": time,
        "truncated": truncated,
        "src": [], "dst": [], "nxt": [],
        "rt_type": None, "segleft": None, "last_entry": None,
        "segments": [], "icmpv6_type": None,
    }


def parse_pcap(path):
    """Return one dict per IPv6 packet in the capture."""
    data = path.read_bytes()
    if len(data) < 24:
        raise ValueError(f"{path}: too short to be a pcap file")

    magic = data[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian, nanos = "<", magic[0] == 0x4D
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian, nanos = ">", magic[3] == 0x4D
    else:
        raise ValueError(f"{path}: not a pcap file")

    if struct.unpack(f"{endian}I", data[20:24])[0] != 1:
        raise ValueError(f"{path}: not an Ethernet capture")

    packets = []
    offset, frame = 24, 0
    while offset + 16 <= len(data):
        ts_sec, ts_frac, caplen, origlen = struct.unpack(
            f"{endian}IIII", data[offset:offset + 16])
        offset += 16

        if offset + caplen > len(data):
            raise ValueError(f"{path}: truncated/damaged packet at frame {frame + 1}")

        pkt = data[offset:offset + caplen]
        offset += caplen
        frame += 1

        rec = new_record(frame, ts_sec + ts_frac / (1e9 if nanos else 1e6),
                         caplen < origlen)
        if rec["truncated"]:
            packets.append(rec)        # fields would be guesswork; report only
            continue
        if len(pkt) < 14 or pkt[12:14] != ETHERTYPE_IPV6:
            continue                   # not IPv6

        parse_ipv6(pkt[14:], rec)
        packets.append(rec)
    return packets


def parse_ipv6(b, rec):
    """Walk an IPv6 header and its extension chain into rec.

    Recurses on next header 41 so that an encapsulated inner packet
    contributes its addresses too, in wire order. Lengths are checked
    before use so a clipped capture stops the walk instead of producing
    invented field values.
    """
    if len(b) < 40 or (b[0] >> 4) != 6:
        return

    nxt = b[6]
    rec["src"].append(str(ipaddress.IPv6Address(b[8:24])))
    rec["dst"].append(str(ipaddress.IPv6Address(b[24:40])))
    rec["nxt"].append(nxt)
    rest = b[40:]

    while True:
        if nxt == IPV6_ENCAP:                          # IPv6 in IPv6
            parse_ipv6(rest, rec)
            return

        if nxt == ICMPV6:
            if rest:
                rec["icmpv6_type"] = rest[0]
            return

        if nxt not in EXTENSION_HEADERS or len(rest) < 2:
            return
        hdrlen = (rest[1] + 1) * 8                     # 8-octet units, RFC 8200
        if len(rest) < hdrlen:
            return

        if nxt == IPV6_ROUTE and len(rest) >= 4:
            rec["rt_type"] = rest[2]
            rec["segleft"] = rest[3]
            if rest[2] == SRH_ROUTING_TYPE and len(rest) >= 8:   # RFC 8754
                rec["last_entry"] = rest[4]
                seg_bytes = rest[8:hdrlen]
                rec["segments"] = [
                    str(ipaddress.IPv6Address(seg_bytes[i:i + 16]))
                    for i in range(0, len(seg_bytes) - 15, 16)]

        nxt, rest = rest[0], rest[hdrlen:]


# --------------------------------------------------------------- tshark side

TSHARK_FIELDS = [
    "frame.number", "frame.time_epoch",
    "ipv6.src", "ipv6.dst", "ipv6.nxt",
    "ipv6.routing.type", "ipv6.routing.segleft",
    "ipv6.routing.srh.last_entry", "ipv6.routing.srh.addr",
    "icmpv6.type",
]


def tshark_argv(image, pcap=None):
    """Run a locally installed tshark, or the same tool from a container.

    Preferring the local binary keeps the audit runnable where there is no
    container runtime; the sidecar keeps it runnable where there is no
    tshark. Either way the dissection is done by a tool this script shares
    no code with.
    """
    if shutil.which("tshark"):
        return ["tshark", "-r", str(pcap)] if pcap else ["tshark", "-v"]
    if pcap is None:
        return ["docker", "run", "--rm", image, "tshark", "-v"]
    return ["docker", "run", "--rm",
            "-v", f"{pcap.parent.resolve()}:/pcaps:ro",
            image, "tshark", "-r", f"/pcaps/{pcap.name}"]


def tshark_extract(pcap, image=SIDECAR_IMAGE):
    """Same packets as parse_pcap, but dissected by tshark."""
    argv = tshark_argv(image, pcap) + [
        "-T", "fields", "-E", "separator=;", "-E", "occurrence=a"]
    for name in TSHARK_FIELDS:
        argv += ["-e", name]

    result = subprocess.run(argv, capture_output=True, text=True, timeout=TSHARK_TIMEOUT)
    if result.returncode != 0:
        raise RuntimeError(f"tshark failed on {pcap.name}: "
                           f"{result.stderr.strip()}")

    rows = []
    for line in result.stdout.splitlines():
        values = line.split(";")
        if len(values) != len(TSHARK_FIELDS):
            continue
        (num, epoch, src, dst, nxt, rt_type,
         segleft, last_entry, segments, icmpv6_type) = values
        if not src:
            continue                   # not IPv6

        # An SRH with segments left 0 is reported as an empty field, not as
        # '0', so a present routing type is what distinguishes absent from
        # zero for the two counters below.
        zero_if_srh = 0 if rt_type else None
        rows.append({
            "frame": int(num),
            "time": float(epoch),
            "truncated": False,
            "src": src.split(","),
            "dst": dst.split(","),
            "nxt": [int(x) for x in nxt.split(",") if x],
            "rt_type": int(rt_type) if rt_type else None,
            "segleft": int(segleft) if segleft else zero_if_srh,
            "last_entry": int(last_entry) if last_entry else zero_if_srh,
            "segments": segments.split(",") if segments else [],
            "icmpv6_type": int(icmpv6_type.split(",")[0]) if icmpv6_type else None,
        })
    return rows


def check_tshark_available(image=SIDECAR_IMAGE):
    """Fail once, up front, rather than reporting an error per capture."""
    argv = tshark_argv(image)
    try:
        subprocess.run(argv, capture_output=True, timeout=TSHARK_TIMEOUT, check=True)
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError(f"tshark not usable via {' '.join(argv)}: {exc}")


# ----------------------------------------------------------- lab description

CONFIG_FILES = ("experiment", "hosts", "localsids", "policies", "routers",
                "topology")


def read_configs(config_dir):
    """Read the Phase 1 JSON files written by info_collector.py."""
    configs = {}
    for name in CONFIG_FILES:
        path = config_dir / f"{name}.json"
        if not path.exists():
            raise RuntimeError(f"missing config file: {path}")
        configs[name] = json.loads(path.read_text(encoding="utf-8"))
    return configs


def plan_journeys(configs):
    """The probe journeys, planned by the capture stage's own planner.

    Reusing it means the observer's expectations and the captures themselves
    come from one derivation over the collected configuration, rather than
    from a second, hand-maintained description of the same experiment.
    """
    final_dir = str(HERE.parent / "final")
    if final_dir not in sys.path:
        sys.path.append(final_dir)
    try:
        # pyrefly: ignore [missing-import]
        from packet_capture import generate_journeys
    except ImportError as exc:
        raise RuntimeError(
            f"cannot import generate_journeys from {final_dir}") from exc
    return generate_journeys(configs)


@dataclass
class Expectation:
    """What one capture point should show."""
    addrs: list = field(default_factory=list)
    is_srv6: bool = False
    post_decap: bool = False
    optional: bool = False


@dataclass
class Lab:
    """The declared experiment, reduced to what the audit needs to know."""
    interfaces: dict          # node -> declared interface names
    locator_block: ipaddress.IPv6Network
    expectations: dict        # 'node:interface' -> Expectation

    def expect(self, point):
        """Expectations for one capture point, or raise if it isn't real."""
        node, sep, iface = point.partition(":")
        if not sep:
            raise RuntimeError(f"'{point}' is not node:interface")
        if node not in self.interfaces:
            raise RuntimeError(f"node '{node}' not in topology.json")
        if iface not in self.interfaces[node]:
            raise RuntimeError(f"'{node}' has no interface '{iface}'")
        return self.expectations[point]

    def segment_ok(self, segment):
        """A segment should be a valid IPv6 address within the locator block."""
        try:
            return ipaddress.IPv6Address(segment) in self.locator_block
        except ValueError:
            return False


def build_lab(configs):
    """Work out what each capture point should show, from the collected JSON."""
    topology = configs["topology"]
    hosts = configs["hosts"]

    interfaces = {name: set(spec.get("interfaces", []))
                  for name, spec in topology["nodes"].items()}

    # nodes with a locator are SRv6 territory; the rest are negative controls
    srv6_nodes = {name for name, spec in configs["routers"].items()
                  if spec.get("locator")}

    # interfaces behind a decapsulating SID carry no SRH any more
    decap_points = {f"{node}:{sid['interface']}"
                    for node, spec in configs["localsids"].items()
                    for sid in spec.get("localsids", [])
                    if any(m in sid["behavior"].upper() for m in DECAP_MARKERS)}

    # ECMP: nodes of the same role reaching exactly the same neighbours are
    # parallel paths, so a probe uses one of them and not the others. Absence
    # of traffic on such a node is a forwarding decision, not a broken
    # capture, so those points are allowed to be empty. Computed from the link
    # list so it follows the topology instead of being hard-coded.
    # ASSUMPTION NOTE: This assumes identical neighbor sets strictly correlate
    # with ECMP routes, which might fail on setups with unequal routing metrics
    # or policy routing.
    neighbours = defaultdict(set)
    for a, b in topology["links"]:
        a_node, b_node = a.split(":")[0], b.split(":")[0]
        neighbours[a_node].add(b_node)
        neighbours[b_node].add(a_node)

    groups = defaultdict(list)
    for node, peers in neighbours.items():
        if node in srv6_nodes:
            groups[(topology["nodes"][node].get("role"),
                    frozenset(peers))].append(node)
    ecmp_nodes = {node for group in groups.values() if len(group) > 1
                  for node in group}

    # The other side of an ECMP node's link is just as unused as the branch
    # itself: a probe that skips R4 for R1 never reaches R4's neighbours
    # either, so their interface facing R4 is empty for the same reason.
    link_partner = {}
    for a, b in topology["links"]:
        link_partner[a] = b.split(":")[0]
        link_partner[b] = a.split(":")[0]

    # the addresses each point should carry, from the planned probe journeys
    point_addrs = defaultdict(set)
    for journey in plan_journeys(configs):
        traffic = journey["traffic"]
        addrs = {str(ipaddress.IPv6Interface(hosts[traffic["src_host"]]["ipv6"]).ip),
                 str(ipaddress.IPv6Address(traffic["dst_addr"]))}
        for node in journey.get("nodes", []):
            point_addrs[f"{node['name']}:{node['interface']}"].update(addrs)

    # every declared interface is a possible capture point, so the four
    # judgements above are applied once here rather than per PCAP
    expectations = {}
    for node, ifaces in interfaces.items():
        for iface in ifaces:
            point = f"{node}:{iface}"
            peer = link_partner.get(point)
            expectations[point] = Expectation(
                addrs=sorted(point_addrs.get(point, ())),
                is_srv6=node in srv6_nodes,
                post_decap=point in decap_points,
                optional=node in ecmp_nodes or peer in ecmp_nodes,
            )

    return Lab(
        interfaces=interfaces,
        locator_block=ipaddress.IPv6Network(configs["experiment"]["locator_block"]),
        expectations=expectations,
    )


# -------------------------------------------------------------------- checks

def touches(pkt, addrs):
    """Whether a packet carries one of a point's expected addresses.

    Either direction counts: an echo reply carries them swapped, and an ECMP
    branch may only see the reply.
    """
    return any(a in pkt["src"] or a in pkt["dst"] for a in addrs)


def probes(packets, addrs):
    """The point's own echo traffic.

    ASSUMPTION NOTE: This includes any ICMP Echo traffic matching the addresses.
    Ensure tests are run in isolated environments without unrelated probes.
    """
    return [p for p in packets if not p["truncated"]
            and p["icmpv6_type"] in ECHO_TYPES and touches(p, addrs)]


class Observer:
    def __init__(self, lab, count):
        self.lab = lab
        self.count = count
        self.checks = []
        self.rows = []

    def add(self, name, point, desc, expected, observed, result):
        self.checks.append(Check(ACTIVITY_ID, name, point, desc,
                                 str(expected), str(observed), result))

    def add_count(self, name, point, desc, observed, optional):
        """A '>= count' check, skipped where the topology allows an empty
        point: an ECMP branch the probe did not take."""
        if optional and not observed:
            self.add(name, point, f"{desc} (ECMP branch, may be unused)",
                     f">= {self.count}", "0 (branch not selected)", SKIP)
        else:
            self.add(name, point, desc, f">= {self.count}", observed,
                     PASS if observed >= self.count else FAIL)

    def capture_level(self, point, expect, packets):
        """Probes arrived, nothing truncated, timestamps in order."""
        self.add_count("O.1-probes-present", point, "probe packets captured",
                       len(probes(packets, expect.addrs)), expect.optional)

        truncated = [p["frame"] for p in packets if p["truncated"]]
        self.add("O.1-no-truncation", point, "no truncated frames",
                 "0 truncated", len(truncated),
                 PASS if not truncated else FAIL)

        times = [p["time"] for p in packets]
        ordered = all(x <= y for x, y in zip(times, times[1:]))
        self.add("O.2-timestamps", point, "timestamps non-decreasing",
                 "non-decreasing", "ok" if ordered else "out of order",
                 PASS if ordered else FAIL)

    def dissection_level(self, point, expect, packets):
        """tshark exposes the SRH fields, or none where none should be."""
        srh = [p for p in packets
               if IPV6_ROUTE in p["nxt"] and touches(p, expect.addrs)]

        if expect.post_decap:
            self.add("O.3-post-decap", point,
                     "no routing header after decapsulation",
                     "0 SRH packets", len(srh),
                     PASS if not srh else FAIL)
            return

        self.add_count("O.3-srh-present", point, "SRv6 packets seen",
                       len(srh), expect.optional)

        incomplete = [p["frame"] for p in srh
                      if not (p["rt_type"] == SRH_ROUTING_TYPE
                              and p["segleft"] is not None
                              and p["last_entry"] is not None
                              and p["segments"])]
        self.add("O.3-srh-fields", point,
                 "type, segments left, last entry and segment list decoded",
                 "all decoded",
                 "all decoded" if not incomplete else f"frames {incomplete}",
                 PASS if not incomplete else FAIL)

        if srh:
            bad = [s for p in srh for s in p["segments"]
                   if not self.lab.segment_ok(s)]
            self.add("O.3-segments-in-block", point,
                     "segments lie inside the locator block",
                     str(self.lab.locator_block),
                     "all inside" if not bad else f"outside: {bad[:3]}",
                     PASS if not bad else FAIL)

    def tools_agree(self, point, mine, theirs):
        """The two independent extractions must match field for field."""
        a = {p["frame"]: p for p in mine if not p["truncated"]}
        b = {p["frame"]: p for p in theirs}
        shared = sorted(set(a) & set(b))

        problems = []
        for frame in shared:
            for name in ("src", "dst", "nxt", "rt_type", "segleft",
                         "last_entry", "segments", "icmpv6_type"):
                if canon(a[frame][name]) != canon(b[frame][name]):
                    problems.append(f"frame {frame} {name}: "
                                    f"{a[frame][name]} vs {b[frame][name]}")
        unmatched = set(a) ^ set(b)
        if unmatched:
            problems.append(f"seen by one tool only: {sorted(unmatched)}")

        if not shared and not unmatched:
            self.add("O.4-tools-agree", point, "python parser vs tshark",
                     "packets compared", "no IPv6 packets", SKIP)
            return

        self.add("O.4-tools-agree", point,
                 f"python parser vs tshark over {len(shared)} packets",
                 "identical", "identical" if not problems
                 else "; ".join(problems[:3]),
                 PASS if not problems else FAIL)

    def negative_control(self, point, expect, mine, theirs):
        """Plain IPv6 traffic must produce no SRH fields from either tool."""
        echoes = probes(mine, expect.addrs)
        self.add("O.5-plain-traffic", point,
                 "plain ICMPv6 present in control capture",
                 f">= {self.count}", len(echoes),
                 PASS if len(echoes) >= self.count else FAIL)

        for tool, packets in (("python", mine), ("tshark", theirs)):
            srh = [p for p in packets
                   if p["rt_type"] is not None or p["segments"]]
            self.add("O.5-no-srh", point, f"{tool} reports no SRH",
                     "0 SRH packets", len(srh), PASS if not srh else FAIL)


def canon(value):
    """Normalise a field before comparing: the two tools may write the same
    IPv6 address with different zero compression."""
    if isinstance(value, list):
        return [canon(v) for v in value]
    if isinstance(value, str):
        try:
            return str(ipaddress.IPv6Address(value))
        except ValueError:
            return value
    return value


# ------------------------------------------------------------------- outputs

COLUMNS = ["point", "tool", "frame", "time", "src", "dst", "nxt",
           "rt_type", "segleft", "last_entry", "segments", "icmpv6_type"]


def cell(value):
    """A field as one CSV cell: the multi-value ones are space separated."""
    return " ".join(map(str, value)) if isinstance(value, list) else value


def build_report(observer, points):
    """This activity's verdict, in the same envelope the validator writes.

    The two activities are read together by qualify.py, so their evidence has
    the same shape: an accepted flag over a summary of typed checks.
    """
    summary = {r: sum(1 for c in observer.checks if c.result == r)
               for r in (PASS, FAIL, SKIP, ERROR)}
    return {
        "phase": "Phase 1 — Environment Qualification",
        "activity": ACTIVITY,
        "question": "Can the observation infrastructure be trusted?",
        "objective": OBJECTIVE,
        "executed_utc": datetime.now(timezone.utc).isoformat(),
        "observation_points": points,
        "summary": summary,
        "accepted": summary[FAIL] == 0 and summary[ERROR] == 0,
        "checks": [asdict(c) for c in observer.checks],
    }


def write_outputs(output_dir, observer, report):
    output_dir.mkdir(parents=True, exist_ok=True)

    with (output_dir / "observation_field_audit.csv").open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=COLUMNS)
        writer.writeheader()
        for row in observer.rows:
            writer.writerow({c: cell(row[c]) for c in COLUMNS})

    (output_dir / "observation_qualification.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8")


def print_summary(output_dir, report):
    tally = report["summary"]

    print("=" * 60)
    print(f"OBSERVATION QUALIFICATION: {'PASS' if report['accepted'] else 'FAIL'}")
    print("=" * 60)
    print(f"Evidence folder     : {output_dir}")
    print(f"Observation points  : {report['observation_points']}")
    print(f"Checks run          : {len(report['checks'])}")
    print(f"Pass/Fail/Skip/Error: {tally[PASS]}/{tally[FAIL]}/"
          f"{tally[SKIP]}/{tally[ERROR]}")
    print("=" * 60)

    for c in report["checks"]:
        if c["result"] in (FAIL, ERROR):
            print(f"{c['result']:<6} {c['node']:<20} {c['check']}")
            print(f"       expected={c['expected']} observed={c['observed']}")

    print("Environment Qualification verdict: run qualify.py")


# --------------------------------------------------------------------- main

def point_of(stem, interfaces):
    """The capture point a PCAP file name stands for.

    Node names may contain '_', so the stem is matched against the declared
    nodes first. The fallback split keeps an unexpected file in the report as
    an unknown point instead of dropping it silently.
    """
    for node, node_ifaces in interfaces.items():
        prefix = f"{node}_"
        if stem.startswith(prefix) and stem[len(prefix):] in node_ifaces:
            return f"{node}:{stem[len(prefix):]}"
    node, sep, iface = stem.rpartition("_")
    return f"{node}:{iface}" if sep else stem


def find_pcaps(pcap_dir, interfaces):
    """Map 'node:interface' to a file."""
    if not pcap_dir.is_dir():
        raise RuntimeError(f"no such directory: {pcap_dir}")

    found = {}
    for path in sorted(pcap_dir.glob("*.pcap")):
        point = point_of(path.stem, interfaces)
        if point in found:
            raise RuntimeError(f"duplicate PCAP names for capture point {point}")
        found[point] = path

    if not found:
        raise RuntimeError(f"no PCAP files in {pcap_dir}")
    return found


def run_audit(pcap_dir, config_dir, count, image=SIDECAR_IMAGE):
    lab = build_lab(read_configs(config_dir))
    pcaps = find_pcaps(pcap_dir, lab.interfaces)
    observer = Observer(lab, count)

    # Every stored PCAP should name a real interface. One that doesn't means
    # the capture stage and this script disagree about the topology, so it is
    # reported rather than quietly ignored.
    points = {}
    for point in sorted(pcaps):
        try:
            points[point] = lab.expect(point)
        except RuntimeError as exc:
            observer.add("O.0-point-known", point,
                         "PCAP matches a node interface in topology.json",
                         "known point", str(exc), FAIL)

    if not points:
        raise RuntimeError("no PCAP matched a known capture point")

    for point, expect in points.items():
        try:
            mine = parse_pcap(pcaps[point])
            theirs = tshark_extract(pcaps[point], image)
        except (ValueError, OSError, RuntimeError,
                subprocess.SubprocessError) as exc:
            observer.add("O.0-pcap-readable", point, "PCAP readable",
                         "parsed", str(exc), ERROR)
            continue

        if expect.is_srv6:
            observer.capture_level(point, expect, mine)
            observer.dissection_level(point, expect, theirs)
        else:
            observer.negative_control(point, expect, mine, theirs)
        observer.tools_agree(point, mine, theirs)

        for tool, packets in (("python", mine), ("tshark", theirs)):
            for pkt in packets:
                observer.rows.append({**pkt, "point": point, "tool": tool})

    return observer, len(points)


def main():
    ap = argparse.ArgumentParser(
        description="Phase 1, Observation Qualification: establish that the "
                    "SRv6 observation toolchain produces trustworthy evidence, "
                    "over stored PCAPs. Captures nothing.")
    ap.add_argument("--pcap-dir",
                    default=HERE / "results" / "observation_packets" / "pcaps",
                    type=Path,
                    help="directory of PCAPs from the capture stage")
    ap.add_argument("--config-dir", default=HERE / "collected", type=Path,
                    help="directory with the Environment Characterization files")
    ap.add_argument("--output-dir", default=HERE / "results" / "qualification",
                    type=Path,
                    help="where to write the qualification evidence")
    ap.add_argument("--count", type=int, default=20,
                    help="probe packets expected per point")
    ap.add_argument("--tshark-image", default=SIDECAR_IMAGE,
                    help="container image used when tshark is not installed")
    args = ap.parse_args()

    try:
        check_tshark_available(args.tshark_image)
        observer, points = run_audit(args.pcap_dir, args.config_dir,
                                     args.count, args.tshark_image)
    except (RuntimeError, OSError, json.JSONDecodeError,
            KeyError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    report = build_report(observer, points)
    write_outputs(args.output_dir, observer, report)
    print_summary(args.output_dir, report)

    return 0 if report["accepted"] else 1


if __name__ == "__main__":
    sys.exit(main())
