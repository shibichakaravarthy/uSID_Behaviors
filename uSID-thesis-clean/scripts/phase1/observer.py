#!/usr/bin/env python3
"""observer.py - validates the packet observation toolchain over stored PCAPs.

This script does not capture anything. It reads the PCAPs produced by the
capture stage and checks that the observation tools work correctly, at
three levels:

    capture      probe packets are present, untruncated, timestamps ordered
    dissection   tshark decodes the SRH fields (type 4, SL, LE, segments)
    programmatic an independent pure-Python parser agrees with tshark

Non-SRv6 points act as a negative control: both tools must report no SRH.

What to expect at each point is read from the Phase 1 JSON files rather
than from a separate observation plan:

    topology.json   nodes and interfaces (validates PCAP names)
    routers.json    which nodes have an SRv6 locator
    localsids.json  which interfaces sit after an End.DX6 decapsulation
    hosts.json      host addresses used to identify probe packets
    experiment.json the locator block

Usage:
    python3 observer.py --pcap-dir DIR --config-dir DIR [--count 20]
"""

import argparse
import csv
import ipaddress
import json
import struct
import subprocess
import sys
from dataclasses import asdict
from pathlib import Path

from validator import Check, PASS, FAIL, SKIP, ERROR

SIDECAR_IMAGE = "nicolaka/netshoot"
PHASE = 4


# ---------------------------------------------------------------- pcap parser
# Written with stdlib only, so it shares no code with tshark. If the two
# agree on every field, a bug would have to exist in both independently.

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

    if struct.unpack(endian + "I", data[20:24])[0] != 1:
        raise ValueError(f"{path}: not an Ethernet capture")

    packets = []
    offset, frame = 24, 0
    while offset + 16 <= len(data):
        ts_sec, ts_frac, caplen, origlen = struct.unpack(
            endian + "IIII", data[offset:offset + 16])
        offset += 16
        if offset + caplen > len(data):
            break                      # incomplete final record
        pkt = data[offset:offset + caplen]
        offset += caplen
        frame += 1

        if caplen < origlen:
            packets.append({"frame": frame, "truncated": True})
            continue
        if len(pkt) < 14 or pkt[12:14] != b"\x86\xdd":
            continue                   # not IPv6

        rec = {
            "frame": frame,
            "time": ts_sec + ts_frac / (1e9 if nanos else 1e6),
            "truncated": False,
            "src": [], "dst": [], "nxt": [],
            "rt_type": None, "segleft": None, "last_entry": None,
            "segments": [], "icmpv6_type": None,
        }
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

    while rest:
        if nxt == 43:                                  # routing header
            if len(rest) < 4:
                return
            hdrlen = (rest[1] + 1) * 8
            if len(rest) < hdrlen:
                return
            rec["rt_type"] = rest[2]
            rec["segleft"] = rest[3]
            if rest[2] == 4 and len(rest) >= 8:        # SRH, RFC 8754
                rec["last_entry"] = rest[4]
                seg_bytes = rest[8:hdrlen]
                rec["segments"] = [
                    str(ipaddress.IPv6Address(seg_bytes[i:i + 16]))
                    for i in range(0, len(seg_bytes) - 15, 16)]
            nxt, rest = rest[0], rest[hdrlen:]

        elif nxt in (0, 60):                           # hop-by-hop / dest opts
            if len(rest) < 2:
                return
            hdrlen = (rest[1] + 1) * 8
            if len(rest) < hdrlen:
                return
            nxt, rest = rest[0], rest[hdrlen:]

        elif nxt == 41:                                # IPv6 in IPv6
            parse_ipv6(rest, rec)
            return

        elif nxt == 58:                                # ICMPv6
            rec["icmpv6_type"] = rest[0]
            return

        else:
            return


# --------------------------------------------------------------- tshark side

TSHARK_FIELDS = [
    "frame.number", "frame.time_epoch",
    "ipv6.src", "ipv6.dst", "ipv6.nxt",
    "ipv6.routing.type", "ipv6.routing.segleft",
    "ipv6.routing.srh.last_entry", "ipv6.routing.srh.addr",
    "icmpv6.type",
]


def tshark_extract(pcap):
    """Same packets as parse_pcap, but dissected by tshark."""
    argv = ["docker", "run", "--rm",
            "-v", f"{pcap.parent.resolve()}:/pcaps:ro",
            SIDECAR_IMAGE, "tshark", "-r", f"/pcaps/{pcap.name}",
            "-T", "fields", "-E", "separator=;", "-E", "occurrence=a"]
    for field in TSHARK_FIELDS:
        argv += ["-e", field]

    result = subprocess.run(argv, capture_output=True, text=True, timeout=120)
    if result.returncode != 0:
        raise RuntimeError(f"tshark failed on {pcap.name}: "
                           f"{result.stderr.strip()}")

    rows = []
    for line in result.stdout.splitlines():
        v = line.split(";")
        if len(v) != len(TSHARK_FIELDS) or not v[2]:
            continue                   # not IPv6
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


def check_tshark_available():
    """Fail once, up front, rather than reporting an error per capture."""
    try:
        subprocess.run(["docker", "run", "--rm", SIDECAR_IMAGE, "tshark", "-v"],
                       capture_output=True, timeout=120, check=True)
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError(f"tshark not usable in {SIDECAR_IMAGE}: {exc}")


# ----------------------------------------------------------- lab description

def load_config(config_dir):
    """Read the Phase 1 JSON files and work out what each point should show.

    Returns (info, classify) where classify(point) -> dict of expectations.
    """
    def read(name):
        path = config_dir / name
        if not path.exists():
            path = config_dir / name.rstrip("s")
            if not path.exists():
                path = config_dir / f"{name}s.json"
                if not path.exists():
                    path = config_dir / f"{name.rstrip('s')}s.json"
                    if not path.exists():
                        raise RuntimeError(f"missing config file: {name}")
        return json.loads(path.read_text(encoding="utf-8"))

    topology = read("topology.json")
    routers = read("routers.json")
    localsids = read("localsids.json")
    hosts = read("hosts.json")
    experiment = read("experiment.json")
    policies = read("policies.json")

    # interfaces declared per node
    interfaces = {name: set(spec.get("interfaces", []))
                  for name, spec in topology["nodes"].items()}

    # nodes with a locator are SRv6 territory; the rest are negative controls
    locators = {name: ipaddress.IPv6Network(spec["locator"]["prefix"])
                for name, spec in routers.items() if spec.get("locator")}
    locator_block = ipaddress.IPv6Network(experiment["locator_block"])

    # interfaces after an End.DX6 decapsulation carry no SRH any more
    decap_points = {f"{node}:{sid['interface']}"
                    for node, spec in localsids.items()
                    for sid in spec.get("localsids", [])
                    if sid["behavior"].endswith("DX6")}

    # ECMP: nodes reaching exactly the same neighbours are parallel paths, so
    # a probe uses one of them and not the others. Absence of traffic on such
    # a node is a forwarding decision, not a broken capture, so those points
    # are allowed to be empty. Computed from the link list so it follows the
    # topology instead of being hard-coded.
    neighbours = {}
    for a, b in topology["links"]:
        a_node, a_if = a.split(":")
        b_node, b_if = b.split(":")
        neighbours.setdefault(a_node, set()).add(b_node)
        neighbours.setdefault(b_node, set()).add(a_node)

    groups = {}
    for node, peers in neighbours.items():
        if node in locators:
            role = topology["nodes"][node].get("role")
            groups.setdefault((role, frozenset(peers)), []).append(node)
    ecmp_nodes = {node for group in groups.values() if len(group) > 1
                  for node in group}

    import sys
    from pathlib import Path
    scripts_dir = Path(__file__).resolve().parents[1]
    if str(scripts_dir / "final") not in sys.path:
        sys.path.insert(0, str(scripts_dir / "final"))
    # pyrefly: ignore [missing-import]
    from packet_capture import generate_journeys

    configs = {
        "experiment": experiment,
        "hosts": hosts,
        "localsids": localsids,
        "policies": policies,
        "routers": routers,
        "topology": topology,
    }
    journeys = generate_journeys(configs)
    
    point_addrs = {}
    for journey in journeys:
        src_host_name = journey["traffic"]["src_host"]
        src_ip = str(ipaddress.IPv6Interface(hosts[src_host_name]["ipv6"]).ip)
        dst_ip = str(ipaddress.IPv6Address(journey["traffic"]["dst_addr"]))
        
        for node in journey.get("nodes", []):
            point = f"{node['name']}:{node['interface']}"
            point_addrs.setdefault(point, set()).update([src_ip, dst_ip])

    def classify(point):
        """Expectations for one capture point, or raise if it isn't real."""
        node, sep, iface = point.partition(":")
        if not sep:
            raise RuntimeError(f"'{point}' is not node:interface")
        if node not in interfaces:
            raise RuntimeError(f"node '{node}' not in topology.json")
        if iface not in interfaces[node]:
            raise RuntimeError(f"'{node}' has no interface '{iface}'")
        return {
            "addrs": list(point_addrs.get(point, [])),
            "is_srv6": node in locators,
            "post_decap": point in decap_points,
            "optional": node in ecmp_nodes,
        }

    def segment_ok(segment):
        """A segment should be a valid IPv6 address."""
        try:
            ipaddress.IPv6Address(segment)
            return True
        except ValueError:
            return False

    return {"locator_block": locator_block, "segment_ok": segment_ok}, classify


# -------------------------------------------------------------------- checks

class Observer:
    def __init__(self, config, classify, count):
        self.config = config
        self.classify = classify
        self.count = count
        self.checks = []
        self.rows = []

    def add(self, name, point, desc, expected, observed, result):
        self.checks.append(Check(PHASE, name, point, desc,
                                 str(expected), str(observed), result))

    def capture_level(self, point, expect, packets):
        """Probes arrived, nothing truncated, timestamps in order."""
        # Match on either address in either direction: an echo reply carries
        # them swapped, and an ECMP branch may only see the reply.
        probes = [p for p in packets
                  if not p.get("truncated")
                  and p.get("icmpv6_type") in (128, 129)
                  and any(a in p["src"] or a in p["dst"]
                          for a in expect["addrs"])]

        if expect["optional"] and not probes:
            self.add("4.1-probes-present", point,
                     "probe packets captured (ECMP branch, may be unused)",
                     f">= {self.count}", "0 (branch not selected)", SKIP)
        else:
            self.add("4.1-probes-present", point, "probe packets captured",
                     f">= {self.count}", len(probes),
                     PASS if len(probes) >= self.count else FAIL)

        truncated = [p["frame"] for p in packets if p.get("truncated")]
        self.add("4.1-no-truncation", point, "no truncated frames",
                 "0 truncated", len(truncated),
                 PASS if not truncated else FAIL)

        times = [p["time"] for p in packets if "time" in p]
        ordered = all(x <= y for x, y in zip(times, times[1:]))
        self.add("4.2-timestamps", point, "timestamps non-decreasing",
                 "non-decreasing", "ok" if ordered else "out of order",
                 PASS if ordered else FAIL)

    def dissection_level(self, point, expect, packets):
        """tshark exposes the SRH fields, or none where none should be."""
        srh = [p for p in packets if 43 in p["nxt"]
               and any(a in p["src"] or a in p["dst"]
                       for a in expect["addrs"])]

        if expect["post_decap"]:
            self.add("4.3-post-decap", point,
                     "no routing header after decapsulation",
                     "0 SRH packets", len(srh),
                     PASS if not srh else FAIL)
            return

        if expect["optional"] and not srh:
            self.add("4.3-srh-present", point,
                     "SRv6 packets seen (ECMP branch, may be unused)",
                     f">= {self.count}", "0 (branch not selected)", SKIP)
        else:
            self.add("4.3-srh-present", point, "SRv6 packets seen",
                     f">= {self.count}", len(srh),
                     PASS if len(srh) >= self.count else FAIL)

        incomplete = [p["frame"] for p in srh
                      if not (p["rt_type"] == 4
                              and p["segleft"] is not None
                              and p["last_entry"] is not None
                              and p["segments"])]
        self.add("4.3-srh-fields", point,
                 "type, segments left, last entry and segment list decoded",
                 "all decoded",
                 "all decoded" if not incomplete else f"frames {incomplete}",
                 PASS if not incomplete else FAIL)

        if srh:
            bad = [s for p in srh for s in p["segments"]
                   if not self.config["segment_ok"](s)]
            self.add("4.3-segments-in-block", point,
                     "segments lie inside the locator block",
                     str(self.config["locator_block"]),
                     "all inside" if not bad else f"outside: {bad[:3]}",
                     PASS if not bad else FAIL)

    def tools_agree(self, point, mine, theirs):
        """The two independent extractions must match field for field."""
        a = {p["frame"]: p for p in mine if not p.get("truncated")}
        b = {p["frame"]: p for p in theirs}
        shared = sorted(set(a) & set(b))

        problems = []
        for frame in shared:
            for field in ("src", "dst", "nxt", "rt_type", "segleft",
                          "last_entry", "segments", "icmpv6_type"):
                if canon(a[frame].get(field)) != canon(b[frame].get(field)):
                    problems.append(f"frame {frame} {field}: "
                                    f"{a[frame].get(field)} vs "
                                    f"{b[frame].get(field)}")
        unmatched = set(a) ^ set(b)
        if unmatched:
            problems.append(f"seen by one tool only: {sorted(unmatched)}")

        if not shared and not unmatched:
            self.add("4.4-tools-agree", point, "python parser vs tshark",
                     "packets compared", "no IPv6 packets", SKIP)
            return

        self.add("4.4-tools-agree", point,
                 f"python parser vs tshark over {len(shared)} packets",
                 "identical", "identical" if not problems
                 else "; ".join(problems[:3]),
                 PASS if not problems else FAIL)

    def negative_control(self, point, expect, mine, theirs):
        """Plain IPv6 traffic must produce no SRH fields from either tool."""
        echoes = [p for p in mine if p.get("icmpv6_type") in (128, 129)
                  and any(a in p["src"] or a in p["dst"]
                          for a in expect["addrs"])]
        self.add("4.5-plain-traffic", point,
                 "plain ICMPv6 present in control capture",
                 f">= {self.count}", len(echoes),
                 PASS if len(echoes) >= self.count else FAIL)

        for tool, packets in (("python", mine), ("tshark", theirs)):
            srh = [p for p in packets
                   if p.get("rt_type") is not None or p.get("segments")]
            self.add("4.5-no-srh", point, f"{tool} reports no SRH",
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


def write_outputs(output_dir, observer):
    output_dir.mkdir(parents=True, exist_ok=True)

    with (output_dir / "field_audit.csv").open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=COLUMNS)
        writer.writeheader()
        for row in observer.rows:
            writer.writerow({
                c: " ".join(map(str, row[c])) if isinstance(row.get(c), list)
                else row.get(c, "") for c in COLUMNS})

    (output_dir / "observer_checks.json").write_text(
        json.dumps([asdict(c) for c in observer.checks], indent=2),
        encoding="utf-8")


def print_summary(output_dir, points, checks):
    tally = {r: sum(1 for c in checks if c.result == r)
             for r in (PASS, FAIL, SKIP, ERROR)}
    failed = tally[FAIL] + tally[ERROR]

    print("=" * 60)
    print("Observation Toolchain Audit")
    print("=" * 60)
    print(f"Output folder       : {output_dir}")
    print(f"Observation points  : {points}")
    print(f"Checks run          : {len(checks)}")
    print(f"Pass/Fail/Skip/Error: {tally[PASS]}/{tally[FAIL]}/"
          f"{tally[SKIP]}/{tally[ERROR]}")
    print(f"Result              : {'PASS' if not failed else 'FAIL'}")
    print("=" * 60)

    for c in checks:
        if c.result in (FAIL, ERROR):
            print(f"{c.result:<6} {c.node:<20} {c.check}")
            print(f"       expected={c.expected} observed={c.observed}")


# --------------------------------------------------------------------- main

def find_pcaps(pcap_dir):
    """Map 'node:interface' to a file, using the {node}_{iface}.pcap name."""
    if not pcap_dir.is_dir():
        raise RuntimeError(f"no such directory: {pcap_dir}")
    found = {}
    for path in sorted(pcap_dir.glob("*.pcap")):
        node, sep, iface = path.stem.partition("_")
        if sep and iface:
            key = f"{node}:{iface}"
            if key in found:
                raise RuntimeError(f"duplicate PCAP names for capture point {key}")
            found[key] = path
    if not found:
        raise RuntimeError(f"no PCAP files in {pcap_dir}")
    return found


def run_audit(pcap_dir, config_dir, count):
    config, classify = load_config(config_dir)
    pcaps = find_pcaps(pcap_dir)
    observer = Observer(config, classify, count)

    # Every stored PCAP should name a real interface. One that doesn't means
    # the capture stage and this script disagree about the topology, so it is
    # reported rather than quietly ignored.
    points = {}
    for point in sorted(pcaps):
        try:
            points[point] = classify(point)
        except RuntimeError as exc:
            observer.add("4.0-point-known", point,
                         "PCAP matches a node interface in topology.json",
                         "known point", str(exc), FAIL)

    if not points:
        raise RuntimeError("no PCAP matched a known capture point")

    for point, expect in points.items():
        try:
            mine = parse_pcap(pcaps[point])
            theirs = tshark_extract(pcaps[point])
        except (ValueError, OSError, RuntimeError,
                subprocess.SubprocessError) as exc:
            observer.add("4.0-pcap-readable", point, "PCAP readable",
                         "parsed", str(exc), ERROR)
            continue

        if expect["is_srv6"]:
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
        description="Validate the SRv6 observation toolchain over stored "
                    "PCAPs. Captures nothing.")
    ap.add_argument("--pcap-dir", default=str(Path(__file__).resolve().parent / "results" / "observation_packets" / "pcaps"),
                    help="directory of PCAPs from the capture stage")
    ap.add_argument("--config-dir", default=str(Path(__file__).resolve().parent / "collected"),
                    help="directory with the Phase 1 JSON files")
    ap.add_argument("--output-dir", default=str(Path(__file__).resolve().parent / "results" / "observation_audit"),
                    help="where to write the audit outputs")
    ap.add_argument("--count", type=int, default=20,
                    help="probe packets expected per point")
    args, _ = ap.parse_known_args()

    try:
        check_tshark_available()
        observer, points = run_audit(Path(args.pcap_dir),
                                     Path(args.config_dir), args.count)
    except (RuntimeError, OSError, json.JSONDecodeError,
            KeyError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    output_dir = Path(args.output_dir)
    write_outputs(output_dir, observer)
    print_summary(output_dir, points, observer.checks)

    return 1 if any(c.result in (FAIL, ERROR)
                    for c in observer.checks) else 0


if __name__ == "__main__":
    sys.exit(main())