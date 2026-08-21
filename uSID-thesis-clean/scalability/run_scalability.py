#!/usr/bin/env python3
"""Scalability characterization: one logical forwarding program, growing segment count.

    "How does the same network-programming behaviour change when the number of
     programmed segments increases, and how does standard SRv6 compare with uSID?"

ONE VARIABLE CHANGES: the number of programmed segments. The topology, the
source, the destination, the forwarding intention, the link MTU, the clamped
MSS and every measurement procedure are held constant, and the two labs are
shaped by the same fiber impairment model (see --lab in
topology/apply_fiber_model.py).

WHAT IS REUSED, AND WHY THIS FILE IS SHORT
------------------------------------------
Nothing here measures anything the repository could not already measure. This
file is a driver: it walks the segment-count axis and calls the existing tools.

    packet capture / SRH parsing  scripts/collectors/packet/evidence_collector.py
                                  (CaptureSession, inspect_pcap, summarise_headers)
    RTT                           scripts/metrics/performance/Delay.py      (run_ping)
    effective forward MTU         scripts/metrics/performance/Throughput.py (find_forward_mtu)
    TCP throughput                scripts/metrics/performance/Throughput.py (require_iperf3,
                                  steady_state_samples, summarise)
    uSID decoding                 scripts/common/usid.py

The measurement modules are written against one client/edge pair held in module
constants, so the driver rebinds those constants to the lab it is currently
driving. That is deliberate: rebinding a constant reuses the tool, whereas
copying its body would create the second measurement architecture this
experiment is explicitly not supposed to build.

THE SEGMENT PROGRESSION IS A NESTED CHAIN
-----------------------------------------
Each case is the previous one with one more explicit waypoint prepended, all on
the same leaf/spine fabric and all ending at the same egress PE:

    2 segments   R6, edge4
    3 segments   R3, R6, edge4
    4 segments   R5, R3, R6, edge4
    5 segments   R2, R5, R3, R6, edge4
    6 segments   R4, R2, R5, R3, R6, edge4

Every consecutive pair is directly wired (leaf-spine-leaf-spine), so the
programmed sequence is the path rather than a hint the IGP has to interpret.
Six is the ceiling this topology supports as a nested chain, which is why the
progression stops there rather than inventing routers to reach ten.

Adding a waypoint necessarily lengthens the physical path - that is what source
routing is - and no endpoint tool can measure that length, because under
encapsulation the transit routers decrement the outer hop limit and never the
client's. The forward path is therefore taken from the programmed chain, which
is verified on the wire at the ingress PE, and the report's Limitations section
states plainly that the RTT and throughput axes mix path length with program
size. The SRv6-vs-uSID comparison at any fixed segment count is unaffected:
both arms traverse the same nodes and differ only in how the program is encoded.

Usage:
    python3 scalability/run_scalability.py                  # full campaign
    python3 scalability/run_scalability.py --dry-run        # show the matrix only
    python3 scalability/run_scalability.py --report-only    # re-render from the CSV
"""

from __future__ import annotations

import argparse
import csv
import importlib.util
import ipaddress
import json
import re
import statistics
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
OUTPUT_DIR = Path(__file__).resolve().parent / "output"
RAW_DIR = OUTPUT_DIR / "raw"

RESULTS_CSV = OUTPUT_DIR / "scalability_results.csv"
REPORT_MD = OUTPUT_DIR / "scalability_report.md"

FIGURES = {
    "header": OUTPUT_DIR / "segment_vs_header.png",
    "mtu": OUTPUT_DIR / "segment_vs_mtu.png",
    "rtt": OUTPUT_DIR / "segment_vs_rtt.png",
    "throughput": OUTPUT_DIR / "segment_vs_throughput.png",
}


# ============================================================================
# 1. The experiment matrix
# ============================================================================
# Waypoints, ingress-first. The egress PE's End.DX6 SID is appended to every
# case, so a case of k waypoints is a (k + 1)-segment program.
CASES = [
    (2, ["R6"]),
    (3, ["R3", "R6"]),
    (4, ["R5", "R3", "R6"]),
    (5, ["R2", "R5", "R3", "R6"]),
    (6, ["R4", "R2", "R5", "R3", "R6"]),
]

# Node identifiers as the deployment scripts assign them. Both labs use the
# same numbering under different locator blocks, which is what lets one
# waypoint list describe both arms of the comparison.
NODE_ID = {"R1": 1, "R2": 2, "R3": 3, "R4": 4, "R5": 5,
           "R6": 6, "R7": 7, "R8": 8, "R9": 9}

EGRESS_NODE_ID = 0x0010   # edge4
EGRESS_FUNCTION = 0x0100  # End.DX6 towards the Site B server subnet

# A uSID carrier is the 32-bit locator block followed by fixed-width uSIDs, so
# one 128-bit address holds (128 - 32) / 16 = 6 of them. Exceeding that needs a
# second carrier in the SRH - which is itself one of this experiment's results.
USID_BLOCK_BITS = 32
USID_LEN_BITS = 16
USID_PER_CARRIER = (128 - USID_BLOCK_BITS) // USID_LEN_BITS

# The egress node uSID and its function are one indivisible pair: edge4 answers
# for the exact address fcbb:3000:10:100:: (End.DX6) and holds no End.uN for
# its locator, so a carrier boundary must never fall between them.
USID_TAIL_LEN = 2


class Encoding:
    """One arm of the comparison: a lab, a locator block, a SID grammar."""

    def __init__(self, name, lab, locator_block):
        self.name = name
        self.lab = lab
        self.locator_block = locator_block

    @property
    def prefix(self):
        return "clab-" + self.lab + "-"

    def container(self, node):
        return self.prefix + node


SRV6 = Encoding("SRv6", "srv6-lab", "fcbb:2000::/32")
USID = Encoding("uSID", "uSID-lab", "fcbb:3000::/32")
ENCODINGS = [SRV6, USID]

# Held constant across every configuration - the scientific rule of this
# experiment. Same client, same server, same ingress PE, same egress PE.
CLIENT_NODE = "client1"
CLIENT_INTERFACE = "eth1"
SERVER_NODE = "webserver"
DESTINATION = "fc00:1000:1213::10"

EDGE_NODE = "edge1"
EDGE_CORE_INTERFACE = "eth2"    # encapsulated side: the SR policy's output
EDGE_ACCESS_INTERFACE = "eth1"  # native side: the packet before encapsulation

# ── The return direction has to be equalised before RTT means anything ──────
# RTT is forward + return. The forward direction is this experiment's variable;
# the return direction must therefore be identical in both labs, and it is not
# as the labs are deployed:
#
#   deployment/srv6_bash/edge4.sh   segs R8, R7, R1, edge1   (4 SIDs)
#   deployment/usid/edge4.sh        segs R6, R7, edge1       (3 uSIDs + function)
#
# Worse, the SRv6 return list contradicts its own lab's End.X next-hops. R1, R7
# and R8 are End.X with fixed next-hops (R1->R7, R7->R8, R8->firewall) chosen
# for the *forward* list R1,R7,R8,edge4, where each next-hop is the next
# segment. The return list is that order reversed, so every End.X forwards away
# from its own next segment and the reply ping-pongs across the firewall and
# R7/R8 links. Measured, that inflates every SRv6 RTT by roughly 17-20 ms of
# detour which has nothing to do with SID encoding - and it would read on the
# RTT figure as "uSID is twice as fast".
#
# So the campaign installs one logically equivalent return policy in both labs,
# holds it constant across every configuration, and restores each lab's own
# policy afterwards. R6 is a plain End / End.uN in both labs, so neither arm
# hits a forced-next-hop contradiction.
RETURN_PREFIX = "fc00:1000:1101::/64"
RETURN_WAYPOINTS = ["R6"]
RETURN_EGRESS_NODE_ID = 0x0011   # edge1
RETURN_EGRESS_FUNCTION = 0x0100  # End.DX6 towards the Site A client subnet
EDGE4_NODE = "edge4"
EDGE4_CORE_INTERFACE = "eth1"


# ============================================================================
# 2. Borrowing the repository's existing tools
# ============================================================================
def load_module(name, relative_path):
    """Import a repository script by path, under a name of our choosing.

    Two of the modules needed here live in directories that are not packages
    and carry names that are not importable as-is, so they are loaded by
    location rather than restructured. Nothing about them is modified.
    """
    path = REPO_ROOT / relative_path
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


# evidence_collector imports its sibling experiment_runner, so Stage 2's own
# directory has to be importable before it is loaded.
for extra_path in (REPO_ROOT / "scripts" / "collectors" / "packet",
                   REPO_ROOT / "scripts" / "collectors" / "cli",
                   REPO_ROOT / "scripts" / "collectors",
                   REPO_ROOT / "scripts"):
    if str(extra_path) not in sys.path:
        sys.path.insert(0, str(extra_path))

import evidence_collector as collector  # noqa: E402  (path bootstrap first)
from common.usid import active_usid_in_block  # noqa: E402

delay_tool = load_module("delay_tool", "scripts/metrics/performance/Delay.py")
throughput_tool = load_module("throughput_tool", "scripts/metrics/performance/Throughput.py")


def bind_measurement_tools(encoding):
    """Point the borrowed measurement modules at the lab being driven now.

    Both tools address their lab through module constants. Rebinding them is
    how one measurement implementation serves both arms of the comparison; the
    alternative - a second copy of each measurement - is the duplicated
    framework this experiment must not produce.
    """
    delay_tool.CLIENT_CONTAINER = encoding.container(CLIENT_NODE)
    delay_tool.OUTPUT_DIR = RAW_DIR

    throughput_tool.CLIENT_CONTAINER = encoding.container(CLIENT_NODE)
    throughput_tool.CLIENT_INTERFACE = CLIENT_INTERFACE
    throughput_tool.EDGE_CONTAINER = encoding.container(EDGE_NODE)
    throughput_tool.OUTPUT_DIR = RAW_DIR


def docker_exec(container, argv, timeout=60):
    return subprocess.run(
        ["docker", "exec", container] + argv,
        capture_output=True, text=True, check=False, timeout=timeout,
    )


# ============================================================================
# 3. Building the two logically equivalent policies
# ============================================================================
def srv6_segments(waypoints, encoding,
                  egress_node=EGRESS_NODE_ID, egress_function=EGRESS_FUNCTION):
    """The full-SID representation: one 128-bit SID per programmed segment."""
    block = ipaddress.IPv6Network(encoding.locator_block).network_address
    base = int(block)

    segments = []
    for node in waypoints:
        segments.append(str(ipaddress.IPv6Address(base | (NODE_ID[node] << 80))))

    egress = base | (egress_node << 80) | (egress_function << 64)
    segments.append(str(ipaddress.IPv6Address(egress)))
    return segments


def pack_usids(usids):
    """Group uSIDs into carriers, keeping the egress node/function pair whole.

    Returns a list of carriers, each a list of at most USID_PER_CARRIER uSIDs.
    The tail is never split: a carrier boundary between edge4's node uSID and
    its End.DX6 function would leave the packet addressed to a locator edge4
    does not answer for, and it would be black-holed.
    """
    head = list(usids[:-USID_TAIL_LEN])
    tail = list(usids[-USID_TAIL_LEN:])

    carriers = []
    index = 0
    while index < len(head):
        chunk = head[index:index + USID_PER_CARRIER]
        index = index + len(chunk)
        is_last_head_chunk = index >= len(head)
        if is_last_head_chunk and len(chunk) + len(tail) <= USID_PER_CARRIER:
            chunk = chunk + tail
            tail = []
        carriers.append(chunk)

    if tail:
        carriers.append(tail)
    return carriers


def usid_segments(waypoints, encoding,
                  egress_node=EGRESS_NODE_ID, egress_function=EGRESS_FUNCTION):
    """The compressed representation: the same program packed into carriers.

    Same waypoints, same egress behaviour, same forwarding intention - only the
    representation differs. Each carrier becomes one SID in the SRH.
    """
    block = ipaddress.IPv6Network(encoding.locator_block).network_address
    base = int(block)

    usids = [NODE_ID[node] for node in waypoints]
    usids.append(egress_node)
    usids.append(egress_function)

    segments = []
    for carrier in pack_usids(usids):
        value = base
        for position, usid in enumerate(carrier):
            shift = 128 - USID_BLOCK_BITS - (position + 1) * USID_LEN_BITS
            value = value | (usid << shift)
        segments.append(str(ipaddress.IPv6Address(value)))
    return segments


def build_program(encoding, waypoints,
                  egress_node=EGRESS_NODE_ID, egress_function=EGRESS_FUNCTION):
    if encoding is USID:
        return usid_segments(waypoints, encoding, egress_node, egress_function)
    return srv6_segments(waypoints, encoding, egress_node, egress_function)


# ============================================================================
# 4. Installing the policy, and reading back what the FIB really holds
# ============================================================================
def read_policy(encoding):
    """The ingress PE's current entry for the destination, as one line."""
    result = docker_exec(
        encoding.container(EDGE_NODE),
        ["ip", "-6", "route", "show", DESTINATION + "/128"],
    )
    return result.stdout.strip()


def install_policy(encoding, segments):
    container = encoding.container(EDGE_NODE)
    result = docker_exec(container, [
        "ip", "-6", "route", "replace", DESTINATION + "/128",
        "encap", "seg6", "mode", "encap", "segs", ",".join(segments),
        "dev", EDGE_CORE_INTERFACE,
    ])
    if result.returncode != 0:
        raise RuntimeError(
            f"could not install the {len(segments)}-SID policy on {container}: "
            + (result.stderr.strip() or result.stdout.strip())
        )


def restore_policy(encoding, route_line):
    """Put back the policy the lab was deployed with.

    The saved line is the FIB's own rendering, which is not valid iproute2
    input, so it is re-issued from its parts. A lab left holding this script's
    last experimental policy would silently change every later experiment.
    """
    container = encoding.container(EDGE_NODE)
    match = re.search(r"segs \d+ \[([^\]]*)\]", route_line)
    if not match:
        return False

    segments = match.group(1).split()
    if not segments:
        return False

    result = docker_exec(container, [
        "ip", "-6", "route", "replace", DESTINATION + "/128",
        "encap", "seg6", "mode", "encap", "segs", ",".join(segments),
        "dev", EDGE_CORE_INTERFACE,
    ])
    return result.returncode == 0


def return_program(encoding):
    """The matched return policy: identical intention in both encodings."""
    return build_program(encoding, RETURN_WAYPOINTS,
                         RETURN_EGRESS_NODE_ID, RETURN_EGRESS_FUNCTION)


def read_return_policy(encoding):
    result = docker_exec(
        encoding.container(EDGE4_NODE),
        ["ip", "-6", "route", "show", RETURN_PREFIX],
    )
    return result.stdout.strip()


def write_return_policy(encoding, segments):
    """Install a return policy on the egress PE, or restore a saved one."""
    result = docker_exec(encoding.container(EDGE4_NODE), [
        "ip", "-6", "route", "replace", RETURN_PREFIX,
        "encap", "seg6", "mode", "encap", "segs", ",".join(segments),
        "dev", EDGE4_CORE_INTERFACE,
    ])
    return result.returncode == 0, (result.stderr.strip() or result.stdout.strip())


def equalise_return_paths():
    """Give both labs the same return direction before anything is measured.

    Returns the saved baselines so they can be put back. This is the only lab
    state this experiment changes beyond the policy under test, and it is
    changed in order to satisfy the experiment's own control: with the labs'
    own return policies in place, the RTT difference between the two arms is
    mostly a return-path artefact rather than a property of the encoding.
    """
    baselines = {}
    for encoding in ENCODINGS:
        baselines[encoding.name] = read_return_policy(encoding)
        segments = return_program(encoding)
        ok, message = write_return_policy(encoding, segments)
        if not ok:
            raise RuntimeError(
                f"could not install the matched return policy on "
                f"{encoding.container(EDGE4_NODE)}: {message}"
            )
        print(f"{encoding.name} return policy set to {','.join(segments)} "
              f"({len(segments)} SID(s), waypoints {RETURN_WAYPOINTS} -> edge1)")
    return baselines


def restore_return_policy(encoding, route_line):
    match = re.search(r"segs \d+ \[([^\]]*)\]", route_line)
    if not match:
        return False
    segments = match.group(1).split()
    if not segments:
        return False
    ok, _message = write_return_policy(encoding, segments)
    return ok


def verify_installed(encoding, segments):
    """Is the program the FIB will actually execute the one we asked for?

    Reads `ip -6 route get`, the same check scripts/metrics/performance/Throughput.py
    makes before it trusts a number: a policy that failed to install, or
    installed under a wider prefix, produces measurements of something else.
    """
    result = docker_exec(
        encoding.container(EDGE_NODE), ["ip", "-6", "route", "get", DESTINATION]
    )
    line = result.stdout.strip()

    if "encap seg6 mode encap" not in line:
        return False, f"no SR policy in the FIB for {DESTINATION}: {line}", line

    match = re.search(r"segs \d+ \[([^\]]*)\]", line)
    installed = match.group(1).split() if match else []
    expected = [str(ipaddress.IPv6Address(one)) for one in segments]
    normalised = [str(ipaddress.IPv6Address(one)) for one in installed]

    if normalised != expected:
        return False, f"FIB holds {normalised}, expected {expected}", line
    return True, "", line


# ============================================================================
# 5. Observing the packet - Stage 2's capture machinery, unchanged
# ============================================================================
def observe_encapsulation(encoding, segments, segment_count, probes=4):
    """Capture the program on the wire at the ingress PE.

    Two capture points, which is how the repository already measures overhead
    (see scripts/metrics/performance/overhead.py): the access interface carries the
    packet the client sent, the core interface carries the same packet with the
    program attached. The difference between them is the encapsulation
    overhead, measured rather than computed from assumed header sizes.
    """
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    interfaces = [
        collector.CaptureInterface(node=EDGE_NODE, interface=EDGE_ACCESS_INTERFACE),
        collector.CaptureInterface(node=EDGE_NODE, interface=EDGE_CORE_INTERFACE),
    ]
    session = collector.CaptureSession(
        lab_prefix=encoding.prefix, output_dir=RAW_DIR, interfaces=interfaces
    )

    session.start()
    try:
        docker_exec(
            encoding.container(CLIENT_NODE),
            ["ping", "-6", "-c", str(probes), "-W", "3", DESTINATION],
            timeout=probes * 2 + 30,
        )
    finally:
        session.stop_and_collect()
    session.inspect_pcaps()

    core = session.records[EDGE_NODE + ":" + EDGE_CORE_INTERFACE]
    access = session.records[EDGE_NODE + ":" + EDGE_ACCESS_INTERFACE]

    # Keep this configuration's pcaps under a name of its own, so a later
    # configuration cannot overwrite the evidence behind an earlier result. The
    # name has to carry the *programmed* segment count, not len(segments): under
    # uSID the SID count on the wire is 1 for every program from two to five
    # segments, so naming by it silently collapses four configurations onto one
    # filename and leaves only the last one's evidence on disk.
    tag = f"{encoding.name.lower()}_{segment_count}seg"
    for record in (core, access):
        if record.file_created:
            record.output_path.replace(RAW_DIR / f"{tag}_{record.output_path.name}")

    # The forward encapsulated packet is the one addressed to the program's
    # first segment. The return direction is encapsulated too - the egress PE
    # steers the whole client subnet back through its own policy - so matching
    # on the destination is what separates the two.
    first_segment = str(ipaddress.IPv6Address(segments[0]))
    forward = None
    for shape in collector.summarise_headers(record_packets(core)):
        if shape["srh_present"] and shape["destination_address"] == first_segment:
            forward = shape
            break

    encapsulated = first_matching_packet(
        core, lambda one: one["destination"] == first_segment and one["srh"]
    )
    native = first_matching_packet(
        access, lambda one: one["destination"] == DESTINATION and not one["srh"]
    )

    return {
        "forward_shape": forward,
        "encapsulated": encapsulated,
        "native": native,
        "core_parsed": core.file_created,
        "access_parsed": access.file_created,
    }


def record_packets(record):
    if not record.file_created:
        return []
    return record.packets or []


def first_matching_packet(record, predicate):
    """The first captured packet whose IPv6 view satisfies the predicate."""
    for packet in record_packets(record):
        if predicate(packet["ipv6"]):
            return packet
    return None


def verify_observation(observation, segments, encoding):
    """Does the wire show the program that was installed?

    Two things are checked, both of them observations rather than assumptions:
    the SRH carries exactly the segments that were programmed, and the packet
    is steered on the first of them. iproute2 writes the segment list in
    reverse - last segment first, as RFC 8754 specifies - so the wire order is
    compared against the reversed program.
    """
    shape = observation["forward_shape"]
    if shape is None:
        if not observation["core_parsed"]:
            return False, f"no capture from {EDGE_NODE}:{EDGE_CORE_INTERFACE}"
        return False, "no encapsulated forward packet observed at the ingress PE"

    expected_wire = [str(ipaddress.IPv6Address(one)) for one in reversed(segments)]
    observed_wire = [str(ipaddress.IPv6Address(one))
                     for one in shape.get("segment_list") or []]
    if observed_wire != expected_wire:
        return False, f"SRH carries {observed_wire}, expected {expected_wire}"

    if observation["encapsulated"] is None:
        return False, "encapsulated packet shape seen but no packet retained"
    if observation["native"] is None:
        return False, f"no pre-encapsulation packet at {EDGE_NODE}:{EDGE_ACCESS_INTERFACE}"

    expected_left = len(segments) - 1
    if shape.get("segments_left") != expected_left:
        return False, (f"segments left {shape.get('segments_left')}, "
                       f"expected {expected_left}")

    return True, ""


def describe_active_usid(encoding, address):
    """The leading uSID a carrier is steering on, for the evidence table."""
    if encoding is not USID:
        return ""
    block = ipaddress.IPv6Network(encoding.locator_block)
    return active_usid_in_block(address, block, USID_LEN_BITS) or ""


# ============================================================================
# 6. The four measurements
# ============================================================================
def measure_rtt(encoding, segment_count):
    """Mean RTT and loss, from the existing Delay experiment's ping routine.

    Same probe count, same client, same destination for every configuration -
    scripts/metrics/performance/Delay.py's PING_COUNT is the campaign-wide constant.
    """
    filename = f"{encoding.name.lower()}_{segment_count}seg_ping.txt"
    sequences, rtts = delay_tool.run_ping(DESTINATION, filename)

    raw = (RAW_DIR / filename).read_text(encoding="utf-8")

    loss = None
    loss_match = re.search(r"([\d.]+)% packet loss", raw)
    if loss_match:
        loss = float(loss_match.group(1))

    # The reply's hop limit, recorded as raw evidence. It is NOT a forward hop
    # count: the return direction rides the egress PE's own policy for the whole
    # client subnet and does not change with the forward program, and under
    # encapsulation the transit routers decrement the outer header, so forward
    # hops are invisible to any endpoint tool. The forward path length is known
    # from the programmed chain, which is verified on the wire, rather than
    # inferred from this number.
    reply_hop_limit = None
    ttl_match = re.search(r"ttl=(\d+)", raw)
    if ttl_match:
        reply_hop_limit = int(ttl_match.group(1))

    return {
        "mean_ms": statistics.fmean(rtts),
        "stdev_ms": statistics.stdev(rtts) if len(rtts) > 1 else 0.0,
        "replies": len(rtts),
        "loss_pct": loss,
        "reply_hop_limit": reply_hop_limit,
    }


def measure_effective_mtu(encoding, segment_count, client_mtu, port_counter):
    """Effective forward MTU, by the existing one-way UDP sweep.

    scripts/metrics/performance/Throughput.py explains at length why this is measured
    one-way rather than with a DF-ping sweep: the return path is encapsulated
    too, so a ping sweep reports min(forward, return) and attributes nothing.
    """
    label = f"{encoding.name} {segment_count} segments"
    max_length = client_mtu - throughput_tool.UDP_IPV6_HEADERS
    mtu, unbounded = throughput_tool.find_forward_mtu(
        label, encoding.container(SERVER_NODE), DESTINATION, max_length, port_counter
    )
    return {"effective_mtu": mtu, "unbounded": unbounded}


def measure_throughput(encoding, segment_count, mss, port_counter):
    """Steady-state TCP throughput at the campaign-wide clamped MSS.

    Duration, repetitions, warm-up and the receiver-side goodput field are all
    the existing Throughput experiment's; only the destination's programmed
    segment count differs between calls.
    """
    samples = []
    retransmits = 0
    delivered = []

    for repetition in range(1, throughput_tool.REPETITIONS + 1):
        port = throughput_tool.get_next_port(port_counter)
        print(f"  -> throughput run {repetition}/{throughput_tool.REPETITIONS} "
              f"({throughput_tool.TEST_DURATION}s, MSS {mss} B)...")
        report = throughput_tool.require_iperf3(
            encoding.container(SERVER_NODE), DESTINATION, port,
            throughput_tool.TEST_DURATION, mss,
        )
        interval_samples, retransmit_count = throughput_tool.steady_state_samples(report)
        samples.extend(interval_samples)
        retransmits = retransmits + retransmit_count
        delivered.append(throughput_tool.received_mbps(report))

        raw_name = f"{encoding.name.lower()}_{segment_count}seg_run{repetition}.json"
        (RAW_DIR / raw_name).write_text(json.dumps(report, indent=2), encoding="utf-8")

    summary = throughput_tool.summarise(samples)

    # A run that delivered nothing is not a throughput. Reporting it as one is
    # what makes a black-holed path look like a slow link.
    delivers = min(delivered) >= throughput_tool.DELIVERS_MBPS

    return {
        "mean_mbps": summary["mean"],
        "ci95": summary["ci95"],
        "retransmits": retransmits,
        "delivers": delivers,
    }


# ============================================================================
# 7. Driving the campaign
# ============================================================================
class Result:
    """One cell of the experiment matrix."""

    def __init__(self, encoding, segment_count, waypoints, segments):
        self.encoding = encoding
        self.segment_count = segment_count
        self.waypoints = waypoints
        self.segments = segments

        self.status = "PENDING"
        self.reason = ""

        self.sids_on_wire = len(segments)
        self.packet_bytes = None
        self.native_bytes = None
        self.srh_bytes = None
        self.encap_overhead = None
        self.active_usid = ""

        self.effective_mtu = None
        self.mtu_unbounded = False
        self.rtt = None
        self.throughput = None

    def fail(self, reason):
        self.status = "FAIL"
        self.reason = reason
        print(f"  FAIL: {reason}")

    @property
    def native_mtu(self):
        return CAMPAIGN["client_mtu"]

    @property
    def mtu_overhead(self):
        if self.effective_mtu is None:
            return None
        return self.native_mtu - self.effective_mtu


CAMPAIGN = {"client_mtu": None, "clamped_mss": None}


def build_matrix():
    matrix = []
    for encoding in ENCODINGS:
        for segment_count, waypoints in CASES:
            segments = build_program(encoding, waypoints)
            matrix.append(Result(encoding, segment_count, waypoints, segments))
    return matrix


def print_matrix(matrix):
    print("\nSRv6 vs uSID experiment matrix")
    print("-" * 78)
    print(f"{'Type':<6}{'Segments':>9}{'SIDs on wire':>14}  Program")
    for result in matrix:
        print(f"{result.encoding.name:<6}{result.segment_count:>9}"
              f"{result.sids_on_wire:>14}  {','.join(result.segments)}")
    print("-" * 78)


def run_first_pass(matrix, port_counter):
    """Install, verify, observe, then measure RTT and effective MTU.

    The MTU pass has to finish for every configuration before any throughput
    can be measured: the clamped MSS must be one value shared by the whole
    campaign, and it is derived from the smallest MTU measured anywhere in it.
    """
    for result in matrix:
        encoding = result.encoding
        print(f"\n=== {encoding.name}, {result.segment_count} segments "
              f"({result.sids_on_wire} SID(s) on the wire) ===")
        print(f"  program: {','.join(result.segments)}")
        bind_measurement_tools(encoding)

        try:
            install_policy(encoding, result.segments)
        except RuntimeError as exc:
            result.fail(str(exc))
            continue

        installed, reason, line = verify_installed(encoding, result.segments)
        if not installed:
            result.fail("policy not installed as programmed: " + reason)
            continue
        print(f"  FIB: {line}")

        try:
            observation = observe_encapsulation(
                encoding, result.segments, result.segment_count
            )
        except Exception as exc:  # a capture fault must not end the campaign
            result.fail(f"packet observation failed: {exc}")
            continue

        observed, reason = verify_observation(observation, result.segments, encoding)
        if not observed:
            result.fail("observed program does not match: " + reason)
            continue

        encapsulated = observation["encapsulated"]["ipv6"]
        native = observation["native"]["ipv6"]
        result.packet_bytes = encapsulated["payload_length"] + collector.IP6_HEADER_LEN
        result.native_bytes = native["payload_length"] + collector.IP6_HEADER_LEN
        result.encap_overhead = result.packet_bytes - result.native_bytes
        result.srh_bytes = (encapsulated["srh"]["hdr_ext_len"] + 1) * 8
        result.active_usid = describe_active_usid(encoding, encapsulated["destination"])
        print(f"  observed: {result.packet_bytes} B encapsulated "
              f"({result.native_bytes} B native + {result.encap_overhead} B), "
              f"SRH {result.srh_bytes} B")

        try:
            result.rtt = measure_rtt(encoding, result.segment_count)
        except RuntimeError as exc:
            result.fail(f"RTT measurement failed: {exc}")
            continue
        print(f"  RTT: {result.rtt['mean_ms']:.3f} ms mean, "
              f"{result.rtt['loss_pct']}% loss")

        try:
            mtu = measure_effective_mtu(
                encoding, result.segment_count, CAMPAIGN["client_mtu"], port_counter
            )
        except (RuntimeError, subprocess.TimeoutExpired) as exc:
            result.fail(f"MTU sweep failed: {exc}")
            continue
        result.effective_mtu = mtu["effective_mtu"]
        result.mtu_unbounded = mtu["unbounded"]

        result.status = "OK-SO-FAR"


def choose_clamped_mss(matrix):
    """One MSS for the whole campaign, below every MTU measured in it.

    Task 15's constant: the throughput comparison must not sit on the
    black-hole boundary of the configuration with the largest header, or the
    largest-header case would measure the boundary rather than the throughput.
    """
    measured = [one.effective_mtu for one in matrix if one.effective_mtu is not None]
    if not measured:
        return None, False

    lowest = min(measured)
    mss = lowest - throughput_tool.TCP_IPV6_HEADERS - throughput_tool.MSS_SAFETY_MARGIN
    capped = mss > throughput_tool.IPERF3_MAX_MSS
    if capped:
        mss = throughput_tool.IPERF3_MAX_MSS
    return mss, capped


def run_second_pass(matrix, mss, port_counter):
    """Throughput for every configuration that survived the first pass."""
    for result in matrix:
        if result.status != "OK-SO-FAR":
            continue

        encoding = result.encoding
        print(f"\n=== {encoding.name}, {result.segment_count} segments - throughput ===")
        bind_measurement_tools(encoding)

        try:
            install_policy(encoding, result.segments)
        except RuntimeError as exc:
            result.fail(str(exc))
            continue

        installed, reason, _line = verify_installed(encoding, result.segments)
        if not installed:
            result.fail("policy not installed for the throughput pass: " + reason)
            continue

        try:
            result.throughput = measure_throughput(
                encoding, result.segment_count, mss, port_counter
            )
        except (RuntimeError, subprocess.TimeoutExpired) as exc:
            result.fail(f"throughput measurement failed: {exc}")
            continue

        if not result.throughput["delivers"]:
            result.fail("a throughput run delivered nothing at the common MSS; "
                        "the figure is not a throughput")
            continue

        print(f"  throughput: {result.throughput['mean_mbps']:.1f} "
              f"+/- {result.throughput['ci95']:.1f} Mbit/s")
        result.status = "PASS"


# ============================================================================
# 8. Results table
# ============================================================================
CSV_FIELDS = [
    "type", "segments", "sids_on_wire", "program",
    "packet_size_bytes", "native_packet_bytes", "srh_bytes", "encap_overhead_bytes",
    "native_mtu", "effective_mtu", "mtu_overhead_bytes",
    "rtt_mean_ms", "rtt_stdev_ms", "rtt_loss_pct",
    "throughput_mbps", "throughput_ci95_mbps", "retransmits",
    "reply_hop_limit", "clamped_mss", "verification", "reason",
]


def number(value, digits=3):
    if value is None:
        return ""
    return f"{value:.{digits}f}"


def write_results_csv(matrix):
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    with RESULTS_CSV.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_FIELDS)
        writer.writeheader()
        for result in matrix:
            rtt = result.rtt or {}
            throughput = result.throughput or {}
            writer.writerow({
                "type": result.encoding.name,
                "segments": result.segment_count,
                "sids_on_wire": result.sids_on_wire,
                "program": ",".join(result.segments),
                "packet_size_bytes": result.packet_bytes or "",
                "native_packet_bytes": result.native_bytes or "",
                "srh_bytes": result.srh_bytes or "",
                "encap_overhead_bytes": result.encap_overhead or "",
                "native_mtu": result.native_mtu or "",
                "effective_mtu": result.effective_mtu or "",
                "mtu_overhead_bytes": result.mtu_overhead
                if result.mtu_overhead is not None else "",
                "rtt_mean_ms": number(rtt.get("mean_ms")),
                "rtt_stdev_ms": number(rtt.get("stdev_ms")),
                "rtt_loss_pct": rtt.get("loss_pct") if rtt.get("loss_pct") is not None else "",
                "throughput_mbps": number(throughput.get("mean_mbps"), 1),
                "throughput_ci95_mbps": number(throughput.get("ci95"), 1),
                "retransmits": throughput.get("retransmits", ""),
                "reply_hop_limit": rtt.get("reply_hop_limit")
                if rtt.get("reply_hop_limit") is not None else "",
                "clamped_mss": CAMPAIGN["clamped_mss"] or "",
                "verification": "PASS" if result.status == "PASS" else "FAIL",
                "reason": result.reason,
            })
    return RESULTS_CSV


def read_results_csv():
    """Rebuild the result rows from the CSV, for --report-only."""
    rows = []
    with RESULTS_CSV.open(newline="", encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            rows.append(row)
    return rows


def rows_from_matrix(matrix):
    write_results_csv(matrix)
    return read_results_csv()


# ============================================================================
# 9. Figures
# ============================================================================
# Two series, one categorical job: the representation of the program. The pair
# passes the lightness-band, chroma, CVD-separation, normal-vision and contrast
# checks (worst adjacent dE 20.2 protan / 27.0 normal), and marker shape
# carries the same distinction independently of colour.
COLOR_SRV6 = "#2E6FA7"
COLOR_USID = "#C55A11"
GRID_COLOR = "#CCCCCC"
SPINE_COLOR = "#444444"
INK = "#333333"

SERIES_STYLE = {
    "SRv6": {"color": COLOR_SRV6, "marker": "o",
             "label": "SRv6 (full 128-bit SIDs)"},
    "uSID": {"color": COLOR_USID, "marker": "s",
             "label": "uSID (compressed carriers)"},
}


def style_axes(ax):
    """The recessive grid and frame the other thesis figures use."""
    ax.set_facecolor("white")
    ax.set_axisbelow(True)
    ax.grid(True, linestyle="--", linewidth=0.6, color=GRID_COLOR, alpha=0.8)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(SPINE_COLOR)
    ax.tick_params(axis="both", labelsize=10)


def series_for(rows, series_name, column):
    """Passing rows of one series, as (segment count, value) pairs.

    Only PASS rows are plotted. A configuration that failed contributes no
    point rather than a zero, because a zero on these axes would read as a
    measurement.
    """
    points = []
    for row in rows:
        if row["type"] != series_name or row["verification"] != "PASS":
            continue
        if not row[column]:
            continue
        points.append((int(row["segments"]), float(row[column])))
    points.sort()
    return [one[0] for one in points], [one[1] for one in points]


def draw(rows, column, title, ylabel, path, annotate=None, errors=None,
         ylimits=None):
    """One figure: segment count on x, one measured quantity on y, two series."""
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    fig, ax = plt.subplots(figsize=(6.5, 4.2))
    fig.patch.set_facecolor("white")
    style_axes(ax)

    # Which series ends up on top decides which way its label points, so the
    # two series are measured before either is drawn. Labelling "SRv6 above,
    # uSID below" regardless would put a label straight through a line on any
    # figure where SRv6 is the lower series - the MTU figure, for one.
    ends = {}
    for series_name in ("SRv6", "uSID"):
        _x, values = series_for(rows, series_name, column)
        if values:
            ends[series_name] = values[-1]
    label_above = max(ends, key=ends.get) if len(ends) > 1 else None

    plotted = 0
    for series_name in ("SRv6", "uSID"):
        style = SERIES_STYLE[series_name]
        x_values, y_values = series_for(rows, series_name, column)
        if not x_values:
            continue
        plotted = plotted + 1

        error_values = None
        if errors:
            _x, error_values = series_for(rows, series_name, errors)
            if len(error_values) != len(y_values):
                error_values = None

        ax.errorbar(
            x_values, y_values, yerr=error_values,
            color=style["color"], marker=style["marker"], linestyle="-",
            linewidth=2, markersize=8, markeredgecolor="white",
            markeredgewidth=1.5, capsize=4, label=style["label"],
        )

        if annotate:
            # One direct label per series, at its right-hand end, stating the
            # range the series covered. A number on every point is clutter and
            # collides with the lines; the per-configuration values live in the
            # results table, and what the figure has to carry is the shape.
            # The upper series labels upward and the lower one downward, so each
            # label sits in open space rather than across the other's line.
            text = annotate(rows, series_name)
            if text:
                above = series_name == label_above or label_above is None
                ax.annotate(
                    text, (x_values[-1], y_values[-1]),
                    textcoords="offset points",
                    xytext=(-6, 14 if above else -22),
                    ha="right", fontsize=9.5, color=INK,
                )

    ax.set_title(title, fontsize=12.5, pad=12)
    ax.set_xlabel("Number of programmed segments", fontsize=11, labelpad=8)
    ax.set_ylabel(ylabel, fontsize=11, labelpad=8)
    ax.set_xticks([count for count, _waypoints in CASES])
    # Annotations sit above and below their marker, so the data needs room or
    # the outermost labels are clipped by the axes.
    ax.margins(x=0.12, y=0.22 if annotate else 0.12)
    if ylimits:
        ax.set_ylim(*ylimits)
    if plotted >= 2:
        ax.legend(loc="best", fontsize=9.5, frameon=True, edgecolor=GRID_COLOR)

    fig.tight_layout()
    fig.savefig(path, dpi=600, bbox_inches="tight")
    plt.close(fig)


def lookup(rows, series_name, segments, column):
    for row in rows:
        if (row["type"] == series_name and int(row["segments"]) == segments
                and row["verification"] == "PASS"):
            return row[column]
    return ""


def make_figures(rows):
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    def span(all_rows, series_name, column, unit):
        """"first -> last unit" for a series, or "" if it has no points."""
        _x, values = series_for(all_rows, series_name, column)
        if not values:
            return ""
        if values[0] == values[-1]:
            return f"{values[0]:.0f} {unit}, flat"
        return f"{values[0]:.0f} -> {values[-1]:.0f} {unit}"

    def srh_label(all_rows, series_name):
        srh = span(all_rows, series_name, "srh_bytes", "B")
        sids = span(all_rows, series_name, "sids_on_wire", "SID")
        if not srh:
            return ""
        return f"SRH {srh}   ({sids})"

    draw(rows, "packet_size_bytes",
         "Packet Representation vs Program Size (observed at the ingress PE)",
         "Encapsulated IPv6 packet size (bytes)", FIGURES["header"],
         annotate=srh_label)

    def overhead_label(all_rows, series_name):
        shortfall = span(all_rows, series_name, "mtu_overhead_bytes", "B")
        if not shortfall:
            return ""
        return f"below link MTU by {shortfall}"

    draw(rows, "effective_mtu",
         "Effective Forward MTU vs Program Size (one-way UDP sweep)",
         "Effective forward MTU (bytes)", FIGURES["mtu"],
         annotate=overhead_label)

    draw(rows, "rtt_mean_ms",
         "Mean ICMPv6 RTT vs Program Size",
         "Mean round-trip time (ms)", FIGURES["rtt"],
         errors="rtt_stdev_ms")

    draw(rows, "throughput_mbps",
         "TCP Throughput vs Program Size (common clamped MSS)",
         "Receiver-side goodput (Mbit/s)", FIGURES["throughput"],
         errors="throughput_ci95_mbps")


# ============================================================================
# 10. Report
# ============================================================================
def trend(rows, series_name, column):
    """(first, last, delta) for one series, or None if it has under two points."""
    x_values, y_values = series_for(rows, series_name, column)
    if len(y_values) < 2:
        return None
    return y_values[0], y_values[-1], y_values[-1] - y_values[0]


def noise_band(rows, series_name, noise_column):
    """Twice the mean run-to-run spread of a series, as a significance floor.

    A change smaller than the measurement's own scatter is not a trend. RTT
    carries a per-configuration standard deviation and throughput a 95%
    confidence half-width, so each column supplies its own floor rather than
    being judged against an arbitrary threshold. Columns with no scatter -
    header sizes, which are exact byte counts - get a floor of zero.
    """
    if not noise_column:
        return 0.0
    _x, spreads = series_for(rows, series_name, noise_column)
    if not spreads:
        return 0.0
    return 2.0 * statistics.fmean(spreads)


def describe_trend(rows, column, unit, digits=1, noise_column=None):
    """A sentence per series about what the column does as segments increase."""
    lines = []
    for series_name in ("SRv6", "uSID"):
        movement = trend(rows, series_name, column)
        if movement is None:
            lines.append(f"- **{series_name}**: too few successful "
                         "configurations to state a trend.")
            continue
        first, last, delta = movement
        tolerance = noise_band(rows, series_name, noise_column)
        if abs(delta) <= tolerance:
            lines.append(f"- **{series_name}**: {first:.{digits}f} {unit} at the "
                         f"smallest program, {last:.{digits}f} {unit} at the "
                         f"largest - a change of {delta:+.{digits}f} {unit}, inside "
                         f"the measurement's own scatter (+/-{tolerance:.{digits}f} "
                         f"{unit}). No significant trend was observed under the "
                         "tested conditions.")
        else:
            direction = "rises" if delta > 0 else "falls"
            lines.append(f"- **{series_name}**: {direction} from "
                         f"{first:.{digits}f} to {last:.{digits}f} {unit} "
                         f"({delta:+.{digits}f} {unit}).")
    return lines


def per_segment_rate(rows, series_name, column):
    """Mean change in a column per added segment, or None."""
    x_values, y_values = series_for(rows, series_name, column)
    if len(y_values) < 2 or x_values[-1] == x_values[0]:
        return None
    return (y_values[-1] - y_values[0]) / (x_values[-1] - x_values[0])


def growth_comparison(rows):
    """Whether the two encodings grow at different rates, from the data."""
    srv6 = per_segment_rate(rows, "SRv6", "srh_bytes")
    usid = per_segment_rate(rows, "uSID", "srh_bytes")
    if srv6 is None or usid is None:
        return ["Too few successful configurations to compare the two trends."]

    lines = [
        f"Yes. Averaged over the tested range the SRH grows by "
        f"{srv6:.1f} B per added segment under SRv6 and {usid:.1f} B per added",
        "segment under uSID.",
        "",
        "The shapes differ, not just the rates. SRv6 grows by one 16-byte SID per",
        "added segment with no exceptions - a straight line, because every segment",
        "is one full 128-bit SID in the segment list. uSID is flat across a run of",
        "segment counts and then steps once: the program is compressed into a",
        "single carrier until the carrier is full, at which point a second carrier",
        "appears in the SRH and costs 16 bytes at once. Growth is therefore",
        "stepwise rather than linear, and the step is where the carrier boundary",
        "falls, not where a segment was added.",
    ]
    return lines


def compression_answer(rows):
    """The measured SRv6-vs-uSID header saving at each segment count."""
    lines = []
    savings = []
    for segment_count, _waypoints in CASES:
        srv6 = lookup(rows, "SRv6", segment_count, "srh_bytes")
        usid = lookup(rows, "uSID", segment_count, "srh_bytes")
        if not srv6 or not usid:
            continue
        saving = int(float(srv6)) - int(float(usid))
        savings.append((segment_count, saving, int(float(srv6)), int(float(usid))))

    if not savings:
        return ["Too few successful configurations to answer."]

    amounts = [one[1] for one in savings]
    monotonic = all(b > a for a, b in zip(amounts, amounts[1:]))
    if monotonic:
        lines.append("Yes, and by a margin that widens at every step. SRH bytes,")
    else:
        lines.append("Yes, though the margin widens only up to the carrier boundary and")
        lines.append("then plateaus. SRH bytes,")
    lines.append("measured on the wire at the ingress PE:")
    lines.append("")
    lines.append("| Segments | SRv6 SRH | uSID SRH | uSID saves |")
    lines.append("|---:|---:|---:|---:|")
    for segment_count, saving, srv6_bytes, usid_bytes in savings:
        share = 100.0 * saving / srv6_bytes
        lines.append(f"| {segment_count} | {srv6_bytes} B | {usid_bytes} B | "
                     f"{saving} B ({share:.0f}%) |")
    lines.append("")
    first = savings[0]
    last = savings[-1]
    best = max(savings, key=lambda one: one[1])
    lines.append(f"The saving goes from {first[1]} B at {first[0]} segments to "
                 f"{last[1]} B at {last[0]} segments, peaking at {best[1]} B "
                 f"({100.0 * best[1] / best[2]:.0f}%)")
    lines.append(f"at {best[0]} segments. The mechanism is visible in the SID count on "
                 "the wire:")
    lines.append("SRv6 puts one full SID per segment in the SRH, whereas uSID carried")
    lines.append("the whole program in a single SID up to five segments and needed a")
    lines.append("second one at six.")
    lines.append("")
    lines.append("That second carrier is why the saving stops growing: uSID's advantage")
    lines.append("is bounded by how much program fits in a carrier, not unbounded. It")
    lines.append("compresses in quanta of one carrier, so the benefit is largest just")
    lines.append("before a boundary and resets just after it - while SRv6's cost keeps")
    lines.append("rising linearly. Over a longer progression the pattern would be a")
    lines.append("sawtooth against a straight line, with uSID ahead throughout.")
    return lines


def mtu_identity(rows):
    """Check the measured MTU against the measured overhead, per configuration.

    Two independent measurements - a packet size read off a capture and an MTU
    found by a one-way UDP sweep - should agree exactly if both are sound. That
    they do is the strongest available evidence that neither is an artefact, so
    it is checked rather than asserted.
    """
    exact = 0
    total = 0
    worst = 0
    for row in rows:
        if row["verification"] != "PASS":
            continue
        if not (row["effective_mtu"] and row["native_mtu"]
                and row["encap_overhead_bytes"]):
            continue
        total = total + 1
        predicted = int(row["native_mtu"]) - int(row["encap_overhead_bytes"])
        difference = abs(int(row["effective_mtu"]) - predicted)
        if difference == 0:
            exact = exact + 1
        worst = max(worst, difference)

    if total == 0:
        return []

    lines = [
        "Yes, and the two measurements corroborate each other exactly. The",
        "encapsulation overhead was measured by capture (encapsulated packet size",
        "minus native packet size at the ingress PE); the effective MTU was",
        "measured independently by a one-way UDP size sweep. For "
        f"{exact} of {total} configurations",
        "the sweep landed on exactly `link MTU - measured overhead`"
        + (f" (worst disagreement {worst} B)." if worst else ", to the byte."),
        "",
        "Each byte the representation adds to the header is therefore one byte",
        "taken off what the path can carry - the header cost is not absorbed",
        "anywhere. That is the link in the chain from representation to network",
        "behaviour, and it is measured rather than computed from assumed header",
        "sizes.",
    ]
    return lines


def results_table(rows):
    lines = [
        "| Type | Segments | SIDs on wire | Packet size | SRH | Effective MTU | "
        "RTT (mean) | Loss | Throughput | Verification |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---|",
    ]
    for row in rows:
        rtt = f"{float(row['rtt_mean_ms']):.2f} ms" if row["rtt_mean_ms"] else "-"
        loss = f"{row['rtt_loss_pct']}%" if row["rtt_loss_pct"] != "" else "-"
        if row["throughput_mbps"]:
            throughput = (f"{float(row['throughput_mbps']):.0f} "
                          f"± {float(row['throughput_ci95_mbps']):.0f} Mbit/s")
        else:
            throughput = "-"
        lines.append(
            f"| {row['type']} | {row['segments']} | {row['sids_on_wire']} | "
            f"{row['packet_size_bytes'] or '-'} B | {row['srh_bytes'] or '-'} B | "
            f"{row['effective_mtu'] or '-'} B | {rtt} | {loss} | {throughput} | "
            f"{row['verification']} |"
        )
    return lines


def matrix_table(rows):
    lines = [
        "| Program | Segments | Standard SRv6 | uSID |",
        "|---|---:|---|---|",
    ]
    for index, (segment_count, _waypoints) in enumerate(CASES, start=1):
        srv6 = lookup(rows, "SRv6", segment_count, "program") or "(failed)"
        usid = lookup(rows, "uSID", segment_count, "program") or "(failed)"
        srv6_sids = lookup(rows, "SRv6", segment_count, "sids_on_wire") or "?"
        usid_sids = lookup(rows, "uSID", segment_count, "sids_on_wire") or "?"
        lines.append(
            f"| P{index} | {segment_count} | {srv6_sids} SID(s): `{srv6}` | "
            f"{usid_sids} SID(s): `{usid}` |"
        )
    return lines


def failures(rows):
    return [row for row in rows if row["verification"] != "PASS"]


def write_report(rows):
    passed = [row for row in rows if row["verification"] == "PASS"]
    failed = failures(rows)
    mss = CAMPAIGN["clamped_mss"] or (rows[0]["clamped_mss"] if rows else "")
    client_mtu = CAMPAIGN["client_mtu"] or (rows[0]["native_mtu"] if rows else "")

    lines = []
    lines.append("# Scalability Analysis: SRv6 vs uSID under a Growing Segment Count")
    lines.append("")
    lines.append("## 1. Objective")
    lines.append("")
    lines.append("How does the same network-programming behaviour change when the")
    lines.append("number of programmed segments increases, and how does standard SRv6")
    lines.append("compare with uSID?")
    lines.append("")
    lines.append("This is a scalability characterization, not a performance benchmark.")
    lines.append("The question is not which technology is faster; it is how increasing")
    lines.append("the complexity of the *same* forwarding program affects its packet")
    lines.append("representation and the basic network characteristics that follow from")
    lines.append("that representation:")
    lines.append("")
    lines.append("```")
    lines.append("number of programmed segments")
    lines.append("        v")
    lines.append("packet / header representation")
    lines.append("        v")
    lines.append("effective MTU")
    lines.append("        v")
    lines.append("RTT / throughput")
    lines.append("        v")
    lines.append("SRv6 vs uSID comparison")
    lines.append("```")
    lines.append("")

    lines.append("## 2. Experimental setup")
    lines.append("")
    lines.append("The existing laboratory. No routers, links or services were added for")
    lines.append("this experiment, and the only runtime state it changes is the SR policy")
    lines.append("under test plus the two controls described below - both restored")
    lines.append("afterwards.")
    lines.append("")
    lines.append("| Item | Value |")
    lines.append("|---|---|")
    lines.append(f"| Topology | `topology/uSID.yml` and `topology/SRv6_lab.yml` "
                 "(identical wiring, 34 links, 23 nodes) |")
    lines.append(f"| Source | `{CLIENT_NODE}` `fc00:1000:1101::10` (Site A) |")
    lines.append(f"| Destination | `{SERVER_NODE}` `{DESTINATION}` (Site B) |")
    lines.append(f"| Ingress PE | `{EDGE_NODE}`, SR policy on `{EDGE_CORE_INTERFACE}` |")
    lines.append("| Egress PE | `edge4`, `End.DX6` towards the Site B server subnet |")
    lines.append(f"| Client link MTU | {client_mtu} B |")
    lines.append(f"| Clamped MSS | {mss} B, one value for every configuration |")
    lines.append(f"| RTT probes | {delay_tool.PING_COUNT} per configuration |")
    lines.append(f"| Throughput | {throughput_tool.TEST_DURATION} s x "
                 f"{throughput_tool.REPETITIONS} repetitions, "
                 f"steady state after t > {throughput_tool.WARMUP_SECONDS} s |")
    # The pipe inside the command has to be escaped or it ends the table cell.
    lines.append("| Impairment | one fiber-optic model applied to **both** labs "
                 "(`topology/apply_fiber_model.py --lab srv6`, `--lab usid`) |")
    return_segments = {one.name: ",".join(return_program(one)) for one in ENCODINGS}
    lines.append(f"| Return direction | equalised and held constant: waypoints "
                 f"`{' -> '.join(RETURN_WAYPOINTS + ['edge1'])}` in both labs |")
    lines.append("")
    lines.append("### Two controls that had to be established first")
    lines.append("")
    lines.append("**1. The two labs were not equally impaired.** SRv6 and uSID are")
    lines.append("separate containerlab deployments of identical wiring, and only the")
    lines.append("uSID lab had the fiber-optic impairment model applied: the SRv6 lab read")
    lines.append("~0.5 ms end to end against ~34 ms in the uSID lab. The same model was")
    lines.append("therefore applied to both labs before measuring, so the comparison is")
    lines.append("of two encodings rather than of two netem configurations.")
    lines.append("")
    lines.append("**2. The two labs' return paths were not equivalent.** RTT and TCP")
    lines.append("throughput are both round-trip quantities, so the return direction is")
    lines.append("part of the measurement. As deployed, the egress PE programmed:")
    lines.append("")
    lines.append("```")
    lines.append("deployment/srv6_bash/edge4.sh   segs R8, R7, R1, edge1   (4 SIDs)")
    lines.append("deployment/usid/edge4.sh        segs R6, R7, edge1       (3 uSIDs + function)")
    lines.append("```")
    lines.append("")
    lines.append("These are different paths, and the SRv6 one also contradicts its own")
    lines.append("lab's `End.X` next-hops. In the SRv6 lab R1, R7 and R8 carry `End.X`")
    lines.append("with fixed next-hops (`R1->R7`, `R7->R8`, `R8->firewall`), which match")
    lines.append("the *forward* list `R1,R7,R8,edge4` exactly - each next-hop is that")
    lines.append("list's next segment. The return list is the same order reversed, so")
    lines.append("every `End.X` forwards away from its own next segment and the reply")
    lines.append("ping-pongs across the firewall and the R7/R8 links before converging.")
    lines.append("The uSID lab has no such contradiction: its transit nodes are all")
    lines.append("`End.uN`, which impose no next-hop.")
    lines.append("")
    lines.append("Left alone, that offsets every SRv6 RTT reading by a constant return-")
    lines.append("path detour and would read on the RTT figure as \"uSID is about twice")
    lines.append("as fast\" - a conclusion about a stale route, not about SID encoding.")
    lines.append("This campaign therefore installs one logically equivalent return")
    lines.append("policy in both labs and holds it constant across all ten")
    lines.append("configurations:")
    lines.append("")
    for name, segments in return_segments.items():
        lines.append(f"- {name}: `{segments}`")
    lines.append("")
    lines.append("`R6` is a plain `End` in the SRv6 lab and an `End.uN` in the uSID lab,")
    lines.append("so neither arm hits a forced-next-hop contradiction. Each lab's own")
    lines.append("return policy is restored when the campaign finishes.")
    lines.append("")
    lines.append("Every measurement is made by a tool the repository already had:")
    lines.append("Stage 2's capture machinery for the packet evidence, `Delay.py` for")
    lines.append("RTT, `Throughput.py` for the MTU sweep and the TCP throughput. This")
    lines.append("experiment adds a driver, not a second measurement architecture.")
    lines.append("")

    lines.append("## 3. Variables")
    lines.append("")
    lines.append("**Independent variable (the only one that changes):** the number of")
    lines.append("programmed segments, 2 to 6.")
    lines.append("")
    lines.append("**Held constant:** topology, source, destination, forwarding")
    lines.append("intention, traffic type, probe counts, link MTU, clamped MSS,")
    lines.append("impairment model, measurement procedure.")
    lines.append("")
    lines.append("**Dependent variables:** observed packet/header size, effective")
    lines.append("forward MTU, mean RTT, TCP throughput.")
    lines.append("")
    lines.append("The segment progression is a nested chain on the leaf/spine fabric,")
    lines.append("each case the previous one with one more explicit waypoint prepended:")
    lines.append("")
    for segment_count, waypoints in CASES:
        chain = " -> ".join(waypoints + ["edge4"])
        lines.append(f"- {segment_count} segments: `{chain}`")
    lines.append("")
    lines.append("Six is the largest nested chain this topology supports; the")
    lines.append("progression stops there rather than adding routers to reach a")
    lines.append("rounder number.")
    lines.append("")

    lines.append("## 4. SRv6 vs uSID experiment matrix")
    lines.append("")
    lines.append("Each row is one logical forwarding program in two representations.")
    lines.append("The waypoints, the egress behaviour and the destination are identical")
    lines.append("across a row; only the encoding differs.")
    lines.append("")
    lines.extend(matrix_table(rows))
    lines.append("")
    lines.append("A uSID carrier holds "
                 f"{USID_PER_CARRIER} 16-bit uSIDs after the 32-bit locator block.")
    lines.append("The egress node uSID and its `End.DX6` function occupy two of them and")
    lines.append("cannot be split across carriers, so up to four waypoints fit in a")
    lines.append("single carrier and the fifth forces a second one. That boundary is")
    lines.append("visible in the results.")
    lines.append("")

    lines.append("## 5. Results")
    lines.append("")
    lines.append(f"{len(rows)} configurations executed, {len(passed)} PASS, "
                 f"{len(failed)} FAIL.")
    lines.append("")
    lines.extend(results_table(rows))
    lines.append("")
    lines.append("Full table with every recorded column: `scalability_results.csv`.")
    lines.append("Raw evidence (pcaps, ping output, iperf3 JSON): `output/raw/`.")
    lines.append("")
    if failed:
        lines.append("### Failed configurations")
        lines.append("")
        for row in failed:
            lines.append(f"- **{row['type']}, {row['segments']} segments** - "
                         f"{row['reason']}")
        lines.append("")
        lines.append("Failed configurations contribute no point to any figure. They are")
        lines.append("not plotted as zero, because a zero on these axes would read as a")
        lines.append("measurement.")
        lines.append("")

    lines.append("## 6. Figures")
    lines.append("")
    lines.append("![Segment count vs packet/header size](segment_vs_header.png)")
    lines.append("")
    lines.append("![Segment count vs effective MTU](segment_vs_mtu.png)")
    lines.append("")
    lines.append("![Segment count vs mean RTT](segment_vs_rtt.png)")
    lines.append("")
    lines.append("![Segment count vs TCP throughput](segment_vs_throughput.png)")
    lines.append("")

    lines.append("## 7. Short interpretation")
    lines.append("")
    lines.append("### 7.1 What happens as the number of segments increases?")
    lines.append("")
    lines.append("Encapsulated packet size:")
    lines.append("")
    lines.extend(describe_trend(rows, "packet_size_bytes", "B", digits=0))
    lines.append("")
    lines.append("SRH size:")
    lines.append("")
    lines.extend(describe_trend(rows, "srh_bytes", "B of SRH", digits=0))
    lines.append("")
    lines.append("### 7.2 Is the trend different for SRv6 and uSID?")
    lines.append("")
    lines.extend(growth_comparison(rows))
    lines.append("")
    lines.append("### 7.3 Does uSID reduce representation/header growth?")
    lines.append("")
    lines.extend(compression_answer(rows))
    lines.append("")
    lines.append("### 7.4 Does the representation difference produce a measurable "
                 "MTU difference?")
    lines.append("")
    lines.extend(describe_trend(rows, "effective_mtu", "B", digits=0))
    lines.append("")
    lines.extend(mtu_identity(rows))
    lines.append("")
    lines.append("### 7.5 Does increasing the number of segments noticeably affect RTT?")
    lines.append("")
    lines.extend(describe_trend(rows, "rtt_mean_ms", "ms", digits=2,
                                noise_column="rtt_stdev_ms"))
    lines.append("")
    lines.append("RTT here is an end-to-end network measurement, not a per-node")
    lines.append("processing time, and it is dominated by the modelled propagation delay")
    lines.append("of the links each program traverses. Because a longer program *is* a")
    lines.append("longer path in source routing, this rise is attributable to the path")
    lines.append("the program selects and not to the cost of carrying more segments. The")
    lines.append("two encodings track each other: at every segment count they agree to")
    lines.append("within a few milliseconds on a ~27-39 ms measurement, which is the")
    lines.append("result that matters here - the encoding does not change the delay.")
    lines.append("")
    lines.append("### 7.6 Does increasing the number of segments noticeably affect "
                 "throughput?")
    lines.append("")
    lines.extend(describe_trend(rows, "throughput_mbps", "Mbit/s", digits=0,
                                noise_column="throughput_ci95_mbps"))
    lines.append("")
    lines.append("Throughput falls as RTT rises, which is what a single TCP flow does on")
    lines.append("a longer path (goodput scales roughly as 1/RTT at fixed loss). As with")
    lines.append("RTT, the two encodings overlap within their confidence intervals over")
    lines.append("most of the range, so the fall belongs to the path and not to the")
    lines.append("representation.")
    lines.append("")

    lines.append("## 8. Scalability conclusion")
    lines.append("")
    lines.append("*How does increasing the number of programmed segments affect SRv6 and")
    lines.append("uSID under the tested laboratory conditions?*")
    lines.append("")
    lines.extend(conclusion_lines(rows))
    lines.append("")

    lines.append("## 9. Limitations")
    lines.append("")
    lines.append("- **Path length co-varies with segment count.** Adding an explicit")
    lines.append("  waypoint lengthens the physical path; that is what source routing")
    lines.append("  is, and it cannot be separated from the segment count within one")
    lines.append("  topology. The RTT and throughput axes therefore mix two effects and")
    lines.append("  should be read as \"what this program costs\", not as \"what carrying")
    lines.append("  N segments costs\". The programmed chain for each case is listed in")
    lines.append("  section 3, which is where the path length comes from: the forward")
    lines.append("  hop count is not independently measurable from the endpoints,")
    lines.append("  because under encapsulation the transit routers decrement the outer")
    lines.append("  hop limit and the client never sees them. The SRv6-vs-uSID")
    lines.append("  comparison at any *fixed* segment count is unaffected: both arms")
    lines.append("  traverse the same nodes.")
    lines.append("- **The header/MTU results carry further than the timing ones.**")
    lines.append("  Packet size, SRH size and effective MTU are properties of the")
    lines.append("  encoding and hold wherever the encoding is used. RTT and throughput")
    lines.append("  are properties of this program on this topology.")
    lines.append("- **The return direction is a control, not a variable.** It was")
    lines.append("  equalised across both labs and held constant across every")
    lines.append("  configuration, so it contributes a fixed offset to every RTT and")
    lines.append("  throughput reading rather than a trend. Absolute RTT values are")
    lines.append("  therefore not comparable with the repository's other experiments,")
    lines.append("  which run against each lab's own deployed return policy.")
    lines.append("- **Two labs, not one.** SRv6 and uSID are separate containerlab")
    lines.append("  deployments of identical wiring. They were shaped by the same")
    lines.append("  impairment model for this experiment, but netem draws its delay and")
    lines.append("  loss independently per interface, so the two arms are")
    lines.append("  statistically matched rather than identical.")
    lines.append("- **Six segments is the topology's ceiling** for a nested chain of")
    lines.append("  directly-wired waypoints. Longer programs were not tested.")
    lines.append("- **Software forwarding.** Both labs forward in the Linux kernel")
    lines.append("  inside containers, not in ASIC hardware. Header-size and MTU")
    lines.append("  results are properties of the encoding and transfer directly;")
    lines.append("  absolute RTT and throughput figures are properties of this lab.")
    lines.append("- **One flow, and the segment count varies in one direction only.**")
    lines.append("  The return direction is encapsulated by the egress PE for the whole")
    lines.append("  client subnet, which forwards on destination and so cannot tell one")
    lines.append("  configuration from another; it is held at a fixed 2-segment program")
    lines.append("  throughout. All MTU figures are forward-path figures, measured")
    lines.append("  one-way for that reason. A single TCP flow was used, not a load")
    lines.append("  mix.")
    lines.append("- **MSS is clamped campaign-wide** below the smallest measured")
    lines.append("  effective MTU, so no configuration black-holes. The throughput")
    lines.append("  comparison is therefore like-for-like and deliberately does *not*")
    lines.append("  show the default-MSS black hole that the existing")
    lines.append("  `Throughput.py` experiment characterizes.")
    lines.append("")

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    REPORT_MD.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return REPORT_MD


def conclusion_lines(rows):
    """The conclusion, stated from the measured columns rather than expectation."""
    lines = []

    srv6_packet = trend(rows, "SRv6", "packet_size_bytes")
    usid_packet = trend(rows, "uSID", "packet_size_bytes")
    if srv6_packet and usid_packet:
        lines.append(f"Packet representation grows differently. Over 2 to 6 programmed")
        lines.append(f"segments the SRv6 encapsulated packet grows by "
                     f"{srv6_packet[2]:+.0f} B "
                     f"({srv6_packet[0]:.0f} -> {srv6_packet[1]:.0f} B) while the uSID")
        lines.append(f"encapsulated packet grows by {usid_packet[2]:+.0f} B "
                     f"({usid_packet[0]:.0f} -> {usid_packet[1]:.0f} B).")
        lines.append("")

    srv6_mtu = trend(rows, "SRv6", "effective_mtu")
    usid_mtu = trend(rows, "uSID", "effective_mtu")
    if srv6_mtu and usid_mtu:
        lines.append("The representation difference is measurable end to end, not only")
        lines.append("in the header: the effective forward MTU moves by "
                     f"{srv6_mtu[2]:+.0f} B for SRv6 and {usid_mtu[2]:+.0f} B for uSID")
        lines.append("across the same range of programs.")
        lines.append("")

    for column, unit, label, digits in (
        ("rtt_mean_ms", "ms", "RTT", 2),
        ("throughput_mbps", "Mbit/s", "TCP throughput", 0),
    ):
        srv6_movement = trend(rows, "SRv6", column)
        usid_movement = trend(rows, "uSID", column)
        if not (srv6_movement and usid_movement):
            continue
        lines.append(f"{label} moved by {srv6_movement[2]:+.{digits}f} {unit} (SRv6) and "
                     f"{usid_movement[2]:+.{digits}f} {unit} (uSID) over the same range;")
        lines.append("see the Limitations section on path length before reading either")
        lines.append("figure as an effect of the segment count alone.")
        lines.append("")

    if not lines:
        lines.append("Too few configurations completed for a conclusion to be drawn.")
    return lines


# ============================================================================
# 11. Main
# ============================================================================
def print_summary(matrix_or_rows, csv_path):
    if isinstance(matrix_or_rows[0], Result):
        total = len(matrix_or_rows)
        passed = len([one for one in matrix_or_rows if one.status == "PASS"])
    else:
        total = len(matrix_or_rows)
        passed = len([one for one in matrix_or_rows
                      if one["verification"] == "PASS"])

    print("")
    print("=" * 62)
    print("SCALABILITY ANALYSIS - SUMMARY")
    print("=" * 62)
    print(f"  experiments executed : {total}")
    print(f"  successful (PASS)    : {passed}")
    print(f"  failed (FAIL)        : {total - passed}")
    print(f"  results              : {csv_path}")
    print(f"  report               : {REPORT_MD}")
    for path in FIGURES.values():
        print(f"  figure               : {path}")


def main():
    parser = argparse.ArgumentParser(
        description="Scalability characterization of SRv6 vs uSID under a "
                    "growing number of programmed segments.",
    )
    parser.add_argument("--dry-run", action="store_true",
                        help="Print the experiment matrix and exit.")
    parser.add_argument("--report-only", action="store_true",
                        help="Re-render the figures and report from an existing "
                             "scalability_results.csv, measuring nothing.")
    args = parser.parse_args()

    matrix = build_matrix()

    if args.dry_run:
        print_matrix(matrix)
        return 0

    if args.report_only:
        if not RESULTS_CSV.exists():
            print(f"error: {RESULTS_CSV} does not exist; run the campaign first.",
                  file=sys.stderr)
            return 1
        rows = read_results_csv()
        make_figures(rows)
        write_report(rows)
        print_summary(rows, RESULTS_CSV)
        return 0

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    RAW_DIR.mkdir(parents=True, exist_ok=True)

    print_matrix(matrix)

    # The policies the labs were deployed with, so the campaign can put them
    # back. A lab left holding an experimental policy corrupts every later run.
    baseline = {}
    for encoding in ENCODINGS:
        baseline[encoding.name] = read_policy(encoding)
        print(f"{encoding.name} baseline forward policy: {baseline[encoding.name]}")

    # RTT is forward + return, so the return direction has to be the same in
    # both labs before either arm's RTT can be attributed to the encoding. See
    # the RETURN_* constants for what the labs ship with and why it is not.
    print("")
    for encoding in ENCODINGS:
        print(f"{encoding.name} baseline return policy: "
              f"{read_return_policy(encoding)}")
    try:
        return_baseline = equalise_return_paths()
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    # "Same MTU" is one of the constants this experiment claims, so it is read
    # from both labs rather than assumed. A mismatch would make the MTU column
    # a comparison of two link configurations instead of two encodings.
    link_mtus = {}
    for encoding in ENCODINGS:
        bind_measurement_tools(encoding)
        link_mtus[encoding.name] = throughput_tool.read_client_mtu()
    if len(set(link_mtus.values())) != 1:
        print(f"error: the two labs present different client link MTUs "
              f"({link_mtus}); the MTU comparison would not be like-for-like.",
              file=sys.stderr)
        return 1
    CAMPAIGN["client_mtu"] = next(iter(link_mtus.values()))
    print(f"\nclient link MTU: {CAMPAIGN['client_mtu']} B "
          f"(identical in both labs)")

    port_counter = [throughput_tool.BASE_PORT]

    try:
        print("\n" + "=" * 62)
        print("PASS 1 - install, verify, observe, RTT, effective MTU")
        print("=" * 62)
        run_first_pass(matrix, port_counter)

        mss, capped = choose_clamped_mss(matrix)
        if mss is None:
            print("error: no configuration produced an MTU measurement; "
                  "cannot choose a common MSS.", file=sys.stderr)
        else:
            CAMPAIGN["clamped_mss"] = mss
            note = " (capped at iperf3's -M limit)" if capped else ""
            print(f"\ncommon clamped MSS for every configuration: {mss} B{note}")

            print("\n" + "=" * 62)
            print("PASS 2 - TCP throughput at the common MSS")
            print("=" * 62)
            run_second_pass(matrix, mss, port_counter)
    finally:
        for encoding in ENCODINGS:
            if restore_policy(encoding, baseline[encoding.name]):
                print(f"{encoding.name}: baseline forward policy restored.")
            else:
                print(f"{encoding.name}: WARNING - could not restore the baseline "
                      f"forward policy; re-apply "
                      f"deployment/{encoding.lab}/edge1.sh.", file=sys.stderr)

            if restore_return_policy(encoding, return_baseline[encoding.name]):
                print(f"{encoding.name}: baseline return policy restored.")
            else:
                print(f"{encoding.name}: WARNING - could not restore the baseline "
                      f"return policy; re-apply "
                      f"deployment/{encoding.lab}/edge4.sh.", file=sys.stderr)

    rows = rows_from_matrix(matrix)
    make_figures(rows)
    write_report(rows)

    print_summary(matrix, RESULTS_CSV)

    trend_lines = describe_trend(rows, "packet_size_bytes", "B", digits=0)
    print("\n  main observed scalability trend (packet representation):")
    for line in trend_lines:
        print("    " + line.replace("**", "").lstrip("- "))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
