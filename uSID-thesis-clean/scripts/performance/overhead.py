#!/usr/bin/env python3

import argparse
import csv
import ipaddress
import sys
from pathlib import Path

import yaml

try:
    # pyrefly: ignore [missing-import]
    from scapy.all import rdpcap
    # pyrefly: ignore [missing-import]
    from scapy.layers.inet6 import (
        ICMPv6EchoReply,
        ICMPv6EchoRequest,
        IPv6,
        IPv6ExtHdrSegmentRouting,
    )
except ImportError as e:
    print(f"Scapy with IPv6 SRH support is required. Error: {e}", file=sys.stderr)
    sys.exit(1)


# The NEXT-CSID arithmetic lives in scripts/common/, shared with the stages.
_SCRIPTS_ROOT = Path(__file__).resolve().parents[1]
if str(_SCRIPTS_ROOT) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_ROOT))

from common.usid import active_usid_in_block  # noqa: E402  (path bootstrap first)

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parents[1]
RUNS_DIR = REPO_ROOT / "runs"

# The run directory is the unit this tool reads, exactly as run.sh writes it:
#
#   runs/<id>/observation_plan.yaml          the locator the carrier uses
#   runs/<id>/evidence/evidence_package.yaml the journeys and their captures
#   runs/<id>/evidence/pcaps/*.pcap          the frames measured here
#
# Overhead is a property of one observed run, so it is computed from that run's
# own evidence and written back beside it rather than into a shared output
# folder where two runs would overwrite each other.
PLAN_NAME = "observation_plan.yaml"
EVIDENCE_NAME = "evidence/evidence_package.yaml"
OUTPUT_NAME = "overhead"


# ==========================================
# uSID decoding
# ==========================================
def load_usid_locator(plan):
    """(block_network, node_len) for decoding the active uSID from a DA.

    The carrier is the locator block followed by fixed-width uSIDs; the active
    one is the first uSID after the block. Read from the run's own observation
    plan, so the decoding stays in step with the locator that run deployed.
    """
    block, node_len = None, 16
    routing = (plan.get("environment") or {}).get("routing") or {}

    locator_block = routing.get("locator_block")
    if locator_block:
        try:
            block = ipaddress.IPv6Network(locator_block, strict=False)
        except ValueError:
            block = None

    if routing.get("node_len"):
        node_len = routing["node_len"]
    else:
        # Otherwise take it from the first router that declares one; every
        # locator in a lab shares the geometry, so the first is representative.
        for router in (routing.get("routers") or {}).values():
            locator = (router or {}).get("locator") or {}
            if locator.get("node_len"):
                node_len = locator["node_len"]
                break

    return block, node_len


# The leading uSID a carrier DA is steering on (e.g. '0007'), or None for a
# non-carrier address such as a decapsulated native packet - so the trace renders
# '-' there rather than a bogus uSID. Shared with the stages, so the uSID this
# tool reports for a captured address is the one Stage 3 verified.
active_usid = active_usid_in_block


# ==========================================
# 1. Configuration & Path Handling
# ==========================================
def load_yaml_document(path):
    """Read one of the run's YAML artefacts."""
    with open(path, "r", encoding="utf-8") as handle:
        return yaml.safe_load(handle)


def latest_run(runs_dir=RUNS_DIR):
    """The most recent run directory, or None if none has been recorded.

    run.sh names runs `YYYY-MM-DD_NNN-<mode>`, which sorts chronologically as a
    string, so the last name is the newest run.
    """
    if not runs_dir.is_dir():
        return None
    candidates = [
        path for path in sorted(runs_dir.iterdir())
        if path.is_dir() and (path / EVIDENCE_NAME).exists()
    ]
    return candidates[-1] if candidates else None


def iter_journeys(evidence):
    """The journeys Stage 2 recorded, as a list."""
    journeys = evidence.get("journeys") or []
    if not isinstance(journeys, list):
        raise TypeError("evidence package 'journeys' must be a list")
    return journeys


def journey_nodes(evidence):
    """The capture points to read, taken from the evidence package.

    Stage 2 already recorded which node and interface every pcap came from, so
    the capture points are read rather than reconstructed from a filename
    convention. A capture whose file was never created is skipped here: a point
    that produced no file is Stage 3's business, and an overhead figure should
    not depend on guessing what an absent capture would have held.

    Captures are recorded per interface rather than per direction, so each entry
    carries both directions - which is what an overhead measurement wants, since
    it compares the same frame arriving and leaving.
    """
    nodes = []
    for capture in evidence.get("captures") or []:
        if not capture.get("file_created"):
            continue
        nodes.append(
            {
                "name": capture["node"],
                "interface": capture["interface"],
                "direction": "BOTH",
                "pcap": capture["file"],
            }
        )
    return nodes


def resolve_pcap_path(pcap_file, evidence_path):
    """Resolve a capture's recorded path against the run's evidence directory.

    The evidence package stores `pcaps/<node>_<interface>.pcap`, relative to the
    directory the package itself sits in, so the run stays movable: copy the run
    directory anywhere and the captures still resolve.
    """
    pcap_path = Path(pcap_file)
    if pcap_path.is_absolute():
        return pcap_path
    return Path(evidence_path).resolve().parent / pcap_path


# ==========================================
# 2. & 3. Packet Capture and Parsing
# ==========================================
def extract_packet_fields(packet, packet_number, node_name, interface, direction, journey_id):
    """
    Extracts raw, factual fields from a single packet frame.
    Strictly zero behavioral inference or calculations happen here.
    """
    record = {
        "journey": journey_id,
        "node": node_name,
        "interface": interface,
        "direction": direction,
        "packet_number": packet_number,
        "timestamp": float(packet.time),
        "frame_bytes": len(packet),
        "ipv6_src": None,
        "ipv6_dst": None,
        "hop_limit": None,
        "next_header": None,
        "srh_present": "No",
        "srh_bytes": 0,
        "segments_left": None,
        "icmp_id": None,
        "icmp_seq": None,
        "observed_payload_bytes": 0,
        "parse_ok": True,
    }

    try:
        if packet.haslayer(IPv6):
            ipv6_layer = packet[IPv6]
            record["ipv6_src"] = ipv6_layer.src
            record["ipv6_dst"] = ipv6_layer.dst
            record["hop_limit"] = ipv6_layer.hlim
            record["next_header"] = ipv6_layer.nh

            if ipv6_layer.payload:
                record["observed_payload_bytes"] = len(ipv6_layer.payload)

        if packet.haslayer(IPv6ExtHdrSegmentRouting):
            srh = packet[IPv6ExtHdrSegmentRouting]
            record["srh_present"] = "Yes"
            record["srh_bytes"] = (srh.len + 1) * 8
            record["segments_left"] = srh.segleft

            if srh.payload:
                record["observed_payload_bytes"] = len(srh.payload)

        if packet.haslayer(ICMPv6EchoRequest):
            echo = packet[ICMPv6EchoRequest]
            record["icmp_id"] = echo.id
            record["icmp_seq"] = echo.seq
        elif packet.haslayer(ICMPv6EchoReply):
            echo = packet[ICMPv6EchoReply]
            record["icmp_id"] = echo.id
            record["icmp_seq"] = echo.seq

    except Exception:
        record["parse_ok"] = False

    return record


def process_journey(journey_plan, capture_points, evidence_path):
    """
    Processes all PCAPs for a single journey and returns the raw observations.
    """
    journey_id = journey_plan["id"]
    raw_observations = []

    for capture_point in capture_points:
        node_name = capture_point["name"]
        interface = capture_point["interface"]
        direction = capture_point["direction"]
        pcap_file = resolve_pcap_path(capture_point["pcap"], evidence_path)

        print(f"  -> Reading capture: {node_name} | {interface} | {direction}...")

        try:
            packets = rdpcap(str(pcap_file))
        except Exception as e:
            print(f"     Error reading PCAP file {pcap_file}: {e}")
            continue

        for packet_number, pkt in enumerate(packets, start=1):
            if pkt.haslayer(IPv6):
                record = extract_packet_fields(
                    packet=pkt,
                    packet_number=packet_number,
                    node_name=node_name,
                    interface=interface,
                    direction=direction,
                    journey_id=journey_id,
                )
                if record["icmp_id"] is not None:
                    raw_observations.append(record)

    return raw_observations


# ==========================================
# 4. Raw Data Storage
# ==========================================
def save_raw_csv(observations, output_path):
    if not observations:
        return
    keys = observations[0].keys()
    with open(output_path, "w", newline="", encoding="utf-8") as f:
        dict_writer = csv.DictWriter(f, fieldnames=keys)
        dict_writer.writeheader()
        dict_writer.writerows(observations)


def save_raw_txt(observations, output_path):
    with open(output_path, "w", encoding="utf-8") as f:
        f.write("===========================================================\n")
        f.write("RAW PACKET OBSERVATIONS\n")
        f.write("===========================================================\n\n")

        current_section = None

        for obs in observations:
            # Section per (node, interface, direction) - a node has several
            # interfaces (e.g. edge1 eth1 native, eth2 encapsulated), so the
            # interface must be part of the key or their packets run together.
            section = (obs["node"], obs["interface"], obs["direction"])
            if section != current_section:
                current_section = section
                f.write("\n-----------------------------------------------------------\n")
                f.write(
                    f"Node: {obs['node']} | Interface: {obs['interface']} | Direction: {obs['direction']}\n"
                )
                f.write("-----------------------------------------------------------\n")

            f.write(f"\nPacket {obs['packet_number']}\n")
            f.write("--------------------------------\n")
            f.write(f"Timestamp        : {obs['timestamp']:.6f}\n")
            f.write(f"Frame Size       : {obs['frame_bytes']} Bytes\n")
            f.write(f"IPv6 Source      : {obs['ipv6_src']}\n")
            f.write(f"IPv6 Destination : {obs['ipv6_dst']}\n")
            f.write(f"Hop Limit        : {obs['hop_limit']}\n")
            f.write(f"Next Header      : {obs['next_header']}\n")
            f.write(f"SRH Present      : {obs['srh_present']}\n")
            f.write(f"SRH Size         : {obs['srh_bytes']} Bytes\n")
            f.write(f"Segments Left    : {obs['segments_left']}\n")
            f.write(f"ICMP ID          : {obs['icmp_id']}\n")
            f.write(f"ICMP Sequence    : {obs['icmp_seq']}\n")
            f.write(f"Observed Payload : {obs['observed_payload_bytes']} Bytes\n")
            f.write(f"Parse OK         : {obs['parse_ok']}\n")


# ==========================================
# 5. & 6. Packet Correlation & Trace
# ==========================================
def correlate_packets(raw_observations):
    """
    Groups packets by their true network identifiers (ICMP ID + Sequence),
    and sorts them chronologically to reconstruct the end-to-end hop sequence.
    """
    grouped_traces = {}

    for obs in raw_observations:
        identity_key = (obs["icmp_id"], obs["icmp_seq"])
        grouped_traces.setdefault(identity_key, []).append(obs)

    for key in grouped_traces:
        grouped_traces[key].sort(key=lambda x: x["timestamp"])

    return grouped_traces


def save_packet_trace(packet_trace, journey_id, output_path, locator=(None, 16)):
    """
    Writes the chronologically ordered packet evolution trace.
    """
    block, node_len = locator
    with open(output_path, "w", encoding="utf-8") as f:
        f.write("===========================================================\n")
        f.write(f"PACKET EVOLUTION TRACE : {journey_id}\n")
        f.write("===========================================================\n\n")
        f.write("Note: uSID keeps Segments Left = 0 throughout; the carrier\n")
        f.write("advances in the Destination Address. The 'uSID' column is the\n")
        f.write("active (leading) uSID being consumed at each hop.\n\n")

        sorted_items = sorted(packet_trace.items(), key=lambda item: item[0][1])

        for (icmp_id, icmp_seq), hops in sorted_items:
            f.write(f"ICMP Sequence : {icmp_seq}  (ID: {icmp_id})\n")
            f.write("-" * 92 + "\n")
            f.write(f"{'Node':<12} {'Dir':<5} {'HL':<4} {'Size':<6} {'SegLeft':<8} {'uSID':<6} {'Destination Address'}\n")
            f.write("-" * 92 + "\n")

            for hop in hops:
                node = hop["node"]
                direction = hop["direction"]
                hl = hop["hop_limit"] if hop["hop_limit"] is not None else "-"
                size = hop["frame_bytes"]
                seg_left = hop["segments_left"] if hop["segments_left"] is not None else "-"
                dst = hop["ipv6_dst"]
                usid = active_usid(dst, block, node_len) or "-"

                f.write(f"{node:<12} {direction:<5} {hl:<4} {size:<6} {seg_left:<8} {usid:<6} {dst}\n")

            f.write("\n")


# ==========================================
# Main Execution Entry Point
# ==========================================
def main():
    parser = argparse.ArgumentParser(
        description="Measure SRv6/uSID header overhead from a recorded run's captures.",
        epilog="With no arguments, reads the most recent directory under runs/.",
    )
    parser.add_argument(
        "-r", "--run", type=Path, default=None,
        help="run directory to read (default: the most recent under runs/)",
    )
    parser.add_argument(
        "-o", "--output-dir", type=Path, default=None,
        help=f"where to write the tables (default: <run>/{OUTPUT_NAME}/)",
    )
    args = parser.parse_args()

    run_dir = args.run or latest_run()
    if run_dir is None:
        print(f"Error: no run found under {RUNS_DIR}. Run ./run.sh first.",
              file=sys.stderr)
        return 1
    if not run_dir.is_dir():
        print(f"Error: run directory not found: {run_dir}", file=sys.stderr)
        return 1

    plan_file = run_dir / PLAN_NAME
    evidence_file = run_dir / EVIDENCE_NAME
    for required in (plan_file, evidence_file):
        if not required.exists():
            print(f"Error: {required} not found; this is not a complete run "
                  "directory.", file=sys.stderr)
            return 1

    try:
        plan = load_yaml_document(plan_file)
        evidence = load_yaml_document(evidence_file)
        journeys = iter_journeys(evidence)
        capture_points = journey_nodes(evidence)
    except (TypeError, OSError, yaml.YAMLError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1

    if not journeys:
        print("Error: the evidence package records no journeys.", file=sys.stderr)
        return 1
    if not capture_points:
        print("Error: the evidence package records no captures with a pcap file.",
              file=sys.stderr)
        return 1

    output_dir = args.output_dir or (run_dir / OUTPUT_NAME)

    # Fresh outputs each run: clear artifacts from earlier policies/journeys so
    # a stale file from a since-removed journey can't linger as "unchanged".
    output_dir.mkdir(parents=True, exist_ok=True)
    for stale in output_dir.glob("*"):
        if stale.is_file():
            stale.unlink()

    locator = load_usid_locator(plan)
    print(f"run      : {run_dir}")
    print(f"locator  : {locator[0]} (node_len {locator[1]})")
    print(f"captures : {len(capture_points)}")

    for journey_plan in journeys:
        journey_id = journey_plan["id"]
        print(f"\nProcessing Journey: {journey_id}")

        raw_observations = process_journey(journey_plan, capture_points, evidence_file)

        save_raw_csv(raw_observations, output_dir / f"{journey_id}_raw.csv")
        save_raw_txt(raw_observations, output_dir / f"{journey_id}_raw.txt")
        print(f"  -> Extracted {len(raw_observations)} raw observations.")

        packet_trace = correlate_packets(raw_observations)
        save_packet_trace(packet_trace, journey_id, output_dir / f"{journey_id}_trace.txt", locator)
        print(f"  -> Successfully generated trace for {len(packet_trace)} distinct packets.")
        print("-" * 50)

    print(f"\nObservation complete. Outputs written to {output_dir}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
