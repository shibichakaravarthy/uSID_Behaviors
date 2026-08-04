#!/usr/bin/env python3

import csv
import ipaddress
import json
import sys
from pathlib import Path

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


SCRIPT_DIR = Path(__file__).resolve().parent
PHASE1_DIR = SCRIPT_DIR.parent / "phase1"
DEFAULT_PLAN_PATH = PHASE1_DIR / "observation_plan.json"
DEFAULT_CONFIG_DIR = PHASE1_DIR / "collected"
DEFAULT_OUTPUT_DIR = SCRIPT_DIR / "outputs"
DEFAULT_CAPTURE_DIR = PHASE1_DIR / "results" / "observation_packets" / "pcaps"

# packet_capture.py sits beside this file; keep it importable however the
# script is launched.
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))


# ==========================================
# uSID decoding
# ==========================================
def load_usid_locator(config_dir=DEFAULT_CONFIG_DIR):
    """(block_network, node_len) for decoding the active uSID from a DA.

    The carrier is the locator block followed by fixed-width uSIDs; the active
    one is the first uSID after the block. Read from the Phase 1 collected
    config so it stays in step with the deployed locator.
    """
    block, node_len = None, 16
    try:
        experiment = json.loads((config_dir / "experiment.json").read_text(encoding="utf-8"))
        if experiment.get("locator_block"):
            block = ipaddress.IPv6Network(experiment["locator_block"], strict=False)
    except (OSError, json.JSONDecodeError, ValueError):
        pass
    try:
        routers = json.loads((config_dir / "routers.json").read_text(encoding="utf-8"))
        for router in routers.values():
            locator = router.get("locator") or {}
            if locator.get("node_len"):
                node_len = locator["node_len"]
                break
    except (OSError, json.JSONDecodeError):
        pass
    return block, node_len


def active_usid(dst_addr, block, node_len):
    """The leading uSID a carrier DA is steering on (e.g. '0007').

    Returns None for a non-carrier address (a decapsulated native packet), so
    the trace renders '-' there rather than a bogus uSID.
    """
    if not dst_addr or block is None:
        return None
    try:
        addr = ipaddress.IPv6Address(dst_addr)
    except ValueError:
        return None
    if addr not in block:
        return None
    shift = 128 - block.prefixlen - node_len
    if shift < 0:
        return None
    usid = (int(addr) >> shift) & ((1 << node_len) - 1)
    return f"{usid:0{node_len // 4}x}"


# ==========================================
# 1. Configuration & Path Handling
# ==========================================
def load_observation_plan(plan_path):
    """Loads the observation plan containing all configured journeys."""
    with open(plan_path, "r", encoding="utf-8") as f:
        return json.load(f)


def derive_journeys_from_configs(config_dir=DEFAULT_CONFIG_DIR):
    try:
        # pyrefly: ignore [missing-import]
        from packet_capture import generate_journeys, load_configs
    except ImportError as e:
        raise RuntimeError(
            f"cannot import the journey planner from {SCRIPT_DIR}: {e}"
        ) from e

    return generate_journeys(load_configs(config_dir))


def iter_journeys(plan):
    """Accept both legacy dict-based plans and list-based plans."""
    journeys = plan.get("journeys", [])

    if isinstance(journeys, dict):
        normalized = []
        for journey_id, journey in journeys.items():
            entry = dict(journey)
            entry.setdefault("id", journey_id)
            normalized.append(entry)
        return normalized

    if isinstance(journeys, list):
        return journeys

    raise TypeError("Observation plan 'journeys' must be a list or dict.")


def expand_capture_points(journey_plan):
    """
    Convert capture_points-only plans into the node entries this script uses.
    """
    nodes = []
    for capture_point in journey_plan.get("capture_points", []):
        node_name = capture_point["node"]
        for interface in capture_point.get("ingress_interfaces", []):
            nodes.append(
                {
                    "name": node_name,
                    "interface": interface,
                    "direction": "IN",
                    "pcap": f"pcaps/{node_name}_{interface}_in.pcap",
                }
            )
        for interface in capture_point.get("egress_interfaces", []):
            nodes.append(
                {
                    "name": node_name,
                    "interface": interface,
                    "direction": "OUT",
                    "pcap": f"pcaps/{node_name}_{interface}_out.pcap",
                }
            )
    return nodes


def normalize_node_entry(node):
    entry = dict(node)
    name = entry["name"]
    interface = entry["interface"]
    entry.setdefault("direction", "BOTH")
    entry.setdefault("pcap", str(DEFAULT_CAPTURE_DIR / f"{name}_{interface}.pcap"))
    return entry


def journey_nodes(journey_plan):
    """Return the capture entries regardless of which plan schema is present."""
    nodes = journey_plan.get("nodes")
    if nodes:
        return [normalize_node_entry(node) for node in nodes]
    return expand_capture_points(journey_plan)


def resolve_pcap_path(pcap_file, plan_path):
    """
    Resolve packet captures from the fixed packet-capture output directory.
    """
    pcap_path = Path(pcap_file)
    plan_dir = Path(plan_path).resolve().parent

    candidates = []
    if pcap_path.is_absolute():
        candidates.append(pcap_path)
    else:
        candidates.extend(
            [
                Path.cwd() / pcap_path,
                plan_dir / pcap_path,
                SCRIPT_DIR / pcap_path,
            ]
        )

    for candidate in candidates:
        if candidate.exists():
            return candidate, False

    stem = pcap_path.stem
    stem_without_direction = stem.removesuffix("_in").removesuffix("_out")
    packet_capture_candidate = DEFAULT_CAPTURE_DIR / f"{stem_without_direction}.pcap"
    if packet_capture_candidate.exists():
        return packet_capture_candidate, True

    return (candidates[1] if len(candidates) > 1 else pcap_path), False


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


def process_journey(journey_plan, plan_path):
    """
    Processes all PCAPs for a single journey and returns the raw observations.
    """
    journey_id = journey_plan["id"]
    raw_observations = []

    for capture_point in journey_nodes(journey_plan):
        node_name = capture_point["name"]
        interface = capture_point["interface"]
        direction = capture_point["direction"]
        pcap_file, used_fallback = resolve_pcap_path(capture_point["pcap"], plan_path)

        print(f"  -> Reading capture: {node_name} | {interface} | {direction}...")
        if used_fallback:
            print(f"     Using archived interface capture: {pcap_file}")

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
    plan_file = DEFAULT_PLAN_PATH

    try:
        if plan_file.exists():
            journeys = iter_journeys(load_observation_plan(plan_file))
        else:
            if not DEFAULT_CONFIG_DIR.is_dir():
                print(
                    f"Error: {DEFAULT_CONFIG_DIR} not found. "
                    "Run info_collector.py first."
                )
                return 1
            journeys = derive_journeys_from_configs()
    except (TypeError, RuntimeError, OSError, json.JSONDecodeError) as e:
        print(f"Error: {e}")
        return 1

    if not journeys:
        print("Error: No 'journeys' found in observation plan.")
        return 1

    # Fresh outputs each run: clear artifacts from earlier policies/journeys so
    # a stale file from a since-removed journey can't linger as "unchanged".
    DEFAULT_OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    for stale in DEFAULT_OUTPUT_DIR.glob("*"):
        if stale.is_file():
            stale.unlink()

    locator = load_usid_locator()

    for journey_plan in journeys:
        journey_id = journey_plan["id"]
        print(f"\nProcessing Journey: {journey_id}")

        raw_observations = process_journey(journey_plan, plan_file)

        save_raw_csv(raw_observations, DEFAULT_OUTPUT_DIR / f"{journey_id}_raw.csv")
        save_raw_txt(raw_observations, DEFAULT_OUTPUT_DIR / f"{journey_id}_raw.txt")
        print(f"  -> Extracted {len(raw_observations)} raw observations.")

        packet_trace = correlate_packets(raw_observations)
        save_packet_trace(packet_trace, journey_id, DEFAULT_OUTPUT_DIR / f"{journey_id}_trace.txt", locator)
        print(f"  -> Successfully generated trace for {len(packet_trace)} distinct packets.")
        print("-" * 50)

    print(f"\nObservation complete. Outputs written to {DEFAULT_OUTPUT_DIR}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
