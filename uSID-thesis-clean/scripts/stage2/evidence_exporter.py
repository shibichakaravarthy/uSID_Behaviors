#!/usr/bin/env python3

import json
from pathlib import Path


# The capture tool we used, and the exact BPF filter we captured with. These are
# written into the metadata file so the evidence is self-describing.
CAPTURE_TOOL = "tcpdump"
CAPTURE_FILTER = (
    "ip6 proto 43 or (icmp6 and ip6[40] != 133 and ip6[40] != 134 "
    "and ip6[40] != 135 and ip6[40] != 136)"
)


def _write_json_lines(path, heading, records):
    # Start the file with two comment lines: a heading and a format note.
    content = []
    content.append("# " + heading)
    content.append("# Format: one JSON object per following line (JSON Lines).")

    # Then add one line per record. sort_keys keeps the field order stable, and
    # the tight separators keep each line compact.
    for record in records:
        line = json.dumps(record, sort_keys=True, separators=(",", ":"))
        content.append(line)

    # Join all the lines with newlines, add a final newline, and write the file.
    file_text = "\n".join(content) + "\n"
    path.write_text(file_text, encoding="utf-8")
    return path


def _packet_record(record, packet):
    # Build one flat dictionary describing the IPv6 header of a single packet.
    ipv6 = packet["ipv6"]

    # The pcap file is referred to by a relative path under "pcaps/".
    pcap_file = str(Path("pcaps") / record.output_path.name)

    one_record = {
        "capture_point": record.interface.point,
        "node": record.interface.node,
        "interface": record.interface.interface,
        "pcap_file": pcap_file,
        "packet_number": packet["packet_number"],
        # This is the PCAP record timestamp: a wire-capture timestamp, never the
        # exporter or parser processing time.
        "capture_timestamp": packet["capture_timestamp"],
        "captured_frame_length": packet["captured_frame_length"],
        "original_frame_length": packet["original_frame_length"],
        "ipv6_header_hex": ipv6["header_hex"],
        "source_address": ipv6["source"],
        "destination_address": ipv6["destination"],
        "traffic_class": ipv6["traffic_class"],
        "flow_label": ipv6["flow_label"],
        "payload_length": ipv6["payload_length"],
        "next_header": ipv6["next_header"],
        "hop_limit": ipv6["hop_limit"],
    }
    return one_record


def _srv6_record(record, packet):
    # Build one flat dictionary describing the SRv6/SRH fields of a packet.
    ipv6 = packet["ipv6"]

    # If there is no SRH, use an empty dictionary so the .get calls below are
    # safe and simply return None.
    srh = ipv6["srh"]
    if not srh:
        srh = {}

    pcap_file = str(Path("pcaps") / record.output_path.name)
    srh_present = ipv6["srh"] is not None

    one_record = {
        "capture_point": record.interface.point,
        "node": record.interface.node,
        "interface": record.interface.interface,
        "pcap_file": pcap_file,
        "packet_number": packet["packet_number"],
        "capture_timestamp": packet["capture_timestamp"],
        "srh_present": srh_present,
        "routing_type": srh.get("routing_type"),
        "srh_next_header": srh.get("next_header"),
        "hdr_ext_len": srh.get("hdr_ext_len"),
        "segments_left": srh.get("segments_left"),
        "last_entry": srh.get("last_entry"),
        "flags": srh.get("flags"),
        "tag": srh.get("tag"),
        # Defined narrowly: the outer IPv6 destination seen in this same packet.
        # No uSID decomposition or behaviour classification happens here.
        "active_sid": ipv6["destination"],
        "sid_list": srh.get("segment_list"),
    }
    return one_record


def build_evidence_records(records):
    """Build the three Stage 2 groups without reading or evaluating a plan."""
    packets = []
    srv6 = []
    metadata = []

    # Go through the capture records in a stable, sorted order of their points.
    for point in sorted(records):
        record = records[point]

        # One metadata entry per capture point.
        pcap_file = str(Path("pcaps") / record.output_path.name)
        metadata_entry = {
            "capture_point": record.interface.point,
            "node": record.interface.node,
            "interface": record.interface.interface,
            "pcap_file": pcap_file,
            "pcap_file_created": record.file_created,
            "pcap_sha256": record.pcap_metadata.get("pcap_sha256"),
            "pcap_format": record.pcap_metadata.get("pcap_format"),
            "link_type": record.pcap_metadata.get("link_type"),
            "timestamp_resolution": record.pcap_metadata.get("timestamp_resolution"),
            "pcap_parse_status": record.pcap_metadata.get("parse_status"),
            "capture_filter": CAPTURE_FILTER,
            "capture_tool": CAPTURE_TOOL,
            "snaplen": 0,
            "immediate_mode": True,
            "ipv6_packet_records": record.packet_count,
            "capture_error": record.error,
        }
        metadata.append(metadata_entry)

        # One packet record and one srv6 record per captured packet.
        for packet in record.packets:
            packets.append(_packet_record(record, packet))
            srv6.append(_srv6_record(record, packet))

    return packets, srv6, metadata


def write_evidence_package(output_dir, records, **_ignored):
    """Write the three required plain-text Stage 2 evidence artefacts."""
    # Make sure the output folder exists.
    output_dir.mkdir(parents=True, exist_ok=True)

    # Build the three groups of records.
    packet_records, srv6_records, metadata_records = build_evidence_records(records)

    # Write the packet evidence and the srv6 evidence files.
    _write_json_lines(output_dir / "Packet_Evidence.txt", "Stage 2 Packet Evidence", packet_records)
    _write_json_lines(output_dir / "SRv6_Evidence.txt", "Stage 2 SRv6 Evidence", srv6_records)

    # The metadata file starts with one extra header record describing the
    # evidence group, followed by all the per-capture metadata records.
    header_record = {
        "evidence_group": "capture_metadata",
        "observation_boundary": "packet and capture-process observations only",
    }
    all_metadata_records = [header_record]
    for metadata_entry in metadata_records:
        all_metadata_records.append(metadata_entry)

    metadata_path = _write_json_lines(
        output_dir / "Capture_Metadata.txt",
        "Stage 2 Capture Metadata",
        all_metadata_records,
    )
    return metadata_path


def print_summary(_journeys, records, _traffic_results, output_path, _routing_state=None):
    """Report factual collection counts only."""
    # Count how many pcap files were actually written.
    files_written = 0
    for record in records.values():
        if record.file_created:
            files_written = files_written + 1

    # Count the total number of IPv6 packet records across all captures.
    total_packets = 0
    for record in records.values():
        total_packets = total_packets + record.packet_count

    # Count how many of those packets carried an SRH.
    with_srh = 0
    for record in records.values():
        with_srh = with_srh + record.srh.get("with_srh", 0)

    total_captures = len(records)

    print("Stage 2 - Evidence Collected")
    print("Output folder       : " + str(output_path.parent))
    print("Evidence files      : Packet_Evidence.txt, SRv6_Evidence.txt, Capture_Metadata.txt")
    print("PCAP files written  : " + str(files_written) + "/" + str(total_captures))
    print("IPv6 packet records : " + str(total_packets) + " (" + str(with_srh) + " carrying an SRH)")