#!/usr/bin/env python3

import sys
from datetime import datetime, timezone
from pathlib import Path

# The collectors were split by evidence source (cli / packet / control_plane /
# data_plane) but still import each other by bare module name, as they did when
# they shared one directory. Putting the collectors root and each source
# directory on the path keeps those imports working at either depth, so the
# split is a change of layout rather than a rewrite of every call site.
_COLLECTORS = Path(__file__).resolve().parents[0]
_SCRIPTS_ROOT = _COLLECTORS.parent
for _path in (_SCRIPTS_ROOT, _COLLECTORS, _COLLECTORS / "cli", _COLLECTORS / "packet",
              _COLLECTORS / "control_plane", _COLLECTORS / "data_plane"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from common.documents import provenance, write_json_lines, write_yaml  # noqa: E402

import kernel_collector  # noqa: E402


# The capture tool we used, and the exact BPF filter we captured with. These are
# written into the metadata file so the evidence is self-describing.
CAPTURE_TOOL = "tcpdump"
CAPTURE_FILTER = (
    "ip6 proto 43 or (icmp6 and ip6[40] != 133 and ip6[40] != 134 "
    "and ip6[40] != 135 and ip6[40] != 136)"
)


def _write_json_lines(path, heading, records):
    # The line-oriented evidence format is shared with the other writers; see
    # common/documents.py for why these files are JSON Lines rather than YAML.
    return write_json_lines(path, heading, records)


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


def _observation_record(kind, node, observation):
    """One observation, tagged with its kind and the node that reported it."""
    one_record = {"record": kind, "node": node}
    for key in observation:
        one_record[key] = observation[key]
    return one_record


def build_kernel_state_records(kernel_state):
    """The kernel state each node reported, one observation per record.

    Every record names its node and says which kind of observation it is, so
    the file stays flat and line-oriented like the other evidence files. A node
    that answered with nothing still gets its "node" record, and so does a node
    that could not be reached: absence is recorded, not hidden.
    """
    entries = []

    # Nothing collected is a valid outcome, and is reported as an empty list.
    if not kernel_state:
        return entries

    for node in sorted(kernel_state):
        record = kernel_state[node]

        # One record per node: did it answer at all, and how much did it say.
        entries.append({
            "record": "node",
            "node": record.node,
            "collected": record.collected,
            "fib_entries_reported": len(record.fib),
            "local_sids_reported": len(record.localsids),
            "sr_policies_reported": len(record.policies),
            "rules_reported": len(record.rules),
            "nexthop_objects_reported": len(record.nexthops),
            "sr_settings_reported": len(record.sr_config),
            "addresses_looked_up": len(record.lookups),
            "error": record.error,
        })

        # One record per question we put to the node, so the evidence says what
        # was asked as well as what came back.
        for command in record.commands:
            entries.append(_observation_record("command", record.node, command))

        # One record per policy rule: which table a lookup is steered into.
        for rule in record.rules:
            entries.append(_observation_record("rule", record.node, rule))

        # One record per nexthop object, including the groups that a route's
        # "nhid" resolves through.
        for nexthop in record.nexthops:
            entries.append(_observation_record("nexthop", record.node, nexthop))

        # One record per SRv6 setting the node carries.
        for setting in record.sr_config:
            entries.append(_observation_record("sr_config", record.node, setting))

        # One record per FIB entry, exactly as the node printed it.
        for fib_entry in record.fib:
            entries.append(_observation_record("fib_entry", record.node, fib_entry))

        # One record per local SID. The parsed keywords are copied as they were
        # read, and the "raw" route line the node printed always comes with them.
        for localsid in record.localsids:
            entries.append(_observation_record("localsid", record.node, localsid))

        # One record per headend policy. These are kept apart from the local
        # SIDs above: a policy is this node pushing an SRH, not a SID it answers
        # to, and counting the two together would overstate either one.
        for policy in record.policies:
            entries.append(_observation_record("sr_policy", record.node, policy))

        # One record per address the node was asked to resolve.
        for lookup in record.lookups:
            entries.append(_observation_record("address_lookup", record.node, lookup))

    return entries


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


def _capture_block(record):
    """One capture point, summarised as the package records it.

    The per-packet detail lives in the JSON Lines files. What belongs here is
    what a verification rule asks about a point: did a file come back, how many
    packets it held, which destinations they carried, and - grouped by
    destination - what routing header they carried it under.
    """
    headers = record.srh.get("headers")
    if not headers:
        headers = []

    return {
        "point": record.interface.point,
        "node": record.interface.node,
        "interface": record.interface.interface,
        "file": str(Path("pcaps") / record.output_path.name),
        "file_created": record.file_created,
        "packet_count": record.packet_count,
        "destination_addresses": dict(record.dst_addrs),
        "srh": {
            "packets_examined": record.srh.get("packets_examined", 0),
            "with_srh": record.srh.get("with_srh", 0),
            "without_srh": record.srh.get("without_srh", 0),
            "headers": headers,
        },
        "error": record.error,
    }


def _journey_block(journey, traffic_result=None):
    """One journey: what was steered, what was sent, and where we looked."""
    traffic = dict(journey.traffic)
    if traffic_result is not None:
        traffic["echo_requests_sent"] = traffic_result.requested
        traffic["echo_replies_received"] = traffic_result.replies
        traffic["ping_exit_code"] = traffic_result.exit_code

    all_points = [capture.point for capture in journey.capture_points]

    # Each alternative group is a set of equal-cost branches; a branch is a list
    # of points. Only one branch of a group need carry the traffic, so the rule
    # that checks coverage has to know they are alternatives, not omissions.
    ecmp = []
    for group in journey.alternative_groups:
        ecmp.append([list(branch) for branch in group])

    return {
        "id": journey.id,
        "policy": journey.policy,
        "traffic": traffic,
        "planned_execution_path": {
            "derived_from": "declared configuration in the observation plan",
            "hops": list(journey.hops),
        },
        "observation_points": {
            "all": all_points,
            "mandatory": list(journey.mandatory_points),
            "ecmp_alternatives": ecmp,
        },
    }


def _routing_state_block(kernel_state):
    """What each node reported about its own forwarding state."""
    entries = []
    if not kernel_state:
        return entries

    for node in sorted(kernel_state):
        record = kernel_state[node]
        entries.append({
            "node": record.node,
            "collected": record.collected,
            "localsid_table": list(record.localsids),
            "address_lookups": list(record.lookups),
            "error": record.error,
        })
    return entries


def write_package_document(output_dir, journeys, records, traffic_results=None,
                           kernel_state=None, plan_path=None):
    """Write `evidence_package.yaml` - the structured index Stage 3 reads.

    The JSON Lines files beside it hold every packet; this one holds the shape
    of the run: which journeys were exercised, which points were instrumented
    and which of them were required, and what each capture and each node
    reported. Stage 3 reads only this file and the pcaps it names.

    It states what was collected and nothing about whether it was correct.
    """
    by_journey = {}
    if traffic_results:
        for result in traffic_results:
            by_journey[result.journey_id] = result

    document = {
        "evidence_package": provenance(
            stage="Stage 2 - Evidence Collection",
            produced_by="scripts/collectors/observer.py",
            inputs={"observation_plan": str(plan_path) if plan_path else "the observation plan"},
            note="Captured evidence only; nothing here is compared against expectation.",
            pcap_dir="pcaps",
        ),
        "journeys": [
            _journey_block(journey, by_journey.get(journey.id)) for journey in journeys
        ],
        "captures": [_capture_block(records[point]) for point in sorted(records)],
        "routing_state": _routing_state_block(kernel_state),
    }

    return write_yaml(output_dir / "evidence_package.yaml", document)


def write_evidence_package(output_dir, records, kernel_state=None, **_ignored):
    """Write the plain-text Stage 2 evidence artefacts."""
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

    # The kernel state each node reported about itself gets its own file.
    write_kernel_evidence(output_dir, kernel_state)

    return metadata_path


def write_kernel_evidence(output_dir, kernel_state):
    """Write what each node's own forwarding plane reported about itself.

    This is the counterpart to the packet files: those say what was seen on the
    wire, this says what the kernel holds. It is written on its own so it can be
    read again, from a lab that is still up, without recapturing anything.
    """
    output_dir.mkdir(parents=True, exist_ok=True)

    kernel_records = build_kernel_state_records(kernel_state)
    if kernel_state:
        nodes_queried = len(kernel_state)
    else:
        nodes_queried = 0

    # Unlike a packet timestamp, this is a processing time: the moment the nodes
    # were asked. It is recorded because this state is read after the captures,
    # and can be read again without recapturing.
    queried_at = datetime.now(timezone.utc).isoformat()

    # The file starts with a header record naming the evidence group, the
    # questions that were put to every node, and the boundary of what these
    # observations mean.
    kernel_header = {
        "evidence_group": "kernel_state",
        "observation_boundary": "kernel forwarding state as each node reported it; nothing here is evaluated",
        "queried_utc": queried_at,
        "source_commands": [
            " ".join(kernel_collector.ROUTE_LISTING_COMMAND),
            " ".join(kernel_collector.RULE_LISTING_COMMAND),
            " ".join(kernel_collector.NEXTHOP_LISTING_COMMAND),
            " ".join(kernel_collector.SR_TUNSRC_COMMAND),
            " ".join(kernel_collector.SR_HMAC_COMMAND),
            "ip -6 route get <address>",
        ],
        "nodes_queried": nodes_queried,
    }
    all_kernel_records = [kernel_header]
    for kernel_entry in kernel_records:
        all_kernel_records.append(kernel_entry)

    return _write_json_lines(
        output_dir / "Kernel_Evidence.txt",
        "Stage 2 Kernel Evidence",
        all_kernel_records,
    )


def print_summary(_journeys, records, _traffic_results, output_path, kernel_state=None):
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

    # Count the nodes that answered, and what they reported in total.
    nodes_queried = 0
    nodes_reporting = 0
    fib_entries = 0
    local_sids = 0
    sr_policies = 0
    nexthop_objects = 0
    if kernel_state:
        nodes_queried = len(kernel_state)
        for kernel_record in kernel_state.values():
            if kernel_record.collected:
                nodes_reporting = nodes_reporting + 1
                fib_entries = fib_entries + len(kernel_record.fib)
                local_sids = local_sids + len(kernel_record.localsids)
                sr_policies = sr_policies + len(kernel_record.policies)
                nexthop_objects = nexthop_objects + len(kernel_record.nexthops)

    print("Stage 2 - Evidence Collected")
    print("Output folder       : " + str(output_path.parent))
    print("Evidence files      : Packet_Evidence.txt, SRv6_Evidence.txt, "
          "Capture_Metadata.txt, Kernel_Evidence.txt")
    print("PCAP files written  : " + str(files_written) + "/" + str(total_captures))
    print("IPv6 packet records : " + str(total_packets) + " (" + str(with_srh) + " carrying an SRH)")
    print("Kernel state        : " + str(nodes_reporting) + "/" + str(nodes_queried)
          + " nodes reporting")
    print("  FIB entries       : " + str(fib_entries))
    print("  Local SIDs        : " + str(local_sids)
          + " (installed as seg6local routes)")
    print("  Headend policies  : " + str(sr_policies)
          + " (installed as seg6 encap routes)")
    print("  Nexthop objects   : " + str(nexthop_objects))