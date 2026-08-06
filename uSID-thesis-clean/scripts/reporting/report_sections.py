#!/usr/bin/env python3
"""Reporting - the four report sections.

Each builder turns one or two evidence families into a pandas DataFrame:

    build_control_plane   - configuration and forwarding state per node
    build_data_plane      - what every captured packet carried on the wire
    build_observation     - what the observation framework itself managed to see
    build_characterization - a summary of the run, not a repeat of its rows

Fields are always looked up through candidate name lists (see the *_KEYS
constants), never by one fixed key, so a change in the evidence vocabulary is a
one-line edit here and no node name is ever written into the code.
"""

import ipaddress
from collections import Counter, defaultdict, OrderedDict
from datetime import datetime

import pandas as pd

from evidence_sources import MISSING, as_text, pick

# ---------------------------------------------------------------------------
# Field vocabulary: the names an evidence record may use for one meaning.
# ---------------------------------------------------------------------------

NODE_KEYS = ("node", "hostname", "host")
ROUTER_KEYS = ("router", "router_name", "router_id", "node")
INTERFACE_KEYS = ("dev", "interface", "device", "oif")
PREFIX_KEYS = ("prefix", "dst", "destination")
BEHAVIOR_KEYS = ("action", "behavior", "behaviour")
FLAVOR_KEYS = ("flavors", "flavours")
BLOCK_LENGTH_KEYS = ("lblen", "block_length", "locator_block_len")
NEXT_HOP_KEYS = ("nh6", "nh4", "via", "gateway", "nexthop")
SEGMENT_KEYS = ("segs", "segments", "segment_list", "sid_list")
MODE_KEYS = ("mode", "encap_mode")

CAPTURE_POINT_KEYS = ("capture_point", "observation_point", "capture_id")
TIMESTAMP_KEYS = ("capture_timestamp", "timestamp", "observed_at", "time")
SOURCE_ADDRESS_KEYS = ("source_address", "src", "source")
DESTINATION_ADDRESS_KEYS = ("destination_address", "dst", "destination")
# Deliberately not falling back to the destination address: a packet without an
# SRH has no active SID, and showing its destination as one would invent data.
ACTIVE_SID_KEYS = ("active_sid", "current_sid")
SEGMENTS_LEFT_KEYS = ("segments_left", "sl")
NEXT_HEADER_KEYS = ("next_header", "nh", "protocol")
HOP_LIMIT_KEYS = ("hop_limit", "ttl")
PAYLOAD_LENGTH_KEYS = ("payload_length", "payload_len")
FRAME_LENGTH_KEYS = ("captured_frame_length", "original_frame_length", "frame_length")
PACKET_NUMBER_KEYS = ("packet_number", "frame_number", "packet_index")
SRH_PRESENT_KEYS = ("srh_present", "has_srh")

CAPTURE_TOOL_KEYS = ("capture_tool", "tool")
CAPTURE_ERROR_KEYS = ("capture_error", "error")
PARSE_STATUS_KEYS = ("pcap_parse_status", "parse_status")
CAPTURED_COUNT_KEYS = ("ipv6_packet_records", "packets_captured", "packet_records")

# Identity of a single packet observation, used to join the packet and SRv6
# views of the same frame and to recognise the same frame at both link ends.
JOIN_KEY_CANDIDATES = ("pcap_file", "capture_point", "node", "interface", "packet_number")
HEADER_IDENTITY_KEYS = (
    "source_address",
    "destination_address",
    "hop_limit",
    "payload_length",
    "flow_label",
    "next_header",
    "original_frame_length",
)

# Two captures of one frame at both ends of a link land within microseconds of
# each other; anything wider is a different transmission.
LINK_PAIR_WINDOW_SECONDS = 0.002

# Protocol numbers are an IANA constant, not observation data, so naming them
# here only makes the printed table readable.
NEXT_HEADER_NAMES = {
    4: "IPv4",
    6: "TCP",
    17: "UDP",
    41: "IPv6",
    43: "Routing (SRH)",
    44: "Fragment",
    58: "ICMPv6",
    59: "No Next Header",
}


# ---------------------------------------------------------------------------
# Small shared helpers
# ---------------------------------------------------------------------------


def parse_timestamp(value):
    """ISO-8601 text (with or without a trailing Z) to datetime, else None."""
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(text)
    except ValueError:
        return None


def to_int(value, default=None):
    """Best-effort integer, so counting never depends on the exact JSON type."""
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def is_true(value):
    """Truthiness of a flag that may arrive as a bool or as text."""
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in ("true", "yes", "1", "ok")
    return bool(value)


def describe_next_header(value):
    """'43' becomes '43 (Routing (SRH))' when the number is a known protocol."""
    number = to_int(value)
    if number is None:
        return MISSING
    name = NEXT_HEADER_NAMES.get(number)
    if not name:
        return str(number)
    return "%d (%s)" % (number, name)


def capture_point_of(record):
    """The capture point id, rebuilt from node and interface when absent."""
    point = pick(record, CAPTURE_POINT_KEYS, default=None)
    if point:
        return as_text(point)
    node = pick(record, NODE_KEYS, default=None)
    interface = pick(record, INTERFACE_KEYS, default=None)
    if node and interface:
        return "%s:%s" % (node, interface)
    return as_text(node or interface or MISSING)


def percentage(part, whole):
    """A rounded percentage, or MISSING when there is nothing to divide by."""
    if not whole:
        return MISSING
    return "%.1f%%" % (100.0 * part / whole)


def drop_repeats(frame, subset=None):
    """Remove duplicated rows; identical observations are reported once."""
    if frame.empty:
        return frame
    if subset:
        subset = [column for column in subset if column in frame.columns]
    if not subset:
        subset = None
    return frame.drop_duplicates(subset=subset).reset_index(drop=True)


# ---------------------------------------------------------------------------
# 1. Control plane report
# ---------------------------------------------------------------------------

# Kernel evidence mixes several record kinds in one file. Each kind is
# recognised by the fields it carries, checked in this order, so the report
# does not depend on the collector's internal record labels.
KERNEL_RECORD_SIGNATURES = (
    ("local_sid", ("action", "prefix")),
    ("sr_policy", ("segs",)),
    ("sr_setting", ("setting",)),
    ("routing_rule", ("lookup",)),
    ("nexthop_object", ("id", "dev")),
    ("command", ("command",)),
    ("node_summary", ("collected",)),
    ("route", ("prefix",)),
)


def kernel_record_kind(record):
    """Label a kernel record by its shape, falling back to its own label."""
    for kind, required_keys in KERNEL_RECORD_SIGNATURES:
        if all(key in record for key in required_keys):
            return kind
    return as_text(record.get("record", "other"))


def group_kernel_records(kernel_records):
    """Index kernel evidence as {node: {kind: [records]}}."""
    grouped = defaultdict(lambda: defaultdict(list))
    for record in kernel_records:
        node = as_text(pick(record, NODE_KEYS))
        if node == MISSING:
            continue  # File-level provenance records carry no node.
        grouped[node][kernel_record_kind(record)].append(record)
    return grouped


def derive_locator(prefix, block_bits):
    """The locator block a SID sits in.

    uSID SIDs are announced as a prefix (fcbb:3000:1::/48) and the kernel also
    reports the block length in bits (lblen 32). Masking the SID to that length
    gives the block the node shares with its peers; without a block length the
    announced prefix is the best available answer.
    """
    if prefix == MISSING:
        return MISSING
    bits = to_int(block_bits)
    text = str(prefix)
    if bits is None:
        return text
    address = text.split("/")[0]
    try:
        block = ipaddress.ip_network("%s/%d" % (address, bits), strict=False)
    except ValueError:
        return text
    return str(block)


def describe_behavior(record):
    """'End.X' plus its flavours, e.g. 'End.X (next-csid)'."""
    behavior = as_text(pick(record, BEHAVIOR_KEYS))
    flavors = pick(record, FLAVOR_KEYS, default=None)
    if behavior != MISSING and flavors:
        return "%s (%s)" % (behavior, as_text(flavors, separator=", "))
    return behavior


def describe_next_hop(record):
    """Next hop of an entry: an explicit hop, or the first of a multipath set."""
    hop = pick(record, NEXT_HOP_KEYS, default=None)
    if hop:
        return as_text(hop)
    legs = record.get("nexthops")
    if isinstance(legs, list) and legs:
        rendered = []
        for leg in legs:
            via = pick(leg, NEXT_HOP_KEYS, default=None)
            dev = pick(leg, INTERFACE_KEYS, default=None)
            rendered.append("%s%s" % (as_text(via or MISSING), " dev %s" % dev if dev else ""))
        return " | ".join(rendered)
    return MISSING


def describe_linux_routing(kinds):
    """A node's plain Linux routing context: its rules and its SR settings."""
    parts = []
    for rule in kinds.get("routing_rule", []):
        parts.append(
            "%s:%s" % (as_text(pick(rule, ("priority",))), as_text(pick(rule, ("lookup",))))
        )
    for setting in kinds.get("sr_setting", []):
        parts.append(
            "%s=%s" % (as_text(pick(setting, ("setting",))), as_text(pick(setting, ("addr",))))
        )
    if not parts:
        return MISSING
    return "; ".join(parts)


def describe_config_status(kinds):
    """Whether the node answered the collector, and how completely."""
    summaries = kinds.get("node_summary", [])
    commands = kinds.get("command", [])
    answered = sum(1 for command in commands if is_true(command.get("answered")))

    status = MISSING
    if summaries:
        summary = summaries[0]
        error = summary.get("error")
        if error:
            status = "error: %s" % as_text(error)
        elif is_true(summary.get("collected")):
            status = "collected"
        else:
            status = "not collected"

    if commands:
        detail = "%d/%d commands answered" % (answered, len(commands))
        if status == MISSING:
            return detail
        return "%s (%s)" % (status, detail)
    return status


def build_control_plane(kernel_records):
    """Configuration and forwarding state, one row per programmed entry.

    A node contributes one row per local SID and one per SR policy; a node that
    programs neither still gets a row so its forwarding state is visible.
    """
    grouped = group_kernel_records(kernel_records)
    rows = []

    for node in sorted(grouped):
        kinds = grouped[node]

        # Per-node context that every row of this node repeats.
        summaries = kinds.get("node_summary", [])
        summary = summaries[0] if summaries else {}
        observed_routes = len(kinds.get("route", [])) + len(kinds.get("local_sid", []))
        reported_fib = to_int(pick(summary, ("fib_entries_reported",), default=None))
        context = {
            "node": node,
            "router": as_text(pick(summary or {"node": node}, ROUTER_KEYS)),
            "route_entries": observed_routes,
            "fib_entries": reported_fib if reported_fib is not None else observed_routes,
            "linux_routing": describe_linux_routing(kinds),
            "config_status": describe_config_status(kinds),
        }

        entries = []

        # Local SIDs: the behaviours this node executes for its own locator.
        for record in kinds.get("local_sid", []):
            prefix = as_text(pick(record, PREFIX_KEYS))
            entries.append(
                dict(
                    context,
                    entry_type="local SID",
                    interface=as_text(pick(record, INTERFACE_KEYS)),
                    locator=derive_locator(prefix, pick(record, BLOCK_LENGTH_KEYS, default=None)),
                    local_sid=prefix,
                    srv6_behavior=describe_behavior(record),
                    next_hop=describe_next_hop(record),
                    routing_policy=MISSING,
                )
            )

        # SR policies: the traffic this node steers into a segment list.
        for record in kinds.get("sr_policy", []):
            segments = pick(record, SEGMENT_KEYS, default=None)
            mode = as_text(pick(record, MODE_KEYS))
            entries.append(
                dict(
                    context,
                    entry_type="SR policy",
                    interface=as_text(pick(record, INTERFACE_KEYS)),
                    locator=MISSING,
                    local_sid=MISSING,
                    srv6_behavior="seg6 %s" % mode if mode != MISSING else "seg6",
                    next_hop=describe_next_hop(record),
                    routing_policy="%s -> [%s]"
                    % (as_text(pick(record, PREFIX_KEYS)), as_text(segments, separator=", ")),
                )
            )

        # Nodes without SRv6 state still report their forwarding context.
        if not entries:
            entries.append(
                dict(
                    context,
                    entry_type="forwarding state",
                    interface=MISSING,
                    locator=MISSING,
                    local_sid=MISSING,
                    srv6_behavior=MISSING,
                    next_hop=MISSING,
                    routing_policy=MISSING,
                )
            )

        rows.extend(entries)

    columns = [
        "node",
        "router",
        "entry_type",
        "interface",
        "locator",
        "local_sid",
        "srv6_behavior",
        "route_entries",
        "fib_entries",
        "next_hop",
        "routing_policy",
        "linux_routing",
        "config_status",
    ]
    frame = pd.DataFrame(rows, columns=columns)
    return drop_repeats(frame)


# ---------------------------------------------------------------------------
# 2. Data plane report
# ---------------------------------------------------------------------------


def merge_packet_and_srv6(packet_records, srv6_records):
    """One row per captured frame, holding its IPv6 header and its SRH.

    The two evidence families describe the same frames from two angles; they
    are joined on whichever identity fields both of them happen to carry.
    """
    if not packet_records:
        return [dict(record) for record in srv6_records]
    if not srv6_records:
        return [dict(record) for record in packet_records]

    join_keys = [
        key
        for key in JOIN_KEY_CANDIDATES
        if any(key in record for record in packet_records)
        and any(key in record for record in srv6_records)
    ]
    if not join_keys:
        return [dict(record) for record in packet_records]

    srv6_index = {}
    for record in srv6_records:
        srv6_index[tuple(record.get(key) for key in join_keys)] = record

    merged = []
    for record in packet_records:
        combined = dict(record)
        match = srv6_index.get(tuple(record.get(key) for key in join_keys))
        if match:
            # SRH fields are added on top; shared identity fields are identical.
            combined.update(match)
        merged.append(combined)
    return merged


def derive_link_directions(rows):
    """Work out, per observation, which side of a link it was seen on.

    Stage 2 captures both ends of every link, so one transmission appears twice
    with an identical header a few microseconds apart. Within such a pair the
    earlier capture is the sending interface and the later one is the receiving
    interface, which is what the incoming/outgoing columns report. Observations
    with no partner keep an unknown direction rather than a guessed one.
    """
    groups = defaultdict(list)
    for row in rows:
        # Same header fields = same frame in flight (the header changes at
        # every hop, so this does not merge different hops together).
        identity = tuple(as_text(row.get(key)) for key in HEADER_IDENTITY_KEYS)
        groups[identity].append(row)

    for group in groups.values():
        timed = [(parse_timestamp(as_text(pick(row, TIMESTAMP_KEYS))), row) for row in group]
        timed = [item for item in timed if item[0] is not None]
        timed.sort(key=lambda item: item[0])

        index = 0
        while index < len(timed) - 1:
            first_time, first_row = timed[index]
            second_time, second_row = timed[index + 1]

            same_node = as_text(pick(first_row, NODE_KEYS)) == as_text(pick(second_row, NODE_KEYS))
            gap = (second_time - first_time).total_seconds()
            if same_node or gap > LINK_PAIR_WINDOW_SECONDS:
                index += 1
                continue

            sender = capture_point_of(first_row)
            receiver = capture_point_of(second_row)
            first_row["_interface_out"] = sender
            first_row["_interface_in"] = receiver
            first_row["_direction"] = "egress (transmitted)"
            second_row["_interface_out"] = sender
            second_row["_interface_in"] = receiver
            second_row["_direction"] = "ingress (received)"
            index += 2

    return rows


def build_data_plane(packet_records, srv6_records):
    """Packet-level execution: what each captured frame carried, in time order."""
    merged = derive_link_directions(merge_packet_and_srv6(packet_records, srv6_records))

    rows = []
    for record in merged:
        rows.append(
            {
                "timestamp": as_text(pick(record, TIMESTAMP_KEYS)),
                "capture_point": capture_point_of(record),
                "node": as_text(pick(record, NODE_KEYS)),
                "packet_number": as_text(pick(record, PACKET_NUMBER_KEYS)),
                "source_address": as_text(pick(record, SOURCE_ADDRESS_KEYS)),
                "destination_address": as_text(pick(record, DESTINATION_ADDRESS_KEYS)),
                "active_sid": as_text(pick(record, ACTIVE_SID_KEYS)),
                "segment_list": as_text(pick(record, SEGMENT_KEYS), separator=" > "),
                "segments_left": as_text(pick(record, SEGMENTS_LEFT_KEYS)),
                "next_header": describe_next_header(pick(record, NEXT_HEADER_KEYS, default=None)),
                "hop_limit": as_text(pick(record, HOP_LIMIT_KEYS)),
                "payload_length": as_text(pick(record, PAYLOAD_LENGTH_KEYS)),
                "packet_length": as_text(pick(record, FRAME_LENGTH_KEYS)),
                "capture_interface": as_text(pick(record, INTERFACE_KEYS)),
                "direction": record.get("_direction", MISSING),
                "interface_in": record.get("_interface_in", MISSING),
                "interface_out": record.get("_interface_out", MISSING),
            }
        )

    frame = pd.DataFrame(rows)
    if frame.empty:
        return frame

    # Time order makes the table read as an execution trace.
    frame = frame.sort_values(["timestamp", "capture_point", "packet_number"], kind="stable")
    frame = drop_repeats(frame, subset=["capture_point", "packet_number", "timestamp"])
    return frame


# ---------------------------------------------------------------------------
# 3. Observation report
# ---------------------------------------------------------------------------


def summarise_by_capture_point(records, predicate=None):
    """Count records per capture point, optionally only those matching a test."""
    counts = Counter()
    for record in records:
        if predicate and not predicate(record):
            continue
        counts[capture_point_of(record)] += 1
    return counts


def observation_window(records):
    """Earliest and latest observation timestamp per capture point."""
    window = {}
    for record in records:
        moment = parse_timestamp(as_text(pick(record, TIMESTAMP_KEYS)))
        if moment is None:
            continue
        point = capture_point_of(record)
        first, last = window.get(point, (moment, moment))
        window[point] = (min(first, moment), max(last, moment))
    return window


def build_observation(capture_records, packet_records, srv6_records):
    """What the framework itself observed at each capture point."""
    parsed_counts = summarise_by_capture_point(packet_records)
    srh_counts = summarise_by_capture_point(
        srv6_records, predicate=lambda record: is_true(pick(record, SRH_PRESENT_KEYS, default=False))
    )
    windows = observation_window(packet_records or srv6_records)

    # Capture points come from the metadata file when it exists, and otherwise
    # from the packets themselves, so a missing metadata file loses detail but
    # not the report.
    points = OrderedDict()
    for record in capture_records:
        point = capture_point_of(record)
        if point != MISSING:
            points.setdefault(point, record)
    for point in sorted(set(parsed_counts) | set(srh_counts)):
        points.setdefault(point, {})

    rows = []
    for point in sorted(points):
        record = points[point]

        captured = to_int(pick(record, CAPTURED_COUNT_KEYS, default=None))
        parsed = parsed_counts.get(point, 0)
        if captured is None:
            captured = parsed
        srh_seen = srh_counts.get(point, 0)

        capture_error = pick(record, CAPTURE_ERROR_KEYS, default=None)
        parse_status = as_text(pick(record, PARSE_STATUS_KEYS))
        first_seen, last_seen = windows.get(point, (None, None))

        # How much of what this point captured actually reached the reports.
        populated = sum(1 for value in record.values() if value not in (None, "", [], {}))
        if capture_error:
            status = "failed"
        elif captured == 0:
            status = "no packets observed"
        elif parsed >= captured and parse_status in ("ok", MISSING):
            status = "complete"
        else:
            status = "partial"

        rows.append(
            {
                "capture_point": point,
                "node": as_text(pick(record, NODE_KEYS)) if record else point.split(":")[0],
                "capture_interface": as_text(pick(record, INTERFACE_KEYS)),
                "capture_tool": as_text(pick(record, CAPTURE_TOOL_KEYS)),
                "capture_status": "error: %s" % as_text(capture_error) if capture_error else "ok",
                "packets_captured": captured,
                "headers_parsed": parsed,
                "srh_detected": srh_seen,
                "observation_start": first_seen.isoformat() if first_seen else MISSING,
                "observation_end": last_seen.isoformat() if last_seen else MISSING,
                "metadata_available": "%d/%d fields" % (populated, len(record)) if record else MISSING,
                "evidence_completeness": percentage(parsed, captured),
                "parsing_status": parse_status,
                "observation_status": status,
            }
        )

    frame = pd.DataFrame(rows)
    return drop_repeats(frame, subset=["capture_point"])


# ---------------------------------------------------------------------------
# 4. Characterization summary
# ---------------------------------------------------------------------------


def flow_key_fields(records):
    """Fields that together identify one traffic flow in this evidence."""
    candidates = ("source_address", "flow_label", "payload_length")
    return [key for key in candidates if any(key in record for record in records)]


def group_flows(records):
    """Group packet observations into flows, keyed by their identity fields."""
    keys = flow_key_fields(records)
    flows = defaultdict(list)
    for record in records:
        flows[tuple(as_text(record.get(key)) for key in keys)].append(record)
    return flows


def ordered_by_time(records):
    """Records that carry a readable timestamp, oldest first."""
    timed = [(parse_timestamp(as_text(pick(row, TIMESTAMP_KEYS))), row) for row in records]
    timed = [item for item in timed if item[0] is not None]
    timed.sort(key=lambda item: item[0])
    return [row for _, row in timed]


def split_into_traversals(observations):
    """Split one flow's observations into single journeys through the network.

    A flow is normally many packets following the same path, so its raw
    timeline repeats that path once per packet. The capture point that saw the
    flow the fewest times sees it once per journey, which makes it a reliable
    place to cut - no assumption about how fast traffic was sent is needed.
    """
    timed = ordered_by_time(observations)
    if not timed:
        return []

    counts = Counter(capture_point_of(row) for row in timed)
    fewest = min(counts.values())
    anchor = None
    for row in timed:
        if counts[capture_point_of(row)] == fewest:
            anchor = capture_point_of(row)
            break

    traversals = []
    current = []
    for row in timed:
        if capture_point_of(row) == anchor and current:
            traversals.append(current)
            current = []
        current.append(row)
    if current:
        traversals.append(current)
    return traversals


def derive_execution_path(records):
    """The node sequence of one journey of the most-observed flow.

    Consecutive repeats of a node are collapsed, so the path reads as the hops
    the packet actually visited - a hairpin through a service node stays
    visible because the node is revisited after another node in between.
    """
    flows = group_flows(records)
    if not flows:
        return MISSING, 0, 0

    busiest = max(flows.values(), key=len)
    traversals = split_into_traversals(busiest)
    if not traversals:
        return MISSING, len(flows), 0

    # The longest journey is the one that was observed end to end.
    journey = max(traversals, key=len)
    path = []
    for row in journey:
        node = as_text(pick(row, NODE_KEYS))
        if not path or path[-1] != node:
            path.append(node)

    if not path:
        return MISSING, len(flows), len(traversals)
    return " > ".join(path), len(flows), len(traversals)


def distinct_values(records, keys):
    """Sorted set of the values one field took across a set of records."""
    values = set()
    for record in records:
        value = pick(record, keys, default=None)
        if value is not None:
            values.add(as_text(value))
    return sorted(values)


def summarise_header_evolution(packet_records, srv6_records):
    """Whether the header changed as the packets travelled, and how.

    In a uSID network the visible evolution is the destination address: each
    node consumes its own uSID and shifts the next one into place, while the
    hop limit falls hop by hop.
    """
    flows = group_flows(packet_records)
    rewritten = 0
    decremented = 0

    for observations in flows.values():
        destinations = []
        hop_limits = []
        for row in ordered_by_time(observations):
            destinations.append(as_text(pick(row, DESTINATION_ADDRESS_KEYS)))
            hop_limit = to_int(pick(row, HOP_LIMIT_KEYS, default=None))
            if hop_limit is not None:
                hop_limits.append(hop_limit)

        if len(set(destinations)) > 1:
            rewritten += 1
        if hop_limits and min(hop_limits) < max(hop_limits):
            decremented += 1

    # Segments Left lives in the SRH, so it is read from the SRv6 evidence.
    with_srh = [
        record for record in srv6_records if is_true(pick(record, SRH_PRESENT_KEYS, default=False))
    ]

    return {
        "flows": len(flows),
        "destination_rewritten": rewritten,
        "hop_limit_decremented": decremented,
        "segments_left_values": distinct_values(with_srh, SEGMENTS_LEFT_KEYS),
    }


def build_characterization(sources_summary, control_df, data_df, observation_df, packet_records,
                           srv6_records, warnings):
    """A summary of the run: totals, behaviours, path and completeness."""
    rows = []

    def add(metric, value, derived_from):
        rows.append({"metric": metric, "value": as_text(value), "derived_from": derived_from})

    # -- coverage ----------------------------------------------------------
    nodes = set()
    for frame, column in ((control_df, "node"), (data_df, "node"), (observation_df, "node")):
        if not frame.empty and column in frame.columns:
            nodes.update(value for value in frame[column].tolist() if value != MISSING)

    total_captured = 0 if data_df.empty else len(data_df)
    srv6_packets = sum(
        1 for record in srv6_records if is_true(pick(record, SRH_PRESENT_KEYS, default=False))
    )

    add("total observed nodes", len(nodes), "control plane + data plane + observation")
    add("total capture points", 0 if observation_df.empty else len(observation_df), "observation")
    add("total captured packets", total_captured, "data plane")
    add("total IPv6 packets", len(packet_records), "packet evidence")
    add("total SRv6 packets", srv6_packets, "SRv6 evidence")
    add("SRv6 share of captured packets", percentage(srv6_packets, total_captured), "data plane")

    # -- behaviours --------------------------------------------------------
    behaviors = Counter()
    if not control_df.empty and "srv6_behavior" in control_df.columns:
        for value in control_df["srv6_behavior"].tolist():
            if value != MISSING:
                behaviors[value] += 1
    if behaviors:
        described = "; ".join(
            "%s x%d" % (name, count) for name, count in sorted(behaviors.items())
        )
    else:
        described = MISSING
    add("behaviors detected", described, "control plane")

    local_sids = set()
    if not control_df.empty and "local_sid" in control_df.columns:
        local_sids = {value for value in control_df["local_sid"].tolist() if value != MISSING}
    add("distinct local SIDs", len(local_sids), "control plane")

    # -- execution ---------------------------------------------------------
    path, flow_count, traversals = derive_execution_path(packet_records)
    add("observed flows", flow_count, "packet evidence")
    add("journeys observed for that flow", traversals, "packet evidence")
    add("execution path (one journey of the most observed flow)", path, "packet evidence")

    evolution = summarise_header_evolution(packet_records, srv6_records)
    if evolution["destination_rewritten"] or evolution["hop_limit_decremented"]:
        detected = "yes"
    else:
        detected = "no"
    add("header evolution detected", detected, "packet evidence")
    add(
        "  destination SID rewritten",
        "%d/%d flows" % (evolution["destination_rewritten"], evolution["flows"]),
        "packet evidence",
    )
    add(
        "  hop limit decremented",
        "%d/%d flows" % (evolution["hop_limit_decremented"], evolution["flows"]),
        "packet evidence",
    )
    add("  segments left values observed", evolution["segments_left_values"], "SRv6 evidence")

    # -- completeness ------------------------------------------------------
    if observation_df.empty:
        add("observation completeness", MISSING, "observation")
    else:
        captured = int(observation_df["packets_captured"].sum())
        parsed = int(observation_df["headers_parsed"].sum())
        complete_points = int((observation_df["observation_status"] == "complete").sum())
        add("observation completeness", percentage(parsed, captured), "observation")
        add(
            "capture points fully observed",
            "%d/%d" % (complete_points, len(observation_df)),
            "observation",
        )

    add("evidence sources read", sources_summary, "input files")
    add(
        "program execution status",
        "completed" if not warnings else "completed with %d warning(s)" % len(warnings),
        "this program",
    )

    return pd.DataFrame(rows, columns=["metric", "value", "derived_from"])
