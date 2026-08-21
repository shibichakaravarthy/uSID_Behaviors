#!/usr/bin/env python3
"""Write one folder of evidence per node.

    <run>/<node>/ControlPlane.txt   what the node was programmed to hold
    <run>/<node>/DataPlane.txt      what crossed it, and what it did to it
    <run>/<node>/Resource.txt       what that cost it

The evidence package Stage 3 reads is organised by journey and by capture point,
because that is the shape a verification rule needs. These files are the same
run organised by node, because that is the shape a reader needs: a thesis
appendix cites "R7 during OBS-001", not "capture point R7:eth2".

Text, not YAML or JSON, on purpose. Nothing downstream reads these files - Stage
3 continues to read `evidence_package.yaml` - so their only audience is a person,
and they are written to be quoted directly.

Nothing here decides whether an observation was correct. Where a declared value
and an observed one both appear, they are placed side by side and left that way;
forming a verdict from them is Stage 3's work and saying so is part of the file.
"""

import logging
import sys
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

from common.documents import DocumentError, timestamp, write_text  # noqa: E402
from common.markdown import bullets, table  # noqa: E402
from node_collector import counter_delta  # noqa: E402


LOGGER = logging.getLogger(__name__)

PRODUCED_BY = "scripts/collectors/node_exporter.py"

CONTROL_PLANE_FILE = "ControlPlane.txt"
DATA_PLANE_FILE = "DataPlane.txt"
RESOURCE_FILE = "Resource.txt"

# Said once in each file, because each file is meant to be readable alone.
OBSERVATION_NOTE = (
    "Collected state only. Nothing in this file is compared against expectation; "
    "that comparison is Stage 3's."
)

RULE = "=" * 78
THIN = "-" * 78

MISSING = "-"


# ---------------------------------------------------------------------------
# Small formatting helpers
# ---------------------------------------------------------------------------


def _text(value, default=MISSING):
    """A value as a cell in a table: never blank, never the word 'None'."""
    if value is None:
        return default
    if isinstance(value, (list, tuple)):
        if not value:
            return default
        parts = []
        for item in value:
            parts.append(str(item))
        return ", ".join(parts)
    as_string = str(value).strip()
    if not as_string:
        return default
    return as_string


def _heading(lines, title):
    lines.append("")
    lines.append(THIN)
    lines.append(title)
    lines.append(THIN)


def _header(node, profile, lab, title, journey_ids):
    """The block every per-node file opens with."""
    lines = [RULE, node + " - " + title, RULE]

    rows = [
        ("Stage", "Stage 2 - Observation (per-node evidence)"),
        ("Produced by", PRODUCED_BY),
        ("Node", node),
        ("Node kind", _text(profile.kind)),
        ("Roles in this run", _text(profile.roles)),
        ("Journeys", _text(journey_ids)),
        ("Topology", _text(lab.get("topology"))),
        ("Mode", _text(lab.get("mode"))),
        ("SID encoding", _text(lab.get("encoding"))),
        ("Generated", timestamp()),
    ]
    for label, value in rows:
        lines.append(label.ljust(20) + ": " + value)

    lines.append("Note".ljust(20) + ": " + OBSERVATION_NOTE)
    return lines


def _verbatim(lines, answer):
    """One collected command: what was asked, and exactly what came back."""
    lines.append("")
    lines.append(answer.label)
    lines.append("Command: " + answer.command)

    if not answer.answered:
        lines.append("Status : NOT ANSWERED - " + _text(answer.error, "no reason given"))
        return

    body = (answer.output or "").rstrip()
    if not body:
        lines.append("Status : answered, empty output")
        return

    lines.append("")
    for line in body.splitlines():
        lines.append("    " + line)


# ---------------------------------------------------------------------------
# ControlPlane.txt
# ---------------------------------------------------------------------------


def _declared_programme(lines, profile, lab):
    """What the plan says this node was programmed to be."""
    _heading(lines, "1. Declared programme for this node")

    facts = [
        ("Configuration source", _text(profile.config_source)),
        ("Routing protocols", _text(profile.protocols)),
        ("SRv6 capable", "yes" if profile.srv6 else "no"),
        ("Loopback", _text(profile.loopback)),
        ("Interfaces", _text(profile.interfaces)),
    ]

    # The locator geometry is what makes a compressed encoding possible, so it
    # is reported per node rather than only once for the laboratory.
    if profile.locator:
        facts.append(("Locator prefix", _text(profile.locator.get("prefix"))))
        facts.append(("Locator block length", _text(profile.locator.get("block_len"))))
        facts.append(("Locator node length", _text(profile.locator.get("node_len"))))
        facts.append(("Locator behavior", _text(profile.locator.get("behavior"))))

    capacity = lab.get("carrier_capacity")
    if capacity:
        facts.append((
            "SIDs per 128-bit carrier",
            str(capacity) + "  (floor((128 - " + _text(lab.get("block_len"))
            + ") / " + _text(lab.get("node_len")) + "))",
        ))

    lines.append("")
    for label, value in facts:
        lines.append("  " + label.ljust(26) + ": " + value)

    # Declared local SIDs. The columns are whatever the plan recorded for them,
    # so a behaviour with different parameters still prints its own.
    lines.append("")
    lines.append("Declared local SIDs (from the observation plan)")
    rows = []
    for entry in profile.localsids:
        behaviour = entry.get("behaviour")
        if not behaviour:
            behaviour = entry.get("action_keyword")
        rows.append([
            _text(entry.get("sid")),
            _text(behaviour),
            _text(entry.get("flavors")),
            _text(entry.get("interface")),
            _text(entry.get("nh6")),
            _text(entry.get("lblen")),
            _text(entry.get("nflen")),
        ])
    lines.extend(table(
        ["SID", "Behaviour", "Flavors", "Interface", "Next hop", "lblen", "nflen"],
        rows,
        empty="  (this node declares no local SID)",
    ))

    lines.append("Declared SRv6 policies (from the observation plan)")
    rows = []
    for entry in profile.policies:
        rows.append([
            _text(entry.get("name")),
            _text(entry.get("destination")),
            _text(entry.get("mode")),
            _text(entry.get("segments")),
            _text(entry.get("interface")),
        ])
    lines.extend(table(
        ["Policy", "Steers", "Mode", "Segment list", "Interface"],
        rows,
        empty="  (this node imposes no policy)",
    ))


def _collected_control_plane(lines, observation):
    """The routing daemon's own account of itself, grouped as it was asked."""
    section_order = []
    grouped = {}
    for answer in observation.control_plane:
        if answer.section not in grouped:
            grouped[answer.section] = []
            section_order.append(answer.section)
        grouped[answer.section].append(answer)

    number = 2
    for section in section_order:
        _heading(lines, str(number) + ". " + section)
        for answer in grouped[section]:
            _verbatim(lines, answer)
        number = number + 1

    return number


def _kernel_state(lines, number, record):
    """The forwarding tables, as `kernel_collector` already read them.

    Reused rather than re-read: asking the same node the same question twice
    would produce two answers that could differ, and there would be no way to
    say which one the packets were forwarded under.
    """
    _heading(lines, str(number) + ". Kernel forwarding state")

    if record is None:
        lines.append("")
        lines.append("  (this node was not questioned for kernel state; the observation plan")
        lines.append("   does not record SRv6 state for it)")
        return

    if not record.collected:
        lines.append("")
        lines.append("  NOT COLLECTED - " + _text(record.error, "no reason given"))
        return

    lines.append("")
    lines.append("  Source: ip -6 route show table all, ip -6 rule show, ip nexthop show,")
    lines.append("          ip -6 sr tunsrc show, ip -6 sr hmac show (Stage 2 kernel collector)")
    lines.append("")
    lines.append("  FIB entries        : " + str(len(record.fib)))
    lines.append("  Local SIDs         : " + str(len(record.localsids)))
    lines.append("  Policy routes      : " + str(len(record.policies)))
    lines.append("  Policy rules       : " + str(len(record.rules)))
    lines.append("  Nexthop objects    : " + str(len(record.nexthops)))

    lines.append("")
    lines.append("Kernel local SIDs (seg6local routes - the behaviours this node executes)")
    rows = []
    for entry in record.localsids:
        rows.append([
            _text(entry.get("prefix")),
            _text(entry.get("action")),
            _text(entry.get("flavors")),
            _text(entry.get("dev")),
            _text(entry.get("nh6")),
            _text(entry.get("lblen")),
            _text(entry.get("nflen")),
        ])
    lines.extend(table(
        ["Prefix", "Action", "Flavors", "Device", "Next hop", "lblen", "nflen"],
        rows,
        empty="  (no seg6local route installed on this node)",
    ))

    lines.append("Kernel SRv6 policy routes (seg6 encap - the SRH this node imposes)")
    rows = []
    for entry in record.policies:
        rows.append([
            _text(entry.get("prefix")),
            _text(entry.get("mode")),
            _text(entry.get("segs")),
            _text(entry.get("dev")),
        ])
    lines.extend(table(
        ["Prefix", "Mode", "Segment list", "Device"],
        rows,
        empty="  (no seg6 encapsulation route installed on this node)",
    ))

    lines.append("SRv6 kernel configuration")
    rows = []
    for entry in record.sr_config:
        rows.append([
            _text(entry.get("setting")),
            _text(entry.get("raw")),
            _text(entry.get("source_command")),
        ])
    lines.extend(table(
        ["Setting", "Value", "Read with"],
        rows,
        empty="  (no SRv6 kernel configuration reported)",
    ))

    lines.append("Policy routing rules")
    rows = []
    for entry in record.rules:
        rows.append([_text(entry.get("priority")), _text(entry.get("raw"))])
    lines.extend(table(["Priority", "Rule"], rows, empty="  (default rules only)"))

    lines.append("Nexthop objects")
    rows = []
    for entry in record.nexthops:
        rows.append([
            _text(entry.get("id")),
            _text(entry.get("via")),
            _text(entry.get("dev")),
            _text(entry.get("group")),
        ])
    lines.extend(table(
        ["Id", "Via", "Device", "Group members"],
        rows,
        empty="  (no nexthop objects)",
    ))

    lines.append("Address resolution performed by this node (ip -6 route get)")
    lines.append("")
    lines.append("These are the addresses this run's journeys put on the wire. The answer is")
    lines.append("the path this node would actually choose for each of them.")
    lines.append("")
    rows = []
    for entry in record.lookups:
        resolution = entry.get("resolution")
        if not isinstance(resolution, dict):
            resolution = {}
        if entry.get("resolved"):
            status = "resolved"
        else:
            status = "unresolved"
        rows.append([
            _text(entry.get("address")),
            status,
            _text(resolution.get("via")),
            _text(resolution.get("dev")),
            _text(resolution.get("proto")),
            _text(resolution.get("metric")),
        ])
    lines.extend(table(
        ["Address", "Status", "Via", "Device", "Protocol", "Metric"],
        rows,
        empty="  (no addresses were resolved on this node)",
    ))


def _questions_asked(lines, number, observation):
    """The audit trail: every question, and whether it was answered."""
    _heading(lines, str(number) + ". Questions put to this node")
    lines.append("")
    lines.append("A question a node could not answer is recorded here rather than omitted, so")
    lines.append("an absent observation can be told apart from one that was never requested.")
    lines.append("")

    rows = []
    for answer in observation.control_plane:
        if answer.answered:
            status = "answered"
            detail = MISSING
        else:
            status = "not answered"
            detail = _text(answer.error)
        rows.append([answer.command, status, detail])
    lines.extend(table(
        ["Command", "Status", "Detail"],
        rows,
        empty="  (no control-plane questions applied to this node)",
    ))


def build_control_plane(node, profile, observation, kernel_record, lab):
    lines = _header(node, profile, lab, "Control Plane Observation", profile.journey_ids)
    _declared_programme(lines, profile, lab)
    number = _collected_control_plane(lines, observation)
    _kernel_state(lines, number, kernel_record)
    _questions_asked(lines, number + 1, observation)
    lines.append("")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# DataPlane.txt
# ---------------------------------------------------------------------------


def _journey_role(lines, profile):
    """This node's declared part in each journey, hop by hop.

    The hop model is the plan's, walked by `journey_builder`. It is reproduced
    here so the observed packets further down can be read against the same row
    that predicted them, without opening another file.
    """
    _heading(lines, "1. Declared part in each journey")

    if not profile.hops:
        lines.append("")
        lines.append("  No journey in this run traverses this node.")
        lines.append("  It is questioned anyway: state that was installed but never exercised")
        lines.append("  is a different observation from state that was never installed.")
        return

    rows = []
    for entry in profile.hops:
        hop = entry["hop"]
        rows.append([
            entry["journey_id"],
            str(entry["position"]) + "/" + str(entry["hop_count"]),
            _text(hop.get("role")),
            _text(hop.get("behaviour")),
            _text(hop.get("da_in")),
            _text(hop.get("da_out")),
            _text(hop.get("active_usid_in")),
            _text(hop.get("active_usid_out")),
            _text(hop.get("next_node")),
        ])
    lines.extend(table(
        ["Journey", "Hop", "Role", "Behaviour", "DA in", "DA out",
         "Active SID in", "Active SID out", "Next node"],
        rows,
    ))
    lines.append("An empty active-SID column means the encoding carries no compressed SID")
    lines.append("in the destination address; the segment list travels in the SRH instead.")


def _capture_summary(lines, captures):
    """Which interfaces were watched here, and how much they saw."""
    _heading(lines, "2. Capture points on this node")

    rows = []
    for record in captures:
        if record.file_created:
            status = "captured"
        else:
            status = "no file"
        rows.append([
            record.interface.interface,
            str(Path("evidence") / "pcaps" / record.output_path.name),
            status,
            str(record.packet_count),
            _text(record.error),
        ])
    lines.extend(table(
        ["Interface", "Capture file", "Status", "IPv6 packets", "Error"],
        rows,
        empty="  (no capture point on this node in this run)",
    ))


def _observed_addresses(lines, captures):
    """Which destination addresses actually crossed each interface."""
    _heading(lines, "3. Observed destination addresses")
    lines.append("")
    lines.append("In a compressed encoding the destination address is the program counter:")
    lines.append("it changes at each node that executes a behaviour. Reading the same address")
    lines.append("on the way in and a different one on the way out is the observation.")
    lines.append("")

    rows = []
    for record in captures:
        for address in record.dst_addrs:
            rows.append([
                record.interface.interface,
                address,
                str(record.dst_addrs[address]),
            ])
    lines.extend(table(
        ["Interface", "Destination address", "Packets"],
        rows,
        empty="  (no IPv6 packets were recorded on this node)",
    ))


def _observed_srh(lines, captures):
    """The routing headers those packets carried, grouped as observed."""
    _heading(lines, "4. Observed segment routing headers")

    rows = []
    for record in captures:
        headers = record.srh.get("headers")
        if not headers:
            headers = []
        for header in headers:
            if header.get("srh_present"):
                present = "yes"
            else:
                present = "no"
            rows.append([
                record.interface.interface,
                _text(header.get("destination_address")),
                present,
                _text(header.get("routing_type")),
                _text(header.get("segments_left")),
                _text(header.get("last_entry")),
                _text(header.get("segment_list")),
                _text(header.get("next_header")),
                _text(header.get("packets")),
            ])
    lines.extend(table(
        ["Interface", "Destination address", "SRH", "Type", "Segments left",
         "Last entry", "Segment list", "Next header", "Packets"],
        rows,
        empty="  (no IPv6 packets were recorded on this node)",
    ))

    lines.append("A row with SRH 'no' is a packet that carried no routing header at this")
    lines.append("point - which is what an exposed packet after a decapsulation looks like.")


def _interface_counters(lines, observation):
    """How much crossed each interface while the traffic ran."""
    _heading(lines, "5. Interface packet counters over the observation window")
    lines.append("")
    lines.append("Read with `ip -s -d link show` immediately before and immediately after the")
    lines.append("traffic, so the difference belongs to this experiment rather than to the")
    lines.append("whole lifetime of the container. A blank cell means the counter could not be")
    lines.append("differenced - usually because no pre-traffic reading was taken.")
    lines.append("")

    after = observation.interfaces_after
    before = observation.interfaces_before

    rows = []
    names = sorted(after.keys())
    for name in names:
        end = after.get(name) or {}
        start = before.get(name) or {}
        rows.append([
            name,
            _text(end.get("state")),
            _text(counter_delta(start, end, "rx_packets")),
            _text(counter_delta(start, end, "rx_bytes")),
            _text(counter_delta(start, end, "tx_packets")),
            _text(counter_delta(start, end, "tx_bytes")),
            _text(counter_delta(start, end, "rx_errors")),
            _text(counter_delta(start, end, "rx_dropped")),
            _text(counter_delta(start, end, "tx_dropped")),
        ])
    lines.extend(table(
        ["Interface", "State", "RX packets", "RX bytes", "TX packets", "TX bytes",
         "RX errors", "RX dropped", "TX dropped"],
        rows,
        empty="  (interface counters were not available from this node)",
    ))

    lines.append("Cumulative totals since the container started, for reference:")
    rows = []
    for name in names:
        end = after.get(name) or {}
        rows.append([
            name,
            _text(end.get("mtu")),
            _text(end.get("rx_packets")),
            _text(end.get("rx_bytes")),
            _text(end.get("tx_packets")),
            _text(end.get("tx_bytes")),
        ])
    lines.extend(table(
        ["Interface", "MTU", "RX packets", "RX bytes", "TX packets", "TX bytes"],
        rows,
        empty="  (interface counters were not available from this node)",
    ))


def build_data_plane(node, profile, observation, captures, lab):
    lines = _header(node, profile, lab, "Data Plane Observation", profile.journey_ids)
    _journey_role(lines, profile)
    _capture_summary(lines, captures)
    _observed_addresses(lines, captures)
    _observed_srh(lines, captures)
    _interface_counters(lines, observation)
    lines.append("")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Resource.txt
# ---------------------------------------------------------------------------


def _stats_table(lines, title, sample):
    lines.append("")
    lines.append(title)
    if not sample:
        lines.extend(bullets([], empty="  (no sample was taken)"))
        lines.append("")
        return

    rows = [
        ["CPU", _text(sample.get("CPUPerc"))],
        ["Memory used / limit", _text(sample.get("MemUsage"))],
        ["Memory percentage", _text(sample.get("MemPerc"))],
        ["Processes / threads", _text(sample.get("PIDs"))],
        ["Block I/O (read / write)", _text(sample.get("BlockIO"))],
        ["Docker network I/O (rx / tx)", _text(sample.get("NetIO"))],
    ]
    lines.extend(table(["Measure", "Value"], rows))


def _utilisation(lines, observation):
    """Bytes across each interface, and what that is per second."""
    _heading(lines, "3. Interface utilisation over the observation window")

    window = observation.window_seconds
    if window:
        lines.append("")
        lines.append("  Window: " + str(window) + " s (pre-traffic reading to post-traffic reading)")
    else:
        lines.append("")
        lines.append("  Window: not measured; rates cannot be derived.")

    lines.append("")

    after = observation.interfaces_after
    before = observation.interfaces_before

    rows = []
    for name in sorted(after.keys()):
        end = after.get(name) or {}
        start = before.get(name) or {}
        rx_bytes = counter_delta(start, end, "rx_bytes")
        tx_bytes = counter_delta(start, end, "tx_bytes")

        rx_rate = MISSING
        tx_rate = MISSING
        if window and rx_bytes is not None:
            rx_rate = str(round(rx_bytes * 8 / window, 1))
        if window and tx_bytes is not None:
            tx_rate = str(round(tx_bytes * 8 / window, 1))

        rows.append([
            name,
            _text(end.get("mtu")),
            _text(rx_bytes),
            _text(tx_bytes),
            rx_rate,
            tx_rate,
        ])
    lines.extend(table(
        ["Interface", "MTU", "RX bytes", "TX bytes", "RX bit/s", "TX bit/s"],
        rows,
        empty="  (interface counters were not available from this node)",
    ))

    lines.append("The rates average the whole window, which includes the time spent starting")
    lines.append("and stopping the captures. They describe the observation, not a link's")
    lines.append("capacity, and a throughput measurement should not be read from them.")


def _resource_notes(lines):
    _heading(lines, "4. What these figures do and do not measure")
    notes = [
        "The CPU and memory figures are single samples taken by `docker stats`, one "
        "before the traffic and one after it. They are not a time series and no "
        "average over the traffic itself should be read from them.",
        "The Docker network I/O counters cover the container's Docker-managed "
        "interface only. Traffic across the laboratory's point-to-point links is "
        "measured by the per-interface counters in DataPlane.txt instead.",
        "Every node here forwards in software, inside a container, on a shared host. "
        "These figures characterise this emulated environment; they are not evidence "
        "about hardware forwarding performance.",
        "Any CPU or memory limit declared for the node in the topology file is part "
        "of the result and is recorded in the observation plan.",
    ]
    lines.append("")
    lines.extend(bullets(notes))


def build_resource(node, profile, observation, lab):
    lines = _header(node, profile, lab, "Resource Observation", profile.journey_ids)

    _heading(lines, "1. Container statistics before the traffic")
    _stats_table(lines, "Container: " + observation.container, observation.stats_before)

    _heading(lines, "2. Container statistics after the traffic")
    _stats_table(lines, "Container: " + observation.container, observation.stats_after)

    _utilisation(lines, observation)
    _resource_notes(lines)
    lines.append("")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Writing the folders
# ---------------------------------------------------------------------------


def index_captures(records):
    """Capture records grouped by the node they were taken on."""
    by_node = {}
    for point in records:
        record = records[point]
        node = record.interface.node
        if node not in by_node:
            by_node[node] = []
        by_node[node].append(record)

    for node in by_node:
        by_node[node].sort(key=_capture_interface_name)
    return by_node


def _capture_interface_name(record):
    return record.interface.interface


def write_node_evidence(output_dir, profiles, observations, lab,
                        kernel_state=None, capture_records=None):
    """Write ControlPlane/DataPlane/Resource for every profiled node.

    One node failing to produce a file does not stop the others: the folders are
    independent, and a partial set of them is more useful than none.
    """
    if kernel_state is None:
        kernel_state = {}
    if capture_records is None:
        capture_records = {}

    captures_by_node = index_captures(capture_records)
    output_dir = Path(output_dir)
    written = []

    for node in profiles:
        profile = profiles[node]
        observation = observations.get(node)
        if observation is None:
            LOGGER.warning("%s: no observation was collected; skipping its folder", node)
            continue

        captures = captures_by_node.get(node) or []
        kernel_record = kernel_state.get(node)
        node_dir = output_dir / node

        documents = [
            (CONTROL_PLANE_FILE,
             build_control_plane(node, profile, observation, kernel_record, lab)),
            (DATA_PLANE_FILE,
             build_data_plane(node, profile, observation, captures, lab)),
            (RESOURCE_FILE,
             build_resource(node, profile, observation, lab)),
        ]

        for filename, body in documents:
            try:
                write_text(node_dir / filename, body)
            except DocumentError as exc:
                LOGGER.warning("%s: could not write %s (%s)", node, filename, exc)

        written.append(node)

    return written


def print_summary(profiles, observations, written, output_dir):
    """Report factual collection counts only."""
    reachable = 0
    answered = 0
    asked = 0
    on_path = 0

    for node in observations:
        observation = observations[node]
        if observation.reachable:
            reachable = reachable + 1
        for answer in observation.control_plane:
            asked = asked + 1
            if answer.answered:
                answered = answered + 1

    for node in profiles:
        if profiles[node].on_path:
            on_path = on_path + 1

    print("Stage 2 - Per-Node Evidence")
    print("Evidence folders   : " + str(len(written)) + " under " + str(output_dir))
    print("Nodes observed     : " + str(len(profiles))
          + " (" + str(on_path) + " on a journey path)")
    print("Nodes reachable    : " + str(reachable) + "/" + str(len(observations)))
    print("Questions answered : " + str(answered) + "/" + str(asked))
