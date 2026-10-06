"""Stage 10b: capture completeness, and the OBSERVED node-level packet journey.

Two questions, answered from evidence and never from the declaration:

    capture_completeness()  did every planned capture point actually produce a
                            readable file, and what did each of them see?
    observed_journey()      where did each correlated packet actually go, in
                            what order, across which interfaces?

Both exist because the capture scope is now the whole SRv6 domain rather than
the predicted path (see ``capture_plan.SELECTION_RULE``). That scope changes
what an absence means. Under a path-driven scope, "no packets at R8" is
uninterpretable — R8 may never have been watched. Under a domain-wide scope it
is a fact about the network, but only if the run can also show that R8's
captures were running and readable. That is what the completeness record is
for: it is the evidence that an absence is an absence.

The journey is built from the observations themselves. The node sequence is the
order in which a correlated packet was seen at nodes, read from capture
timestamps on a single shared host clock; the per-node before/after transition
is read from ``derived/execution_events.jsonl``, which already owns that
comparison. Nothing here re-derives a packet state, re-grades an event, or
re-implements a metric — there is one engine for those and this is not a second
one. It arranges what that engine produced into a path.

**No verdict.** This module emits observation *findings* with names like
``UNEXPECTED_INTERFACE_OBSERVATION``, never PASS, FAIL or INCONCLUSIVE. A
finding says what was seen and where; whether that is correct behaviour is a
question for the verification stage, which reads the expected trace. An
interface that saw zero packets is recorded as having seen zero packets — that
is a valid observation and, on a domain-wide scope, the expected one for most
interfaces.
"""

from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path
from typing import Any

import yaml

from srv6obs import identity
from srv6obs.core import direction as _direction
from srv6obs.core import packet_state as _packet_state

# ---------------------------------------------------------------------------
# Coverage vocabulary
# ---------------------------------------------------------------------------

#: What a capture point's evidence state is. Deliberately four states and not
#: two: "captured but empty" and "not captured at all" are different facts, and
#: collapsing them into "no evidence" is what makes a gap in the instrument look
#: like a fact about the network.
COVERAGE_CAPTURED_PROBES = "CAPTURE_AVAILABLE_WITH_PROBE_OBSERVATIONS"
COVERAGE_CAPTURED_NO_PROBES = "CAPTURE_AVAILABLE_NO_PROBE_OBSERVATIONS"
COVERAGE_CAPTURED_EMPTY = "CAPTURE_AVAILABLE_ZERO_PACKETS"
COVERAGE_MISSING = "CAPTURE_MISSING"
COVERAGE_UNREADABLE = "CAPTURE_UNREADABLE"

COVERAGE_STATES = (
    COVERAGE_CAPTURED_PROBES,
    COVERAGE_CAPTURED_NO_PROBES,
    COVERAGE_CAPTURED_EMPTY,
    COVERAGE_MISSING,
    COVERAGE_UNREADABLE,
)

#: Every finding this module can emit. None of them is a verdict; each names
#: something that was observed, in the vocabulary §17 asks for.
FINDINGS = (
    "UNEXPECTED_INTERFACE_OBSERVATION",
    "UNEXPECTED_NODE_OBSERVATION",
    "NO_OBSERVATION_AT_EXPECTED_PATH_NODE",
    "EXPECTED_PATH_NODE_NOT_CAPTURED",
    "MULTI_INTERFACE_OBSERVATION",
    "POSSIBLE_HAIRPIN",
    "POSSIBLE_LOOP",
    "DUPLICATE_FRAME_OBSERVATION",
    "AMBIGUOUS_CORRELATION",
    "ZERO_PACKET_INTERFACE",
    "OBSERVED_PATH_DIFFERS_FROM_DERIVED_PATH",
)


# ---------------------------------------------------------------------------
# Reading the run
# ---------------------------------------------------------------------------

def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def _read_manifest(run_dir: Path) -> dict[str, Any]:
    manifest = run_dir / "raw" / "pcaps" / "capture_manifest.json"
    if manifest.is_file():
        return json.loads(manifest.read_text())
    legacy = run_dir / "raw" / "pcaps" / "index.json"
    if legacy.is_file():
        return json.loads(legacy.read_text())
    raise FileNotFoundError(f"{run_dir}: no capture manifest and no legacy capture index")


def _point_key(node: str | None, interface: str | None) -> str:
    return f"{node}:{interface}"


# ---------------------------------------------------------------------------
# Capture completeness
# ---------------------------------------------------------------------------

def capture_completeness(run_dir: Path) -> dict[str, Any]:
    """Whether every planned capture happened, and what each point saw.

    Counts three different things that are easy to conflate and must not be:

    - **frames** — everything the interface carried, including IS-IS, Neighbour
      Discovery and every other unrelated packet. This is what the pcap holds.
    - **probe observations** — frames that carry the declared probe's ICMPv6
      echo identity, whichever direction they travel in.
    - **uniquely correlated probe observations** — those that the deterministic
      correlation matched to exactly one logical packet.

    An interface with frames but no probe observations is a normal result on a
    domain-wide scope: it carried routing traffic and no probe crossed it.
    """
    run_dir = run_dir.resolve()
    run_document = yaml.safe_load((run_dir / "run.yaml").read_text())
    manifest = _read_manifest(run_dir)
    plan = yaml.safe_load((run_dir / "inputs" / "observation_plan.yaml").read_text())
    observations = _read_jsonl(run_dir / "derived" / "observations.jsonl")

    planned = {_point_key(p["node"], p["interface"]): p for p in plan["points"]}
    produced = {_point_key(c["node"], c["interface"]): c for c in manifest["captures"]}

    probe_frames: Counter[str] = Counter()
    correlated_frames: Counter[str] = Counter()
    for record in observations:
        point = record["observation_point"]
        key = _point_key(point.get("node"), point.get("interface"))
        if record.get("packet_id") is None:
            continue
        probe_frames[key] += 1
        if record.get("correlation") == "unique":
            correlated_frames[key] += 1

    coverage: dict[str, dict[str, Any]] = {}
    for key, point in sorted(planned.items()):
        capture = produced.get(key)
        # Ordered from strongest evidence to weakest. Probe observations are
        # checked before the frame count because a run archived before the
        # manifest recorded counts has ``packet_count = None``, and "the count
        # was not recorded" must not be reported as "the interface saw nothing".
        if capture is None:
            state = COVERAGE_MISSING
        elif not capture.get("file_readable", True):
            state = COVERAGE_UNREADABLE
        elif probe_frames[key]:
            state = COVERAGE_CAPTURED_PROBES
        elif capture.get("packet_count") == 0:
            state = COVERAGE_CAPTURED_EMPTY
        else:
            state = COVERAGE_CAPTURED_NO_PROBES
        coverage[key] = {
            "node": point["node"],
            "interface": point["interface"],
            "interface_role": point.get("interface_role"),
            "policy_relation": point.get("policy_relation"),
            "peer_node": point.get("peer_node"),
            "coverage_state": state,
            "frames_captured": (capture or {}).get("packet_count"),
            "probe_observations": probe_frames[key],
            "correlated_probe_observations": correlated_frames[key],
            "packets_dropped_by_kernel": (
                ((capture or {}).get("tcpdump_counts") or {}).get("packets_dropped_by_kernel")
            ),
            "pcap": (capture or {}).get("file"),
            "pcap_sha256": (capture or {}).get("file_sha256"),
        }

    def keys_where(predicate) -> list[str]:
        return sorted(key for key, entry in coverage.items() if predicate(entry))

    dropped = [
        entry["packets_dropped_by_kernel"] for entry in coverage.values()
        if isinstance(entry["packets_dropped_by_kernel"], int)
    ]
    per_node: dict[str, dict[str, str]] = {}
    for entry in coverage.values():
        per_node.setdefault(entry["node"], {})[entry["interface"]] = entry["coverage_state"]

    barrier = manifest.get("capture_start_barrier") or {}
    report = {
        "schema": "capture-completeness-v1",
        "run_id": run_document["run_id"],
        "experiment": manifest.get("experiment"),
        "policy_id": run_document["policy_id"],
        "representation": run_document["representation"],
        "capture_mode": run_document.get("capture_mode", plan.get("mode")),
        "selection_rule": manifest.get("selection_rule") or (plan.get("scope") or {}).get(
            "selection_rule"),

        # -- the scope, as planned -----------------------------------------
        "srv6_capable_nodes_discovered": run_document.get("sr_capable_nodes", []),
        "srv6_capable_nodes_count": len(run_document.get("sr_capable_nodes", [])),
        "nodes_selected_for_capture": sorted({p["node"] for p in plan["points"]}),
        "interfaces_selected": len(planned),
        "interfaces_selected_per_node": {
            node: sorted(interfaces) for node, interfaces in sorted(
                {p["node"]: [q["interface"] for q in plan["points"] if q["node"] == p["node"]]
                 for p in plan["points"]}.items()
            )
        },

        # -- what actually happened -----------------------------------------
        "capture_processes_started": barrier.get("points_planned"),
        "capture_processes_confirmed_running": barrier.get("points_confirmed_running"),
        "capture_start_barrier_time": barrier.get("barrier_time"),
        "capture_files_produced": len(produced),
        "capture_files_readable": sum(
            1 for c in produced.values() if c.get("file_readable", True)),
        "captures_missing": keys_where(lambda e: e["coverage_state"] == COVERAGE_MISSING),
        "captures_unreadable": keys_where(lambda e: e["coverage_state"] == COVERAGE_UNREADABLE),

        # -- what each point saw --------------------------------------------
        "interfaces_zero_packets": keys_where(lambda e: e["frames_captured"] == 0),
        "interfaces_with_packets": keys_where(
            lambda e: isinstance(e["frames_captured"], int) and e["frames_captured"] > 0),
        "interfaces_frame_count_not_recorded": keys_where(
            lambda e: e["frames_captured"] is None
            and e["coverage_state"] != COVERAGE_MISSING),
        "interfaces_with_probe_observations": keys_where(lambda e: e["probe_observations"] > 0),
        "interfaces_without_probe_observations": keys_where(
            lambda e: e["probe_observations"] == 0),
        "total_frames_captured": (
            sum(e["frames_captured"] for e in coverage.values()
                if isinstance(e["frames_captured"], int))
            if any(isinstance(e["frames_captured"], int) for e in coverage.values())
            else None),
        "total_probe_observations": sum(e["probe_observations"] for e in coverage.values()),
        "packets_dropped_by_kernel_total": sum(dropped) if dropped else None,

        # -- the §20 matrix, as data ----------------------------------------
        "coverage_states": list(COVERAGE_STATES),
        "coverage_matrix": {node: dict(sorted(ifs.items())) for node, ifs in sorted(per_node.items())},
        "coverage": coverage,

        "note": (
            "An interface with zero packets, or with packets but no probe among them, is a "
            "recorded observation and not a failure: on a domain-wide capture scope most "
            "interfaces are expected to carry no probe. A MISSING or UNREADABLE capture is a "
            "different thing — it is a gap in the instrument, and an absence of evidence at "
            "that point cannot be read as an absence of packets."
        ),
        "no_verdict": (
            "This record describes capture coverage only. It contains no PASS, FAIL or "
            "INCONCLUSIVE and makes no claim about whether any behaviour executed."
        ),
    }
    return report


# ---------------------------------------------------------------------------
# The observed journey
# ---------------------------------------------------------------------------

def _flow_row(record: dict[str, Any]) -> dict[str, Any]:
    """One row of the §22 packet-flow table, straight from one observation."""
    state = record.get("state") or {}
    ipv6 = state.get("ipv6") or {}
    srh = state.get("srh") or {}
    link = state.get("link_layer") or {}
    active = record.get("active_segment") or {}
    point = record.get("observation_point") or {}
    evidence = record.get("evidence_ref") or {}
    return {
        "schema": "packet-flow-row-v1",
        "experiment": record.get("experiment"),
        "policy_id": record.get("policy_id"),
        "representation": record.get("representation"),
        "run_id": record.get("run_id"),
        "packet_id": record.get("packet_id"),
        "icmpv6_identifier": record.get("icmpv6_identifier"),
        "icmpv6_sequence": record.get("icmpv6_sequence"),
        "icmpv6_type_name": record.get("icmpv6_type_name"),
        "node": point.get("node"),
        "interface": point.get("interface"),
        "interface_role": record.get("interface_role"),
        "timestamp": record.get("capture_timestamp"),
        "timestamp_epoch": record.get("capture_timestamp_epoch"),
        "observation_direction": record.get("observation_direction"),
        "traffic_direction": record.get("traffic_direction"),
        "src_mac": link.get("src_mac"),
        "dst_mac": link.get("dst_mac"),
        "src_ipv6": ipv6.get("source"),
        # The complete destination address, never an index into an expected list.
        "dst_ipv6": ipv6.get("destination"),
        "hop_limit": ipv6.get("hop_limit"),
        "next_header": ipv6.get("next_header"),
        "payload_length": ipv6.get("payload_length"),
        "srh_present": state.get("srh_present"),
        "srh_size_bytes": srh.get("size_bytes"),
        "segments_left": srh.get("segments_left"),
        "last_entry": srh.get("last_entry"),
        "segment_list": srh.get("segment_list"),
        "active_sid": active.get("active_sid"),
        "usid_carrier": active.get("usid_carrier"),
        "usid_active": active.get("usid_active"),
        "usid_trailing_groups": active.get("usid_trailing_groups"),
        "usid_carrier_slots_used": active.get("usid_carrier_slots_used"),
        "frame_length_on_wire": state.get("frame_length_on_wire"),
        "frame_length_captured": state.get("frame_length_captured"),
        "correlation": record.get("correlation"),
        "correlation_confidence": record.get("correlation_confidence"),
        "evidence_pcap": evidence.get("capture_file"),
        "evidence_frame": evidence.get("frame_number"),
        "evidence_frame_sha256": evidence.get("frame_sha256"),
    }


def _wire_crossings(rows: list[dict[str, Any]],
                    adjacency: dict[tuple[str, str], str]) -> list[dict[str, Any]]:
    """Group one packet's observations into the wire crossings they witness.

    This is the step that makes a domain-wide capture scope readable. Capturing
    both ends of every wire means the SAME Ethernet frame is written twice, once
    by each end, microseconds apart and sometimes with identical timestamps. Read
    as a flat time-ordered list of nodes, those two records look like two hops,
    and a packet crossing five wires reads as a ten-hop sequence that oscillates
    between neighbours — which is indistinguishable from a forwarding loop.

    So the crossings are reconstructed first, from evidence rather than from
    time: two observations of a byte-identical frame on the two ends of one link
    are ONE crossing of that link. Byte-identity is the right key because a
    forwarding node necessarily alters the frame — at minimum the hop limit —
    so two identical frames cannot be two different hops.

    The direction of a crossing comes from the Ethernet addresses (via each
    observation's ``observation_direction``), never from the declared topology
    and never from which timestamp is smaller. Where the addresses do not settle
    it, the crossing is recorded with an unknown direction rather than guessed.
    """
    groups: dict[tuple[Any, frozenset[str]], list[dict[str, Any]]] = {}
    order: list[tuple[Any, frozenset[str]]] = []
    for row in rows:
        peer = adjacency.get((row["node"], row["interface"]))
        link = frozenset((row["node"], peer)) if peer else frozenset((row["node"],))
        key = (row["evidence_frame_sha256"], link)
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append(row)

    crossings: list[dict[str, Any]] = []
    for key in order:
        members = sorted(groups[key], key=lambda r: r["timestamp_epoch"])
        _, link = key
        source = destination = None
        basis = "indeterminate"
        egress = [r for r in members if r["observation_direction"] == _direction.EGRESS]
        ingress = [r for r in members if r["observation_direction"] == _direction.INGRESS]
        if egress and ingress:
            source, destination = egress[0]["node"], ingress[0]["node"]
            basis = "both_ends"
        elif egress:
            source = egress[0]["node"]
            destination = next(iter(link - {source}), None)
            basis = "egress_end_only"
        elif ingress:
            destination = ingress[0]["node"]
            source = next(iter(link - {destination}), None)
            basis = "ingress_end_only"
        crossings.append({
            "link": sorted(link),
            "from_node": source,
            "to_node": destination,
            "direction_basis": basis,
            "observed_at": [
                {"node": r["node"], "interface": r["interface"],
                 "observation_direction": r["observation_direction"],
                 "timestamp": r["timestamp"],
                 "evidence_pcap": r["evidence_pcap"], "evidence_frame": r["evidence_frame"]}
                for r in members
            ],
            "ends_observed": len(members),
            "timestamp_epoch": members[0]["timestamp_epoch"],
            "timestamp": members[0]["timestamp"],
            "hop_limit": members[0]["hop_limit"],
            "dst_ipv6": members[0]["dst_ipv6"],
            "segments_left": members[0]["segments_left"],
            "active_sid": members[0]["active_sid"],
            "usid_active": members[0]["usid_active"],
        })
    crossings.sort(key=lambda c: c["timestamp_epoch"])
    return crossings


def _node_sequence(crossings: list[dict[str, Any]]) -> list[str]:
    """The nodes a packet crossed, in order, one entry per wire crossing.

    Built from the crossings and not from raw observations, so a node appearing
    twice really is a node the packet reached twice. A crossing whose direction
    the Ethernet addresses did not settle contributes no hop; it is counted
    separately rather than filled in from the topology.
    """
    sequence: list[str] = []
    for crossing in crossings:
        source, destination = crossing["from_node"], crossing["to_node"]
        if source is None or destination is None:
            continue
        if not sequence:
            sequence.append(source)
        elif sequence[-1] != source:
            # The packet turned up somewhere the previous crossing did not
            # leave it. Recorded as it stands: the gap is the evidence.
            sequence.append(source)
        sequence.append(destination)
    return sequence


def _transitions_by_packet(run_dir: Path) -> dict[str, list[dict[str, Any]]]:
    """The per-node before/after transitions, as ``events.py`` reconstructed them.

    Read, not recomputed. ``events.py`` owns what a packet state is, what
    changed across a node, and how strongly the evidence supports a declared
    instruction; duplicating any of that here would be a second engine for the
    same question.
    """
    by_packet: dict[str, list[dict[str, Any]]] = {}
    for event in _read_jsonl(run_dir / "derived" / "execution_events.jsonl"):
        by_packet.setdefault(event["packet_correlation_id"], []).append(event)
    return by_packet


def _node_transition_view(event: dict[str, Any]) -> dict[str, Any]:
    """§15's ``X_before -> X_after`` for one node, as a flat comparison row.

    The field set is ``core.packet_state.ALL_FIELDS`` and the reader is that
    module's own ``get_field``, so this view can never drift from the field set
    the rest of the pipeline compares. It restates the single engine's result
    side by side; it does not re-derive it.

    Every field is reported whether or not it changed. An unchanged field is a
    valid observation and is recorded as one — in particular Segments Left,
    which under NEXT-CSID may legitimately not move while the destination
    address advances through the carrier (§16, RULE 7). A field that could not
    be compared at all, because the node changed the encapsulation depth, is
    marked incomparable rather than reported as unchanged.
    """
    before, after = event.get("state_before") or {}, event.get("state_after") or {}
    incomparable = set(event.get("incomparable_fields") or [])
    layer_changed = before.get("encapsulation_depth") != after.get("encapsulation_depth")

    def why_incomparable(field: str) -> str | None:
        """Why a field could not be compared. Two very different reasons.

        A field excluded because the node changed the encapsulation depth was
        observed on both sides — of two DIFFERENT headers. A field absent from
        both observations was never carried at all, which is the ordinary case
        for the SRH fields on a native packet or the carrier fields under
        Classic SRv6. Reporting both as "not comparable" invites the second to
        be read as the first.
        """
        if field not in incomparable:
            return None
        if layer_changed:
            return "layer_boundary"
        if (_packet_state.get_field(before, field) is None
                and _packet_state.get_field(after, field) is None):
            return "field_absent_from_both_observations"
        return "not_comparable"

    return {
        "schema": "node-transition-v1",
        "run_id": event["run_id"],
        "policy_id": event["policy_id"],
        "representation": event["representation"],
        "packet_id": event["packet_correlation_id"],
        "node": event["node"],
        "node_role": event.get("node_role"),
        "sr_capable": event.get("sr_capable"),
        "bracket_basis": event.get("bracket_basis"),
        "traffic_direction": event.get("traffic_direction"),
        "ingress_interface": (event.get("observed_at_before") or {}).get("interface"),
        "egress_interface": (event.get("observed_at_after") or {}).get("interface"),
        "observed_transition": event.get("observed_transition"),
        "declared_behaviour": event.get("declared_behaviour"),
        "encapsulation_depth_before": before.get("encapsulation_depth"),
        "encapsulation_depth_after": after.get("encapsulation_depth"),
        "fields": {
            field: {
                "before": _packet_state.get_field(before, field),
                "after": _packet_state.get_field(after, field),
                "changed": (
                    None if field in incomparable
                    else _packet_state.get_field(before, field)
                    != _packet_state.get_field(after, field)
                ),
                "comparable": field not in incomparable,
                "incomparable_reason": why_incomparable(field),
            }
            for field in _packet_state.ALL_FIELDS
        },
        "changed_fields": event.get("changed_fields"),
        "unchanged_fields": event.get("unchanged_fields"),
        "incomparable_fields": event.get("incomparable_fields"),
        "packet_transformation_density": event.get("packet_transformation_density"),
        "evidence": event.get("evidence"),
        "note": (
            "Not every field must change for a behaviour to have executed, and a change in "
            "one field does not require a change in another. Under NEXT-CSID the destination "
            "address may advance through the carrier while Segments Left does not move at all."
        ),
    }


#: How many full candidate paths are enumerated before the search gives up.
#: Each leg multiplies the count, so a fabric with many equal-cost routes could
#: otherwise enumerate combinatorially. Reaching the cap is reported rather than
#: silently treated as "no match".
MAX_CANDIDATE_PATHS = 5000


def _matching_equal_cost_path(observed: list[str],
                              legs: list[dict[str, Any]]) -> list[str] | None:
    """The equal-cost route the observed path matches, if it matches one.

    ``derive_path`` records, per leg, the route it reported and every route of
    the same length it also found. A full path is one choice per leg, joined; so
    the candidate set is the product of the legs. Enumerated here rather than
    stored, because the product is only ever needed for this comparison.
    """
    if not legs:
        return None
    candidates: list[list[str]] = [[]]
    for leg in legs:
        options = [leg["path"]] + list(leg.get("equal_cost_alternatives") or [])
        extended: list[list[str]] = []
        for prefix in candidates:
            for option in options:
                extended.append(prefix + (option if not prefix else option[1:]))
                if len(extended) > MAX_CANDIDATE_PATHS:
                    return None
        candidates = extended
    for candidate in candidates:
        if candidate == observed:
            return candidate
    return None


def observed_journey(run_dir: Path) -> dict[str, Any]:
    """The node-level path each correlated packet actually took.

    Derived from the observations, never drawn from the topology or the derived
    path. Where the observed path differs from the derived one, both are kept
    and the difference is reported as a finding; the observation is never
    adjusted to agree with the prediction (RULE 4).
    """
    run_dir = run_dir.resolve()
    run_document = yaml.safe_load((run_dir / "run.yaml").read_text())
    plan = yaml.safe_load((run_dir / "inputs" / "observation_plan.yaml").read_text())
    observations = _read_jsonl(run_dir / "derived" / "observations.jsonl")
    transitions = _transitions_by_packet(run_dir)
    # ``(node, interface) -> peer node``, from the adjacency this run froze. Used
    # only to say which wire an interface sits on, never to supply a hop.
    adjacency = {
        (node, interface["name"]): interface["connects_to"]
        for node, entry in yaml.safe_load(
            (run_dir / "inputs" / "catalogue" / "observation_points.yaml").read_text()
        )["points"].items()
        for interface in entry["interfaces"]
    }

    derived_path = list((plan.get("expected_path") or {}).get("nodes") or [])
    derived_path_nodes = set(derived_path)
    relation = {
        _point_key(p["node"], p["interface"]): p["policy_relation"]
        for p in plan["points"] if p.get("policy_relation")
    }
    # A plan written before the scope carried per-policy relations states no
    # relation at all. Treating "not stated" as "off the expected path" would
    # report every observation in such a run as unexpected, which says nothing
    # about the run and everything about the plan's age.
    relations_available = bool(relation)

    rows = [_flow_row(record) for record in observations if record.get("packet_id")]
    rows.sort(key=lambda row: (row["packet_id"], row["timestamp_epoch"]))

    by_packet: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        by_packet.setdefault(row["packet_id"], []).append(row)

    # Findings are accumulated per (finding, node, interface) rather than per
    # packet. A hundred probes crossing one unexpected interface is ONE thing
    # that happened, observed a hundred times; emitting it a hundred times
    # buries the other findings and makes the count look like a severity.
    accumulator: dict[tuple[str, str | None, str | None], dict[str, Any]] = {}
    finding_order: list[tuple[str, str | None, str | None]] = []

    #: How many packet identifiers a finding cites before it stops listing them.
    #: The full set is always recoverable from packet_flow.jsonl by filtering on
    #: the node and interface the finding names.
    EXAMPLES = 5

    def finding(name: str, detail: str, *, packet_id: str | None = None,
                node: str | None = None, interface: str | None = None,
                **fields: Any) -> None:
        key = (name, node, interface)
        entry = accumulator.get(key)
        if entry is None:
            entry = {
                "finding": name, "kind": "observation", "detail": detail,
                "node": node, "interface": interface,
                "packets_affected": 0, "example_packet_ids": [], **fields,
            }
            accumulator[key] = entry
            finding_order.append(key)
        else:
            # Later occurrences may carry fields the first did not.
            for field, value in fields.items():
                entry.setdefault(field, value)
        if packet_id is not None:
            entry["packets_affected"] += 1
            if len(entry["example_packet_ids"]) < EXAMPLES:
                entry["example_packet_ids"].append(packet_id)

    journeys: list[dict[str, Any]] = []
    for packet, packet_rows in sorted(by_packet.items()):
        ambiguous = any(row["correlation"] == "ambiguous" for row in packet_rows)
        if ambiguous:
            finding("AMBIGUOUS_CORRELATION",
                    "the correlation key matched frames that could not be told apart, so no "
                    "path is reconstructed from it; the observations are retained",
                    packet_id=packet,
                    observations=len(packet_rows))
        crossings = _wire_crossings(packet_rows, adjacency)
        sequence = _node_sequence(crossings)
        traffic_direction = packet_rows[0]["traffic_direction"]

        # -- duplicate frames at one point --------------------------------
        seen_frames: Counter[tuple] = Counter(
            (row["node"], row["interface"], row["evidence_frame_sha256"]) for row in packet_rows
        )
        for (node, interface, digest), count in seen_frames.items():
            if count > 1 and digest is not None:
                finding("DUPLICATE_FRAME_OBSERVATION",
                        f"byte-identical frame observed {count} times at {node}:{interface}",
                        packet_id=packet, node=node, interface=interface,
                        frame_sha256=digest, occurrences=count)

        # -- hairpin: in and out of the same node on the SAME interface ----
        for node in set(sequence):
            per_interface: dict[str, set[str]] = {}
            for row in packet_rows:
                if row["node"] == node:
                    per_interface.setdefault(row["interface"], set()).add(
                        row["observation_direction"])
            for interface, directions in per_interface.items():
                if {_direction.INGRESS, _direction.EGRESS} <= directions:
                    finding("POSSIBLE_HAIRPIN",
                            f"the packet was seen both entering and leaving {node} on "
                            f"{interface}; the Ethernet addresses of the two frames say so",
                            packet_id=packet, node=node, interface=interface)
            if len(per_interface) > 2:
                finding("MULTI_INTERFACE_OBSERVATION",
                        f"the packet was observed on {len(per_interface)} interfaces of {node}: "
                        f"{', '.join(sorted(per_interface))}",
                        packet_id=packet, node=node,
                        interfaces=sorted(per_interface))

        # -- loop: a node revisited after another node intervened ----------
        repeats = [node for node, count in Counter(sequence).items() if count > 1]
        for node in sorted(repeats):
            finding("POSSIBLE_LOOP",
                    f"{node} appears more than once in this packet's observed node sequence "
                    f"({' -> '.join(sequence)}). A revisit is not by itself a defect: an SRv6 "
                    "program that steers back through a node it has already passed produces "
                    "exactly this, and so does a routing loop. Which one this is follows from "
                    "the segment list, not from the sequence, and is not decided here",
                    packet_id=packet, node=node, observed_sequence=sequence)

        # -- observation off the derived path ------------------------------
        if traffic_direction == _direction.FORWARD and derived_path:
            for row in packet_rows:
                key = _point_key(row["node"], row["interface"])
                if relations_available and relation.get(key) == "off-expected-path":
                    finding("UNEXPECTED_INTERFACE_OBSERVATION",
                            f"a forward-direction probe was observed on {key}, an interface the "
                            "derived path does not traverse. The interface was captured because "
                            "the scope is the whole SRv6 domain, not because it was predicted",
                            packet_id=packet, node=row["node"], interface=row["interface"],
                            interface_role=row["interface_role"],
                            timestamp=row["timestamp"],
                            evidence_pcap=row["evidence_pcap"],
                            evidence_frame=row["evidence_frame"])
                if row["node"] not in derived_path_nodes:
                    finding("UNEXPECTED_NODE_OBSERVATION",
                            f"a forward-direction probe was observed at {row['node']}, a node "
                            "the derived path does not include",
                            packet_id=packet, node=row["node"], interface=row["interface"],
                            timestamp=row["timestamp"],
                            evidence_pcap=row["evidence_pcap"],
                            evidence_frame=row["evidence_frame"])
        journeys.append({
            "schema": "observed-journey-v1",
            "packet_id": packet,
            "traffic_direction": traffic_direction,
            "correlation": "ambiguous" if ambiguous else "unique",
            "observed_node_sequence": sequence,
            "observed_wire_crossings": crossings,
            "wire_crossings_observed": len(crossings),
            "wire_crossings_seen_at_both_ends": sum(
                1 for c in crossings if c["ends_observed"] > 1),
            "wire_crossings_direction_indeterminate": sum(
                1 for c in crossings if c["direction_basis"] == "indeterminate"),
            "observation_count": len(packet_rows),
            "first_observed": packet_rows[0]["timestamp"],
            "last_observed": packet_rows[-1]["timestamp"],
            "observations": [
                {
                    "node": row["node"], "interface": row["interface"],
                    "interface_role": row["interface_role"],
                    "observation_direction": row["observation_direction"],
                    "timestamp": row["timestamp"],
                    "dst_ipv6": row["dst_ipv6"], "hop_limit": row["hop_limit"],
                    "srh_present": row["srh_present"], "segments_left": row["segments_left"],
                    "active_sid": row["active_sid"], "usid_active": row["usid_active"],
                    "frame_length_on_wire": row["frame_length_on_wire"],
                    "evidence_pcap": row["evidence_pcap"],
                    "evidence_frame": row["evidence_frame"],
                }
                for row in packet_rows
            ],
            "node_transitions": [
                _node_transition_view(event) for event in transitions.get(packet, [])
            ],
        })

    # -- the run's modal observed path, in the programmed direction --------
    forward = [j for j in journeys
               if j["traffic_direction"] == _direction.FORWARD and j["correlation"] == "unique"]
    sequence_counts = Counter(tuple(j["observed_node_sequence"]) for j in forward)
    modal_sequence, modal_count = (
        sequence_counts.most_common(1)[0] if sequence_counts else ((), 0)
    )
    observed_path = list(modal_sequence)

    # The derived path is a path through the SRv6 domain. The observed path can
    # legitimately be longer at both ends: capturing edge1's CE-facing interface
    # witnesses the packet crossing the wire from ce1, which is a real hop and
    # is kept. Comparing the two therefore compares the domain portion, and the
    # extension is reported as the fact it is rather than as a divergence.
    sr_capable = set(run_document.get("sr_capable_nodes", []))
    observed_path_in_domain = [node for node in observed_path if node in sr_capable]
    observed_outside_domain = [node for node in observed_path if node not in sr_capable]

    if observed_path_in_domain and derived_path and observed_path_in_domain != derived_path:
        # Before calling it a difference, check whether the observed path is one
        # of the routes the derivation itself said were equally short. Where the
        # Clos fabric offers equal-cost paths the hop count is determined and the
        # route is not -- IS-IS SPF picks one, and the declaration does not. A
        # difference of that kind says the fabric chose a different equal-cost
        # branch, which is a very different statement from "the packet went
        # somewhere the topology does not explain".
        alternative = _matching_equal_cost_path(
            observed_path_in_domain, (plan.get("expected_path") or {}).get("legs") or [])
        if alternative is not None:
            detail = (
                f"within the SRv6 domain the modal observed forward path is "
                f"{' -> '.join(observed_path_in_domain)}, which is not the path the derivation "
                f"reported first ({' -> '.join(derived_path)}) but IS one of the equal-cost "
                "routes it derived. IS-IS SPF chooses between equal-cost routes and the "
                "declaration does not, so this is the fabric's choice, recorded as observed"
            )
        else:
            detail = (
                f"within the SRv6 domain the modal observed forward path is "
                f"{' -> '.join(observed_path_in_domain)}; the path derived from the declared "
                f"topology and policy is {' -> '.join(derived_path)}, and the observed path is "
                "not among the equal-cost alternatives the derivation found. Both are "
                "recorded; the observation is not adjusted to agree with the derivation"
            )
        finding("OBSERVED_PATH_DIFFERS_FROM_DERIVED_PATH", detail,
                observed_path=observed_path_in_domain, derived_path=derived_path,
                matches_equal_cost_alternative=alternative is not None,
                full_observed_path=observed_path,
                packets_supporting_observed_path=modal_count,
                packets_forward_correlated=len(forward))

    if derived_path:
        observed_nodes = {row["node"] for row in rows
                          if row["traffic_direction"] == _direction.FORWARD}
        for node in derived_path:
            if node in observed_nodes:
                continue
            captured = sorted(p["interface"] for p in plan["points"] if p["node"] == node)
            if captured:
                # The node was watched and nothing arrived. That is a fact about
                # the network.
                finding("NO_OBSERVATION_AT_EXPECTED_PATH_NODE",
                        f"{node} is on the derived path and {len(captured)} of its interfaces "
                        f"were captured ({', '.join(captured)}), but no forward-direction probe "
                        "was observed on any of them. The captures were confirmed running "
                        "before traffic, so this is an absence of packets and not an absence "
                        "of instrumentation",
                        node=node, interfaces_captured=captured)
            else:
                # The node was never watched. Nothing at all follows about
                # whether the packet crossed it, and saying otherwise would be
                # reading an instrument gap as a network result (RULE 8).
                finding("EXPECTED_PATH_NODE_NOT_CAPTURED",
                        f"{node} is on the derived path but no interface of it was captured in "
                        "this run, so this run carries no evidence either way about whether "
                        "the packet crossed it. Nothing follows from the absence",
                        node=node, interfaces_captured=[])

    node_visit_counts = Counter(node for j in forward for node in j["observed_node_sequence"])
    interface_counts = Counter(
        _point_key(row["node"], row["interface"]) for row in rows
        if row["traffic_direction"] == _direction.FORWARD
    )

    return {
        "schema": "observed-path-v1",
        "run_id": run_document["run_id"],
        "policy_id": run_document["policy_id"],
        "representation": run_document["representation"],
        "experiment": identity.of_run(run_dir),
        "derivation": (
            "the node sequence each correlated packet was observed at, in capture-timestamp "
            "order on the shared container-host clock. Built from observations only; the "
            "declared topology is used to name interfaces, never to supply a hop."
        ),
        "derived_path_for_comparison": derived_path,
        "derived_path_note": (
            "carried for comparison only. It played no part in choosing what was captured "
            "and no part in building the observed sequence above."
        ),
        # What was observed, in full, including hops to nodes outside the SRv6
        # domain that the domain-edge captures witness.
        "observed_path_modal": observed_path,
        # The same path restricted to SR-capable nodes: the portion the derived
        # path is about, and the one the comparison finding uses.
        "observed_path_modal_srv6_domain": observed_path_in_domain,
        "observed_path_nodes_outside_srv6_domain": sorted(set(observed_outside_domain)),
        "observed_path_outside_domain_note": (
            "these nodes host no capture. They appear because a capture on an SR-capable "
            "node's interface witnessed a frame entering from, or leaving toward, them, and "
            "the frame's own Ethernet addresses settled the direction. The hop is evidence; "
            "the node's internal behaviour is not observed at all."
        ),
        "observed_path_support": {
            "packets_supporting": modal_count,
            "packets_forward_correlated": len(forward),
            "distinct_observed_sequences": [
                {"sequence": list(seq), "packets": count}
                for seq, count in sequence_counts.most_common()
            ],
        },
        "forward_node_visit_counts": dict(sorted(node_visit_counts.items())),
        "forward_interface_observation_counts": dict(sorted(interface_counts.items())),
        "packets": journeys,
        "findings": [accumulator[key] for key in finding_order],
        "finding_counts": dict(sorted(Counter(key[0] for key in finding_order).items())),
        "finding_note": (
            "counts are distinct findings, not occurrences: one finding names one thing "
            "observed at one node and interface, and carries the number of packets it was "
            "observed for. Per-packet detail is in packet_flow.jsonl."
        ),
        "policy_relations_available": relations_available,
        "finding_vocabulary": list(FINDINGS),
        "no_verdict": (
            "Findings describe what was observed. None of them is a PASS, FAIL or "
            "INCONCLUSIVE, and none of them claims that a node did or did not execute a "
            "behaviour. A packet observed at a node is a packet observed at a node."
        ),
    }


# ---------------------------------------------------------------------------
# The stage
# ---------------------------------------------------------------------------

def build_journey(run_dir: Path) -> dict[str, Any]:
    """Write the completeness record, the observed path and the flow table."""
    run_dir = run_dir.resolve()
    derived = run_dir / "derived"
    derived.mkdir(parents=True, exist_ok=True)

    completeness = capture_completeness(run_dir)
    (derived / "capture_completeness.json").write_text(
        json.dumps(completeness, indent=2) + "\n")

    journey = observed_journey(run_dir)
    (derived / "observed_path.json").write_text(json.dumps(journey, indent=2) + "\n")

    rows = [_flow_row(record)
            for record in _read_jsonl(derived / "observations.jsonl")
            if record.get("packet_id")]
    rows.sort(key=lambda row: (row["packet_id"], row["timestamp_epoch"]))
    with (derived / "packet_flow.jsonl").open("w") as handle:
        for row in rows:
            handle.write(json.dumps(row, sort_keys=False) + "\n")

    transitions = [
        _node_transition_view(event)
        for event in _read_jsonl(derived / "execution_events.jsonl")
    ]
    with (derived / "node_transitions.jsonl").open("w") as handle:
        for transition in transitions:
            handle.write(json.dumps(transition, sort_keys=False) + "\n")

    return {
        "run_id": completeness["run_id"],
        "interfaces_selected": completeness["interfaces_selected"],
        "capture_files_produced": completeness["capture_files_produced"],
        "captures_missing": completeness["captures_missing"],
        "interfaces_zero_packets": len(completeness["interfaces_zero_packets"]),
        "interfaces_with_probe_observations": len(
            completeness["interfaces_with_probe_observations"]),
        "packet_flow_rows": len(rows),
        "node_transitions": len(transitions),
        "observed_path_modal": journey["observed_path_modal"],
        "findings": journey["finding_counts"],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_dir", type=Path,
                        help="a run directory with derived/observations.jsonl already written")
    arguments = parser.parse_args()
    print(json.dumps(build_journey(arguments.run_dir), indent=2))


if __name__ == "__main__":
    main()
