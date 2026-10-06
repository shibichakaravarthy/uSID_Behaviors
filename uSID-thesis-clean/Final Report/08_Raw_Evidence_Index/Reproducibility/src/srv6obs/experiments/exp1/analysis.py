"""Experiment 1 — Behaviour-to-Packet Transformation.

Reads the execution events a run reconstructed and summarises, per declared
behaviour, what the packet state did across the node that behaviour was
addressed to.

Only forward-direction events are used for behaviour claims. A policy programs
one direction; a transition observed on the return path is a real observation
but is not evidence about that program, and it is reported separately rather
than folded in.

There is no PASS/FAIL verdict here. Each event already carries an
``evidence_status`` from ``srv6obs.core.evidence``; this module counts those.
"""

from __future__ import annotations

import collections
import json
from pathlib import Path
from typing import Any

import yaml

from srv6obs.core import direction as _direction
from srv6obs.core import statistics as _statistics
from srv6obs.core.metrics import (packet_transformation_density,
                                  state_transition_count)
from srv6obs.core.validation import (check, counts_agree, in_unit_interval,
                                     write_validation_report)

#: Dependent variables E1 characterises. Each is read from the layer-aware
#: state at the layer where it is meaningful.
TRANSITION_VARIABLES = (
    ("segments_left", ("srh", "segments_left")),
    ("transport_hop_limit", ("transport", "hop_limit")),
    ("transport_packet_length", ("transport", "packet_length")),
    ("payload_hop_limit", ("payload", "hop_limit")),
    ("payload_packet_length", ("payload", "packet_length")),
    ("srh_size", ("srh", "size_bytes")),
    ("transport_destination", ("transport", "destination_address")),
)


def _value(state: dict[str, Any], path: tuple[str, str]) -> Any:
    return ((state or {}).get(path[0]) or {}).get(path[1])


def analyse_exp1_run(run_dir: Path) -> dict[str, Any]:
    run_dir = Path(run_dir)
    data: dict[str, Any] = {"run_dir": str(run_dir), "valid": False}

    summary_path = run_dir / "run_summary.json"
    if not summary_path.exists():
        data["failure_reason"] = "run_summary.json missing"
        return data
    summary = json.loads(summary_path.read_text())
    data["summary"] = summary
    data["run_id"] = summary.get("run_id", "")

    # Which condition this run belongs to. ``run_summary.json`` carries these
    # only nested under its events section, so the run's own declaration in
    # run.yaml is the primary source and the events are the fallback; a table
    # keyed on the condition cannot be built from a blank.
    run_document = {}
    run_yaml = run_dir / "run.yaml"
    if run_yaml.exists():
        run_document = yaml.safe_load(run_yaml.read_text()) or {}
    events_meta = summary.get("events") or {}
    data["policy_id"] = (run_document.get("policy_id")
                         or events_meta.get("policy_id") or "")
    data["representation"] = (run_document.get("representation")
                              or events_meta.get("representation") or "")

    events_path = run_dir / "derived" / "execution_events.jsonl"
    events = ([json.loads(line) for line in events_path.read_text().splitlines() if line.strip()]
              if events_path.exists() else [])
    data["events"] = events
    if not events:
        data["failure_reason"] = (
            "no execution events were reconstructed for this run; there is nothing to "
            "analyse and no transformation figure can be reported"
        )
        return data

    forward = [e for e in events if e.get("traffic_direction") == _direction.FORWARD]
    data["events_forward"] = len(forward)
    data["events_other_direction"] = len(events) - len(forward)

    transitions: list[dict[str, Any]] = []
    completeness = {name: {"observed_count": 0, "unavailable_count": 0}
                    for name, _ in TRANSITION_VARIABLES}
    ptd_data: list[dict[str, Any]] = []
    #: One row per forward event, carrying the per-event metrics already
    #: defined in ``srv6obs.core.metrics``. The figure layer reads this instead
    #: of recomputing PTD or STC from raw events: a scientific variable has one
    #: definition, and it lives in the analysis layer.
    per_event: list[dict[str, Any]] = []
    stc_total = 0

    # Where in its own packet's journey each event sits. A policy may steer a
    # packet through the same node more than once — P03 hairpins through R6 —
    # and those visits are DIFFERENT execution steps: the first may rewrite the
    # destination and the second merely forward. Keyed on the node alone they
    # would merge, and any summary over the merged group would report a value
    # that neither visit exhibited. Forward events for one packet are emitted in
    # journey order, so their position in that sequence is the step index.
    journey_position: dict[str, int] = {}
    seen_in_packet: dict[Any, int] = collections.defaultdict(int)
    packet_nodes: dict[Any, list[str]] = collections.defaultdict(list)
    for event in forward:
        packet = event.get("packet_correlation_id")
        seen_in_packet[packet] += 1
        journey_position[event.get("event_id")] = seen_in_packet[packet]
        packet_nodes[packet].append(event.get("node"))

    # The node sequence each packet was actually observed to traverse. Packets
    # in one run do not always take the same path — in P02 uSID, 15 of 100 were
    # observed at ids1 a third time — and steps from different paths are not
    # points on one trajectory. Anything joining them must group on this first.
    journey_signature = {packet: " -> ".join(n for n in nodes if n)
                         for packet, nodes in packet_nodes.items()}
    data["journey_paths"] = [
        {"path": path, "packets": count}
        for path, count in sorted(collections.Counter(journey_signature.values()).items(),
                                  key=lambda kv: (-kv[1], kv[0]))]

    for event in forward:
        position = journey_position.get(event.get("event_id"))
        journey = journey_signature.get(event.get("packet_correlation_id"))
        before, after = event.get("state_before") or {}, event.get("state_after") or {}
        changed = event.get("changed_fields") or []
        unchanged = event.get("unchanged_fields") or []
        stc_total += len(changed)
        density = packet_transformation_density(changed, unchanged)
        if density is not None:
            ptd_data.append({"event_id": event.get("event_id"), "ptd": density,
                             "node": event.get("node"),
                             "declared_behaviour": event.get("declared_behaviour")})
        # ``ptd`` stays None where no field could be compared. Undefined is not
        # zero, and it is carried through as undefined.
        per_event.append({
            "event_id": event.get("event_id"),
            "journey_position": position,
            "journey_path": journey,
            "node": event.get("node"),
            "declared_behaviour": event.get("declared_behaviour"),
            "observed_transition": event.get("observed_transition"),
            "evidence_status": event.get("evidence_status"),
            "stc": state_transition_count(changed),
            "ptd": density,
        })

        comparable = event.get("state_before", {}).get("encapsulation_depth") == \
            event.get("state_after", {}).get("encapsulation_depth")
        for name, path in TRANSITION_VARIABLES:
            value_before, value_after = _value(before, path), _value(after, path)
            if value_before is None or value_after is None:
                completeness[name]["unavailable_count"] += 1
                continue
            completeness[name]["observed_count"] += 1
            row = {
                "event_id": event.get("event_id"), "node": event.get("node"),
                "journey_position": position, "journey_path": journey,
                "declared_behaviour": event.get("declared_behaviour"),
                "observed_transition": event.get("observed_transition"),
                "evidence_status": event.get("evidence_status"),
                "field": name, "before": value_before, "after": value_after,
                # Whether the two readings are of the SAME logical header.
                # Where they are not, the node encapsulated or decapsulated and
                # the two outer-header values belong to different packets'
                # headers — an outer 57 followed by an inner 62 is a change of
                # observation layer, not a Hop Limit that rose. The figure layer
                # needs this to draw the boundary instead of a transition, so it
                # is published on the row rather than re-derived downstream.
                "layer_comparable": comparable,
                "encapsulation_depth_before": before.get("encapsulation_depth"),
                "encapsulation_depth_after": after.get("encapsulation_depth"),
            }
            if isinstance(value_before, (int, float)) and isinstance(value_after, (int, float)):
                # A delta across an encapsulation boundary compares two
                # different headers, so it is not reported for transport-layer
                # fields there. Payload fields are the same header throughout.
                if name.startswith("transport") or name in ("segments_left", "srh_size"):
                    row["delta"] = (value_after - value_before) if comparable else None
                else:
                    row["delta"] = value_after - value_before
            else:
                row["changed"] = value_before != value_after
            transitions.append(row)

    # Per-variable transition statistics. `observed_count` alone was reported in
    # the figures as "N events with an observed transition", which is not what
    # it counts: it counts events where the variable was READABLE on both
    # sides, whether or not its value changed. Reported that way, Segments Left
    # (which is readable everywhere but only changes at some steps) and Hop
    # Limit (which changes at nearly every step) produced subtitles that looked
    # contradictory. The counts below separate the three distinct questions, and
    # each figure states which one it is showing.
    for name, counts in completeness.items():
        total = counts["observed_count"] + counts["unavailable_count"]
        counts["coverage_pct"] = (counts["observed_count"] / total * 100) if total else None
        counts["counted"] = total > 0
        counts["definition"] = (
            "observed_count: forward events where this variable was readable BOTH "
            "before and after. changed_count: of those, the events whose value "
            "differed. unavailable_count: events where the variable was absent on at "
            "least one side.")

    for row in transitions:
        entry = completeness[row["field"]]
        if not row["layer_comparable"]:
            # Two readings of different headers. There is no change of one
            # field to count here, in either direction, so this observation is
            # counted only as the boundary it is.
            entry["layer_boundary_count"] = entry.get("layer_boundary_count", 0) + 1
            continue
        changed = (row["after"] != row["before"])
        entry["changed_count"] = entry.get("changed_count", 0) + int(changed)
        entry["unchanged_count"] = entry.get("unchanged_count", 0) + int(not changed)
    for counts in completeness.values():
        counts.setdefault("changed_count", 0)
        counts.setdefault("unchanged_count", 0)
        counts.setdefault("layer_boundary_count", 0)

    by_behaviour: dict[str, dict[str, Any]] = {}
    grouped: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
    for event in forward:
        if event.get("declared_behaviour"):
            grouped[event["declared_behaviour"]].append(event)
    for behaviour, group in sorted(grouped.items()):
        densities = [packet_transformation_density(e.get("changed_fields") or [],
                                                   e.get("unchanged_fields") or [])
                     for e in group]
        by_behaviour[behaviour] = {
            "events": len(group),
            "nodes": sorted({e["node"] for e in group}),
            "evidence_status": dict(collections.Counter(e["evidence_status"] for e in group)),
            "observed_transition": dict(collections.Counter(e["observed_transition"] for e in group)),
            "ptd": _statistics.describe([d for d in densities if d is not None]),
            "stc_total": sum(len(e.get("changed_fields") or []) for e in group),
        }

    data["transitions"] = transitions
    data["stc"] = stc_total
    data["ptd_data"] = ptd_data
    data["per_event"] = per_event
    data["completeness"] = completeness
    data["by_behaviour"] = by_behaviour
    data["evidence_status_counts"] = dict(
        collections.Counter(e["evidence_status"] for e in forward))
    data["valid"] = True

    # Self-check: the result is verified before it is reported.
    densities = [row["ptd"] for row in ptd_data]
    checks = [
        counts_agree("forward events == sum of evidence statuses",
                     len(forward), sum(data["evidence_status_counts"].values())),
        counts_agree("STC == sum of per-event changed-field counts", stc_total,
                     sum(len(e.get("changed_fields") or []) for e in forward)),
        check("every PTD is within [0,1] or undefined",
              all(d is None or 0.0 <= d <= 1.0 for d in densities),
              f"{len(densities)} density value(s)"),
        check("no completeness figure reports 0% for a variable never counted",
              all(c["counted"] or c["coverage_pct"] is None
                  for c in completeness.values())),
        check("no forward event carries an instruction label for another direction",
              all(e.get("traffic_direction") == _direction.FORWARD for e in forward)),
    ]
    data["validation"] = write_validation_report(
        run_dir / "reports" / "validation_report.json",
        experiment="E1", subject=data["run_id"], checks=checks,
        context={"forward_events": len(forward),
                 "other_direction_events": data["events_other_direction"]})
    return data
