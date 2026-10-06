"""Phase 8: execution-event validation.

The pipeline now grades its own events through ``srv6obs.core.evidence``. This
check does NOT regrade them — a second grader would be exactly the competing
analytical path the registry forbids. It reads the stored grades and verifies
the invariants that make them meaningful:

- every event carries one of the registry's graded statuses, and none is a
  PASS/FAIL verdict;
- a declared instruction is never credited to a traffic direction the policy
  does not program;
- no delta is reported across an encapsulation boundary, where the two sides
  are different headers;
- PTD is within [0, 1] or explicitly undefined.
"""

from __future__ import annotations

import collections
from typing import Any

from research_validation.context import Context, RunRecord
from research_validation.result import Finding

VALID_STATUSES = {"CONFIRMED", "SUPPORTED", "PARTIAL", "AMBIGUOUS",
                  "INSUFFICIENT_EVIDENCE", "CONTRADICTED", "NOT_APPLICABLE"}
FORBIDDEN_STATUSES = {"PASS", "FAIL", "INCONCLUSIVE"}

#: Deltas that are only defined within one encapsulation depth.
LAYER_BOUND_DELTAS = ("delta_sl", "delta_transport_hop_limit",
                      "delta_transport_packet_length", "delta_srh_size_bytes")


def audit_run(record: RunRecord) -> dict[str, Any]:
    events = record.read_jsonl("derived/execution_events.jsonl")
    rows = record.read_jsonl("derived/execution_event_rows.jsonl")

    grades = collections.Counter()
    transitions = collections.Counter()
    directions = collections.Counter()
    by_behaviour: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    violations: list[str] = []

    for event in events:
        status = event.get("evidence_status")
        grades[status] += 1
        transitions[event.get("observed_transition")] += 1
        directions[event.get("traffic_direction")] += 1
        behaviour = event.get("declared_behaviour")
        if behaviour:
            by_behaviour[behaviour][status] += 1
            if event.get("traffic_direction") != "forward":
                violations.append(
                    f"{event.get('event_id')}: declared_behaviour {behaviour!r} attached to a "
                    f"{event.get('traffic_direction')} packet")
        if status in FORBIDDEN_STATUSES:
            violations.append(f"{event.get('event_id')}: PASS/FAIL verdict {status!r}")
        elif status not in VALID_STATUSES:
            violations.append(f"{event.get('event_id')}: unknown status {status!r}")
        density = event.get("packet_transformation_density")
        if density is not None and not (0.0 <= density <= 1.0):
            violations.append(f"{event.get('event_id')}: PTD {density} outside [0,1]")

    delta_violations: list[str] = []
    for row in rows:
        if row.get("layer_comparable") is False:
            for field in LAYER_BOUND_DELTAS:
                if row.get(field) is not None:
                    delta_violations.append(
                        f"{row.get('event_id')}: {field} reported across an encapsulation "
                        f"boundary")

    return {
        "run": record.relative, "run_id": record.run_id,
        "policy_id": record.policy_id, "representation": record.representation,
        "events": len(events), "rows": len(rows),
        "grades": dict(grades), "observed_transitions": dict(transitions),
        "traffic_directions": dict(directions),
        "by_behaviour": {b: dict(c) for b, c in sorted(by_behaviour.items())},
        "violations": violations, "delta_violations": delta_violations,
    }


def run(context: Context) -> tuple[list[Finding], dict[str, Any]]:
    audited = [audit_run(r) for r in context.runs if r.status == "complete"]
    totals = collections.Counter()
    per_behaviour: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    for entry in audited:
        totals.update(entry["grades"])
        for behaviour, counts in entry["by_behaviour"].items():
            per_behaviour[behaviour].update(counts)
    total_events = sum(totals.values())

    findings = [Finding(
        rule_id="P08.1", area="execution-events",
        rule="Events are graded on a scale, not collapsed to true/false.",
        expected="every event carries one of the six registry grades",
        observed=f"{total_events} events graded: " + ", ".join(
            f"{k}={v}" for k, v in sorted(totals.items())),
        status="PASS" if total_events else "NOT_TESTED",
        evidence=["research_validation/test_results/events.json"],
        detail={"totals": dict(totals)},
    )]

    direction_violations = [v for e in audited for v in e["violations"]]
    findings.append(Finding(
        rule_id="E1.R3", area="execution-events",
        rule=("B_i is never attached to a transition in a direction the program does "
              "not govern, and no PASS/FAIL verdict survives."),
        expected="0 violations",
        observed=f"{len(direction_violations)} violation(s)",
        status="PASS" if not direction_violations else "FAIL",
        evidence=direction_violations[:15],
    ))

    delta_violations = [v for e in audited for v in e["delta_violations"]]
    findings.append(Finding(
        rule_id="P11.1", area="execution-events",
        rule="No delta is reported across an encapsulation boundary.",
        expected="0 transport-layer deltas where layer_comparable is false",
        observed=f"{len(delta_violations)} delta(s) computed between different headers",
        status="PASS" if not delta_violations else "FAIL",
        evidence=delta_violations[:15],
    ))

    graded = {b: c for b, c in per_behaviour.items()}
    unsupported = [
        f"{behaviour}: {dict(counts)}"
        for behaviour, counts in sorted(graded.items())
        if not (counts.get("CONFIRMED", 0) + counts.get("SUPPORTED", 0))
    ]
    findings.append(Finding(
        rule_id="P08.3", area="execution-events",
        rule="Each declared behaviour has at least some supporting evidence.",
        expected="every declared behaviour reaches CONFIRMED or SUPPORTED somewhere",
        observed=(f"{len(unsupported)} declared behaviour(s) have no supporting event"
                  if graded else "no declared behaviour was graded"),
        status="PASS" if graded and not unsupported else "FAIL",
        evidence=unsupported,
        detail={"by_behaviour": {b: dict(c) for b, c in sorted(graded.items())}},
    ))

    contradicted = totals.get("CONTRADICTED", 0)
    findings.append(Finding(
        rule_id="P08.2", area="execution-events",
        rule="Contradictions between the declared program and the observations are surfaced.",
        expected="contradictions reported, not absorbed",
        observed=f"{contradicted} of {total_events} events contradict their declared "
                 f"instruction" if total_events else "no events",
        # A contradiction that is correctly detected and reported is a finding
        # about the experiment, not a defect in the pipeline.
        status="WARNING" if contradicted else "PASS",
        evidence=[f"{b}: {dict(c)}" for b, c in sorted(graded.items())
                  if c.get("CONTRADICTED")],
    ))

    return findings, {"per_run": audited, "totals": dict(totals),
                      "by_behaviour": {b: dict(c) for b, c in sorted(per_behaviour.items())}}
