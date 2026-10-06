"""Phase 7: packet-correlation validation.

The registry (G03) forbids inferring correlation from timestamp ordering. This
check establishes three separate things:

1. what the correlation key is actually built from (read from the code, not
   assumed);
2. how much of each run's evidence survives correlation, split by traffic
   direction, because a policy programs ONE direction and evidence drawn only
   from the other direction cannot support a claim about the program;
3. whether the pipeline reports its own correlation losses anywhere a reader
   of the results would see them.
"""

from __future__ import annotations

import ast
import collections
from pathlib import Path
from typing import Any

from research_validation.context import Context, RunRecord
from research_validation.registry import REPO_ROOT
from research_validation.result import Finding

#: Fields that constitute packet identity rather than mere co-occurrence.
IDENTITY_TOKENS = {"identifier", "sequence", "payload_sha256", "source", "destination", "type_name"}
ORDERING_TOKENS = {"timestamp", "epoch", "time"}


def _correlation_key_fields() -> dict[str, Any]:
    """Read srv6obs.correlate.packet_id and report what it keys on."""
    source = (REPO_ROOT / "src" / "srv6obs" / "correlate.py").read_text()
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == "packet_id":
            names = set()
            for sub in ast.walk(node):
                if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
                    names.add(sub.value)
                if isinstance(sub, ast.Attribute):
                    names.add(sub.attr)
            return {
                "identity_fields": sorted(names & IDENTITY_TOKENS),
                "ordering_fields": sorted(names & ORDERING_TOKENS),
                "found": True,
            }
    return {"found": False, "identity_fields": [], "ordering_fields": []}


def direction_breakdown(record: RunRecord) -> dict[str, Any]:
    """Correlation outcome split by ICMPv6 direction.

    The packet_id encodes the direction in its first field, so the split is
    read straight off the stored key — nothing is re-derived here.
    """
    observations = record.read_jsonl("derived/observations.jsonl")
    frames = collections.Counter()
    packets: dict[str, set[str]] = collections.defaultdict(set)
    for observation in observations:
        packet_id = observation.get("packet_id")
        status = observation.get("correlation")
        direction = packet_id.split("|")[0] if packet_id else "no_key"
        frames[(direction, status)] += 1
        if packet_id:
            packets[direction].add(packet_id)

    events = record.read_jsonl("derived/execution_events.jsonl")
    event_directions = collections.Counter(
        (e.get("packet_correlation_id") or "|").split("|")[0] for e in events
    )
    return {
        "run": record.relative,
        "run_id": record.run_id,
        "policy_id": record.policy_id,
        "representation": record.representation,
        "frames": {f"{d}/{s}": n for (d, s), n in sorted(frames.items())},
        "distinct_packets": {d: len(v) for d, v in sorted(packets.items())},
        "events_by_direction": dict(event_directions),
        "total_events": len(events),
    }


def run(context: Context) -> tuple[list[Finding], dict[str, Any]]:
    findings: list[Finding] = []
    key = _correlation_key_fields()

    findings.append(Finding(
        rule_id="G03", area="correlation",
        rule="Correlation is established from packet identity, never from timestamp ordering.",
        expected="the correlation key contains ICMPv6 identifier + sequence + endpoint addresses",
        observed=f"key fields: {key['identity_fields']}; "
                 f"ordering fields in key: {key['ordering_fields'] or 'none'}",
        status="PASS" if (key["found"] and key["identity_fields"]
                          and not key["ordering_fields"]) else "FAIL",
        evidence=["src/srv6obs/correlate.py:packet_id"],
        detail=key,
    ))

    # Event ORDERING within a correlated group still comes from timestamps.
    events_source = (REPO_ROOT / "src" / "srv6obs" / "events.py").read_text()
    orders_by_time = "capture_timestamp_epoch" in events_source
    discloses = "ordering for a same_node bracket comes from the frames' own" in events_source
    stronger_bracket = 'return node_a, "same_node"' in events_source
    findings.append(Finding(
        rule_id="C02", area="correlation",
        rule="A limitation of timestamp-based ordering, where used, is recorded on the event.",
        expected="events state that before/after ordering rests on capture timestamps",
        observed=("a same_node bracket orders before/after from the frames' own Ethernet "
                  "addresses; a topology bracket falls back to capture timestamps, and "
                  "every event record states which was used"
                  if discloses and stronger_bracket
                  else "ordering basis is not disclosed on the event"),
        status="PASS" if discloses and stronger_bracket else "FAIL",
        evidence=["src/srv6obs/events.py:reconstruct_events"],
    ))

    breakdowns = [direction_breakdown(r) for r in context.policy_runs()
                  if r.status == "complete"]

    # How much evidence is discarded, and is it discarded evenly?
    starved: list[str] = []
    one_direction_only: list[str] = []
    for entry in breakdowns:
        directions = {d for d in entry["events_by_direction"] if d and d != "no_key"}
        if entry["total_events"] and len(directions) == 1:
            one_direction_only.append(
                f"{entry['run_id']}: all {entry['total_events']} events from "
                f"{next(iter(directions))} only"
            )
        ambiguous = sum(n for k, n in entry["frames"].items() if k.endswith("/ambiguous"))
        total = sum(entry["frames"].values())
        if total and ambiguous / total > 0.5:
            starved.append(f"{entry['run_id']}: {ambiguous}/{total} frames ambiguous "
                           f"({ambiguous / total:.0%})")

    findings.append(Finding(
        rule_id="G05", area="correlation",
        rule="Ambiguous correlations are retained and reported, never silently dropped.",
        expected="ambiguity rate is reported alongside every result derived from the run",
        observed=f"{len(starved)} of {len(breakdowns)} complete runs lose more than half "
                 f"their frames to ambiguity",
        status="PASS" if not starved else "WARNING",
        evidence=starved[:20],
        detail={"note": "events.py discards every observation of an ambiguous packet; "
                        "the discard is counted in execution_event_summary.json but "
                        "is not surfaced in any experiment report or workbook"},
    ))

    findings.append(Finding(
        rule_id="E1.R2", area="correlation",
        rule=("Events must be reconstructed from traffic that actually carries the "
              "program under study."),
        expected="each run contributes events from the programmed (Echo Request) direction",
        observed=f"{len(one_direction_only)} of {len(breakdowns)} complete runs draw "
                 f"every event from a single traffic direction",
        status="PASS" if not one_direction_only else "FAIL",
        evidence=one_direction_only[:20],
    ))

    # Specifically: runs whose only events come from the RETURN direction.
    reply_only = [
        e for e in breakdowns
        if e["total_events"] and set(e["events_by_direction"]) == {"Echo Reply"}
    ]
    findings.append(Finding(
        rule_id="E1.R3", area="correlation",
        rule=("B_i is a label from the declared program and must not be attached to a "
              "transition in a direction the program does not govern."),
        expected="no run attributes declared behaviours solely to return traffic",
        observed=f"{len(reply_only)} run(s) reconstruct every execution event from "
                 f"Echo Reply traffic, which the policy does not program",
        status="PASS" if not reply_only else "FAIL",
        evidence=[f"{e['run_id']}: {e['total_events']} events, all Echo Reply"
                  for e in reply_only][:20],
        detail={"affected_runs": [e["run_id"] for e in reply_only]},
    ))

    return findings, {"correlation_key": key, "per_run": breakdowns}
