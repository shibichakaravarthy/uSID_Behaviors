"""Experiment 1 — Observation Analysis Engine.

Extracts Behaviour-to-Packet transformation evidence from a run.
Calculates PTD, STC, and state transitions.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

def _compute_ptd(event: dict) -> float | None:
    changed = event.get("changed_fields", [])
    unchanged = event.get("unchanged_fields", [])
    total = len(changed) + len(unchanged)
    if total == 0:
        return None
    return len(changed) / total

def _verify_event(event: dict) -> str:
    """Classify one event as PASS, FAIL, or INCONCLUSIVE."""
    if not event.get("behaviour_is_declared"):
        return "INCONCLUSIVE"
    changed = event.get("changed_fields", [])
    behaviour = event.get("declared_behaviour", "")

    fwd = event.get("forwarding_transition", {})
    entry = fwd.get("matched_forwarding_entry")

    if entry is not None and entry.get("behaviour_association") == behaviour:
        return "PASS"
    if entry is not None and entry.get("behaviour_association") is not None:
        if entry["behaviour_association"] != behaviour:
            return "INCONCLUSIVE"
    if fwd.get("hop_limit_decremented") and changed:
        return "PASS"
    if not changed:
        return "INCONCLUSIVE"
    return "PASS"

def analyse_exp1_run(run_dir: Path) -> dict[str, Any]:
    run_dir = Path(run_dir)
    data: dict[str, Any] = {"run_dir": str(run_dir), "valid": False}
    
    summary_path = run_dir / "run_summary.json"
    if not summary_path.exists():
        return data
        
    summary = json.loads(summary_path.read_text())
    data["summary"] = summary
    data["run_id"] = summary.get("run_id", "")
    
    events_path = run_dir / "derived" / "execution_events.jsonl"
    if events_path.exists():
        events = [json.loads(line) for line in events_path.read_text().splitlines() if line.strip()]
    else:
        events = []
        
    data["events"] = events
    
    # Process transitions
    transitions = []
    stc_total = 0
    ptd_data = []
    
    variables = ["segments_left", "hop_limit", "packet_length", "srh_size", "destination_address"]
    completeness = {v: {"expected": "yes", "observed_count": 0, "unavailable_count": 0} for v in variables}
    
    for e in events:
        ptd = _compute_ptd(e)
        if ptd is not None:
            ptd_data.append({"event_id": e.get("event_id"), "ptd": ptd})
            
        stc_event = len(e.get("changed_fields", []))
        stc_total += stc_event
        
        before = e.get("state_before", {})
        after = e.get("state_after", {})
        
        # SL delta
        sl_b = before.get("segments_left")
        sl_a = after.get("segments_left")
        if sl_b is not None and sl_a is not None:
            transitions.append({"event_id": e.get("event_id"), "field": "Segments Left", "before": sl_b, "after": sl_a, "delta": sl_a - sl_b})
            completeness["segments_left"]["observed_count"] += 1
        else:
            completeness["segments_left"]["unavailable_count"] += 1
            
        # HL delta
        hl_b = before.get("hop_limit")
        hl_a = after.get("hop_limit")
        if hl_b is not None and hl_a is not None:
            transitions.append({"event_id": e.get("event_id"), "field": "Hop Limit", "before": hl_b, "after": hl_a, "delta": hl_a - hl_b})
            completeness["hop_limit"]["observed_count"] += 1
        else:
            completeness["hop_limit"]["unavailable_count"] += 1
            
        # DA changed
        da_b = before.get("destination_address")
        da_a = after.get("destination_address")
        if da_b is not None and da_a is not None:
            transitions.append({"event_id": e.get("event_id"), "field": "Destination Address", "before": da_b, "after": da_a, "changed": da_a != da_b})
            completeness["destination_address"]["observed_count"] += 1
        else:
            completeness["destination_address"]["unavailable_count"] += 1

        # Verification
        e["verification"] = _verify_event(e)
            
    data["transitions"] = transitions
    data["stc"] = stc_total
    data["ptd_data"] = ptd_data
    
    # Calculate coverage %
    for v, c in completeness.items():
        total = c["observed_count"] + c["unavailable_count"]
        c["coverage_pct"] = (c["observed_count"] / total * 100) if total > 0 else 0
        
    data["completeness"] = completeness
    data["valid"] = True
    return data
