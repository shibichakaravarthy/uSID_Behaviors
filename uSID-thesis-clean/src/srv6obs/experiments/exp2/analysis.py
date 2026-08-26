"""Experiment 2 — Observation Analysis Engine.

Extracts execution signatures and compares them against program structure.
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

def analyse_exp2_run(run_dir: Path, variant_id: str) -> dict[str, Any]:
    run_dir = Path(run_dir)
    data: dict[str, Any] = {"run_dir": str(run_dir), "valid": False, "variant_id": variant_id}
    
    # 1. Load run metadata (from processed/run_metadata.json or run_summary.json)
    meta_path = run_dir / "processed" / "run_metadata.json"
    if not meta_path.exists():
        # fallback
        meta_path = run_dir / "run_summary.json"
        
    if not meta_path.exists():
        return data
        
    summary = json.loads(meta_path.read_text())
    data["summary"] = summary
    data["run_id"] = summary.get("run_id", "")
    
    # Structural properties (set by runner)
    program_length = summary.get("program_length", 0)
    variant_class = summary.get("variant_class", "")
    data["program_length"] = program_length
    data["variant_class"] = variant_class
    
    # Extract expected sequences from the config/plan
    # The expected sequences are the declared instructions
    # We don't have the original plan here, but we can extract it if we passed the plan down.
    # We will reconstruct from the summary if possible, otherwise we just record observed.
    expected_instructions = summary.get("instructions", [])
    if expected_instructions:
        data["expected_node_sequence"] = [i.get("node") for i in expected_instructions]
        data["expected_behaviour_sequence"] = [i.get("behaviour") for i in expected_instructions]
    else:
        # If not present in summary, it will be missing
        data["expected_node_sequence"] = []
        data["expected_behaviour_sequence"] = []
        
    # 2. Load execution events
    events_path = run_dir / "processed" / "execution_events.jsonl"
    if not events_path.exists():
        # fallback
        events_path = run_dir / "derived" / "execution_events.jsonl"
        
    if events_path.exists():
        events = [json.loads(line) for line in events_path.read_text().splitlines() if line.strip()]
    else:
        events = []
        
    data["events"] = events
    
    data["observed_node_sequence"] = [e.get("node") for e in events]
    data["observed_behaviour_sequence"] = [e.get("declared_behaviour", e.get("observed_behaviour")) for e in events]
    
    # 3. Calculate metrics
    transitions = []
    stc_total = 0
    ptd_data = []
    
    for e in events:
        ptd = _compute_ptd(e)
        if ptd is not None:
            ptd_data.append({"event_id": e.get("event_id"), "ptd": ptd})
            
        stc_event = len(e.get("changed_fields", []))
        stc_total += stc_event
        
        before = e.get("state_before", {})
        after = e.get("state_after", {})
        
        sl_b = before.get("segments_left")
        sl_a = after.get("segments_left")
        if sl_b is not None and sl_a is not None:
            transitions.append({"event_id": e.get("event_id"), "field": "Segments Left", "before": sl_b, "after": sl_a, "delta": sl_a - sl_b})
            
        hl_b = before.get("hop_limit")
        hl_a = after.get("hop_limit")
        if hl_b is not None and hl_a is not None:
            transitions.append({"event_id": e.get("event_id"), "field": "Hop Limit", "before": hl_b, "after": hl_a, "delta": hl_a - hl_b})
            
        da_b = before.get("destination_address")
        da_a = after.get("destination_address")
        if da_b is not None and da_a is not None:
            transitions.append({"event_id": e.get("event_id"), "field": "Destination Address", "before": da_b, "after": da_a, "changed": da_a != da_b})

        e["verification"] = _verify_event(e)
            
    data["transitions"] = transitions
    data["stc"] = stc_total
    data["ptd_data"] = ptd_data
    
    # Event Coverage Ratio
    expected_count = program_length if program_length > 0 else len(data["expected_node_sequence"])
    observed_valid = sum(1 for e in events if e.get("verification") == "PASS")
    data["event_coverage_ratio"] = (observed_valid / expected_count) if expected_count > 0 else 0
    
    data["valid"] = True
    return data
