"""Experiment 1 — Report Generation."""

from __future__ import annotations

from pathlib import Path
from typing import Any

def generate_exp1_report(analysis_results: list[dict[str, Any]], output_path: Path) -> None:
    """Generate the markdown report for EXP1."""
    
    lines = [
        "# Experiment 1: SRv6 Behaviour-to-Packet Transformation",
        "",
        "## Overview",
        "This report summarizes the observed Behaviour-to-Packet transformations for the executed runs.",
        ""
    ]
    
    for r in analysis_results:
        if not r["valid"]:
            continue
            
        summary = r["summary"]
        events = r.get("events", [])
        
        lines.append(f"### Run: {r['run_id']}")
        lines.append(f"- Policy: {summary.get('policy_id')}")
        lines.append(f"- Representation: {summary.get('representation')}")
        lines.append(f"- Execution Events Reconstructed: {len(events)}")
        lines.append(f"- State Transition Count (STC): {r.get('stc', 0)}")
        lines.append("")
        
        lines.append("#### Verification Summary")
        verdicts = [e.get("verification") for e in events]
        lines.append(f"- PASS: {verdicts.count('PASS')}")
        lines.append(f"- FAIL: {verdicts.count('FAIL')}")
        lines.append(f"- INCONCLUSIVE: {verdicts.count('INCONCLUSIVE')}")
        lines.append("")
        
        lines.append("#### Data Completeness")
        completeness = r.get("completeness", {})
        for var, c in completeness.items():
            lines.append(f"- **{var}**: {c.get('coverage_pct', 0):.1f}% coverage ({c.get('observed_count')} observed, {c.get('unavailable_count')} unavailable)")
        lines.append("")
        
        lines.append("#### Event Details")
        for e in events:
            lines.append(f"**Event {e.get('event_id')} at {e.get('node')}**")
            lines.append(f"- Behaviour: {e.get('declared_behaviour')}")
            lines.append(f"- Verification: {e.get('verification')}")
            lines.append(f"- PTD: {_compute_ptd(e) if _compute_ptd(e) is not None else 'N/A'}")
            lines.append("")

    output_path.write_text("\n".join(lines) + "\n")

def _compute_ptd(event: dict) -> float | None:
    changed = event.get("changed_fields", [])
    unchanged = event.get("unchanged_fields", [])
    total = len(changed) + len(unchanged)
    if total == 0:
        return None
    return len(changed) / total
