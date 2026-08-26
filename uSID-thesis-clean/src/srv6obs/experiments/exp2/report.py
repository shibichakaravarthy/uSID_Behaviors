"""Markdown report generation for Experiment 2."""

from __future__ import annotations

from pathlib import Path
from typing import Any

def generate_exp2_report(all_analysis_data: list[dict[str, Any]], output_path: Path) -> None:
    """Generate the markdown report for EXP2."""
    
    out = []
    out.append("# Experiment 2: SRv6 Program Structure and Execution Signature")
    out.append("\n## Objective")
    out.append("Investigate how the structure of an SRv6 network program (length, order, composition) affects its experimentally observable execution signature and packet-state transformations.")
    
    out.append("\n## Summary")
    
    total_runs = sum(1 for r in all_analysis_data if r["valid"])
    if total_runs == 0:
        out.append("No valid runs to report.")
        output_path.write_text("\n".join(out))
        return
        
    out.append(f"- **Total Valid Runs**: {total_runs}")
    
    variants = {}
    for r in all_analysis_data:
        if not r["valid"]:
            continue
        v = r.get("variant_id")
        if v not in variants:
            variants[v] = {"count": 0, "stc_sum": 0, "events": 0}
        variants[v]["count"] += 1
        variants[v]["stc_sum"] += r.get("stc", 0)
        variants[v]["events"] += len(r.get("events", []))
        
    out.append("\n## Variant Performance")
    out.append("| Variant | Runs | Avg STC | Avg Events |")
    out.append("|---------|------|---------|------------|")
    for v, data in variants.items():
        avg_stc = data["stc_sum"] / data["count"] if data["count"] > 0 else 0
        avg_evt = data["events"] / data["count"] if data["count"] > 0 else 0
        out.append(f"| {v} | {data['count']} | {avg_stc:.2f} | {avg_evt:.2f} |")
        
    out.append("\n## Conclusion")
    out.append("This report summarizes the extracted structural data. Full numerical statistics and verification matrices are available in the master Excel workbook `EXP2_Master_Analysis_<Variant>.xlsx`.")
    
    output_path.write_text("\n".join(out))
