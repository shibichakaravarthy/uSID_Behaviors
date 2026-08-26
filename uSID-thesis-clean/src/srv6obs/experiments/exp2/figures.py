"""Data extraction for EXP2 Figures."""

from __future__ import annotations

import csv
from pathlib import Path
from typing import Any

def generate_exp2_figures(all_analysis_data: list[dict[str, Any]], output_dir: Path) -> None:
    """Generate the figure datasets for EXP2."""
    
    # FIG 1: Program Length vs Observed Execution Event Count
    f1 = output_dir / "figure_01_program_length_vs_events.csv"
    with f1.open("w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["Variant", "Run ID", "Program Length", "Execution Event Count"])
        for r in all_analysis_data:
            if r["valid"]:
                writer.writerow([r.get("variant_id"), r["run_id"], r.get("program_length"), len(r.get("events", []))])
                
    # FIG 2: Program Length vs STC
    f2 = output_dir / "figure_02_program_length_vs_stc.csv"
    with f2.open("w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["Variant", "Run ID", "Program Length", "STC"])
        for r in all_analysis_data:
            if r["valid"]:
                writer.writerow([r.get("variant_id"), r["run_id"], r.get("program_length"), r.get("stc")])
                
    # FIG 3: PTD by Execution Event
    f3 = output_dir / "figure_03_ptd_by_event.csv"
    with f3.open("w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["Variant", "Run ID", "Event ID", "PTD"])
        for r in all_analysis_data:
            if r["valid"]:
                for ptd in r.get("ptd_data", []):
                    writer.writerow([r.get("variant_id"), r["run_id"], ptd["event_id"], ptd["ptd"]])
                    
    # FIG 4: Execution Signature Heatmap
    # We will approximate this by counting changed fields per event
    f4 = output_dir / "figure_04_execution_signature_heatmap.csv"
    with f4.open("w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["Variant", "Run ID", "Event ID", "Node", "Changed Field Count"])
        for r in all_analysis_data:
            if r["valid"]:
                for e in r.get("events", []):
                    writer.writerow([r.get("variant_id"), r["run_id"], e.get("event_id"), e.get("node"), len(e.get("changed_fields", []))])
                    
    # FIG 5: Segments Left by Event
    f5 = output_dir / "figure_05_sl_by_event.csv"
    with f5.open("w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["Variant", "Run ID", "Event ID", "Segments Left Before", "Segments Left After"])
        for r in all_analysis_data:
            if r["valid"]:
                for e in r.get("events", []):
                    b = e.get("state_before", {}).get("segments_left", "")
                    a = e.get("state_after", {}).get("segments_left", "")
                    writer.writerow([r.get("variant_id"), r["run_id"], e.get("event_id"), b, a])
                    
    # FIG 6: Hop Limit by Event
    f6 = output_dir / "figure_06_hl_by_event.csv"
    with f6.open("w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["Variant", "Run ID", "Event ID", "Hop Limit Before", "Hop Limit After"])
        for r in all_analysis_data:
            if r["valid"]:
                for e in r.get("events", []):
                    b = e.get("state_before", {}).get("hop_limit", "")
                    a = e.get("state_after", {}).get("hop_limit", "")
                    writer.writerow([r.get("variant_id"), r["run_id"], e.get("event_id"), b, a])
                    
    # FIG 7: Packet Length by Event
    f7 = output_dir / "figure_07_packet_length_by_event.csv"
    with f7.open("w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["Variant", "Run ID", "Event ID", "Packet Length Before", "Packet Length After"])
        for r in all_analysis_data:
            if r["valid"]:
                for e in r.get("events", []):
                    b = e.get("state_before", {}).get("packet_length", "")
                    a = e.get("state_after", {}).get("packet_length", "")
                    writer.writerow([r.get("variant_id"), r["run_id"], e.get("event_id"), b, a])

