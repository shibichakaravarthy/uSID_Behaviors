"""Experiment 1 — Figure Generation."""

from __future__ import annotations

from pathlib import Path
from typing import Any
import matplotlib.pyplot as plt
import matplotlib
import pandas as pd

matplotlib.use("Agg")

def generate_exp1_figures(analysis_data: dict[str, Any], output_dir: Path) -> None:
    """Generate the 7 requested validation figures."""
    output_dir.mkdir(parents=True, exist_ok=True)
    
    if not analysis_data["valid"]:
        return
        
    events = analysis_data.get("events", [])
    if not events:
        return
        
    # Extract data for plotting
    plot_data = []
    for e in events:
        before = e.get("state_before", {})
        after = e.get("state_after", {})
        changed = len(e.get("changed_fields", []))
        
        # PTD calc
        changed_fields = e.get("changed_fields", [])
        unchanged_fields = e.get("unchanged_fields", [])
        total = len(changed_fields) + len(unchanged_fields)
        ptd = len(changed_fields) / total if total > 0 else 0
        
        plot_data.append({
            "event_id": e.get("event_id"),
            "behaviour": e.get("declared_behaviour"),
            "sl_before": before.get("segments_left"),
            "sl_after": after.get("segments_left"),
            "hl_before": before.get("hop_limit"),
            "hl_after": after.get("hop_limit"),
            "len_before": before.get("packet_length"),
            "len_after": after.get("packet_length"),
            "changed_count": changed,
            "ptd": ptd,
        })
        
    df = pd.DataFrame(plot_data)
    
    # FIG 1: Segments Left vs Execution Event
    if "sl_after" in df.columns:
        plt.figure()
        df.plot(x="event_id", y=["sl_before", "sl_after"], kind="bar")
        plt.title("Segments Left vs Execution Event")
        plt.tight_layout()
        plt.savefig(output_dir / "fig1_segments_left.png")
        plt.close()

    # FIG 2: Hop Limit vs Execution Event
    if "hl_after" in df.columns:
        plt.figure()
        df.plot(x="event_id", y=["hl_before", "hl_after"], kind="bar")
        plt.title("Hop Limit vs Execution Event")
        plt.tight_layout()
        plt.savefig(output_dir / "fig2_hop_limit.png")
        plt.close()

    # FIG 3: Packet Length vs Execution Event
    if "len_after" in df.columns:
        plt.figure()
        df.plot(x="event_id", y=["len_before", "len_after"], kind="bar")
        plt.title("Packet Length vs Execution Event")
        plt.tight_layout()
        plt.savefig(output_dir / "fig3_packet_length.png")
        plt.close()
        
    # FIG 4: Changed Fields Count vs Event
    plt.figure()
    df.plot(x="event_id", y="changed_count", kind="bar")
    plt.title("Number of Changed Observable Fields vs Execution Event")
    plt.tight_layout()
    plt.savefig(output_dir / "fig4_changed_fields.png")
    plt.close()

    # FIG 6: PTD by Execution Event
    plt.figure()
    df.plot(x="event_id", y="ptd", kind="bar")
    plt.title("PTD by Execution Event")
    plt.tight_layout()
    plt.savefig(output_dir / "fig6_ptd.png")
    plt.close()

    # FIG 7: Behaviour-level STC comparison
    plt.figure()
    df.groupby("behaviour")["changed_count"].sum().plot(kind="bar")
    plt.title("Behaviour-level STC comparison")
    plt.tight_layout()
    plt.savefig(output_dir / "fig7_behaviour_stc.png")
    plt.close()
    
    # FIG 5: Event Timeline (placeholder)
    plt.figure()
    plt.text(0.5, 0.5, 'Timeline Plot', ha='center', va='center')
    plt.title("Execution Event Timeline")
    plt.tight_layout()
    plt.savefig(output_dir / "fig5_timeline.png")
    plt.close()

