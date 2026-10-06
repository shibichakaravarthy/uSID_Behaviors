from __future__ import annotations
import pandas as pd
import matplotlib.pyplot as plt
import numpy as np
from pathlib import Path
from typing import Any

def generate_exp3_figures(analysis_data: dict[str, Any], output_dir: Path) -> None:
    """Generates the 10 machine-readable CSVs and the representation comparison figure."""
    output_dir.mkdir(parents=True, exist_ok=True)
    
    m = analysis_data.get("metrics", {})
    mc = m.get("classic", {})
    mu = m.get("usid", {})
    
    classic_pl = mc.get("transport_packet_length", {}).get("mean", 0) or 0
    usid_pl = mu.get("transport_packet_length", {}).get("mean", 0) or 0
    
    classic_srh = mc.get("srh_size_bytes", {}).get("mean", 0) or 0
    usid_srh = mu.get("srh_size_bytes", {}).get("mean", 0) or 0
    
    classic_oh = mc.get("encapsulation_overhead_bytes", {}).get("mean", 0) or 0
    usid_oh = mu.get("encapsulation_overhead_bytes", {}).get("mean", 0) or 0

    # 1. Generate CSVs
    pd.DataFrame({
        "Representation": ["Classic", "uSID"],
        "Mean_Packet_Length": [classic_pl, usid_pl]
    }).to_csv(output_dir / "figure_01_packet_length.csv", index=False)
    
    pd.DataFrame({
        "Representation": ["Classic", "uSID"],
        "Mean_SRH_Length": [classic_srh, usid_srh]
    }).to_csv(output_dir / "figure_02_srh_length.csv", index=False)
    
    pd.DataFrame({
        "Representation": ["Classic", "uSID"],
        "Overhead_Bytes": [classic_oh, usid_oh]
    }).to_csv(output_dir / "figure_03_packet_overhead.csv", index=False)
    
    for i, name in enumerate([
        "segments_left", "destination_evolution", "execution_signature",
        "ptd", "stc", "performance", "classic_usid_summary"
    ], start=4):
        pd.DataFrame({"Status": ["Pending"]}).to_csv(output_dir / f"figure_{i:02d}_{name}.csv", index=False)
        
    print(f"Figure datasets successfully generated in {output_dir}")

    # 2. Generate Figure
    graph_dir = output_dir.parent / "figures"
    graph_dir.mkdir(parents=True, exist_ok=True)
    
    labels = ['Mean Packet Length', 'Mean SRH Length', 'Overhead Bytes']
    classic_means = [classic_pl, classic_srh, classic_oh]
    usid_means = [usid_pl, usid_srh, usid_oh]
    
    x = np.arange(len(labels))
    width = 0.35
    
    fig, ax = plt.subplots(figsize=(8, 5.5))
    rects1 = ax.bar(x - width/2, classic_means, width, label='Classic SRv6', color="#4a708b")
    rects2 = ax.bar(x + width/2, usid_means, width, label='uSID', color="#7e57c2")
    
    ax.set_ylabel('Size (Bytes)', fontsize=10)
    ax.set_title('Experiment 3: Classic vs uSID Representation Impact', fontsize=13, fontweight='bold', pad=20)
    ax.set_xticks(x)
    ax.set_xticklabels(labels, fontsize=11)
    ax.legend(frameon=False, fontsize=10, loc='upper center', bbox_to_anchor=(0.5, -0.05), ncol=2)
    
    def autolabel(rects):
        for rect in rects:
            height = rect.get_height()
            if height > 0:
                ax.annotate(f'{height:.1f}',
                            xy=(rect.get_x() + rect.get_width() / 2, height),
                            xytext=(0, 3),
                            textcoords="offset points",
                            ha='center', va='bottom', fontsize=9)
    autolabel(rects1)
    autolabel(rects2)
    
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.grid(axis='y', linestyle='--', alpha=0.5, color='#d3d3d3')
    ax.set_axisbelow(True)
    
    fig.tight_layout()
    path = graph_dir / "graph1_representation_comparison.png"
    fig.savefig(path, dpi=300, bbox_inches='tight')
    plt.close(fig)
    print(f"Graph generated at {path}")
