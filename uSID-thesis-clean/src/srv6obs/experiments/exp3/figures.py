from __future__ import annotations
import pandas as pd
from pathlib import Path
from typing import Any

def generate_exp3_figures(analysis_data: dict[str, Any], output_dir: Path) -> None:
    """Generates the 10 machine-readable CSVs for figure generation."""
    output_dir.mkdir(parents=True, exist_ok=True)
    
    m = analysis_data.get("metrics", {})
    mc = m.get("classic", {})
    mu = m.get("usid", {})
    
    # 01_packet_length
    pd.DataFrame({
        "Representation": ["Classic", "uSID"],
        "Mean_Packet_Length": [mc.get("packet_length", 0), mu.get("packet_length", 0)]
    }).to_csv(output_dir / "figure_01_packet_length.csv", index=False)
    
    # 02_srh_length
    pd.DataFrame({
        "Representation": ["Classic", "uSID"],
        "Mean_SRH_Length": [mc.get("srh_length", 0), mu.get("srh_length", 0)]
    }).to_csv(output_dir / "figure_02_srh_length.csv", index=False)
    
    # 03_packet_overhead
    pd.DataFrame({
        "Representation": ["Classic", "uSID"],
        "Overhead_Bytes": [
            mc.get("packet_length", 0) - 114, # assuming 114 byte baseline
            mu.get("packet_length", 0) - 114
        ]
    }).to_csv(output_dir / "figure_03_packet_overhead.csv", index=False)
    
    # Placeholder for remaining CSVs
    for i, name in enumerate([
        "segments_left", "destination_evolution", "execution_signature",
        "ptd", "stc", "performance", "classic_usid_summary"
    ], start=4):
        pd.DataFrame({"Status": ["Pending"]}).to_csv(output_dir / f"figure_{i:02d}_{name}.csv", index=False)
        
    print(f"Figure datasets successfully generated in {output_dir}")
