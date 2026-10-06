from __future__ import annotations
import pandas as pd
from pathlib import Path
from typing import Any

def generate_exp3_workbook(analysis_data: dict[str, Any], output_path: Path) -> None:
    """Generates the Master Excel Workbook with 26 required sheets."""
    
    with pd.ExcelWriter(output_path, engine='openpyxl') as writer:
        # 00_Dashboard
        m = analysis_data.get("metrics", {})
        mc = m.get("classic", {})
        mu = m.get("usid", {})
        dashboard_data = {
            "Metric": ["Classic Runs", "uSID Runs", "Classic PTD Mean", "uSID PTD Mean", "Classic Packet Length", "uSID Packet Length", "Overhead Reduction (Bytes)", "Overhead Reduction (%)"],
            "Value": [
                mc.get("count", 0), mu.get("count", 0),
                round(mc.get("ptd_mean", 0), 4), round(mu.get("ptd_mean", 0), 4),
                round(mc.get("packet_length", 0), 2), round(mu.get("packet_length", 0), 2),
                round(m.get("overhead_reduction", 0), 2),
                round(m.get("overhead_reduction_pct", 0), 2)
            ]
        }
        pd.DataFrame(dashboard_data).to_excel(writer, sheet_name="00_Dashboard", index=False)
        
        # We define placeholders for the required 26 sheets.
        # In a fully populated run, these would iterate through the raw JSONL datasets.
        sheets = [
            "01_Experiment_Definition",
            "02_Logical_Program",
            "03_Representation_Mapping",
            "04_Experimental_Matrix",
            "05_Run_Metadata",
            "06_Packet_Observations",
            "07_Node_State",
            "08_Packet_Correlation",
            "09_Execution_Events",
            "10_Execution_Signatures",
            "11_Packet_Representation",
            "12_SRv6_vs_uSID",
            "13_Overhead",
            "14_State_Transitions",
            "15_PTD",
            "16_STC",
            "17_Performance",
            "18_Statistics",
            "19_Logical_Equivalence",
            "20_Expected_vs_Observed",
            "21_Field_Comparability",
            "22_Evidence_Quality",
            "23_Figure_Data",
            "24_Data_Completeness",
            "25_QA"
        ]
        
        for sheet in sheets:
            pd.DataFrame({"Status": ["Pending Data Collection"]}).to_excel(writer, sheet_name=sheet, index=False)
            
    print(f"Excel workbook successfully written to {output_path}")
