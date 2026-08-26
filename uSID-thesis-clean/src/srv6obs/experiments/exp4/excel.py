"""Generate the Master Excel Workbook for EXP4."""

import pandas as pd
from pathlib import Path
from typing import Any

def write_exp4_excel(run_dir: Path, analysis_out: dict[str, Any]) -> None:
    excel_path = run_dir / "reports" / "EXP4_failure_analysis.xlsx"
    (run_dir / "reports").mkdir(parents=True, exist_ok=True)
    
    with pd.ExcelWriter(excel_path, engine="xlsxwriter") as writer:
        # 00_Dashboard
        dash_data = {
            "Metric": [
                "Experiment ID", "Policy", "Representation", "Failed Link",
                "Baseline Path", "Failure Path", "Recovery Path",
                "Path Changed?", "Path Restored?",
                "ERR", "Verification"
            ],
            "Value": [
                "EXP4", 
                analysis_out["summary"].get("config", {}).get("topology", {}).get("policy", "Unknown"),
                analysis_out["summary"].get("representation", "Unknown"),
                analysis_out["summary"].get("config", {}).get("topology", {}).get("failed_node", "") + " " + analysis_out["summary"].get("config", {}).get("topology", {}).get("failed_interface", ""),
                " -> ".join(analysis_out["paths"]["NORMAL"]),
                " -> ".join(analysis_out["paths"]["FAILURE"]),
                " -> ".join(analysis_out["paths"]["RECOVERY"]),
                str(analysis_out["path_changed"]),
                str(analysis_out["path_restored"]),
                str(analysis_out["err"]),
                analysis_out["verification"]
            ]
        }
        pd.DataFrame(dash_data).to_excel(writer, sheet_name="00_Dashboard", index=False)
        
        # 04_Baseline, 05_Failure, 06_Recovery
        for phase in ["NORMAL", "FAILURE", "RECOVERY"]:
            evs = analysis_out["events_by_phase"][phase]
            df = pd.DataFrame(evs)
            df.to_excel(writer, sheet_name=f"Phase_{phase}", index=False)
            
        # 13_Performance
        perf_data = []
        for phase in ["NORMAL", "FAILURE", "RECOVERY"]:
            rtts = analysis_out["rtts"][phase]
            c = analysis_out["counts"][phase]
            plr = (c["sent"] - c["recv"]) / max(1, c["sent"])
            perf_data.append({
                "Phase": phase,
                "Sent": c["sent"],
                "Received": c["recv"],
                "PLR": plr,
                "Mean RTT (ms)": sum(rtts)/len(rtts) if rtts else 0
            })
        pd.DataFrame(perf_data).to_excel(writer, sheet_name="13_Performance", index=False)
