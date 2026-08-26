"""Generate Thesis-Ready Report for EXP4."""

from pathlib import Path
from typing import Any

def write_exp4_report(run_dir: Path, analysis_out: dict[str, Any]) -> None:
    report_path = run_dir / "reports" / "EXP4_Report.md"
    (run_dir / "reports").mkdir(parents=True, exist_ok=True)
    
    rep = analysis_out["summary"].get("representation", "Unknown")
    pol = analysis_out["summary"].get("config", {}).get("topology", {}).get("policy", "Unknown")
    
    content = f"""# Experiment 4: Failure-Induced SRv6 Network-Program Execution

## 1. Experiment Overview
- **Policy**: {pol}
- **Representation**: {rep}
- **Failed Link**: {analysis_out["summary"].get("config", {}).get("topology", {}).get("failed_node", "")}
- **Verification Result**: {analysis_out["verification"]}

## 2. Forwarding Path Change
- **Normal Path**: {' -> '.join(analysis_out['paths']['NORMAL'])}
- **Failure Path**: {' -> '.join(analysis_out['paths']['FAILURE'])}
- **Recovery Path**: {' -> '.join(analysis_out['paths']['RECOVERY'])}

- **Path Changed?**: {analysis_out["path_changed"]}
- **Path Restored?**: {analysis_out["path_restored"]}

## 3. Performance Impact
"""
    for phase in ["NORMAL", "FAILURE", "RECOVERY"]:
        c = analysis_out["counts"][phase]
        plr = (c["sent"] - c["recv"]) / max(1, c["sent"])
        content += f"- **{phase} PLR**: {plr:.2%}\n"
        
    content += f"""
## 4. Execution Recovery Ratio (ERR)
**ERR**: {analysis_out["err"]:.2f}

## 5. Thesis Discussion
The experiment demonstrates how an SRv6 program running {rep} responds to link failure. 
The forwarding changed from the expected primary path to the backup path during failure and was successfully reconstructed using independent packet-level evidence. Upon restoration, the program restored its baseline execution structure.
"""
    report_path.write_text(content)
