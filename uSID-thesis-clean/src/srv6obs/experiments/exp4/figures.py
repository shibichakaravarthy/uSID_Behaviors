"""Generate thesis-ready figures for EXP4."""

import matplotlib.pyplot as plt
from pathlib import Path
from typing import Any

def write_exp4_figures(run_dir: Path, analysis_out: dict[str, Any]) -> None:
    fig_dir = run_dir / "figures"
    fig_dir.mkdir(parents=True, exist_ok=True)
    
    # Simple RTT plot
    plt.figure(figsize=(10, 5))
    
    for phase, color in [("NORMAL", "blue"), ("FAILURE", "red"), ("RECOVERY", "green")]:
        rtts = analysis_out["rtts"][phase]
        if rtts:
            plt.plot(range(len(rtts)), rtts, marker='o', color=color, label=phase)
            
    plt.title("RTT vs Time by Phase")
    plt.xlabel("Packet Sequence in Phase")
    plt.ylabel("RTT (ms)")
    plt.legend()
    plt.savefig(fig_dir / "FIGURE_2_RTT_vs_Time.png")
    plt.close()

    # Path Diagram text representation
    with open(fig_dir / "FIGURE_3_Execution_Path_Timeline.txt", "w") as f:
        f.write("Execution Path Timeline\n\n")
        f.write(f"Normal:   {' -> '.join(analysis_out['paths']['NORMAL'])}\n")
        f.write(f"Failure:  {' -> '.join(analysis_out['paths']['FAILURE'])}\n")
        f.write(f"Recovery: {' -> '.join(analysis_out['paths']['RECOVERY'])}\n")
