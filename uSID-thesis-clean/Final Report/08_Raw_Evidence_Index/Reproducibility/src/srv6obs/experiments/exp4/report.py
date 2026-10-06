"""Generate the thesis report for EXP4.

Every sentence below is derived from ``analysis_out``. The template carries no
finding of its own: this report previously stated, as fixed text, that "the
forwarding changed from the expected primary path to the backup path during
failure and was successfully reconstructed" — printed even on runs whose own
computed ``path_changed`` was False.
"""

from pathlib import Path
from typing import Any


def _plr_section(analysis_out: dict[str, Any]) -> str:
    lines = []
    for phase in ("NORMAL", "FAILURE", "RECOVERY"):
        entry = analysis_out["delivery"][phase]
        if entry["packet_loss_ratio"] is None:
            lines.append(f"- **{phase}**: UNDEFINED — no probe was observed in this window")
            continue
        rtt = entry["rtt_ms"]["mean"]
        lines.append(
            f"- **{phase}**: PLR {entry['packet_loss_ratio']:.2%}, "
            f"PDR {entry['packet_delivery_ratio']:.2%} "
            f"({entry['observed_received']} replies observed for "
            f"{entry['observed_sent']} observed probes, {entry['observed_lost']} lost)"
            + (f", mean RTT {rtt:.3f} ms" if rtt is not None else ", RTT not measurable"))
    lines.append("")
    lines.append(f"> {analysis_out['probe_accounting_basis']}")
    return "\n".join(lines)


def _outcome(analysis_out: dict[str, Any]) -> str:
    changed, restored = analysis_out["path_changed"], analysis_out["path_restored"]
    if changed is None or restored is None:
        return ("The forwarding path could not be compared across the three windows: at least "
                "one window observed no execution events, and an empty path is not evidence "
                "that the path was unchanged.")
    if changed and restored:
        return ("The observed forwarding path differed during the failure window and "
                "returned to the pre-failure path afterwards.")
    if changed:
        return ("The observed forwarding path differed during the failure window and had "
                "NOT returned to the pre-failure path by the end of the capture.")
    if restored:
        return ("The observed forwarding path did NOT differ during the failure window. "
                "No re-routing is visible in the reconstructed execution events, so this "
                "run provides no evidence of failure-induced path change.")
    return ("The observed forwarding path neither differed during the failure window nor "
            "matched the pre-failure path afterwards; the reconstruction is inconsistent "
            "and no conclusion about failure behaviour is supported.")


def write_exp4_report(run_dir: Path, analysis_out: dict[str, Any]) -> None:
    report_path = run_dir / "reports" / "EXP4_Report.md"
    (run_dir / "reports").mkdir(parents=True, exist_ok=True)

    summary = analysis_out["summary"]
    representation = summary.get("representation", "Unknown")
    topology = summary.get("config", {}).get("topology", {})
    policy = topology.get("policy", "Unknown")

    window = analysis_out.get("failure_window_seconds",
                              analysis_out.get("recovery_time_seconds"))
    window_text = (f"{window:.3f} s" if window is not None
                   else "NOT RECORDED — a failure or restoration timestamp is missing")
    if window is not None and window < 0:
        window_text += "  **(negative: the restoration timestamp precedes the failure)**"

    converged = analysis_out.get("restoration_to_first_delivery_seconds")
    converged_text = (
        f"{converged:.3f} s" if converged is not None
        else "NOT ESTABLISHABLE FROM AVAILABLE DATA — no probe completed end to end in "
             "the recovery window, so no time to first delivery can be measured and no "
             "recovery is claimed")

    err = analysis_out.get("execution_recovery_ratio")
    err_text = (f"{err:.2f}" if err is not None
                else "UNDEFINED — no declared behaviour was observed in the NORMAL window")

    stc = analysis_out["stc"]

    report_path.write_text(f"""# Experiment 4: Failure-Induced SRv6 Network-Program Execution

## 1. Experiment Overview
- **Policy**: {policy}
- **Representation**: {representation}
- **Failed link**: {topology.get("failed_node", "not recorded")}
- **Failure timestamp**: {analysis_out.get("t_failure") or "NOT RECORDED"}
- **Restoration timestamp**: {analysis_out.get("t_restore") or "NOT RECORDED"}
- **Probes observed**: {analysis_out.get("probes_observed")}
- **Verification result computed by the analysis**: {analysis_out["verification"]}

## 2. Forwarding Path
- **Normal path**: {' -> '.join(analysis_out['paths']['NORMAL']) or 'NO EVENTS OBSERVED'}
- **Failure path**: {' -> '.join(analysis_out['paths']['FAILURE']) or 'NO EVENTS OBSERVED'}
- **Recovery path**: {' -> '.join(analysis_out['paths']['RECOVERY']) or 'NO EVENTS OBSERVED'}
- **Path changed?**: {analysis_out["path_changed"]}
- **Path restored?**: {analysis_out["path_restored"]}

## 3. Performance Impact
{_plr_section(analysis_out)}

## 4. Failure Window and Time to First Delivery
**Failure window (t_restore - t_failure)**: {window_text}

> This is the interval the operator held the link down — the experiment's own
> `failure_duration` setting read back from the two recorded timestamps. It is an
> input to the experiment, not a measurement of the network, and it is reported
> here so it cannot be mistaken for one.

**Time from restoration to first delivered probe (measured)**: {converged_text}

## 5. Execution Recovery Ratio (ERR)
**ERR**: {err_text}

## 6. State Transition Count by phase
- NORMAL: {stc['NORMAL']}
- FAILURE: {stc['FAILURE']}
- RECOVERY: {stc['RECOVERY']}

## 7. Observed Outcome
{_outcome(analysis_out)}
""")
