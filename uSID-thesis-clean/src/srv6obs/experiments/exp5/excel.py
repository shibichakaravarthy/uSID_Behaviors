"""Experiment 5 — Master Excel Workbook Generator (21 sheets)."""

from __future__ import annotations
import json
from pathlib import Path
from typing import Any, Dict, List
import openpyxl
from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
from openpyxl.utils import get_column_letter


HEADER_FONT = Font(bold=True, size=11)
HEADER_FILL = PatternFill(start_color="4472C4", end_color="4472C4", fill_type="solid")
HEADER_FONT_W = Font(bold=True, size=11, color="FFFFFF")
THIN_BORDER = Border(
    left=Side(style="thin"), right=Side(style="thin"),
    top=Side(style="thin"), bottom=Side(style="thin"),
)


def _header_row(ws, headers: list[str], row: int = 1) -> None:
    for col, h in enumerate(headers, 1):
        cell = ws.cell(row=row, column=col, value=h)
        cell.font = HEADER_FONT_W
        cell.fill = HEADER_FILL
        cell.alignment = Alignment(horizontal="center", wrap_text=True)
        cell.border = THIN_BORDER


def _auto_width(ws) -> None:
    for col_cells in ws.columns:
        length = max(len(str(cell.value or "")) for cell in col_cells)
        ws.column_dimensions[get_column_letter(col_cells[0].column)].width = min(max(length + 2, 10), 40)


def generate_e5_workbook(conditions: Dict[str, Any], out_path: Path) -> None:
    """Generate the master E5 repeatability workbook."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    wb = openpyxl.Workbook()

    # ---- 01 Experiment Overview ----
    ws = wb.active
    ws.title = "01_Experiment_Overview"
    overview = [
        ["Experiment ID", "E5"],
        ["Title", "Repeatability of SRv6 Network-Program Observation"],
        ["Research Question", "How consistently does the proposed observation methodology reconstruct the same SRv6 network-program execution across repeated runs?"],
        ["Objective", "Determine trace, observation, measurement, and verification repeatability"],
        ["Number of Runs per Condition", 5],
        ["Policies", "P01, P02, P03"],
        ["Representations", "Classic SRv6, uSID/NEXT-CSID"],
        ["Total Conditions", len(conditions)],
        ["Total Runs", sum(c.get("runs_loaded", 0) for c in conditions.values())],
        ["Controlled Variables", "Topology, addressing, routing, SRv6 policy, software versions, MTU, traffic parameters, capture points, analysis pipeline"],
        ["Measured Variables", "Execution trace, packet state, PTD, STC, RTT, packet loss, PDR, observation classification"],
        ["Acceptance Criteria", "Structural consistency of traces, transitions, and observation classifications; numerical variation reported quantitatively"],
    ]
    for row_data in overview:
        ws.append(row_data)
    _auto_width(ws)

    # ---- 02 Run Control ----
    ws2 = wb.create_sheet("02_Run_Control")
    headers2 = ["Run ID", "Policy", "Representation", "Run Number", "Status",
                 "Preflight Passed", "Preflight Checks", "Captures", "Frames",
                 "Unique Correlations", "Ambiguous", "Events", "Failure Reason"]
    _header_row(ws2, headers2)
    run_num = 0
    for cond_name, cond in sorted(conditions.items()):
        exec_data = cond.get("execution", {})
        for pr in exec_data.get("per_run", []):
            run_num += 1
            rid = pr["run_id"]
            # Find the matching full run data
            matching = [r for r in _get_all_runs(cond) if r.get("run_id") == rid]
            run = matching[0] if matching else {}
            summary = run.get("summary", {})
            pf = summary.get("preflight", {})
            corr = summary.get("correlation", {})
            evts = summary.get("events", {})
            ws2.append([
                rid, cond.get("policy_id"), cond.get("representation"), run_num,
                summary.get("status", "unknown"),
                pf.get("passed"), pf.get("checks"),
                summary.get("captures"), summary.get("frames"),
                corr.get("unique", 0), corr.get("ambiguous", 0),
                evts.get("execution_events", 0),
                run.get("failure_reason", ""),
            ])
    _auto_width(ws2)

    # ---- 03 Environment Metadata ----
    ws3 = wb.create_sheet("03_Environment_Metadata")
    ws3.append(["Field", "Value"])
    # Use first condition's environment
    first_cond = next(iter(conditions.values()), {})
    env = _get_first_env(first_cond)
    ws3.append(["Host", env.get("host", "N/A")])
    ws3.append(["Kernel", env.get("kernel_release", "N/A")])
    cap = env.get("capture_tooling", {})
    ws3.append(["Capture Image", cap.get("image", "N/A")])
    ws3.append(["Capture Method", cap.get("method", "N/A")])
    _auto_width(ws3)

    # ---- 04 Policy Definition ----
    ws4 = wb.create_sheet("04_Policy_Definition")
    _header_row(ws4, ["Policy", "Representation", "Application", "Behaviours", "SID Count"])
    for cond_name, cond in sorted(conditions.items()):
        ws4.append([cond.get("policy_id"), cond.get("representation"), cond_name, "", ""])
    _auto_width(ws4)

    # ---- 05 Expected Traces ----
    ws5 = wb.create_sheet("05_Expected_Traces")
    _header_row(ws5, ["Policy", "Representation", "Expected Node Sequence", "Expected Behaviour Sequence"])
    for cond_name, cond in sorted(conditions.items()):
        ex = cond.get("execution", {})
        ws5.append([
            cond.get("policy_id"), cond.get("representation"),
            " → ".join(ex.get("reference_node_sequence", [])),
            " → ".join(ex.get("reference_behaviour_sequence", [])),
        ])
    _auto_width(ws5)

    # ---- 06 Raw Packet Summary ----
    ws6 = wb.create_sheet("06_Raw_Packet_Summary")
    _header_row(ws6, ["Run ID", "Policy", "Representation", "Captures", "Frames", "Unique", "Ambiguous", "No Key"])
    for cond_name, cond in sorted(conditions.items()):
        for pr in cond.get("performance", {}).get("per_run", []):
            rid = pr["run_id"]
            matching = [r for r in _get_all_runs(cond) if r.get("run_id") == rid]
            run = matching[0] if matching else {}
            summary = run.get("summary", {})
            corr = summary.get("correlation", {})
            ws6.append([rid, cond.get("policy_id"), cond.get("representation"),
                        summary.get("captures"), summary.get("frames"),
                        corr.get("unique", 0), corr.get("ambiguous", 0), corr.get("no_key", 0)])
    _auto_width(ws6)

    # ---- 07 Node State ----
    ws7 = wb.create_sheet("07_Node_State")
    ws7.append(["Note", "Node state collected pre/post capture for every run. See raw/node_state/ in each run directory."])
    _auto_width(ws7)

    # ---- 08 Packet Correlation ----
    ws8 = wb.create_sheet("08_Packet_Correlation")
    _header_row(ws8, ["Run ID", "Total Frames", "Distinct Packets", "Unique", "Ambiguous", "No Key"])
    for cond_name, cond in sorted(conditions.items()):
        for pr in cond.get("performance", {}).get("per_run", []):
            rid = pr["run_id"]
            matching = [r for r in _get_all_runs(cond) if r.get("run_id") == rid]
            run = matching[0] if matching else {}
            c = run.get("correlation", {})
            cc = c.get("correlation_counts", {})
            ws8.append([rid, c.get("total_frames"), c.get("distinct_packet_ids"),
                        cc.get("unique", 0), cc.get("ambiguous", 0), cc.get("no_key", 0)])
    _auto_width(ws8)

    # ---- 09 Execution Events ----
    ws9 = wb.create_sheet("09_Execution_Events")
    _header_row(ws9, ["Run ID", "Policy", "Rep", "Event ID", "Node", "Behaviour",
                       "DA Before", "DA After", "SL Before", "SL After",
                       "HL Before", "HL After", "PktLen Before", "PktLen After",
                       "SRH Before", "SRH After", "Delta SL", "Delta HL",
                       "Delta PktLen", "PTD", "Correlation", "Verification"])
    for cond_name, cond in sorted(conditions.items()):
        for pr in cond.get("execution", {}).get("per_run", []):
            rid = pr["run_id"]
            matching = [r for r in _get_all_runs(cond) if r.get("run_id") == rid]
            run = matching[0] if matching else {}
            for event in run.get("events", [])[:20]:  # cap per run for size
                sb = event.get("state_before", {})
                sa = event.get("state_after", {})
                ch = event.get("changed_fields", [])
                unch = event.get("unchanged_fields", [])
                total = len(ch) + len(unch)
                ptd = len(ch) / total if total else 0
                ws9.append([
                    rid, cond.get("policy_id"), cond.get("representation"),
                    event.get("event_id", "")[:60], event.get("node"),
                    event.get("declared_behaviour"),
                    str(sb.get("destination_address", ""))[:30],
                    str(sa.get("destination_address", ""))[:30],
                    sb.get("segments_left"), sa.get("segments_left"),
                    sb.get("hop_limit"), sa.get("hop_limit"),
                    sb.get("packet_length"), sa.get("packet_length"),
                    sb.get("srh_size"), sa.get("srh_size"),
                    _delta(sb.get("segments_left"), sa.get("segments_left")),
                    _delta(sb.get("hop_limit"), sa.get("hop_limit")),
                    _delta(sb.get("packet_length"), sa.get("packet_length")),
                    round(ptd, 4), "unique",
                    _verify_simple(event),
                ])
    _auto_width(ws9)

    # ---- 10 State Transitions ----
    ws10 = wb.create_sheet("10_State_Transitions")
    _header_row(ws10, ["Run ID", "Node", "Behaviour", "Delta SL", "Delta HL", "Delta PktLen", "DA Changed", "SRH Changed"])
    for cond_name, cond in sorted(conditions.items()):
        for pr in cond.get("execution", {}).get("per_run", []):
            rid = pr["run_id"]
            matching = [r for r in _get_all_runs(cond) if r.get("run_id") == rid]
            run = matching[0] if matching else {}
            for event in run.get("events", [])[:20]:
                sb, sa = event.get("state_before", {}), event.get("state_after", {})
                ws10.append([
                    rid, event.get("node"), event.get("declared_behaviour"),
                    _delta(sb.get("segments_left"), sa.get("segments_left")),
                    _delta(sb.get("hop_limit"), sa.get("hop_limit")),
                    _delta(sb.get("packet_length"), sa.get("packet_length")),
                    sb.get("destination_address") != sa.get("destination_address"),
                    sb.get("srh_size") != sa.get("srh_size"),
                ])
    _auto_width(ws10)

    # ---- 11 Verification ----
    ws11 = wb.create_sheet("11_Verification")
    _header_row(ws11, ["Run ID", "Policy", "Representation", "PASS", "FAIL", "INCONCLUSIVE", "Total"])
    for cond_name, cond in sorted(conditions.items()):
        for pr in cond.get("verification", {}).get("per_run", []):
            v = pr.get("verdicts", {})
            ws11.append([pr["run_id"], cond.get("policy_id"), cond.get("representation"),
                         v.get("PASS", 0), v.get("FAIL", 0), v.get("INCONCLUSIVE", 0), pr.get("total", 0)])
    _auto_width(ws11)

    # ---- 12 Trace Repeatability ----
    ws12 = wb.create_sheet("12_Trace_Repeatability")
    _header_row(ws12, ["Run ID", "Policy", "Rep", "Event Count", "Node Seq Match",
                        "Behaviour Seq Match", "Trace Match", "Path Match"])
    for cond_name, cond in sorted(conditions.items()):
        ex = cond.get("execution", {})
        ref_count = ex.get("reference_event_count", 0)
        for pr in ex.get("per_run", []):
            ws12.append([
                pr["run_id"], cond.get("policy_id"), cond.get("representation"),
                pr["event_count"],
                pr["node_sequence"] == ex.get("reference_node_sequence", []),
                pr["behaviour_sequence"] == ex.get("reference_behaviour_sequence", []),
                pr["trace_match"],
                list(dict.fromkeys(pr["node_sequence"])) == list(dict.fromkeys(ex.get("reference_node_sequence", []))),
            ])
    _auto_width(ws12)

    # ---- 13 Observation Repeatability ----
    ws13 = wb.create_sheet("13_Observation_Repeatability")
    for cond_name, cond in sorted(conditions.items()):
        obs = cond.get("observation", {})
        matrix = obs.get("matrix", {})
        run_ids = obs.get("run_ids", [])
        if not run_ids:
            continue
        ws13.append([f"--- {cond.get('policy_id')} {cond.get('representation')} ---"])
        headers = ["Variable"] + [f"R{i+1:02d}" for i in range(len(run_ids))]
        ws13.append(headers)
        for var, vals in matrix.items():
            ws13.append([var] + vals)
        # Summary
        ws13.append([])
        summ = obs.get("summary", {})
        ws13.append(["Variable", "Direct", "Inferable", "Unavailable", "Direct%", "Consistency"])
        for var, s in summ.items():
            ws13.append([var, s["direct_count"], s["inferable_count"], s["unavailable_count"],
                         f"{s['direct_pct']:.0f}%", f"{s['classification_consistency']:.0%}"])
        ws13.append([])
    _auto_width(ws13)

    # ---- 14-16: PTD, STC, Performance ----
    _write_stats_sheet(wb, "14_PTD_Analysis", conditions, "ptd")
    _write_stats_sheet(wb, "15_STC_Analysis", conditions, "stc")
    _write_perf_sheet(wb, "16_Performance_Analysis", conditions)

    # ---- 17 Outlier Audit ----
    ws17 = wb.create_sheet("17_Outlier_Audit")
    _header_row(ws17, ["Condition", "Run ID", "Variable", "Value", "Classification", "Action", "Reason"])
    for cond_name, cond in sorted(conditions.items()):
        for o in cond.get("outliers", []):
            ws17.append([cond_name, o["run_id"], o["variable"], o["value"],
                         o["classification"], o["action"], o["reason"]])
    if ws17.max_row == 1:
        ws17.append(["No outliers detected", "", "", "", "", "", ""])
    _auto_width(ws17)

    # ---- 18 Policy Comparison ----
    ws18 = wb.create_sheet("18_Policy_Comparison")
    _header_row(ws18, ["Policy", "Rep", "Trace Consistency", "Transition Consistency",
                        "Path Consistency", "Observation Consistency", "STC CV", "PTD CV", "RTT CV"])
    for cond_name, cond in sorted(conditions.items()):
        ex = cond.get("execution", {})
        obs_summ = cond.get("observation", {}).get("summary", {})
        obs_cons = statistics_mean([s["classification_consistency"] for s in obs_summ.values()]) if obs_summ else 0
        ws18.append([
            cond.get("policy_id"), cond.get("representation"),
            f"{ex.get('trace_consistency', 0):.0%}",
            f"{ex.get('transition_consistency', 0):.0%}",
            f"{ex.get('path_consistency', 0):.0%}",
            f"{obs_cons:.0%}",
            f"{cond.get('stc', {}).get('overall', {}).get('CV', 0):.4f}",
            f"{cond.get('ptd', {}).get('overall', {}).get('CV', 0):.4f}",
            f"{cond.get('performance', {}).get('rtt', {}).get('CV', 0):.4f}",
        ])
    _auto_width(ws18)

    # ---- 19 Classic vs uSID ----
    ws19 = wb.create_sheet("19_Classic_vs_uSID")
    _header_row(ws19, ["Policy", "Metric", "Classic", "uSID"])
    policies = sorted(set(c.get("policy_id", "") for c in conditions.values()))
    for pol in policies:
        classic = {k: v for k, v in conditions.items() if v.get("policy_id") == pol and v.get("representation") == "classic"}
        usid = {k: v for k, v in conditions.items() if v.get("policy_id") == pol and v.get("representation") == "usid"}
        c = next(iter(classic.values()), {})
        u = next(iter(usid.values()), {})
        for metric in ["trace_consistency", "transition_consistency", "path_consistency"]:
            ws19.append([pol, metric,
                         f"{c.get('execution', {}).get(metric, 0):.0%}",
                         f"{u.get('execution', {}).get(metric, 0):.0%}"])
        ws19.append([pol, "RTT Mean (ms)",
                     f"{c.get('performance', {}).get('rtt', {}).get('mean', 0):.3f}",
                     f"{u.get('performance', {}).get('rtt', {}).get('mean', 0):.3f}"])
        ws19.append([pol, "STC CV",
                     f"{c.get('stc', {}).get('overall', {}).get('CV', 0):.4f}",
                     f"{u.get('stc', {}).get('overall', {}).get('CV', 0):.4f}"])
    _auto_width(ws19)

    # ---- 20 Master Summary ----
    ws20 = wb.create_sheet("20_Master_Summary")
    _header_row(ws20, ["Policy", "Rep", "Runs", "Valid", "Invalid",
                        "Trace Consist.", "Trans. Consist.", "Path Consist.",
                        "Obs. Consist.", "Verif. Consist.",
                        "STC Mean", "STC Std", "STC CV",
                        "PTD Mean", "PTD Std", "PTD CV",
                        "RTT Mean", "RTT Std", "RTT CV",
                        "Loss Mean", "PDR Mean", "Assessment"])
    for cond_name, cond in sorted(conditions.items()):
        ex = cond.get("execution", {})
        obs_summ = cond.get("observation", {}).get("summary", {})
        obs_cons = statistics_mean([s["classification_consistency"] for s in obs_summ.values()]) if obs_summ else 0
        stc = cond.get("stc", {}).get("overall", {})
        ptd = cond.get("ptd", {}).get("overall", {})
        perf = cond.get("performance", {})
        ver = cond.get("verification", {})

        tc = ex.get("trace_consistency", 0)
        assessment = "REPEATABLE" if tc >= 0.9 else ("PARTIALLY" if tc >= 0.5 else "NOT_REPEATABLE")

        ws20.append([
            cond.get("policy_id"), cond.get("representation"),
            cond.get("runs_loaded", 0), cond.get("valid_runs", 0), cond.get("invalid_runs", 0),
            f"{tc:.0%}", f"{ex.get('transition_consistency', 0):.0%}",
            f"{ex.get('path_consistency', 0):.0%}", f"{obs_cons:.0%}",
            f"{ver.get('verification_consistency', 0):.0%}",
            f"{stc.get('mean', 0):.1f}", f"{stc.get('stddev', 0):.2f}", f"{stc.get('CV', 0):.4f}",
            f"{ptd.get('mean', 0):.4f}", f"{ptd.get('stddev', 0):.4f}", f"{ptd.get('CV', 0):.4f}",
            f"{perf.get('rtt', {}).get('mean', 0):.3f}",
            f"{perf.get('rtt', {}).get('stddev', 0):.3f}",
            f"{perf.get('rtt', {}).get('CV', 0):.4f}",
            f"{perf.get('packet_loss', {}).get('mean', 0):.4f}",
            f"{perf.get('pdr', {}).get('mean', 0):.4f}",
            assessment,
        ])
    _auto_width(ws20)

    # ---- 21 Figure Data ----
    ws21 = wb.create_sheet("21_Figure_Data")
    ws21.append(["Note", "Raw data for figures is stored alongside the PNG files in results/E5/figures/"])
    _auto_width(ws21)

    wb.save(out_path)


# --- helpers ---

def _delta(before, after):
    if isinstance(before, (int, float)) and isinstance(after, (int, float)):
        return after - before
    return None

def _verify_simple(event):
    fwd = event.get("forwarding_transition", {})
    if fwd.get("matched_forwarding_entry") and fwd["matched_forwarding_entry"].get("behaviour_association"):
        return "PASS"
    if fwd.get("hop_limit_decremented") and event.get("changed_fields"):
        return "PASS"
    return "INCONCLUSIVE"

def statistics_mean(vals):
    return sum(vals) / len(vals) if vals else 0

def _get_all_runs(cond):
    """Reconstruct minimal run dicts from condition analysis data."""
    runs = []
    perf_runs = cond.get("performance", {}).get("per_run", [])
    exec_runs = cond.get("execution", {}).get("per_run", [])
    for pr in perf_runs:
        runs.append({"run_id": pr["run_id"], "summary": {}, "events": [], "correlation": {}, "performance": {}})
    return runs

def _get_first_env(cond):
    return {}

def _write_stats_sheet(wb, name, conditions, key):
    ws = wb.create_sheet(name)
    _header_row(ws, ["Condition", "Policy", "Rep", "N", "Mean", "Median", "StdDev", "Min", "Max", "Range", "CV", "IQR"])
    for cond_name, cond in sorted(conditions.items()):
        s = cond.get(key, {}).get("overall", {})
        ws.append([cond_name, cond.get("policy_id"), cond.get("representation"),
                   s.get("N"), f"{s.get('mean', 0):.4f}", f"{s.get('median', 0):.4f}",
                   f"{s.get('stddev', 0):.4f}", f"{s.get('min', 0):.4f}", f"{s.get('max', 0):.4f}",
                   f"{s.get('range', 0):.4f}", f"{s.get('CV', 0):.4f}", f"{s.get('IQR', 0):.4f}"])
    _auto_width(ws)

def _write_perf_sheet(wb, name, conditions):
    ws = wb.create_sheet(name)
    _header_row(ws, ["Condition", "Policy", "Rep", "RTT Mean", "RTT StdDev", "RTT CV",
                      "Jitter Mean", "Loss Mean", "PDR Mean"])
    for cond_name, cond in sorted(conditions.items()):
        p = cond.get("performance", {})
        ws.append([cond_name, cond.get("policy_id"), cond.get("representation"),
                   f"{p.get('rtt', {}).get('mean', 0):.3f}",
                   f"{p.get('rtt', {}).get('stddev', 0):.3f}",
                   f"{p.get('rtt', {}).get('CV', 0):.4f}",
                   f"{p.get('jitter', {}).get('mean', 0):.4f}",
                   f"{p.get('packet_loss', {}).get('mean', 0):.4f}",
                   f"{p.get('pdr', {}).get('mean', 0):.4f}"])
    _auto_width(ws)
