"""EXP4_Master_Analysis.xlsx — every number behind every table and figure.

One workbook for the whole experiment, one row per condition where a table is
per-condition. The rule the workbook exists to satisfy is §16's: the figures are
drawn from ``10_Figure_Data``, and ``10_Figure_Data`` is written from the same
analysis objects the other sheets are written from. No figure value is typed
anywhere, and no sheet is populated from a figure.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pandas as pd

from srv6obs.experiments.exp4.analysis import (
    LINK_ONLY, NOT_APPLICABLE, NOT_OBSERVED, PHASES, PHASE_MEANING)
from srv6obs.experiments.exp1 import five_level


def _fmt(value: Any) -> Any:
    if isinstance(value, (list, tuple)):
        return ", ".join(str(v) for v in value)
    if isinstance(value, dict):
        return json.dumps(value, sort_keys=True)
    return value


def _frame(rows: list[dict[str, Any]]) -> pd.DataFrame:
    return pd.DataFrame([{k: _fmt(v) for k, v in row.items()} for row in rows])


def _condition(analysis: dict[str, Any]) -> str:
    return f"{analysis['policy_id']} [{analysis['representation']}]"


# ---------------------------------------------------------------------------
# Sheets
# ---------------------------------------------------------------------------

def sheet_dashboard(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows = []
    for analysis in results:
        recovery = analysis["recovery"]
        fault = analysis["fault"]
        boundary = analysis["execution_boundaries"]["FAULT"]
        rows.append({
            "Condition": _condition(analysis),
            "Run ID": analysis["run_id"],
            "Experiment": analysis["experiment"],
            "Laboratory": analysis["lab_name"],
            "Fault ID": fault["fault_id"],
            "Instruction disturbed": fault["instruction"],
            "Link": fault["link"],
            "Baseline execution signature": " -> ".join(
                analysis["baseline_signature"]["signature"]),
            "Baseline agreement": analysis["baseline_signature"]["agreement"],
            "First divergent instruction (FAULT)": boundary["first_divergent_instruction"],
            "Last established instruction (FAULT)": boundary["last_established_instruction"],
            "Probes arriving at the divergent node (FAULT)":
                boundary["probes_observed_arriving_at_divergent_node"],
            "Probes departing it (FAULT)":
                boundary["probes_observed_departing_the_divergent_node"],
            "PDR NORMAL": analysis["delivery"]["NORMAL"]["PDR"],
            "PDR FAULT": analysis["delivery"]["FAULT"]["PDR"],
            "PDR LINK_RESTORED_ONLY": analysis["delivery"][LINK_ONLY]["PDR"],
            "PDR RECOVERY": analysis["delivery"]["RECOVERY"]["PDR"],
            "Fault window (s) [INPUT]": analysis["timeline"]["fault_window_seconds"],
            "Recovery established": recovery["recovered"],
            "T_recovery (s) [MEASURED]": (recovery["T_recovery_seconds"]
                                          if recovery["recovered"] else "NOT OBSERVED"),
            "Recovery criterion": f"q={recovery['q']} consecutive probes",
            "Recovery point PacketID": recovery["recovery_point_packet_id"] or "NOT OBSERVED",
            "Validation": analysis["validation"]["overall"],
            "Checks passed": f"{analysis['validation']['passed']}/"
                             f"{analysis['validation']['checks_run']}",
        })
    rows.append({
        "Condition": "— note —",
        "Run ID": ("The fault window is an INPUT (how long the operator held the "
                   "adjacency unavailable). T_recovery is the MEASURED interval from the "
                   "instant the withdrawn instruction was re-asserted to the first of q "
                   "consecutive probes reproducing the baseline execution signature. The "
                   "two are never the same quantity."),
    })
    return rows


def sheet_fault_definition(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Table 1 — Controlled Fault Definition."""
    rows = []
    for analysis in results:
        fault = analysis["fault"]
        rows.append({
            "Fault ID": fault["fault_id"],
            "Policy": fault["policy_id"],
            "Representation": fault["representation"],
            "Programmed Instruction Affected": fault["instruction"],
            "Behaviour": fault["behaviour"],
            "Local SID": fault["local_sid_prefix"],
            "Local SID next hop": fault["local_sid_next_hop"],
            "Node": fault["node"],
            "Interface": fault["interface"],
            "Peer / Link": fault["link"],
            "Upstream observation node": fault["upstream_node"],
            "Downstream observation node": fault["downstream_node"],
            "Normal Role": fault["normal_role"],
            "Fault Action": fault["fault_action"],
            "Restore Action": fault["restore_action"],
            "Reason for Selection": " | ".join(fault["reason_for_selection"]),
        })
    return rows


def sheet_phase_summary(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Table 2 — Phase-Level Summary."""
    rows = []
    for analysis in results:
        transitions = {(r["phase"], r["instruction"]): r
                       for r in analysis["state_transitions"]}
        faulted = analysis["fault"]["instruction"]
        for phase in PHASES:
            delivery = analysis["delivery"][phase]
            boundary = analysis["execution_boundaries"][phase]
            signature = analysis["phase_signatures"][phase]
            at_fault = transitions.get((phase, faulted), {})
            rows.append({
                "Condition": _condition(analysis),
                "Phase": phase,
                "Phase meaning": PHASE_MEANING[phase],
                "Packets sent": delivery["sent"],
                "Packets correlated": delivery["correlated"],
                "Packets delivered": delivery["delivered"],
                "PDR": delivery["PDR"],
                "PLR": delivery["PLR"],
                "Mean RTT (ms)": delivery["rtt_ms"].get("mean"),
                "Observable execution events":
                    analysis["five_level"][phase]["events"],
                "Execution-signature status": (
                    "EQUALS BASELINE" if signature["equals_baseline"]
                    else "DIVERGED FROM BASELINE"),
                "Modal execution signature": signature["modal_signature"],
                "Signature agreement": signature["agreement"],
                "Mean C_baseline": signature["C_baseline_mean"],
                "Last established instruction": boundary["last_established_instruction"],
                "First divergent instruction": boundary["first_divergent_instruction"],
                "SRH present at the faulted instruction (before)":
                    at_fault.get("SRH present (before)", NOT_OBSERVED),
                "Segments Left at the faulted instruction (before)":
                    at_fault.get("Segments Left (before)", NOT_OBSERVED),
                "Segments Left at the faulted instruction (after)":
                    at_fault.get("Segments Left (after)", NOT_OBSERVED),
                "DA at the faulted instruction (before)":
                    at_fault.get("Destination address (before)", NOT_OBSERVED),
                "DA at the faulted instruction (after)":
                    at_fault.get("Destination address (after)", NOT_OBSERVED),
                "uSID carrier at the faulted instruction (before)":
                    at_fault.get("uSID carrier (before)", NOT_APPLICABLE),
                "Faulted instruction installed at the node":
                    next((r["installed"] for r in analysis["control_plane_by_phase"]
                          if r["phase"] == phase and r.get("is_faulted_instruction")),
                         NOT_OBSERVED),
                "Recovery status": boundary["verdict"],
            })
    return rows


def sheet_probe_timeline(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Sheet 03 — every transmitted probe, in transmission order."""
    rows = []
    for analysis in results:
        for row in analysis["probe_timeline"]:
            rows.append({"Condition": _condition(analysis), **row})
    return rows


def sheet_execution_events(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Sheet 04 — the correlated execution events, phase-labelled."""
    rows = []
    for analysis in results:
        path = Path(analysis["run_directory"]) / "derived" / "exp4_five_level_rows.jsonl"
        keep = ("phase", "packet_id", "instruction", "program_step", "node", "behaviour",
                "observed_transition", "evidence_status", "event_class",
                "q_CP", "q_N", "q_DP", "q_P", "q_NW", "FLC",
                "cp_local_sid", "cp_installed_action", "cp_output_interface",
                "ingress_interface", "egress_interface",
                "ingress_timestamp", "egress_timestamp", "event_id")
        with path.open() as handle:
            for line in handle:
                if not line.strip():
                    continue
                record = json.loads(line)
                rows.append({"Condition": _condition(analysis),
                             **{k: record.get(k, NOT_APPLICABLE) for k in keep}})
    return rows


def sheet_state_transitions(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Table 3 — Instruction-Level State Transition."""
    rows = []
    for analysis in results:
        for row in analysis["state_transitions"]:
            rows.append({"Condition": _condition(analysis), **row})
    return rows


def sheet_execution_signatures(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Sheet 06 — every distinct execution signature observed, by phase."""
    rows = []
    for analysis in results:
        baseline = analysis["baseline_signature"]["signature_key"]
        for phase in PHASES:
            signature = analysis["phase_signatures"][phase]
            for entry in signature["distribution"]:
                rows.append({
                    "Condition": _condition(analysis),
                    "Phase": phase,
                    "Execution signature": entry["signature"],
                    "Probes": entry["probes"],
                    "Share of phase": (entry["probes"] / signature["probes"]
                                       if signature["probes"] else None),
                    "Equals baseline S_N": entry["signature"] == baseline,
                    "Is the modal signature of the phase":
                        entry["signature"] == signature["modal_signature"],
                })
    return rows


def sheet_comparison(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Table 4 — Normal vs Fault vs Recovery, per observable property."""
    rows = []
    for analysis in results:
        condition = _condition(analysis)
        faulted = analysis["fault"]["instruction"]
        transitions = {(r["phase"], r["instruction"]): r
                       for r in analysis["state_transitions"]}
        control = {(r["phase"], r["instruction"]): r
                   for r in analysis["control_plane_by_phase"]}

        def across(getter, evidence: str, meaning: str, name: str) -> None:
            values = {phase: getter(phase) for phase in PHASES}
            rows.append({
                "Condition": condition,
                "Observable Property": name,
                "Normal": values["NORMAL"],
                "Fault": values["FAULT"],
                "Link restored only": values[LINK_ONLY],
                "Recovery": values["RECOVERY"],
                "Difference Caused by Fault": (
                    "unchanged" if values["FAULT"] == values["NORMAL"]
                    else f"{values['NORMAL']} -> {values['FAULT']}"),
                "Restored after full restoration":
                    values["RECOVERY"] == values["NORMAL"],
                "Evidence": evidence,
                "Meaning": meaning,
            })

        across(lambda p: analysis["phase_signatures"][p]["modal_signature"],
               "derived/execution_events.jsonl, joined per PacketID",
               "the ordered instructions whose execution the evidence establishes",
               "Execution sequence (modal)")
        across(lambda p: (analysis["execution_boundaries"][p]
                          ["last_established_instruction"]),
               "derived/execution_events.jsonl", "B_F",
               "Last externally established instruction")
        across(lambda p: (analysis["execution_boundaries"][p]
                          ["first_divergent_instruction"]),
               "derived/execution_events.jsonl", "j*",
               "First divergent instruction")
        across(lambda p: transitions.get((p, faulted), {}).get(
                   "Destination address (before)", NOT_OBSERVED),
               "derived/observations.jsonl (wire state at the node's ingress)",
               "the packet's destination address as it reached the faulted node",
               f"Destination address arriving at {faulted}")
        across(lambda p: transitions.get((p, faulted), {}).get(
                   "Destination address (after)", NOT_OBSERVED),
               "derived/execution_events.jsonl (egress of the node bracket)",
               "the destination address the instruction would have written",
               f"Destination address leaving {faulted}")
        across(lambda p: transitions.get((p, faulted), {}).get(
                   "Segments Left (before)", NOT_OBSERVED),
               "derived/observations.jsonl", "SRH Segments Left on arrival",
               f"Segments Left arriving at {faulted}")
        across(lambda p: transitions.get((p, faulted), {}).get(
                   "Segments Left (after)", NOT_OBSERVED),
               "derived/execution_events.jsonl", "SRH Segments Left on departure",
               f"Segments Left leaving {faulted}")
        across(lambda p: transitions.get((p, faulted), {}).get(
                   "uSID carrier (before)", NOT_APPLICABLE),
               "derived/observations.jsonl",
               "the NEXT-CSID carrier groups on arrival; not applicable under Classic",
               f"uSID carrier arriving at {faulted}")
        across(lambda p: transitions.get((p, faulted), {}).get("ingress", NOT_OBSERVED),
               "derived/observations.jsonl", "where the probe entered the faulted node",
               f"Ingress observation at {faulted}")
        across(lambda p: transitions.get((p, faulted), {}).get("egress", NOT_OBSERVED),
               "derived/execution_events.jsonl", "where the probe left the faulted node",
               f"Egress observation at {faulted}")
        across(lambda p: control.get((p, faulted), {}).get("installed", NOT_OBSERVED),
               "raw/node_state/<phase>/<node>/ip_route_show_table_all.txt",
               "whether the instruction existed in the node's forwarding table",
               f"Local SID for {faulted} installed")
        across(lambda p: analysis["delivery"][p]["PDR"],
               "raw/traffic/traffic.json (the generator's own send/reply record)",
               "supporting evidence only; never proof of where execution failed",
               "Packet delivery ratio")
        across(lambda p: " -> ".join(
                   analysis["phase_signatures"][p]["modal_signature"].split(" -> ")[-1:]),
               "derived/execution_events.jsonl", "the observable execution boundary",
               "Execution boundary")
    return rows


def sheet_recovery_evidence(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Table 5 — Recovery Evidence."""
    rows = []
    for analysis in results:
        recovery = analysis["recovery"]
        for row in recovery["rows"]:
            rows.append({
                "Condition": _condition(analysis),
                "Probe Sequence": row["sequence"],
                "PacketID": row["packet_id"],
                "Time Since Restore (s)": row["time_since_restore_seconds"],
                "Delivered?": row["delivered"],
                "Baseline Execution Restored?": row["baseline_execution_restored"],
                "Execution Signature": row["signature"],
                "First Divergence": row["first_missing_instruction"],
                "Last Established Instruction": row["last_established_instruction"],
                "C_baseline": row["C_baseline"],
                "Stable Recovery Criterion": row["stability_criterion"],
                "Declared recovery point": row["is_declared_recovery_point"],
            })
    return rows


def sheet_five_level(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Sheet 08 — the five observation levels across the phases."""
    meaning = {
        "CP": "programmed state available at the node",
        "N": "node-local evidence: one PacketID bracketed across one node's two wires",
        "DP": "forwarding execution context for the observed transition",
        "P": "packet transformation, X_before -> X_after",
        "NW": "network-wide correlated execution: what happened to the same packet next",
    }
    rows = []
    for analysis in results:
        for level in five_level.LEVELS:
            row: dict[str, Any] = {
                "Condition": _condition(analysis),
                "Observation Level": five_level.LEVEL_TITLES[level],
                "Research Meaning": meaning[level],
            }
            for phase in PHASES:
                entry = analysis["five_level"][phase][f"O_{level}"]
                row[f"{phase} events"] = entry["events"]
                row[f"{phase} available"] = entry["available"]
                row[f"{phase} availability"] = entry["availability"]
                row[f"{phase} instructions with evidence"] = (
                    f"{entry['instructions_with_evidence']}/"
                    f"{entry['instructions_declared']}")
                row[f"{phase} instructions"] = entry["instructions"]
            rows.append(row)
    return rows


def sheet_traceability(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Sheet 09 — raw PCAP -> PacketID -> observation -> event -> metric -> output."""
    rows = []
    for analysis in results:
        condition = _condition(analysis)
        run = Path(analysis["run_directory"]).name
        chain = [
            ("Raw PCAP", "raw/pcaps/<node>_<interface>.pcap",
             "one tcpdump per interface, 50 points, hashed in manifest.sha256"),
            ("Capture manifest", "raw/pcaps/capture_manifest.json",
             "which points were opened, when each confirmed listening, on whose clock"),
            ("Traffic manifest", "raw/traffic/traffic_manifest.json",
             "every PacketID, written BEFORE transmission; the source of N_sent"),
            ("Fault manifest", "raw/fault/fault_manifest.json",
             "t_failure, t_link_restored, t_restore, each as a bracketing interval"),
            ("Node state", "raw/node_state/{pre,fault,link_restored,restored,post}/",
             "O_CP and O_N per phase: is the instruction in the forwarding table"),
            ("Parsed frame", "derived/frames.jsonl",
             "two independent readers per frame; disagreements kept under reliability"),
            ("Observation", "derived/observations.jsonl",
             "PacketID decoded from the ICMPv6 payload fingerprint; wire state"),
            ("Execution event", "derived/execution_events.jsonl",
             "one node bracketed by two of its own wires; X_before -> X_after"),
            ("Five-level row", "derived/exp4_five_level_rows.jsonl",
             "O_CP/O_N/O_DP/O_P/O_NW for each event, phase-labelled"),
            ("Probe timeline", "derived/exp4_probe_timeline.jsonl",
             "per-probe phase, signature, delivery, C_baseline"),
            ("Derived metric", "metrics/exp4_analysis.json",
             "phase signatures, j*, B_F, T_recovery, PDR/PLR"),
            ("Workbook", "EXP4_Master_Analysis.xlsx", "every sheet in this file"),
            ("Figures", "figures/EXP4_Figure_*.{png,pdf,svg}",
             "drawn from sheet 10_Figure_Data only"),
        ]
        for stage, artefact, note in chain:
            rows.append({
                "Condition": condition, "Run": run, "Stage": stage,
                "Artefact": artefact, "What it establishes": note,
                "Integrity": "manifest.sha256 in the run directory",
            })
    return rows


def sheet_figure_data(results: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    """Sheet 10 — the exact values every figure is drawn from."""
    timeline_rows: list[dict[str, Any]] = []
    matrix_rows: list[dict[str, Any]] = []
    field_rows: list[dict[str, Any]] = []
    level_rows: list[dict[str, Any]] = []

    for analysis in results:
        condition = _condition(analysis)
        timeline = analysis["timeline"]
        # Figure 1: one point per probe on the t - t_failure axis.
        for row in analysis["probe_timeline"]:
            timeline_rows.append({
                "Condition": condition,
                "Figure": "F1",
                "Probe sequence": row["sequence"],
                "PacketID": row["packet_id"],
                "t - t_failure (s)": row["time_since_failure_seconds"],
                "Phase": row["phase"],
                "Delivered": row["delivered"],
                "RTT (ms)": row["rtt_ms"],
                "Instructions established": row["instructions_established"],
                "Observable execution depth D_obs": row["observable_execution_depth"],
                "C_baseline": row["C_baseline"],
                "Baseline execution restored": row["baseline_execution_restored"],
            })
        for name, epoch in (("t_failure", timeline["t_failure_epoch"]),
                            ("t_link_restored", timeline["t_link_restored_epoch"]),
                            ("t_restore", timeline["t_restore_epoch"])):
            timeline_rows.append({
                "Condition": condition, "Figure": "F1", "Probe sequence": NOT_APPLICABLE,
                "PacketID": f"MARKER:{name}", "Phase": "MARKER",
                "t - t_failure (s)": epoch - timeline["t_failure_epoch"],
            })
        if analysis["recovery"]["recovered"]:
            timeline_rows.append({
                "Condition": condition, "Figure": "F1", "Probe sequence": NOT_APPLICABLE,
                "PacketID": "MARKER:t_recovered", "Phase": "MARKER",
                "t - t_failure (s)": (analysis["recovery"]["t_recovered_epoch"]
                                      - timeline["t_failure_epoch"]),
            })

        # Figure 2: the execution matrix, phase x instruction.
        for phase in PHASES:
            boundary = analysis["execution_boundaries"][phase]
            counts = boundary.get("instructions_established_per_probe_count") or {}
            probes = boundary.get("probes") or 0
            for step in analysis["program_steps"]:
                instruction = step["instruction"]
                established = counts.get(instruction, 0)
                matrix_rows.append({
                    "Condition": condition, "Figure": "F2", "Phase": phase,
                    "Program step": step["order"], "Instruction": instruction,
                    "Node": step["node"], "Behaviour": step["behaviour"],
                    "Probes in phase": probes,
                    "Probes establishing this instruction": established,
                    "Fraction established": established / probes if probes else None,
                    "Is the faulted instruction":
                        instruction == analysis["fault"]["instruction"],
                })

        # Figure 3: packet state around the faulted instruction.
        faulted = analysis["fault"]["instruction"]
        for row in analysis["state_transitions"]:
            if row["instruction"] != faulted:
                continue
            for source_field, display_field in (
                    ("Destination address", "Destination address"),
                    ("Segments Left", "Segments Left"),
                    ("SRH present", "SRH present"),
                    ("SRH size (bytes)", "SRH size (bytes)"),
                    ("Hop Limit", "Hop Limit"),
                    ("Packet length", "Packet length"),
                    ("uSID carrier", "uSID Destination Address carrier"),
                    ("Active micro-SID", "Leading 16-bit carrier storage group")):
                field_rows.append({
                    "Condition": condition, "Figure": "F3", "Phase": row["phase"],
                    "Instruction": faulted, "PacketID": row["packet_id"],
                    "Field": display_field,
                    "X_before": row.get(f"{source_field} (before)", NOT_OBSERVED),
                    "X_after": row.get(f"{source_field} (after)", NOT_OBSERVED),
                    "Observed transition": row["observed_transition"],
                })

        # Figure 4: five-level availability.
        for level in five_level.LEVELS:
            for phase in PHASES:
                entry = analysis["five_level"][phase][f"O_{level}"]
                level_rows.append({
                    "Condition": condition, "Figure": "F4", "Level": f"O_{level}",
                    "Phase": phase, "Events": entry["events"],
                    "Available": entry["available"], "Applicable": entry["applicable"],
                    "Availability": entry["availability"],
                    "Instructions with evidence": entry["instructions_with_evidence"],
                    "Instructions declared": entry["instructions_declared"],
                    "Instruction coverage": entry["instruction_coverage"],
                    "Instructions": entry["instructions"],
                })
    return {"F1": timeline_rows, "F2": matrix_rows, "F3": field_rows, "F4": level_rows}


# ---------------------------------------------------------------------------

def write_exp4_workbook(results: list[dict[str, Any]], path: Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    figure_data = sheet_figure_data(results)
    sheets = {
        "00_Dashboard": sheet_dashboard(results),
        "01_Fault_Definition": sheet_fault_definition(results),
        "02_Phase_Summary": sheet_phase_summary(results),
        "03_Probe_Timeline": sheet_probe_timeline(results),
        "04_Execution_Events": sheet_execution_events(results),
        "05_State_Transitions": sheet_state_transitions(results),
        "06_Execution_Signatures": sheet_execution_signatures(results),
        "07_Recovery_Evidence": sheet_recovery_evidence(results),
        "08_Five_Level_Observation": sheet_five_level(results),
        "09_Evidence_Traceability": sheet_traceability(results),
        "10_Figure_Data_F1_Timeline": figure_data["F1"],
        "10_Figure_Data_F2_Matrix": figure_data["F2"],
        "10_Figure_Data_F3_State": figure_data["F3"],
        "10_Figure_Data_F4_Levels": figure_data["F4"],
        "11_Comparison": sheet_comparison(results),
    }
    with pd.ExcelWriter(path, engine="openpyxl") as writer:
        for name, rows in sheets.items():
            _frame(rows).to_excel(writer, sheet_name=name[:31], index=False)
    return path
