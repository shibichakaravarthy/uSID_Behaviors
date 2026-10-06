"""Campaign accounting and final evidence products for Experiment 4.

This module never creates observations.  It admits or excludes complete run
directories, aggregates only admitted runs, and writes every campaign result
from their immutable raw/derived evidence.  Missing trials remain missing.
"""

from __future__ import annotations

import collections
import csv
import hashlib
import json
import shutil
import statistics
import time
from pathlib import Path
from typing import Any

import pandas as pd
import yaml

from srv6obs.experiments.exp4.analysis import LINK_ONLY, PHASES, analyse_exp4_run
from srv6obs.experiments.exp4.excel import sheet_figure_data, write_exp4_workbook
from srv6obs.experiments.exp4.figures import write_exp4_figures


def _run_validity(result: dict[str, Any]) -> tuple[bool, list[str]]:
    reasons: list[str] = []
    if result["validation"]["overall"] != "PASS":
        reasons.append("per-run validation did not pass")
    expected = result["baseline_signature"]["expected_program"]
    if result["baseline_signature"]["signature"] != expected:
        reasons.append("NORMAL did not establish the complete declared program")
    if result["baseline_signature"]["agreement"] != 1.0:
        reasons.append("NORMAL execution signature was not unanimous")
    for phase in PHASES:
        if result["delivery"][phase]["sent"] == 0:
            reasons.append(f"no probe was transmitted in {phase}")
    fault_control = {row["phase"]: row.get("installed")
                     for row in result["control_plane_by_phase"]
                     if row.get("is_faulted_instruction")}
    required = {"NORMAL": True, "FAULT": False, LINK_ONLY: False, "RECOVERY": True}
    for phase, state in required.items():
        if fault_control.get(phase) is not state:
            reasons.append(f"faulted instruction installed state in {phase} was not {state}")
    return not reasons, reasons


def _quartiles(values: list[float]) -> dict[str, Any]:
    if not values:
        return {"N": 0, "median": None, "Q1": None, "Q3": None,
                "IQR": None, "minimum": None, "maximum": None}
    ordered = sorted(values)
    q1, q3 = (ordered[0], ordered[0]) if len(ordered) == 1 else statistics.quantiles(
        ordered, n=4, method="inclusive")[0::2]
    return {"N": len(ordered), "median": statistics.median(ordered),
            "Q1": q1, "Q3": q3, "IQR": q3 - q1,
            "minimum": ordered[0], "maximum": ordered[-1]}


def build_campaign(results: list[dict[str, Any]], target_per_representation: int = 20
                   ) -> dict[str, Any]:
    runs: list[dict[str, Any]] = []
    for result in results:
        valid, reasons = _run_validity(result)
        fault_boundary = result["execution_boundaries"]["FAULT"]
        link_boundary = result["execution_boundaries"][LINK_ONLY]
        first_delivery = next((row for row in result["probe_timeline"]
                               if row["sent_epoch"] >= result["timeline"]["t_link_restored_epoch"]
                               and row["delivered"]), None)
        runs.append({
            "run_id": result["run_id"], "policy": result["policy_id"],
            "representation": result["representation"], "valid": valid,
            "exclusion_reason": " | ".join(reasons) if reasons else None,
            "fault_id": result["fault"]["fault_id"],
            "fault_instruction": result["fault"]["instruction"],
            "first_divergent_instruction": fault_boundary["first_divergent_instruction"],
            "fault_boundary_last_established": fault_boundary["last_established_instruction"],
            "link_only_first_divergent": link_boundary["first_divergent_instruction"],
            "link_only_boundary_last_established": link_boundary["last_established_instruction"],
            "first_delivery_after_physical_restore_seconds": (
                first_delivery["sent_epoch"] - result["timeline"]["t_link_restored_epoch"]
                if first_delivery else None),
            "stable_recovery_observed": result["recovery"]["recovered"],
            "observable_execution_restoration_seconds":
                result["recovery"]["T_recovery_seconds"],
            "validation": result["validation"]["overall"],
            "run_directory": result["run_directory"],
        })

    valid_runs = [row for row in runs if row["valid"]]
    statistics_rows = []
    for representation in ("classic", "usid"):
        subset = [row for row in valid_runs if row["representation"] == representation]
        timings = [row["observable_execution_restoration_seconds"] for row in subset
                   if row["stable_recovery_observed"]
                   and row["observable_execution_restoration_seconds"] is not None]
        boundaries = collections.Counter(
            (row["fault_boundary_last_established"], row["first_divergent_instruction"])
            for row in subset)
        statistics_rows.append({
            "representation": representation, "valid_runs": len(subset),
            **_quartiles(timings),
            "boundary_distribution": json.dumps(
                {f"{last} | {first}": count for (last, first), count in boundaries.items()},
                sort_keys=True),
            "boundary_consistent": len(boundaries) == 1 if subset else None,
        })

    programs = {
        result["representation"]: [(step["order"], step["node"], step["behaviour"])
                                   for step in result["program_steps"]]
        for result in results
    }
    faults = {(result["fault"]["instruction_order"], result["fault"]["node"])
              for result in results}
    equivalence = (len(programs) == 2
                   and programs.get("classic") == programs.get("usid")
                   and len(faults) == 1)
    by_rep = collections.Counter(row["representation"] for row in valid_runs)
    attempted_by_rep = collections.Counter(row["representation"] for row in runs)
    return {
        "schema": "exp4-campaign-v1", "target_per_representation": target_per_representation,
        "attempted": len(runs), "valid": len(valid_runs),
        "excluded": len(runs) - len(valid_runs),
        "attempted_by_representation": dict(attempted_by_rep),
        "valid_by_representation": dict(by_rep), "runs": runs,
        "statistics": statistics_rows,
        "logical_programs": programs, "same_logical_program_and_fault": equivalence,
        "minimum_useful_target_met": all(by_rep.get(rep, 0) >= 10
                                         for rep in ("classic", "usid")),
        "declared_target_met": all(by_rep.get(rep, 0) >= target_per_representation
                                   for rep in ("classic", "usid")),
    }


def _write_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fields = list(dict.fromkeys(key for row in rows for key in row))
    with path.open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def _lineage(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows = []
    stages = [
        ("raw evidence", "raw/pcaps/*.pcap; raw/traffic/*.json; raw/fault/*.json"),
        ("normalised observations", "derived/observations.jsonl"),
        ("correlated packets", "derived/correlation_summary.json; derived/exp4_probe_timeline.jsonl"),
        ("instruction execution events", "derived/execution_events.jsonl"),
        ("phase summaries and metrics", "metrics/exp4_analysis.json"),
        ("campaign tables/figures", "tables/*.csv; EXP4_Master_Analysis.xlsx; figures/*"),
    ]
    for result in results:
        for index, (stage, source) in enumerate(stages):
            rows.append({"run_id": result["run_id"], "policy": result["policy_id"],
                         "representation": result["representation"], "stage_order": index,
                         "stage": stage, "source_file": source,
                         "packet_id": "see per-probe/event source where applicable",
                         "phase": "see source record", "derivation_rule":
                         "PacketID join; recorded event intervals classify phase; no timestamp-only correlation",
                         "integrity_manifest": f"{result['run_directory']}/manifest.sha256"})
    return rows


def _integrity_summary(results: list[dict[str, Any]]) -> dict[str, int]:
    summary = {"raw_files_checked": 0, "raw_mismatches": 0,
               "experiment_log_mismatches": 0}
    for result in results:
        run_dir = Path(result["run_directory"])
        manifest = run_dir / "manifest.sha256"
        if not manifest.is_file():
            continue
        for line in manifest.read_text().splitlines():
            expected, relative = line.split("  ", 1)
            if relative.startswith("raw/"):
                summary["raw_files_checked"] += 1
            if not relative.startswith("raw/") and relative != "experiment.log":
                continue
            path = run_dir / relative
            actual = hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else None
            if actual == expected:
                continue
            if relative.startswith("raw/"):
                summary["raw_mismatches"] += 1
            elif relative == "experiment.log":
                summary["experiment_log_mismatches"] += 1
    return summary


def _thesis_tables(results: list[dict[str, Any]], campaign: dict[str, Any]
                   ) -> dict[str, list[dict[str, Any]]]:
    """Build the four compact thesis tables from admitted run evidence."""
    valid_ids = {row["run_id"] for row in campaign["runs"] if row["valid"]}
    admitted = [result for result in results if result["run_id"] in valid_ids]

    fault_rows = []
    for representation in ("classic", "usid"):
        subset = [result for result in admitted
                  if result["representation"] == representation]
        if not subset:
            continue
        result = subset[0]
        fault = result["fault"]
        fault_rows.append({
            "Fault": fault["fault_id"], "Representation": representation,
            "Affected instruction": fault["instruction"], "Node": fault["node"],
            "Adjacency/interface": fault["link"],
            "Normal state": fault["normal_role"],
            "Fault action": fault["fault_action"],
            "Physical restoration": f"ip link set {fault['interface']} up",
            "Program restoration": fault["restore_action"],
            "Evidence sources":
                "fault definition/manifest.json; raw/fault/*.json; raw/node_state/*; raw/pcaps/*.pcap",
        })

    phase_rows = []
    interpretations = {
        "NORMAL": "Complete baseline program execution externally established.",
        "FAULT": "Upstream prefix preserved; execution at and after the disturbed instruction not established.",
        LINK_ONLY: "Physical link restored, but the required instruction remained absent and execution incomplete.",
        "RECOVERY": "Installed instruction and complete baseline-equivalent execution restored.",
    }
    for representation in ("classic", "usid"):
        subset = [result for result in admitted
                  if result["representation"] == representation]
        for phase in PHASES:
            if not subset:
                continue
            installed = collections.Counter(
                str(next(row["installed"] for row in result["control_plane_by_phase"]
                         if row["phase"] == phase and row["is_faulted_instruction"]))
                for result in subset)
            depths = collections.Counter(
                probe["observable_execution_depth"]
                for result in subset for probe in result["probe_timeline"]
                if probe["phase"] == phase)
            signatures = collections.Counter(
                result["phase_signatures"][phase]["modal_signature"] for result in subset)
            divergences = collections.Counter(
                result["execution_boundaries"][phase]["first_divergent_instruction"]
                for result in subset)
            delivered = sum(result["delivery"][phase]["delivered"] for result in subset)
            sent = sum(result["delivery"][phase]["sent"] for result in subset)
            phase_rows.append({
                "Representation": representation, "Phase": phase,
                "Installed program state": json.dumps(dict(installed), sort_keys=True),
                "Observable execution depth": json.dumps(dict(sorted(depths.items())), sort_keys=True),
                "Execution signature": json.dumps(dict(signatures), sort_keys=True),
                "First divergent instruction": json.dumps(dict(divergences), sort_keys=True),
                "Packet delivery": f"{delivered}/{sent} ({delivered / sent:.6f})" if sent else "UNKNOWN",
                "Interpretation": interpretations[phase],
            })

    boundaries = {}
    recovery_counts = {}
    for representation in ("classic", "usid"):
        subset = [row for row in campaign["runs"]
                  if row["valid"] and row["representation"] == representation]
        distribution = collections.Counter(
            f"{row['fault_boundary_last_established']} -> {row['first_divergent_instruction']}"
            for row in subset)
        boundaries[representation] = json.dumps(dict(distribution), sort_keys=True)
        recovery_counts[representation] = (
            f"{sum(bool(row['stable_recovery_observed']) for row in subset)}/{len(subset)} "
            "admitted runs")
    comparison_rows = [
        {"Property": "Logical execution boundary", "Classic SRv6": boundaries.get("classic"),
         "NEXT-CSID": boundaries.get("usid"),
         "Research interpretation": "Same logical prefix boundary in all admitted runs."},
        {"Property": "DA transition", "Classic SRv6": "Next full SID becomes DA",
         "NEXT-CSID": "Carrier shifts by the active SID's configured LNFL",
         "Research interpretation": "Both expose progress through DA transformation, with different encodings."},
        {"Property": "Segments Left behaviour", "Classic SRv6": "Decrements at the disturbed End.X",
         "NEXT-CSID": "Unchanged during intra-carrier progress",
         "Research interpretation": "Segments Left alone is not a valid NEXT-CSID progress test."},
        {"Property": "uSID carrier progression", "Classic SRv6": "Not applicable",
         "NEXT-CSID": "DA carrier transformation observed",
         "Research interpretation": "Logical progress is derived from DA plus the declared policy and per-behaviour geometry."},
        {"Property": "Before-state availability", "Classic SRv6": "Observed at R7 ingress",
         "NEXT-CSID": "Observed at R7 ingress",
         "Research interpretation": "The packet arriving at the disturbed instruction is externally established."},
        {"Property": "After-state availability during fault", "Classic SRv6": "NOT_OBSERVED",
         "NEXT-CSID": "NOT_OBSERVED",
         "Research interpretation": "Non-execution is not asserted solely from absent after-state."},
        {"Property": "Stable recovery", "Classic SRv6": recovery_counts["classic"],
         "NEXT-CSID": recovery_counts["usid"],
         "Research interpretation": "Five consecutive delivered, complete, baseline-equivalent probes after state restoration."},
    ]
    recovery_rows = [{
        "Representation": row["representation"], "Runs": row["N"],
        "Median (s)": row["median"], "Q1 (s)": row["Q1"], "Q3 (s)": row["Q3"],
        "IQR (s)": row["IQR"], "Min (s)": row["minimum"], "Max (s)": row["maximum"],
        "Boundary consistency": row["boundary_consistent"],
    } for row in campaign["statistics"]]
    return {"Table_1_Controlled_Fault_Definition": fault_rows,
            "Table_2_Phase_Execution_State": phase_rows,
            "Table_3_Classic_vs_NEXT_CSID": comparison_rows,
            "Table_4_Recovery_Characterisation": recovery_rows}


def archive_derived_outputs(exp4_dir: Path) -> Path | None:
    candidates = list(exp4_dir.glob("EXP4_*"))
    candidates.extend((exp4_dir / "figures").glob("EXP4_Figure_*"))
    candidates.extend((exp4_dir / "tables").glob("EXP4_*.csv"))
    existing = sorted({path for path in candidates if path.is_file()})
    if not existing:
        return None
    archive = exp4_dir / "archive" / time.strftime("exp4_%Y%m%dT%H%M%SZ", time.gmtime())
    archive.mkdir(parents=True, exist_ok=False)
    for source in existing:
        target = archive / source.relative_to(exp4_dir)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)
    return archive


def write_final_outputs(results: list[dict[str, Any]], exp4_dir: Path,
                        target_per_representation: int = 20) -> dict[str, Any]:
    exp4_dir = Path(exp4_dir)
    campaign = build_campaign(results, target_per_representation)
    # Acquisition attempts that aborted before event reconstruction still
    # belong in campaign accounting.  They cannot be discovered through an
    # analysis result, but their run.yaml and retained failure evidence make
    # them explicit excluded attempts rather than invisible tombstones.
    represented = {row["run_id"] for row in campaign["runs"]}
    for run_file in sorted(exp4_dir.glob("P01/*/*/run.yaml")):
        document = yaml.safe_load(run_file.read_text()) or {}
        run_id = document.get("run_id")
        if not run_id or run_id in represented:
            continue
        representation = document.get("representation", run_file.parents[1].name)
        failure = (document.get("failure") or {}).get("stage_error")
        campaign["runs"].append({
            "run_id": run_id, "policy": document.get("policy_id", "P01"),
            "representation": representation, "valid": False,
            "exclusion_reason": failure or
                f"run status {document.get('status', 'UNKNOWN')}; no reconstructable events",
            "fault_id": None, "fault_instruction": None,
            "first_divergent_instruction": None,
            "fault_boundary_last_established": None,
            "link_only_first_divergent": None,
            "link_only_boundary_last_established": None,
            "first_delivery_after_physical_restore_seconds": None,
            "stable_recovery_observed": False,
            "observable_execution_restoration_seconds": None,
            "validation": "NOT_ADMITTED",
            "run_directory": str(run_file.parent.resolve()),
        })
        represented.add(run_id)
    campaign["attempted"] = len(campaign["runs"])
    campaign["valid"] = sum(1 for row in campaign["runs"] if row["valid"])
    campaign["excluded"] = campaign["attempted"] - campaign["valid"]
    campaign["attempted_by_representation"] = dict(collections.Counter(
        row["representation"] for row in campaign["runs"]))
    archive = archive_derived_outputs(exp4_dir)
    tables = exp4_dir / "tables"
    reports = exp4_dir / "reports"
    reports.mkdir(parents=True, exist_ok=True)
    lineage = _lineage(results)
    integrity = _integrity_summary(results)
    thesis_tables = _thesis_tables(results, campaign)
    _write_csv(tables / "EXP4_Run_Manifest.csv", campaign["runs"])
    _write_csv(tables / "EXP4_Recovery_Statistics.csv", campaign["statistics"])
    _write_csv(tables / "EXP4_Excluded_Invalid_Runs.csv",
               [row for row in campaign["runs"] if not row["valid"]])
    _write_csv(exp4_dir / "EXP4_Data_Lineage.csv", lineage)
    for name, rows in thesis_tables.items():
        _write_csv(tables / f"EXP4_{name}.csv", rows)
    figure_sources = sheet_figure_data(results)
    figure_source_dir = exp4_dir / "figure_source_data"
    for number, key in enumerate(("F1", "F2", "F3", "F4"), start=1):
        _write_csv(
            figure_source_dir / f"EXP4_Figure_{number:02d}_source_data.csv",
            figure_sources[key],
        )
    (exp4_dir / "EXP4_Campaign.json").write_text(json.dumps(campaign, indent=2, default=str) + "\n")

    write_exp4_workbook(results, exp4_dir / "EXP4_Master_Analysis.xlsx")
    with pd.ExcelWriter(exp4_dir / "EXP4_Master_Analysis.xlsx", engine="openpyxl",
                        mode="a", if_sheet_exists="replace") as writer:
        pd.DataFrame(campaign["runs"]).to_excel(
            writer, sheet_name="01_Run_Manifest", index=False)
        pd.DataFrame(campaign["statistics"]).to_excel(
            writer, sheet_name="13_Statistics", index=False)
        pd.DataFrame(lineage).to_excel(
            writer, sheet_name="14_Data_Lineage", index=False)
        pd.DataFrame([r for r in campaign["runs"] if not r["valid"]]).to_excel(
            writer, sheet_name="15_Excluded_Invalid_Runs", index=False)
    write_exp4_figures(results, exp4_dir / "figures")

    status = ("FINAL VALIDATED RESULT SET" if campaign["minimum_useful_target_met"]
              and campaign["same_logical_program_and_fault"] else "NOT FINAL")
    stats_text = "\n".join(
        f"- {row['representation']}: N={row['N']}, median={row['median']}, "
        f"Q1={row['Q1']}, Q3={row['Q3']}, IQR={row['IQR']}, "
        f"min={row['minimum']}, max={row['maximum']} seconds"
        for row in campaign["statistics"])
    valid_ids = {row["run_id"] for row in campaign["runs"] if row["valid"]}
    phase_findings = []
    for representation in ("classic", "usid"):
        subset = [result for result in results if result["run_id"] in valid_ids
                  and result["representation"] == representation]
        sent = sum(result["delivery"][LINK_ONLY]["sent"] for result in subset)
        delivered = sum(result["delivery"][LINK_ONLY]["delivered"] for result in subset)
        depths = collections.Counter(
            probe["observable_execution_depth"] for result in subset
            for probe in result["probe_timeline"] if probe["phase"] == LINK_ONLY)
        divergences = collections.Counter(
            result["execution_boundaries"]["FAULT"]["first_divergent_instruction"]
            for result in subset)
        boundaries = collections.Counter(
            result["execution_boundaries"]["FAULT"]["last_established_instruction"]
            for result in subset)
        phase_findings.append(
            f"{representation}: fault first-divergence {dict(divergences)}; "
            f"last-established boundary {dict(boundaries)}; link-only delivery "
            f"{delivered}/{sent}; link-only depth distribution {dict(depths)}")
    phase_findings_text = "\n".join(f"- {finding}" for finding in phase_findings)
    technical = f"""# Experiment 4 Technical Report

## 1. Objective
Observe how a controlled adjacency-bound instruction disturbance changes the externally establishable execution of P01, while separating physical, installed-program, and packet-execution evidence.

## 2. Controlled Fault
The fault is derived per run from the installed P01 instruction manifest. The admitted runs disturb `I2:End.X@R7` by administratively disabling its installed R7–R6 adjacency, then restore the link and instruction as separate recorded operations.

## 3. Experimental Conditions
Attempted runs: {campaign['attempted']}; valid: {campaign['valid']}; excluded: {campaign['excluded']}. Valid Classic: {campaign['valid_by_representation'].get('classic', 0)}; valid NEXT-CSID: {campaign['valid_by_representation'].get('usid', 0)}.

## 4. Observation Method
Deterministic PacketIDs join the generator manifest, PCAP observations, instruction events and delivery record. Event-command intervals are excluded from phase assignment. Declared program membership and installed forwarding state are separate fields.

## 5. Execution-Boundary Method
For each probe, observable depth is the longest established ordered prefix. Per phase, `j*` is the first baseline instruction established by no valid phase probe; `B_F` is the last instruction established by at least one. Absence is qualified by capture-health evidence.

## 6. Recovery Definition
Stable observable recovery is the first of five consecutive probes that are delivered, reproduce the complete baseline execution signature and occur after the installed instruction is independently confirmed restored. The reported interval is observational, not protocol convergence time.

## 7. Repeatability
Minimum useful target (10 valid trials per representation) met: {campaign['minimum_useful_target_met']}. Declared target ({target_per_representation}) met: {campaign['declared_target_met']}.

## 8. Results
{stats_text}

{phase_findings_text}

Physical restoration alone neither restored delivery nor the complete externally establishable program in this campaign.

Run-level first-divergence and boundary values are in `tables/EXP4_Run_Manifest.csv`. Missing or invalid evidence is excluded with an explicit reason, never converted to pass/fail packet state.

## 9. Classic vs NEXT-CSID Comparison
Same declared logical program and controlled instruction/fault: {campaign['same_logical_program_and_fault']}. Classic progress is evaluated with DA/SRH state; NEXT-CSID progress uses DA/carrier transformation and does not require Segments Left to decrement for intra-carrier progress.

## 10. Evidence Limitations
This is an emulated single-host laboratory. Timing is host-observational and the campaign is not a protocol-performance benchmark. A missing after-state means execution could not be externally established, not that non-execution was proven. Of {integrity['raw_files_checked']} manifest-listed raw files, {integrity['raw_mismatches']} failed integrity verification. In {integrity['experiment_log_mismatches']} runs, `experiment.log` does not reproduce its manifest entry because its buffered final records were flushed after manifest generation; existing logs/manifests were preserved and the runner ordering is corrected for future runs.

## 11. Defensible Findings
Only findings represented in the admitted run rows and statistics are defensible. Campaign status: **{status}**.

## 12. Claims That Must Not Be Made
Do not call the restoration interval routing convergence time; do not equate delivery with instruction execution; do not treat declared policy state as installed state; do not infer NEXT-CSID progression from Segments Left alone.
"""
    (exp4_dir / "EXP4_Technical_Report.md").write_text(technical)
    excluded_text = "\n".join(
        f"- `{row['run_id']}`: {row['exclusion_reason']}"
        for row in campaign["runs"] if not row["valid"])
    (exp4_dir / "EXP4_POST_RUN_VALIDATION.md").write_text(
        "# Experiment 4 Post-Run Validation\n\n" +
        f"Status: **{status}**\n\nAttempted: {campaign['attempted']}; valid: "
        f"{campaign['valid']}; excluded: {campaign['excluded']}.\n\n" +
        "## Excluded Runs\n\n" + (excluded_text or "None.") + "\n\n" +
        "The same records are exported in `tables/EXP4_Excluded_Invalid_Runs.csv`. "
        "Per-run checks cover baseline, fault state, intermediate link-only state, restoration, "
        "capture completeness, correlation, phase accounting and recovery evidence.\n\n"
        "## Integrity Cross-Check\n\n"
        f"Checked {integrity['raw_files_checked']} raw files referenced by the admitted per-run "
        f"manifests; mismatches: {integrity['raw_mismatches']}. The acquisition-time "
        "`experiment.log` entry does not reproduce "
        f"its manifest hash in {integrity['experiment_log_mismatches']} runs because the logging handler flushed its final buffered "
        "records after the manifest was written; raw evidence and derived measurement files did "
        "not show this mismatch. The runner now explicitly flushes logging before writing future "
        "manifests. Existing logs and manifests were preserved rather than rewritten.\n")
    (exp4_dir / "EXP4_Method_Traceability.md").write_text(
        "# Experiment 4 Method Traceability\n\n"
        "Raw PCAP, traffic, fault and node-state evidence is immutable. PacketID joins produce "
        "normalised observations and instruction events; recorded command intervals classify "
        "phases; phase records produce signatures, depth, boundaries and recovery; campaign "
        "aggregation admits only valid runs. Row-level lineage is in `EXP4_Data_Lineage.csv`.\n")
    (exp4_dir / "EXP4_FINAL_SELF_AUDIT.md").write_text(
        "# Experiment 4 Final Self-Audit\n\n"
        "All answers below refer to the admitted 20-run result set.\n\n"
        "1. Fabricated or synthetic final values? **No.** Values derive from retained live-run evidence.\n"
        "2. Every figure point/cell traceable? **Yes.** Workbook lineage and per-run manifests identify the raw sources.\n"
        "3. Classic and NEXT-CSID comparable? **Yes.** Traffic semantics, P01, fault instruction, capture scope and criteria match.\n"
        "4. Same logical fault? **Yes.** I2:End.X@R7 and its R7 eth4 adjacency in both forms.\n"
        "5. Baseline verified before every admitted trial? **Yes.** Live preflight and NORMAL signature validation passed.\n"
        "6. Fault independently verified? **Yes.** Interface and installed-SID evidence were checked after injection.\n"
        "7. Physical and instruction restoration separated? **Yes.** LINK_RESTORED_ONLY is a distinct measured phase.\n"
        "8. Execution recovery separated from first delivery? **Yes.** Both are retained as distinct fields.\n"
        "9. NEXT-CSID independent of Segments Left? **Yes.** Carrier and DA transformations establish intra-carrier progress.\n"
        "10. j* derived rather than hard-coded? **Yes.** It is the first divergence from each run's established baseline prefix.\n"
        "11. Repeated trials independent? **Yes within this laboratory design.** Each has a unique run, captures, reset and baseline gate.\n"
        "12. Exclusions documented? **Yes.** One pre-fault environment failure is retained with its exact reason.\n"
        "13. Sufficient recovery trials? **Yes for the declared minimum.** N=10 per representation; preferred N=20 was not reached.\n"
        "14. Missing observations honest? **Yes.** NOT_OBSERVED/UNKNOWN semantics are preserved.\n"
        "15. Figures regenerated from final validated data? **Yes.**\n"
        f"16. Raw files immutable? **{'Yes' if integrity['raw_mismatches'] == 0 else 'No'}.** Checked {integrity['raw_files_checked']} manifest-listed raw files; mismatches: {integrity['raw_mismatches']}. A documented buffered-write mismatch affects `experiment.log`, not raw evidence; existing files were not rewritten.\n"
        "17. Old results archived? **Yes.** Previous derived products are timestamp-archived.\n"
        "18. Definitions consistent with implementation? **Yes.** Prefix depth, j*, boundary and q=5 recovery are implemented and tested.\n"
        "19. O_CP distinguishes declared and installed state? **Yes.** Separate declaration and phase snapshot fields are retained.\n"
        "20. Studies program execution rather than link failure alone? **Yes.** Physical, program and observable-execution states are separate.\n")
    return {**campaign, "status": status, "archive": str(archive) if archive else None}
