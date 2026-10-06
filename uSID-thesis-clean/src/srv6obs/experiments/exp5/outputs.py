"""Experiment 5 — the result tables, the workbook, the figures and the reports.

Nothing here measures anything.  Every value it writes was computed by
:mod:`srv6obs.experiments.exp5.repeatability` from frozen run evidence, or by
the unmodified Experiment 1 five-level projection
(:mod:`srv6obs.experiments.exp1.five_level`) reading the same runs.  This module
only arranges those values, so a number in a table and the same number in the
workbook cannot drift apart.
"""

from __future__ import annotations

import collections
import csv
import hashlib
import json
import statistics
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from srv6obs.experiments.exp1 import five_level as FL
from srv6obs.experiments.exp5 import repeatability as RP
from srv6obs.experiments.exp5.repeatability import (
    DIRECT, INFERABLE, UNAVAILABLE, E5_ROOT, POLICIES, REPRESENTATIONS, REPO_ROOT,
)

TABLES = E5_ROOT / "tables"
DERIVED = E5_ROOT / "derived"
FIGURES = E5_ROOT / "figures"
XLSX = E5_ROOT / "xlsx"
MANIFESTS = E5_ROOT / "manifests"
FINAL = E5_ROOT / "final"
METHODOLOGY = E5_ROOT / "methodology"
RUN_INVENTORY = E5_ROOT / "run_inventory"
RAW_INDEX = E5_ROOT / "raw_index"

LEVELS = ("CP", "N", "DP", "P", "NW")


def _round(value: Any, digits: int = 4) -> Any:
    return round(value, digits) if isinstance(value, float) else value


def write_csv(path: Path, rows: list[dict[str, Any]], columns: list[str]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow({c: _round(row.get(c)) for c in columns})
    return path


def _acquisition_id(run_dir: Path) -> str:
    """A short fingerprint of the frozen raw acquisition.

    The digest of the run's own ``manifest.sha256``, which lists every raw file
    and its hash. Two runs cannot share one unless they contain byte-identical
    evidence, so it identifies the acquisition rather than the label on it.
    """
    manifest = run_dir / "manifest.sha256"
    if not manifest.is_file():
        return "NO_MANIFEST"
    return hashlib.sha256(manifest.read_bytes()).hexdigest()[:16]


# ---------------------------------------------------------------------------
# TABLE 1 — experimental condition and run inventory
# ---------------------------------------------------------------------------

TABLE1_COLUMNS = [
    "policy", "representation", "run_id", "run_label", "acquisition_id",
    "started_utc", "packets_generated", "packets_correlated", "capture_points",
    "expected_instructions", "observed_instructions", "admitted",
    "raw_evidence_location",
]


def table1(analysis: dict[str, Any]) -> list[dict[str, Any]]:
    rows = []
    for key in (f"{p}-{r}" for p in POLICIES for r in REPRESENTATIONS):
        condition = analysis["conditions"][key]
        for run in condition.get("per_run", []):
            run_dir = REPO_ROOT / run["run_directory"]
            document = RP._yaml(run_dir / "run.yaml")
            rows.append({
                "policy": run["policy_id"],
                "representation": run["representation"],
                "run_id": run["run_id"],
                "run_label": run["run_label"],
                "acquisition_id": _acquisition_id(run_dir),
                "started_utc": document.get("started"),
                "packets_generated": run["probes_generated"],
                "packets_correlated": run["probes_correlated_forward"],
                "capture_points": run["capture_points"],
                "expected_instructions": run["expected_instructions"],
                "observed_instructions": run["observed_instructions"],
                "admitted": run["admitted"],
                "raw_evidence_location": f"{run['run_directory']}/raw",
            })
    return rows


# ---------------------------------------------------------------------------
# TABLE 2 — run-level repeatability
# ---------------------------------------------------------------------------

TABLE2_COLUMNS = [
    "policy", "representation", "run", "trace_match", "probe_level_trace_match",
    "C_trace", "C_obs", "C_D", "C_I", "C_U", "C_corr", "C_cap",
    "bracket_completeness", "observed_transitions", "notes",
]


def table2(analysis: dict[str, Any]) -> list[dict[str, Any]]:
    rows = []
    for key in (f"{p}-{r}" for p in POLICIES for r in REPRESENTATIONS):
        condition = analysis["conditions"][key]
        for run in condition.get("per_run", []):
            coverage = run["observation_coverage"]
            notes = []
            if not run["trace_match"]:
                deviating = [f"I{row['instruction_index']}@{row['node']}"
                             for row in run["per_instruction"] if not row["consistent"]]
                notes.append("instruction(s) not consistent with the declared "
                             "expected state: " + ", ".join(deviating))
            if run["C_corr"] is not None and run["C_corr"] < 1:
                notes.append(f"{run['probes_generated'] - run['probes_correlated_forward']} "
                             "generated probe(s) not correlated forward")
            rows.append({
                "policy": run["policy_id"], "representation": run["representation"],
                "run": run["run_label"],
                "trace_match": run["trace_match"],
                "probe_level_trace_match": run["probe_level_trace_match"],
                "C_trace": run["C_trace"], "C_obs": coverage["C_obs"],
                "C_D": coverage["C_D"], "C_I": coverage["C_I"], "C_U": coverage["C_U"],
                "C_corr": run["C_corr"], "C_cap": run["C_cap"],
                "bracket_completeness": run["bracket_completeness"],
                "observed_transitions": run["observed_instructions"],
                "notes": "; ".join(notes) or "-",
            })
    return rows


# ---------------------------------------------------------------------------
# TABLE 3 — instruction-level repeatability
# ---------------------------------------------------------------------------

TABLE3_COLUMNS = [
    "policy", "representation", "instruction_index", "behaviour", "expected_node",
    "DA_consistency", "SL_consistency", "active_SID_consistency",
    "active_16bit_group_consistency", "carrier_storage_group_consistency",
    "logical_instruction_consistency", "hop_limit_consistency",
    "packet_length_consistency", "srh_presence_consistency", "egress_consistency",
    "egress_cross_run_agreement", "forwarding_basis", "TC_j",
]

_VARIABLE_COLUMN = {
    "ipv6_destination": "DA_consistency",
    "segments_left": "SL_consistency",
    "active_sid": "active_SID_consistency",
    "active_csid": "active_16bit_group_consistency",
    "carrier_state": "carrier_storage_group_consistency",
    "logical_instruction": "logical_instruction_consistency",
    "hop_limit": "hop_limit_consistency",
    "packet_length": "packet_length_consistency",
    "srh_presence": "srh_presence_consistency",
    "egress_interface": "egress_consistency",
}


def table3(analysis: dict[str, Any]) -> list[dict[str, Any]]:
    rows = []
    for key in (f"{p}-{r}" for p in POLICIES for r in REPRESENTATIONS):
        condition = analysis["conditions"][key]
        if not condition.get("runs"):
            continue
        by_instruction = collections.defaultdict(dict)
        for entry in condition["state_consistency"]:
            column = _VARIABLE_COLUMN.get(entry["variable"])
            if column is None:
                continue
            by_instruction[entry["instruction_index"]][column] = (
                entry["SC"] if entry["applicable"] else "N/A")
        for transition in condition["transition_consistency"]:
            row = {
                "policy": condition["policy_id"],
                "representation": condition["representation"],
                "instruction_index": transition["instruction_index"],
                "behaviour": transition["behaviour"],
                "expected_node": transition["node"],
                "egress_cross_run_agreement": transition["egress_cross_run_agreement"],
                "forwarding_basis": transition["forwarding_basis"],
                "TC_j": transition["TC_j"],
            }
            row.update(by_instruction.get(transition["instruction_index"], {}))
            rows.append(row)
    return rows


# ---------------------------------------------------------------------------
# TABLE 4 — observation-level repeatability (the link back to Experiment 1)
# ---------------------------------------------------------------------------

TABLE4_COLUMNS = [
    "policy", "representation", "instruction", "behaviour", "node",
    "O_CP", "O_N", "O_DP", "O_P", "O_NW", "mean_FLC",
    "direct_count", "inferable_count", "unavailable_count",
    "observation_class_stability", "runs", "exercised_events",
]


def five_level_rows(analysis: dict[str, Any]) -> list[dict[str, Any]]:
    """The Experiment 1 five-level dataset, rebuilt over the E5 runs.

    Built by calling Experiment 1's own projection with ``experiment='E5'``.
    Nothing in that module is parameterised beyond the identity it refuses to
    relabel, so the five levels, their meanings and their availability rules are
    the Experiment 1 ones unaltered (§2).
    """
    run_dirs = [REPO_ROOT / entry["run_directory"] for entry in analysis["corpus"]
                if entry["admitted"]]
    if not run_dirs:
        return []
    events, _journeys, _lineage = FL.build_events(run_dirs, experiment=RP.EXPERIMENT)
    return events


def table4(analysis: dict[str, Any], events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows = []
    by_condition = collections.defaultdict(list)
    for event in events:
        if event.get("event_class") != FL.EXERCISED:
            continue
        by_condition[(event["policy_id"], event["representation"],
                      event["program_step"])].append(event)

    for key in (f"{p}-{r}" for p in POLICIES for r in REPRESENTATIONS):
        condition = analysis["conditions"][key]
        if not condition.get("runs"):
            continue
        stability = {entry["parameter"]: entry for entry
                     in condition["observation_class_stability"]}
        for position, instruction in enumerate(condition["instructions"]):
            step = instruction["index"] - 1  # program_step is the 0-based order
            group = by_condition.get((condition["policy_id"],
                                      condition["representation"], step), [])
            level_share = {}
            for level in LEVELS:
                values = [e.get(f"q_{level}") for e in group]
                applicable = [v for v in values if v != FL.NOT_APPLICABLE]
                level_share[f"O_{level}"] = (
                    sum(1 for v in applicable if v == FL.AVAILABLE) / len(applicable)
                    if applicable else "N/A")
            flc = [e["FLC"] for e in group if isinstance(e.get("FLC"), (int, float))]

            counts = collections.Counter()
            ocs_values = []
            for entry in stability.values():
                position_row = next((p for p in entry["per_instruction"]
                                     if p["instruction_index"] == instruction["index"]),
                                    None)
                if position_row is None:
                    continue
                for name, value in position_row["classes"].items():
                    counts[name] += value
                if position_row["OCS"] is not None:
                    ocs_values.append(position_row["OCS"])

            rows.append({
                "policy": condition["policy_id"],
                "representation": condition["representation"],
                "instruction": f"I{instruction['index']}:{instruction['behaviour']}"
                               f"@{instruction['node']}",
                "behaviour": instruction["behaviour"], "node": instruction["node"],
                **level_share,
                "mean_FLC": statistics.fmean(flc) if flc else None,
                "direct_count": counts[DIRECT],
                "inferable_count": counts[INFERABLE],
                "unavailable_count": counts[UNAVAILABLE],
                "observation_class_stability": (statistics.fmean(ocs_values)
                                                if ocs_values else None),
                "runs": condition["runs"],
                "exercised_events": len(group),
            })
    return rows


# ---------------------------------------------------------------------------
# TABLE 5 — numerical stability
# ---------------------------------------------------------------------------

#: Only quantities for which a mean, a sample SD and a CV are meaningful.  No
#: SID, node, behaviour, interface, signature or D/I/U category appears here
#: (§11.11); those are reported as consistency ratios instead.
NUMERICAL_METRICS = [
    ("C_trace", "trace coverage: evidence-supported instructions / declared instructions"),
    ("C_obs", "observation coverage: (N_D + N_I) / N_req"),
    ("C_corr", "packet-correlation completeness: correlated / generated"),
    ("C_cap", "capture completeness: readable capture files / planned capture points"),
    ("bracket_completeness", "node brackets delivered / node brackets the trace requires"),
    ("probes_correlated_forward", "forward probes correlated across observation points"),
    ("observed_instructions", "instructions the run's evidence supported"),
    ("mean_rtt_ms", "mean round-trip time; a performance quantity, not an execution one"),
]


def table5(analysis: dict[str, Any]) -> tuple[list[dict[str, Any]], list[str]]:
    max_runs = max((analysis["conditions"][f"{p}-{r}"].get("runs", 0)
                    for p in POLICIES for r in REPRESENTATIONS), default=0)
    run_columns = [f"run_{i}" for i in range(1, max_runs + 1)]
    columns = (["policy", "representation", "metric", "meaning"] + run_columns
               + ["n", "mean", "sample_sd", "cv_pct"])
    rows = []
    for key in (f"{p}-{r}" for p in POLICIES for r in REPRESENTATIONS):
        condition = analysis["conditions"][key]
        if not condition.get("runs"):
            continue
        for metric, meaning in NUMERICAL_METRICS:
            summary = condition["numerical_stability"][metric]
            if metric == "mean_rtt_ms":
                series = [r["rtt_summary_ms"].get("mean_rtt")
                          for r in condition["per_run"]]
            elif metric == "C_obs":
                series = [r["observation_coverage"]["C_obs"] for r in condition["per_run"]]
            else:
                series = [r.get(metric) for r in condition["per_run"]]
            row = {
                "policy": condition["policy_id"],
                "representation": condition["representation"],
                "metric": metric, "meaning": meaning,
                "n": summary["n"], "mean": summary["mean"],
                "sample_sd": summary["sd"], "cv_pct": summary["cv_pct"],
            }
            for index, column in enumerate(run_columns):
                row[column] = series[index] if index < len(series) else None
            rows.append(row)
    return rows, columns


# ---------------------------------------------------------------------------
# TABLE 6 — final policy-level summary
# ---------------------------------------------------------------------------

TABLE6_COLUMNS = [
    "policy", "representation", "runs", "D_T", "TC_P", "mean_C_trace", "mean_C_obs",
    "mean_C_corr", "mean_C_cap", "C_D", "C_I", "C_U", "main_observation",
]


def _main_observation(condition: dict[str, Any]) -> str:
    if not condition.get("runs"):
        return "no admitted run"
    parts = []
    d_t, tc_p = condition["D_T"], condition["TC_P"]
    n = condition["runs"]
    if d_t == 1.0:
        parts.append(f"all {n} repetitions reproduced the declared expected trace at "
                     "every instruction for every correlated probe")
    else:
        deviating = [f"I{t['instruction_index']}@{t['node']}"
                     for t in condition["transition_consistency"] if t["TC_j"] < 1]
        parts.append(f"{condition['runs_matching_expected_trace']}/{n} repetitions "
                     f"reproduced the full declared trace; TC_P={tc_p:.3f}; "
                     f"deviation at {', '.join(deviating) or 'no single instruction'}")
    pooled = condition["observation_coverage_pooled"]
    if pooled["C_U"]:
        parts.append(f"{pooled['C_U']:.1%} of required state parameters were not "
                     "established by any collected evidence")
    if pooled["C_I"]:
        parts.append(f"{pooled['C_I']:.1%} were uniquely inferable rather than "
                     "directly carried")
    return "; ".join(parts)


def table6(analysis: dict[str, Any]) -> list[dict[str, Any]]:
    rows = []
    for key in (f"{p}-{r}" for p in POLICIES for r in REPRESENTATIONS):
        condition = analysis["conditions"][key]
        if not condition.get("runs"):
            rows.append({"policy": key.split("-")[0], "representation": key.split("-")[1],
                         "runs": 0, "main_observation": "no admitted run"})
            continue
        numbers = condition["numerical_stability"]
        pooled = condition["observation_coverage_pooled"]
        rows.append({
            "policy": condition["policy_id"],
            "representation": condition["representation"],
            "runs": condition["runs"], "D_T": condition["D_T"], "TC_P": condition["TC_P"],
            "mean_C_trace": numbers["C_trace"]["mean"],
            "mean_C_obs": numbers["C_obs"]["mean"],
            "mean_C_corr": numbers["C_corr"]["mean"],
            "mean_C_cap": numbers["C_cap"]["mean"],
            "C_D": pooled["C_D"], "C_I": pooled["C_I"], "C_U": pooled["C_U"],
            "main_observation": _main_observation(condition),
        })
    return rows


# ---------------------------------------------------------------------------
# TABLE 7 — Classic vs NEXT-CSID
# ---------------------------------------------------------------------------

TABLE7_COLUMNS = ["policy", "metric", "classic", "next_csid", "difference",
                  "interpretation"]


def table7(analysis: dict[str, Any]) -> list[dict[str, Any]]:
    return [{"policy": row["policy_id"], "metric": row["metric"],
             "classic": row["classic"], "next_csid": row["usid"],
             "difference": row["difference"], "interpretation": row["interpretation"]}
            for row in analysis["representation_comparison"]]


# ---------------------------------------------------------------------------
# Supporting datasets
# ---------------------------------------------------------------------------

STATE_CONSISTENCY_COLUMNS = [
    "policy", "representation", "instruction_index", "node", "behaviour", "variable",
    "applicable", "runs", "runs_matching", "SC", "expected",
    "probe_match_share_mean", "probe_match_share_min", "note",
]


def state_consistency_rows(analysis: dict[str, Any]) -> list[dict[str, Any]]:
    rows = []
    for key in (f"{p}-{r}" for p in POLICIES for r in REPRESENTATIONS):
        condition = analysis["conditions"][key]
        for entry in condition.get("state_consistency", []):
            share = entry.get("probe_match_share") or {}
            rows.append({
                "policy": condition["policy_id"],
                "representation": condition["representation"],
                **{k: entry.get(k) for k in
                   ("instruction_index", "node", "behaviour", "variable", "applicable",
                    "runs", "runs_matching", "SC", "expected", "note")},
                "probe_match_share_mean": share.get("mean"),
                "probe_match_share_min": share.get("min"),
            })
    return rows


CLASS_STABILITY_COLUMNS = [
    "policy", "representation", "parameter", "OCS_x", "modal_class", "single_class",
    "N_D", "N_I", "N_U", "N_total", "per_instruction_classes",
]


def class_stability_rows(analysis: dict[str, Any]) -> list[dict[str, Any]]:
    rows = []
    for key in (f"{p}-{r}" for p in POLICIES for r in REPRESENTATIONS):
        condition = analysis["conditions"][key]
        for entry in condition.get("observation_class_stability", []):
            rows.append({
                "policy": condition["policy_id"],
                "representation": condition["representation"],
                **{k: entry.get(k) for k in
                   ("parameter", "OCS_x", "modal_class", "single_class",
                    "N_D", "N_I", "N_U", "N_total")},
                "per_instruction_classes": "; ".join(
                    f"I{p['instruction_index']}@{p['node']}="
                    f"{'/'.join(f'{k}x{v}' for k, v in sorted(p['classes'].items()))}"
                    for p in entry["per_instruction"]),
            })
    return rows


PROGRESSION_COLUMNS = [
    "policy", "representation", "run", "instruction_index", "node", "behaviour",
    "segments_left_and_destination_transition", "probes",
]


def progression_rows(analysis: dict[str, Any]) -> list[dict[str, Any]]:
    """How Segments Left and the Destination Address moved at each instruction.

    This is the §5 evidence: under NEXT-CSID a compressed instruction can advance
    while Segments Left does not change, so Segments Left alone is never read as
    instruction progression.
    """
    rows = []
    for key in (f"{p}-{r}" for p in POLICIES for r in REPRESENTATIONS):
        condition = analysis["conditions"][key]
        for run in condition.get("per_run", []):
            for entry in run["per_instruction"]:
                for transition, probes in entry["sl_da_deltas"].items():
                    rows.append({
                        "policy": run["policy_id"],
                        "representation": run["representation"],
                        "run": run["run_label"],
                        "instruction_index": entry["instruction_index"],
                        "node": entry["node"], "behaviour": entry["behaviour"],
                        "segments_left_and_destination_transition": transition,
                        "probes": probes,
                    })
    return rows


CORRELATION_COLUMNS = [
    "policy", "representation", "run", "packets_generated", "correlated_forward",
    "C_corr", "unique", "ambiguous", "duplicate_id", "no_key",
]


def correlation_rows(analysis: dict[str, Any]) -> list[dict[str, Any]]:
    rows = []
    for key in (f"{p}-{r}" for p in POLICIES for r in REPRESENTATIONS):
        for run in analysis["conditions"][key].get("per_run", []):
            counts = run["correlation_counts"]
            rows.append({
                "policy": run["policy_id"], "representation": run["representation"],
                "run": run["run_label"],
                "packets_generated": run["probes_generated"],
                "correlated_forward": run["probes_correlated_forward"],
                "C_corr": run["C_corr"],
                "unique": counts.get("unique"), "ambiguous": counts.get("ambiguous"),
                "duplicate_id": counts.get("duplicate_id"), "no_key": counts.get("no_key"),
            })
    return rows


CAPTURE_COLUMNS = [
    "policy", "representation", "run", "capture_points_planned",
    "capture_files_readable", "C_cap", "brackets_required", "brackets_observed",
    "bracket_completeness",
]


def capture_rows(analysis: dict[str, Any]) -> list[dict[str, Any]]:
    rows = []
    for key in (f"{p}-{r}" for p in POLICIES for r in REPRESENTATIONS):
        for run in analysis["conditions"][key].get("per_run", []):
            required = run["expected_instructions"] * run["probes_in_trace"]
            observed = sum(e["probes_observed"] for e in run["per_instruction"])
            rows.append({
                "policy": run["policy_id"], "representation": run["representation"],
                "run": run["run_label"],
                "capture_points_planned": run["capture_points"],
                "capture_files_readable": run["capture_files_readable"],
                "C_cap": run["C_cap"],
                "brackets_required": required, "brackets_observed": observed,
                "bracket_completeness": run["bracket_completeness"],
            })
    return rows


EXECUTION_EVENT_COLUMNS = [
    "policy", "representation", "run", "instruction_index", "node", "behaviour",
    "probes_expected", "probes_observed", "consistent", "bracket_basis_class",
    "observed_ingress", "observed_egress", "node_state_sid_archived",
]


def execution_event_rows(analysis: dict[str, Any]) -> list[dict[str, Any]]:
    rows = []
    for key in (f"{p}-{r}" for p in POLICIES for r in REPRESENTATIONS):
        for run in analysis["conditions"][key].get("per_run", []):
            for entry in run["per_instruction"]:
                rows.append({
                    "policy": run["policy_id"], "representation": run["representation"],
                    "run": run["run_label"],
                    "instruction_index": entry["instruction_index"],
                    "node": entry["node"], "behaviour": entry["behaviour"],
                    "probes_expected": entry["probes_expected"],
                    "probes_observed": entry["probes_observed"],
                    "consistent": entry["consistent"],
                    "bracket_basis_class": entry["parameter_classes"].get(
                        "executing_node", "n/a"),
                    "observed_ingress": entry["observed_ingress_modal"],
                    "observed_egress": entry["observed_egress_modal"],
                    "node_state_sid_archived": entry["node_state_sid_archived"],
                })
    return rows


OBSERVATION_COVERAGE_COLUMNS = [
    "policy", "representation", "run", "N_req", "N_D", "N_I", "N_U",
    "C_obs", "C_D", "C_I", "C_U", "partition_check",
]


def observation_coverage_rows(analysis: dict[str, Any]) -> list[dict[str, Any]]:
    rows = []
    for key in (f"{p}-{r}" for p in POLICIES for r in REPRESENTATIONS):
        for run in analysis["conditions"][key].get("per_run", []):
            coverage = run["observation_coverage"]
            rows.append({
                "policy": run["policy_id"], "representation": run["representation"],
                "run": run["run_label"], **{k: coverage.get(k) for k in
                    ("N_req", "N_D", "N_I", "N_U", "C_obs", "C_D", "C_I", "C_U",
                     "partition_check")},
            })
    return rows


TRACE_COVERAGE_COLUMNS = [
    "policy", "representation", "run", "expected_instructions",
    "evidence_supported_instructions", "C_trace", "trace_match",
    "probe_level_trace_match",
]


def trace_coverage_rows(analysis: dict[str, Any]) -> list[dict[str, Any]]:
    rows = []
    for key in (f"{p}-{r}" for p in POLICIES for r in REPRESENTATIONS):
        for run in analysis["conditions"][key].get("per_run", []):
            rows.append({
                "policy": run["policy_id"], "representation": run["representation"],
                "run": run["run_label"],
                "expected_instructions": run["expected_instructions"],
                "evidence_supported_instructions": run["observed_instructions"],
                "C_trace": run["C_trace"], "trace_match": run["trace_match"],
                "probe_level_trace_match": run["probe_level_trace_match"],
            })
    return rows


TRANSITION_COLUMNS = [
    "policy", "representation", "instruction_index", "node", "behaviour", "runs",
    "runs_consistent", "TC_j", "per_run_consistent", "forwarding_basis",
    "egress_cross_run_agreement",
]


def transition_rows(analysis: dict[str, Any]) -> list[dict[str, Any]]:
    rows = []
    for key in (f"{p}-{r}" for p in POLICIES for r in REPRESENTATIONS):
        condition = analysis["conditions"][key]
        for entry in condition.get("transition_consistency", []):
            rows.append({
                "policy": condition["policy_id"],
                "representation": condition["representation"],
                **{k: entry.get(k) for k in
                   ("instruction_index", "node", "behaviour", "runs", "runs_consistent",
                    "TC_j", "forwarding_basis", "egress_cross_run_agreement")},
                "per_run_consistent": "; ".join(
                    "Y" if v else "N" for v in entry["per_run_consistent"]),
            })
    return rows


# ---------------------------------------------------------------------------
# Raw index and lineage
# ---------------------------------------------------------------------------

RAW_INDEX_COLUMNS = [
    "policy", "representation", "run", "run_id", "acquisition_id", "raw_path",
    "pcap_files", "pcap_bytes", "node_state_nodes_pre", "node_state_nodes_post",
    "traffic_manifest", "evidence_manifest_sha256",
]


def raw_index_rows(analysis: dict[str, Any]) -> list[dict[str, Any]]:
    rows = []
    for key in (f"{p}-{r}" for p in POLICIES for r in REPRESENTATIONS):
        for run in analysis["conditions"][key].get("per_run", []):
            run_dir = REPO_ROOT / run["run_directory"]
            pcaps = sorted((run_dir / "raw" / "pcaps").glob("*.pcap"))
            pre = run_dir / "raw" / "node_state" / "pre"
            post = run_dir / "raw" / "node_state" / "post"
            manifest = run_dir / "manifest.sha256"
            rows.append({
                "policy": run["policy_id"], "representation": run["representation"],
                "run": run["run_label"], "run_id": run["run_id"],
                "acquisition_id": _acquisition_id(run_dir),
                "raw_path": f"{run['run_directory']}/raw",
                "pcap_files": len(pcaps),
                "pcap_bytes": sum(p.stat().st_size for p in pcaps),
                "node_state_nodes_pre": len(list(pre.iterdir())) if pre.is_dir() else 0,
                "node_state_nodes_post": len(list(post.iterdir())) if post.is_dir() else 0,
                "traffic_manifest": "raw/traffic/traffic_manifest.json",
                "evidence_manifest_sha256": (
                    hashlib.sha256(manifest.read_bytes()).hexdigest()
                    if manifest.is_file() else "ABSENT"),
            })
    return rows


LINEAGE_COLUMNS = ["output", "value_family", "derived_from", "joined_with",
                   "filter", "raw_evidence_root"]


def lineage_rows(analysis: dict[str, Any]) -> list[dict[str, Any]]:
    """How each published family of numbers traces back to raw acquisition."""
    common = "results/EXP5/runs/<policy>/<representation>/R<NN>/raw"
    families = [
        ("table_01_run_inventory.csv", "run inventory",
         "run.yaml; raw/traffic/traffic_manifest.json; derived/correlation_summary.json; "
         "derived/capture_completeness.json", "manifest.sha256 (acquisition_id)",
         "admitted runs declaring experiment E5", common),
        ("table_02_run_repeatability.csv", "C_trace, C_obs, C_D/C_I/C_U, C_corr, C_cap",
         "expected/expected_execution.json; derived/execution_events.jsonl; "
         "derived/observations.jsonl; derived/correlation_summary.json; "
         "derived/capture_completeness.json; raw/node_state/pre/**",
         "expected required_parameters x observed execution events",
         "forward direction; declared instructions; exercised crossings", common),
        ("table_03_instruction_repeatability.csv", "SC_x,j and TC_j",
         "expected/expected_execution.json; derived/execution_events.jsonl",
         "one expected state per instruction x one execution event per probe",
         "forward direction; declared instructions; exercised crossings", common),
        ("table_04_observation_level.csv", "O_CP, O_N, O_DP, O_P, O_NW, FLC, D/I/U",
         "srv6obs.experiments.exp1.five_level.build_events over the same run "
         "directories; raw/node_state/**; derived/frames.jsonl; derived/observations.jsonl",
         "five-level projection x E5 observation coverage",
         "exercised instruction events only", common),
        ("table_05_numerical_stability.csv", "mean, sample SD, CV",
         "the run-level values of table_02 and raw/performance/performance.json",
         "per-condition series over repetitions", "admitted runs only", common),
        ("table_06_final_summary.csv", "D_T, TC_P, condition means",
         "table_02 and table_03 values", "per-condition aggregation",
         "admitted runs only", common),
        ("table_07_classic_vs_next_csid.csv", "Delta TC, Delta C_obs, Delta C_trace",
         "table_06 values of the two representations of one policy",
         "usid minus classic", "policies with both representations admitted", common),
        ("figure_01_execution_repeatability_matrix.png", "per-cell consistency",
         "table_03 TC_j and the per-run consistency vector",
         "policy x representation x instruction x repetition", "admitted runs only",
         common),
        ("figure_02_classic_vs_next_csid.png", "condition-level metric comparison",
         "table_06 and table_07 values", "-", "admitted runs only", common),
        ("derived/five_level_operational_events.csv", "one row per exercised "
         "instruction event, all five levels",
         "srv6obs.experiments.exp1.five_level.build_events",
         "derived/execution_events.jsonl x derived/observations.jsonl x "
         "derived/frames.jsonl x raw/node_state/**",
         "forward direction; declared instruction nodes", common),
        ("derived/segments_left_vs_destination.csv", "(Segments Left, Destination "
         "Address) transition pairs",
         "derived/execution_events.jsonl state_before / state_after",
         "-", "forward direction; exercised declared instructions", common),
        ("derived/e5_repeatability_analysis.json", "every metric, per run and per "
         "condition, as computed",
         "expected/expected_execution.json; deployment_manifest.json; "
         "derived/**; raw/node_state/pre/**; raw/performance/performance.json",
         "the complete analysis object every table is projected from",
         "admitted runs declaring experiment E5", common),
        ("validation/pre_*.json, validation/post_*.json", "the admission decision "
         "behind every row of the run inventory",
         "the live laboratory before the run; the run's own frozen artefacts after it",
         "-", "one file per attempted repetition", common),
    ]
    return [dict(zip(LINEAGE_COLUMNS, entry)) for entry in families]


PER_RUN_LINEAGE_COLUMNS = [
    "run_id", "policy", "representation", "run", "raw_evidence_root",
    "evidence_manifest", "expected_trace", "execution_events", "observations",
    "correlation_summary", "capture_completeness", "node_state_pre", "node_state_post",
    "traffic_manifest", "pre_run_validation", "post_run_validation", "admitted",
]


def per_run_lineage_rows(analysis: dict[str, Any]) -> list[dict[str, Any]]:
    """For every repetition, the exact artefacts every metric about it was read from."""
    rows = []
    for entry in analysis["corpus"]:
        base = entry["run_directory"]
        stem = (f"{entry['policy_id']}_{entry['representation']}"
                f"_R{entry['repetition']:02d}")
        rows.append({
            "run_id": entry["run_id"], "policy": entry["policy_id"],
            "representation": entry["representation"],
            "run": f"R{entry['repetition']:02d}",
            "raw_evidence_root": f"{base}/raw",
            "evidence_manifest": f"{base}/manifest.sha256",
            "expected_trace": f"{base}/expected/expected_execution.json",
            "execution_events": f"{base}/derived/execution_events.jsonl",
            "observations": f"{base}/derived/observations.jsonl",
            "correlation_summary": f"{base}/derived/correlation_summary.json",
            "capture_completeness": f"{base}/derived/capture_completeness.json",
            "node_state_pre": f"{base}/raw/node_state/pre",
            "node_state_post": f"{base}/raw/node_state/post",
            "traffic_manifest": f"{base}/raw/traffic/traffic_manifest.json",
            "pre_run_validation": f"results/EXP5/validation/pre_{stem}.json",
            "post_run_validation": f"results/EXP5/validation/post_{stem}.json",
            "admitted": entry["admitted"],
        })
    return rows
