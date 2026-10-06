"""Experiment 1 — expected-vs-observed verification, across every condition.

This module is aggregation and presentation. The comparison itself belongs to
:mod:`srv6obs.verify`, which owns the definition of what MATCH, MISMATCH,
NOT_ESTABLISHED and MISSING_EVIDENCE mean; nothing here re-decides an outcome,
re-reads a pcap, or re-derives an expected value. Every number a figure draws
and every number a sheet prints is copied from the verification dataset.

The conditions are DISCOVERED, never enumerated. A run directory declares its
own policy and representation in ``run.yaml``, so adding a fourth policy or a
third representation changes nothing here.
"""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any, Sequence

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd
import yaml

from srv6obs.verify import (MATCH, MISMATCH, MISSING_EVIDENCE, NOT_APPLICABLE,
                            NOT_ESTABLISHED, OUTCOMES, verify_run)

# ---------------------------------------------------------------------------
# Palette
#
# A four-state status encoding, checked with the data-visualisation validator
# on a white surface over ALL pairs (a matrix cell may sit beside any other):
# lightness band, chroma floor, CVD separation (worst pair Delta-E 9.1 protan),
# and the normal-vision floor (22.9) all pass. Two steps fall below 3:1 contrast
# against white, which obliges visible labels rather than colour alone — hence
# the glyph in every cell, the legend, and the workbook's table view.
#
# NOT_APPLICABLE is deliberately NOT in the encoded palette. It is the absence
# of a prediction, not a fifth measured state, and it is drawn as an
# unsaturated surface tint so it cannot be read as a result.
# ---------------------------------------------------------------------------
OUTCOME_COLOUR = {
    MATCH: "#1baf7a",
    MISMATCH: "#d03b3b",
    NOT_ESTABLISHED: "#eda100",
    MISSING_EVIDENCE: "#4a3aa7",
    NOT_APPLICABLE: "#e6e5e0",
}
OUTCOME_GLYPH = {
    MATCH: "✓",
    MISMATCH: "✗",
    NOT_ESTABLISHED: "?",
    MISSING_EVIDENCE: "○",
    NOT_APPLICABLE: "·",
}
#: Ink, kept off the series colours so a label never doubles as an encoding.
INK, INK_MUTED = "#0b0b0b", "#52514e"

#: Representation colours, re-stepped to the validated slots. The previous
#: classic blue sat below the chroma floor and rendered as grey.
REPRESENTATION_COLOUR = {"classic": "#2a78d6", "usid": "#eb6834"}

#: ``behaviour`` is excluded from the step-level roll-up. A passive capture can
#: never establish which mechanism produced a transformation — End, End.X and
#: End.T present identically — so including it would paint every cell in every
#: policy "not established" and hide the state-level result the figure exists
#: to show. The limitation is stated in the caption and kept, per field, in the
#: field-level figure and the workbook.
STATE_FIELDS_EXCLUDED_FROM_ROLLUP = ("behaviour",)


# ---------------------------------------------------------------------------
# Condition discovery
# ---------------------------------------------------------------------------

def discover_conditions(exp1_dir: Path) -> list[dict[str, Any]]:
    """Every (policy, representation) condition that has evidence, from the runs
    themselves.

    A run is a condition's evidence when it carries BOTH independently produced
    traces: ``expected/expected_execution.json`` and
    ``derived/execution_events.jsonl``. Policy and representation are read from
    the run's own ``run.yaml``, never parsed out of a directory name and never
    taken from a hard-coded list.
    """
    conditions: list[dict[str, Any]] = []
    for events in sorted(Path(exp1_dir).rglob("derived/execution_events.jsonl")):
        run_dir = events.parents[1]
        if not (run_dir / "expected" / "expected_execution.json").is_file():
            continue
        document = yaml.safe_load((run_dir / "run.yaml").read_text()) if (
            run_dir / "run.yaml").is_file() else {}
        conditions.append({
            "run_dir": run_dir,
            "run_id": document.get("run_id", run_dir.name),
            "policy_id": document.get("policy_id"),
            "representation": document.get("representation"),
        })
    return conditions


def declared_conditions(repo_root: Path) -> list[tuple[str, str]]:
    """Every condition the policy files declare, evidence or not.

    Used to report a condition that was declared but never run, instead of
    silently omitting it.
    """
    declared: list[tuple[str, str]] = []
    for path in sorted((Path(repo_root) / "policies").glob("*.yaml")):
        document = yaml.safe_load(path.read_text()) or {}
        policy = document.get("policy_id", path.stem)
        for representation in document.get("representations", []):
            declared.append((policy, representation))
    return declared


def condition_label(record: dict[str, Any]) -> str:
    return f"{record['policy_id']} · {record['representation']}"


# ---------------------------------------------------------------------------
# Dataset
# ---------------------------------------------------------------------------

def build_verification_dataset(exp1_dir: Path) -> list[dict[str, Any]]:
    """Verify every condition and archive each run's record beside its evidence.

    The per-run record is written into that run's own ``derived/`` directory,
    so verifying one condition can never overwrite another's result, and a
    re-run regenerates only its own file. ``derived/`` is the regenerable half
    of the run layout; nothing under ``raw/`` or ``expected/`` is touched.
    """
    records = []
    for condition in discover_conditions(exp1_dir):
        record = verify_run(condition["run_dir"])
        target = condition["run_dir"] / "derived" / "verification.json"
        target.write_text(json.dumps(record, indent=2) + "\n")
        record["verification_record_path"] = str(target)
        records.append(record)
    return records


def step_rollup(record: dict[str, Any]) -> list[dict[str, Any]]:
    """One row per (expected step, packet) reduced to a single step outcome.

    The roll-up is a presentation convenience with an explicit, stated rule —
    the field-level results it summarises are never discarded, and the workbook
    carries them in full.

    Priority: an uncorrelated step is MISSING_EVIDENCE; otherwise any field
    contradiction makes the step a MISMATCH; otherwise any undecidable state
    field makes it NOT_ESTABLISHED; otherwise MATCH. A step whose every state
    field is NOT_APPLICABLE is NOT_APPLICABLE — the model predicted nothing
    checkable there.
    """
    by_step: dict[tuple[Any, Any, Any], dict[str, Any]] = {}
    for row in record["field_comparisons"]:
        if row["field"] in STATE_FIELDS_EXCLUDED_FROM_ROLLUP:
            continue
        key = (row["expected_step"], row["node"], row["packet_correlation_id"])
        entry = by_step.setdefault(key, {o: 0 for o in OUTCOMES})
        entry[row["outcome"]] += 1

    rows = []
    for (step, node, packet), counts in sorted(
            by_step.items(), key=lambda kv: (kv[0][0], str(kv[0][2]))):
        if counts[MISSING_EVIDENCE] and not (
                counts[MATCH] or counts[MISMATCH] or counts[NOT_ESTABLISHED]):
            outcome = MISSING_EVIDENCE
        elif counts[MISMATCH]:
            outcome = MISMATCH
        elif counts[NOT_ESTABLISHED] or counts[MISSING_EVIDENCE]:
            outcome = NOT_ESTABLISHED if counts[NOT_ESTABLISHED] else MISSING_EVIDENCE
        elif counts[MATCH]:
            outcome = MATCH
        else:
            outcome = NOT_APPLICABLE
        decidable = counts[MATCH] + counts[MISMATCH]
        rows.append({
            "policy_id": record["policy_id"],
            "representation": record["representation"],
            "run_id": record["run_id"],
            "expected_step": step, "node": node,
            "packet_correlation_id": packet,
            "step_outcome": outcome,
            "fields_matched": counts[MATCH],
            "fields_decidable": decidable,
            **{f"fields_{o.lower()}": counts[o] for o in OUTCOMES},
        })
    return rows


def condition_step_matrix(record: dict[str, Any]) -> list[dict[str, Any]]:
    """One row per expected step, aggregated over the run's packets.

    Where the packets of one run disagreed at a step, the aggregate says so
    rather than picking one: ``consistent`` is False and every distinct outcome
    is listed. Averaging away a disagreement would report a result no packet
    exhibited.
    """
    per_step: dict[Any, dict[str, Any]] = {}
    for row in step_rollup(record):
        entry = per_step.setdefault(row["expected_step"], {
            "expected_step": row["expected_step"], "node": row["node"],
            "packets": 0, "outcomes": {o: 0 for o in OUTCOMES}})
        entry["packets"] += 1
        entry["outcomes"][row["step_outcome"]] += 1

    declared = {s["step"]: s for s in record["expected_steps"]}
    rows = []
    for step, entry in sorted(per_step.items()):
        present = {o: n for o, n in entry["outcomes"].items() if n}
        # The modal outcome, and a flag saying whether it was the only one.
        outcome = max(present, key=present.get) if present else NOT_APPLICABLE
        info = declared.get(step, {})
        rows.append({
            "policy_id": record["policy_id"],
            "representation": record["representation"],
            "run_id": record["run_id"],
            "expected_step": step,
            "node": entry["node"],
            "declared_behaviour": info.get("declared_behaviour"),
            "installed_behaviour": info.get("installed_behaviour"),
            "installed_catalogue_entry": info.get("installed_catalogue_entry"),
            "packets": entry["packets"],
            "step_outcome": outcome,
            "consistent_across_packets": len(present) == 1,
            "distinct_outcomes": "; ".join(f"{o}={n}" for o, n in sorted(present.items())),
            **{f"packets_{o.lower()}": entry["outcomes"][o] for o in OUTCOMES},
        })
    return rows


def field_matrix(record: dict[str, Any]) -> list[dict[str, Any]]:
    """Outcome composition of every compared field, for one condition."""
    per_field: dict[str, dict[str, int]] = {}
    for row in record["field_comparisons"]:
        bucket = per_field.setdefault(row["field"], {o: 0 for o in OUTCOMES})
        bucket[row["outcome"]] += 1
    return [{
        "policy_id": record["policy_id"],
        "representation": record["representation"],
        "run_id": record["run_id"],
        "field": field,
        "comparisons": sum(counts.values()),
        **{o: counts[o] for o in OUTCOMES},
    } for field, counts in per_field.items()]


def condition_summary(record: dict[str, Any]) -> dict[str, Any]:
    """The per-condition summary row, straight from the verification record."""
    summary = record["summary"]
    coverage = summary["trace_coverage"]
    totals = summary["field_comparison_totals"]
    return {
        "policy_id": record["policy_id"],
        "representation": record["representation"],
        "run_id": record["run_id"],
        "expected_steps_per_packet": summary["expected_steps_per_packet"],
        "packets_verified": summary["packets_verified"],
        "expected_transitions_N_expected": coverage["N_expected"],
        "observed_transitions_N_observed": coverage["N_observed"],
        "steps_missing_evidence": summary["steps_missing_evidence"],
        "C_trace_eq_4_12": coverage["C_trace"],
        "field_comparisons": sum(totals.values()),
        **{f"fields_{o.lower()}": totals[o] for o in OUTCOMES},
        "unexpected_observed_steps": summary["unexpected_observed_steps"],
        "expected_trace_source": record["expected_trace_source"],
        "observed_trace_source": record["observed_trace_source"],
    }


# ---------------------------------------------------------------------------
# CSV output
# ---------------------------------------------------------------------------

def _write_csv(path: Path, rows: Sequence[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if not rows:
        path.write_text("status,detail\nNO DATA,no verification rows were produced\n")
        return
    columns: list[str] = []
    for row in rows:
        for key in row:
            if key not in columns:
                columns.append(key)
    with path.open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns)
        writer.writeheader()
        for row in rows:
            writer.writerow({k: _flat(v) for k, v in row.items()})


def _flat(value: Any) -> Any:
    if isinstance(value, (dict, list, tuple)):
        return json.dumps(value, sort_keys=True)
    return value


def write_csvs(records: Sequence[dict[str, Any]], out_dir: Path) -> dict[str, Path]:
    """The complete comparison, and the per-condition summary.

    ``EXP1_Verification_All.csv`` is the unaggregated table: one row per
    (condition, packet, expected step, field). Nothing is collapsed, so a
    disagreement between two probe packets at the same step is visible in it.
    """
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    everything = [row for record in records for row in record["field_comparisons"]]
    summary = [condition_summary(record) for record in records]
    paths = {
        "all": out_dir / "EXP1_Verification_All.csv",
        "summary": out_dir / "EXP1_Verification_Summary.csv",
    }
    _write_csv(paths["all"], everything)
    _write_csv(paths["summary"], summary)
    return paths


# ---------------------------------------------------------------------------
# Excel output
# ---------------------------------------------------------------------------

def _sheet(writer, name: str, rows: Sequence[dict[str, Any]]) -> None:
    frame = pd.DataFrame(list(rows)) if rows else pd.DataFrame(
        [{"status": "NO DATA", "detail": f"no rows were produced for {name}"}])
    for column in frame.columns:
        if frame[column].map(lambda v: isinstance(v, (dict, list, tuple))).any():
            frame[column] = frame[column].map(_flat)
    frame.to_excel(writer, sheet_name=name[:31], index=False)


def write_workbook(records: Sequence[dict[str, Any]], path: Path,
                   missing_conditions: Sequence[tuple[str, str]] = ()) -> None:
    """The verification workbook.

    Every comparison row keeps its policy, representation, run, step, expected
    value, observed value, outcome and evidence source. Mismatches are not
    filtered out anywhere; ``Field_Comparison`` carries every distinct
    (expected, observed, outcome) combination that occurred, with the number of
    probe packets that produced it and a frame-level citation for one of them.
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with pd.ExcelWriter(path, engine="openpyxl") as writer:
        # 1 — Summary
        summary_rows = [condition_summary(r) for r in records]
        for policy, representation in missing_conditions:
            summary_rows.append({
                "policy_id": policy, "representation": representation,
                "run_id": "NO RUN",
                "C_trace_eq_4_12": None,
                "expected_trace_source":
                    "declared in policies/, but no run under results/EXP1 carries "
                    "evidence for this condition",
            })
        _sheet(writer, "Summary", summary_rows)

        # 2 — Expected_Trace. The independently generated prediction.
        expected_rows = []
        for record in records:
            for step in record["expected_steps"]:
                expected_rows.append({
                    "policy_id": record["policy_id"],
                    "representation": record["representation"],
                    "run_id": record["run_id"],
                    **step,
                    "source": record["expected_trace_source"],
                })
        _sheet(writer, "Expected_Trace", expected_rows)

        # 3 — Observed_Trace. One row per correlated execution step, with the
        # frames it was reconstructed from.
        observed_rows = []
        for record in records:
            for step in record["step_records"]:
                provenance = step["provenance"]
                endpoints = provenance.get("endpoints") or []
                observed_rows.append({
                    "policy_id": step["policy_id"],
                    "representation": step["representation"],
                    "run_id": step["run_id"],
                    "packet_correlation_id": step["packet_correlation_id"],
                    "expected_step": step["expected_step"],
                    "observed_step": step["observed_step"],
                    "node": step["node"],
                    "declared_behaviour": step["declared_behaviour"],
                    "installed_behaviour": step["installed_behaviour"],
                    "installed_catalogue_entry": step["installed_catalogue_entry"],
                    "observed_transition": step["observed_transition"],
                    "evidence_status": step["evidence_status"],
                    "step_correlated": step["step_correlated"],
                    "missing_reason": step["missing_reason"],
                    "bracket_basis": provenance.get("bracket_basis"),
                    "ingress_frame": _endpoint(endpoints, 0),
                    "egress_frame": _endpoint(endpoints, 1),
                })
        _sheet(writer, "Observed_Trace", observed_rows)

        # 4 — Field_Comparison. Every distinct comparison outcome, with counts.
        _sheet(writer, "Field_Comparison", _distinct_comparisons(records))

        # 5 — Transition_Comparison. Per expected step, per condition.
        _sheet(writer, "Transition_Comparison",
               [row for record in records for row in condition_step_matrix(record)])

        # 6 — Policy_Summary. Rolled up over the representations of one policy.
        _sheet(writer, "Policy_Summary", _policy_summary(records))

        # 7 — Representation_Comparison. Classic beside uSID, per policy.
        _sheet(writer, "Representation_Comparison", _representation_comparison(records))

        # 8 — Provenance.
        _sheet(writer, "Provenance", _provenance_rows(records))

        # 9 — Unexpected_Observed. Execution-class transitions the expected
        # trace does not place. Empty in a clean run; never silently dropped.
        _sheet(writer, "Unexpected_Observed",
               [{"policy_id": r["policy_id"], "representation": r["representation"],
                 **{k: v for k, v in row.items() if k != "provenance"},
                 "evidence": _endpoint((row["provenance"] or {}).get("endpoints") or [], 0)}
                for r in records for row in r["unexpected_observed_steps"]])


def _endpoint(endpoints: Sequence[dict[str, Any]], index: int) -> str | None:
    if index >= len(endpoints):
        return None
    endpoint = endpoints[index]
    return (f"{endpoint.get('capture_file')} frame {endpoint.get('frame_number')} "
            f"@ {endpoint.get('capture_timestamp')} "
            f"({endpoint.get('capture_node')}:{endpoint.get('capture_interface')} "
            f"{endpoint.get('observation_direction')}) "
            f"sha256={(endpoint.get('frame_sha256') or '')[:16]}")


def _distinct_comparisons(records: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    """Every distinct (step, field, expected, observed, outcome) that occurred.

    Identical repetitions collapse into one row carrying the packet count; two
    packets that produced DIFFERENT values at the same step stay two rows, so
    no disagreement is hidden. The unaggregated table is
    ``EXP1_Verification_All.csv``.
    """
    grouped: dict[tuple, dict[str, Any]] = {}
    for record in records:
        for row in record["field_comparisons"]:
            key = (row["policy_id"], row["representation"], row["expected_step"],
                   row["node"], row["field"], _flat(row["expected_value"]),
                   _flat(row["observed_value"]), row["outcome"])
            entry = grouped.get(key)
            if entry is None:
                grouped[key] = {
                    "policy_id": row["policy_id"],
                    "representation": row["representation"],
                    "run_id": row["run_id"],
                    "expected_step": row["expected_step"],
                    "node": row["node"],
                    "declared_behaviour": row["declared_behaviour"],
                    "installed_behaviour": row["installed_behaviour"],
                    "field": row["field"],
                    "layer": row["layer"],
                    "expected_value": _flat(row["expected_value"]),
                    "observed_value": _flat(row["observed_value"]),
                    "comparison_result": row["outcome"],
                    "note": row["note"],
                    "packets": 1,
                    "expected_source": row["expected_source"],
                    "evidence_source": row["evidence_source"],
                }
            else:
                entry["packets"] += 1
    return sorted(grouped.values(),
                  key=lambda r: (r["policy_id"], r["representation"],
                                 r["expected_step"] or 0, r["field"]))


def _policy_summary(records: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    by_policy: dict[str, list[dict[str, Any]]] = {}
    for record in records:
        by_policy.setdefault(record["policy_id"], []).append(record)
    rows = []
    for policy, group in sorted(by_policy.items()):
        summaries = [condition_summary(r) for r in group]
        expected = sum(s["expected_transitions_N_expected"] for s in summaries)
        observed = sum(s["observed_transitions_N_observed"] for s in summaries)
        rows.append({
            "policy_id": policy,
            "representations": ", ".join(sorted(s["representation"] for s in summaries)),
            "runs": len(summaries),
            "expected_transitions_N_expected": expected,
            "observed_transitions_N_observed": observed,
            "C_trace_eq_4_12": (observed / expected) if expected else None,
            **{f"fields_{o.lower()}": sum(s[f"fields_{o.lower()}"] for s in summaries)
               for o in OUTCOMES},
        })
    return rows


def _representation_comparison(records: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    """Classic beside uSID for the same logical program.

    The two representations encode the SAME program, so a difference in these
    columns is a difference in observability, not in what was asked of the
    network.
    """
    by_policy: dict[str, dict[str, dict[str, Any]]] = {}
    for record in records:
        by_policy.setdefault(record["policy_id"], {})[record["representation"]] = \
            condition_summary(record)
    rows = []
    for policy, per_representation in sorted(by_policy.items()):
        row: dict[str, Any] = {"policy_id": policy}
        for representation, summary in sorted(per_representation.items()):
            row[f"{representation}_run_id"] = summary["run_id"]
            row[f"{representation}_expected_steps"] = summary["expected_steps_per_packet"]
            row[f"{representation}_C_trace"] = summary["C_trace_eq_4_12"]
            row[f"{representation}_missing_steps"] = summary["steps_missing_evidence"]
            for outcome in OUTCOMES:
                row[f"{representation}_fields_{outcome.lower()}"] = \
                    summary[f"fields_{outcome.lower()}"]
        classic = per_representation.get("classic")
        usid = per_representation.get("usid")
        if classic and usid:
            row["delta_C_trace_usid_minus_classic"] = (
                None if classic["C_trace_eq_4_12"] is None or usid["C_trace_eq_4_12"] is None
                else usid["C_trace_eq_4_12"] - classic["C_trace_eq_4_12"])
        else:
            row["delta_C_trace_usid_minus_classic"] = None
            row["note"] = ("only one representation has evidence for this policy; the "
                           "paired comparison is not establishable")
        rows.append(row)
    return rows


def _provenance_rows(records: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    """Where every observed step came from, frame by frame."""
    rows = []
    for record in records:
        rows.append({
            "policy_id": record["policy_id"],
            "representation": record["representation"],
            "run_id": record["run_id"],
            "artefact": "expected trace (T_exp)",
            "path": record["expected_trace_source"],
            "produced_by": "srv6obs.expect — declared program + catalogue T_b + SID geometry",
            "detail": record["independence"],
        })
        rows.append({
            "policy_id": record["policy_id"],
            "representation": record["representation"],
            "run_id": record["run_id"],
            "artefact": "observed trace (T_obs)",
            "path": record["observed_trace_source"],
            "produced_by": "srv6obs.events — correlated packet captures",
            "detail": record["independence"],
        })
        rows.append({
            "policy_id": record["policy_id"],
            "representation": record["representation"],
            "run_id": record["run_id"],
            "artefact": "installed behaviour",
            "path": record["installed_source"],
            "produced_by": "srv6obs.install — kernel_action and the route read back",
            "detail": ("the installed behaviour is a third label beside declared and "
                       "observed; installation is not execution"),
        })
        # One frame-level citation per (step, node), from the first packet.
        seen: set[tuple[Any, Any]] = set()
        for step in record["step_records"]:
            key = (step["expected_step"], step["node"])
            if key in seen:
                continue
            seen.add(key)
            for index, endpoint in enumerate(step["provenance"].get("endpoints") or []):
                rows.append({
                    "policy_id": step["policy_id"],
                    "representation": step["representation"],
                    "run_id": step["run_id"],
                    "artefact": f"observed step {step['expected_step']} @ {step['node']} "
                                f"({'ingress' if index == 0 else 'egress'} frame)",
                    "path": endpoint.get("capture_file"),
                    "produced_by": (f"{endpoint.get('capture_node')}:"
                                    f"{endpoint.get('capture_interface')} "
                                    f"({endpoint.get('observation_direction')})"),
                    "detail": (f"frame {endpoint.get('frame_number')} @ "
                               f"{endpoint.get('capture_timestamp')} "
                               f"sha256={endpoint.get('frame_sha256')}"),
                    "packet_correlation_id": step["packet_correlation_id"],
                })
            if not step["step_correlated"]:
                rows.append({
                    "policy_id": step["policy_id"],
                    "representation": step["representation"],
                    "run_id": step["run_id"],
                    "artefact": f"expected step {step['expected_step']} @ {step['node']}",
                    "path": None,
                    "produced_by": "no correlated observation",
                    "detail": step["missing_reason"],
                })
    return rows


# ---------------------------------------------------------------------------
# Figures
# ---------------------------------------------------------------------------

def _legend_handles(outcomes: Sequence[str]) -> tuple[list, list[str]]:
    handles = [plt.Rectangle((0, 0), 1, 1, facecolor=OUTCOME_COLOUR[o],
                             edgecolor="white", linewidth=1.5) for o in outcomes]
    return handles, [f"{OUTCOME_GLYPH[o]}  {o.replace('_', ' ').title()}" for o in outcomes]


def _sorted_records(records: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(records, key=lambda r: (r["policy_id"] or "", r["representation"] or ""))


def figure_expected_vs_observed(records: Sequence[dict[str, Any]],
                                output_dir: Path) -> None:
    """THE figure: expected execution against observed execution, every condition.

    One row per policy × representation, one column per execution step of the
    program. A cell says whether the packet state the model predicts for that
    step was found, contradicted, undecidable, or never observed — and carries
    the node, the declared instruction, and how many decidable state fields
    agreed.

    Behaviour attribution is deliberately not part of the cell colour. It is
    never establishable from a passive capture and would paint every cell the
    same; the caption states the limitation and the field-level figure keeps it
    per field.
    """
    ordered = _sorted_records(records)
    if not ordered:
        return
    matrices = {condition_label(r): condition_step_matrix(r) for r in ordered}
    labels = [condition_label(r) for r in ordered]
    width = max(len(m) for m in matrices.values())

    figure, axis = plt.subplots(figsize=(2.15 * width + 3.6, 1.30 * len(labels) + 2.9))
    for row_index, label in enumerate(labels):
        y = len(labels) - 1 - row_index
        for step_index, cell in enumerate(matrices[label]):
            outcome = cell["step_outcome"]
            axis.add_patch(plt.Rectangle(
                (step_index + 0.03, y + 0.05), 0.94, 0.90,
                facecolor=OUTCOME_COLOUR[outcome], edgecolor="white", linewidth=2))
            # Every cell carries its own text: the encoding never rests on hue.
            axis.text(step_index + 0.5, y + 0.72,
                      f"{OUTCOME_GLYPH[outcome]}  {cell['node']}",
                      ha="center", va="center", fontsize=10.5, fontweight="bold",
                      color="white" if outcome != NOT_APPLICABLE else INK)
            behaviour = cell["declared_behaviour"] or "—"
            detail = (f"{behaviour}\n{cell['packets']} pkt"
                      if cell["consistent_across_packets"]
                      else f"{behaviour}\n{cell['distinct_outcomes']}")
            axis.text(step_index + 0.5, y + 0.34, detail, ha="center", va="center",
                      fontsize=8, color="white" if outcome != NOT_APPLICABLE else INK_MUTED)
        for step_index in range(len(matrices[label]), width):
            axis.text(step_index + 0.5, y + 0.5, "—", ha="center", va="center",
                      fontsize=11, color="#bfbeb8")

    axis.set_xlim(0, width)
    axis.set_ylim(0, len(labels))
    axis.set_xticks([i + 0.5 for i in range(width)])
    axis.set_xticklabels([f"step {i + 1}" for i in range(width)], fontsize=9.5,
                         color=INK_MUTED)
    axis.set_yticks([len(labels) - 1 - i + 0.5 for i in range(len(labels))])
    axis.set_yticklabels(labels, fontsize=10.5, color=INK)
    axis.set_xlabel("expected execution step (position in the declared program)",
                    fontsize=10, color=INK_MUTED, labelpad=10)
    for spine in axis.spines.values():
        spine.set_visible(False)
    axis.tick_params(length=0)

    handles, legend_labels = _legend_handles(
        [MATCH, MISMATCH, NOT_ESTABLISHED, MISSING_EVIDENCE, NOT_APPLICABLE])
    axis.legend(handles, legend_labels, loc="upper center", bbox_to_anchor=(0.5, -0.13),
                ncol=5, frameon=False, fontsize=9)
    axis.set_title(
        "Expected vs observed SRv6 execution — every policy and representation\n"
        "Cell: does the packet state observed at this step match the state the declared "
        "program predicts for it?\n"
        "Behaviour attribution is excluded from the cell: a passive capture shows a "
        "transformation, not the mechanism that produced it — see the field-level figure.",
        fontsize=11, color=INK, pad=18, loc="left")
    figure.tight_layout()
    figure.savefig(Path(output_dir) / "EXP1_Expected_vs_Observed.png", dpi=160,
                   bbox_inches="tight", facecolor="white")
    plt.close(figure)


def figure_field_verification(records: Sequence[dict[str, Any]],
                              output_dir: Path) -> None:
    """Field-level agreement, per condition — including what stayed undecidable.

    Each cell is the outcome composition of every comparison of that field in
    that condition, drawn to scale. Nothing is reduced to a single verdict, so
    a field that matched for most packets and not for others shows as a split
    cell rather than as a colour.
    """
    ordered = _sorted_records(records)
    if not ordered:
        return
    rows = [row for record in ordered for row in field_matrix(record)]
    if not rows:
        return
    fields: list[str] = []
    for row in rows:
        if row["field"] not in fields:
            fields.append(row["field"])
    labels = [condition_label(r) for r in ordered]
    lookup = {(f"{r['policy_id']} · {r['representation']}", r["field"]): r for r in rows}

    figure, axis = plt.subplots(figsize=(1.9 * len(labels) + 4.6, 0.52 * len(fields) + 3.4))
    for row_index, field in enumerate(fields):
        y = len(fields) - 1 - row_index
        for column, label in enumerate(labels):
            entry = lookup.get((label, field))
            if entry is None:
                continue
            total = entry["comparisons"] or 1
            offset = 0.0
            for outcome in OUTCOMES:
                share = entry[outcome] / total
                if not share:
                    continue
                axis.add_patch(plt.Rectangle(
                    (column + 0.04 + offset * 0.92, y + 0.16), share * 0.92, 0.68,
                    facecolor=OUTCOME_COLOUR[outcome], edgecolor="white", linewidth=1.2))
                if share > 0.22:
                    axis.text(column + 0.04 + (offset + share / 2) * 0.92, y + 0.5,
                              OUTCOME_GLYPH[outcome], ha="center", va="center",
                              fontsize=9, fontweight="bold",
                              color="white" if outcome != NOT_APPLICABLE else INK_MUTED)
                offset += share

    axis.set_xlim(0, len(labels))
    axis.set_ylim(0, len(fields))
    axis.set_xticks([i + 0.5 for i in range(len(labels))])
    axis.set_xticklabels(labels, fontsize=9.5, color=INK)
    axis.set_yticks([len(fields) - 1 - i + 0.5 for i in range(len(fields))])
    axis.set_yticklabels(fields, fontsize=9, color=INK)
    for spine in axis.spines.values():
        spine.set_visible(False)
    axis.tick_params(length=0)
    handles, legend_labels = _legend_handles(list(OUTCOMES))
    axis.legend(handles, legend_labels, loc="upper center", bbox_to_anchor=(0.5, -0.09),
                ncol=5, frameon=False, fontsize=9)
    axis.set_title(
        "Field-level verification coverage — every policy and representation\n"
        "Each cell is the full outcome composition of that field's comparisons, drawn to "
        "scale. Not Applicable means the expected model made no prediction;\n"
        "Not Established means evidence exists but cannot decide the field.",
        fontsize=11, color=INK, pad=16, loc="left")
    figure.tight_layout()
    figure.savefig(Path(output_dir) / "EXP1_Field_Verification.png", dpi=160,
                   bbox_inches="tight", facecolor="white")
    plt.close(figure)


def figure_trace_coverage(records: Sequence[dict[str, Any]], output_dir: Path) -> None:
    """Verification coverage per condition: what was expected, what was evidenced.

    ``C_trace`` is the existing methodology's Eq. 4.12, N_observed / N_expected —
    the proportion of expected transitions supported by evidence. A value below
    1 is a statement about the evidence, not about the network (§4.8).
    """
    ordered = _sorted_records(records)
    if not ordered:
        return
    summaries = [condition_summary(r) for r in ordered]
    labels = [f"{s['policy_id']}\n{s['representation']}" for s in summaries]
    positions = range(len(summaries))

    figure, axes = plt.subplots(1, 2, figsize=(6.2 + 1.35 * len(summaries), 5.4),
                                gridspec_kw={"width_ratios": [1.15, 1]})

    # Left: expected transitions, split into evidenced and not.
    observed = [s["observed_transitions_N_observed"] for s in summaries]
    missing = [s["steps_missing_evidence"] for s in summaries]
    axes[0].bar(positions, observed, 0.62, color=OUTCOME_COLOUR[MATCH],
                edgecolor="white", linewidth=2, label="correlated to an observation")
    axes[0].bar(positions, missing, 0.62, bottom=observed,
                color=OUTCOME_COLOUR[MISSING_EVIDENCE], edgecolor="white",
                linewidth=2, label="no observation correlated")
    # The C_trace value sits INSIDE its own bar. Above the bars the labels of
    # adjacent conditions overlap, and an unreadable number is not a result.
    for index, summary in enumerate(summaries):
        coverage = summary["C_trace_eq_4_12"]
        axes[0].annotate(
            f"C_trace\n{coverage:.3f}" if coverage is not None else "C_trace\nundefined",
            (index, observed[index] / 2), ha="center", va="center", fontsize=9.5,
            fontweight="bold", color="white")
        if missing[index]:
            axes[0].annotate(str(missing[index]),
                             (index, observed[index] + missing[index] / 2),
                             ha="center", va="center", fontsize=9, fontweight="bold",
                             color="white")
    axes[0].set_xticks(list(positions))
    axes[0].set_xticklabels(labels, fontsize=9.5, color=INK)
    axes[0].set_ylabel("expected transitions (N_expected)", fontsize=10, color=INK_MUTED)
    axes[0].set_ylim(0, max(s["expected_transitions_N_expected"] for s in summaries) * 1.18)
    axes[0].set_title("Trace coverage — Eq. 4.12, C_trace = N_observed / N_expected\n"
                      "below 1 is a statement about the evidence, not the network (§4.8)",
                      fontsize=10, color=INK, loc="left", pad=10)
    axes[0].legend(fontsize=8.5, frameon=False, loc="upper center",
                   bbox_to_anchor=(0.5, 1.0), ncol=2)

    # Right: outcome composition of the field comparisons.
    bottoms = [0.0] * len(summaries)
    for outcome in OUTCOMES:
        heights = [s[f"fields_{outcome.lower()}"] for s in summaries]
        axes[1].bar(positions, heights, 0.62, bottom=bottoms,
                    color=OUTCOME_COLOUR[outcome], edgecolor="white", linewidth=2,
                    label=f"{OUTCOME_GLYPH[outcome]}  {outcome.replace('_', ' ').title()}")
        bottoms = [b + h for b, h in zip(bottoms, heights)]
    axes[1].set_xticks(list(positions))
    axes[1].set_xticklabels(labels, fontsize=9.5, color=INK)
    axes[1].set_ylabel("field-level comparisons", fontsize=10, color=INK_MUTED)
    axes[1].set_ylim(0, max(bottoms) * 1.30)
    axes[1].set_title("Field-level comparison outcomes, per condition",
                      fontsize=10, color=INK, loc="left", pad=10)
    axes[1].legend(fontsize=8, frameon=False, ncol=3, loc="upper center",
                   bbox_to_anchor=(0.5, 1.0))

    for axis in axes:
        for name, spine in axis.spines.items():
            spine.set_visible(name == "bottom")
        axis.tick_params(length=0)
        axis.grid(axis="y", color="#e6e5e0", linewidth=0.8)
        axis.set_axisbelow(True)
    figure.tight_layout()
    figure.savefig(Path(output_dir) / "EXP1_Trace_Coverage.png", dpi=160,
                   bbox_inches="tight", facecolor="white")
    plt.close(figure)


def figure_policy_comparison(records: Sequence[dict[str, Any]],
                             output_dir: Path) -> None:
    """Classic SRv6 beside uSID, for the same logical program.

    The two representations encode the SAME program, so a difference here is a
    difference in what the representation lets a capture establish — which is
    Experiment 1's question — and not a difference in what the network was
    asked to do.
    """
    ordered = _sorted_records(records)
    if not ordered:
        return
    policies: list[str] = []
    for record in ordered:
        if record["policy_id"] not in policies:
            policies.append(record["policy_id"])
    representations: list[str] = []
    for record in ordered:
        if record["representation"] not in representations:
            representations.append(record["representation"])

    lookup = {(r["policy_id"], r["representation"]): condition_summary(r) for r in ordered}
    figure, axes = plt.subplots(1, 2, figsize=(6.0 + 1.7 * len(policies), 5.2))
    width = 0.8 / max(len(representations), 1)

    for offset, representation in enumerate(representations):
        colour = REPRESENTATION_COLOUR.get(representation, "#4a3aa7")
        xs, coverage, decided = [], [], []
        for index, policy in enumerate(policies):
            summary = lookup.get((policy, representation))
            if summary is None:
                continue
            xs.append(index + offset * width - 0.4 + width / 2)
            coverage.append(summary["C_trace_eq_4_12"])
            total = summary["field_comparisons"] - summary[f"fields_{NOT_APPLICABLE.lower()}"]
            decided.append((summary[f"fields_{MATCH.lower()}"] / total) if total else None)
        axes[0].bar(xs, coverage, width * 0.88, color=colour, edgecolor="white",
                    linewidth=2, label=representation)
        axes[1].bar(xs, decided, width * 0.88, color=colour, edgecolor="white",
                    linewidth=2, label=representation)
        for axis, values in ((axes[0], coverage), (axes[1], decided)):
            for x, value in zip(xs, values):
                if value is not None:
                    axis.annotate(f"{value:.3f}", (x, value), ha="center", va="bottom",
                                  fontsize=8.5, color=INK)

    for axis, title, ylabel in (
            (axes[0], "Trace coverage C_trace (Eq. 4.12)\nexpected transitions "
                      "supported by evidence",
             "C_trace"),
            (axes[1], "Agreement among the comparisons the evidence could decide\n"
                      "MATCH / (MATCH + MISMATCH + NOT ESTABLISHED + MISSING)",
             "proportion matched")):
        axis.set_xticks(range(len(policies)))
        axis.set_xticklabels(policies, fontsize=10, color=INK)
        axis.set_ylabel(ylabel, fontsize=10, color=INK_MUTED)
        axis.set_ylim(0, 1.12)
        axis.set_title(title, fontsize=10, color=INK, loc="left", pad=10)
        axis.legend(fontsize=9, frameon=False, title="representation", title_fontsize=8.5)
        for name, spine in axis.spines.items():
            spine.set_visible(name == "bottom")
        axis.tick_params(length=0)
        axis.grid(axis="y", color="#e6e5e0", linewidth=0.8)
        axis.set_axisbelow(True)
    figure.suptitle("Classic SRv6 vs uSID — the same logical program under two "
                    "representations", fontsize=11.5, color=INK, x=0.01, ha="left")
    figure.tight_layout()
    figure.savefig(Path(output_dir) / "EXP1_Policy_Comparison.png", dpi=160,
                   bbox_inches="tight", facecolor="white")
    plt.close(figure)


def generate_verification_figures(records: Sequence[dict[str, Any]],
                                  output_dir: Path) -> None:
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    figure_expected_vs_observed(records, output_dir)
    figure_field_verification(records, output_dir)
    figure_trace_coverage(records, output_dir)
    figure_policy_comparison(records, output_dir)


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------

def run_verification(exp1_dir: Path, repo_root: Path) -> dict[str, Any]:
    """Verify every condition with evidence and write the EXP1 verification set."""
    exp1_dir, repo_root = Path(exp1_dir), Path(repo_root)
    records = build_verification_dataset(exp1_dir)
    evidenced = {(r["policy_id"], r["representation"]) for r in records}
    missing = [c for c in declared_conditions(repo_root) if c not in evidenced]

    out_dir = exp1_dir / "verification"
    paths = write_csvs(records, out_dir)
    workbook = out_dir / "EXP1_Verification_All.xlsx"
    write_workbook(records, workbook, missing)
    generate_verification_figures(records, out_dir / "figures")

    return {
        "conditions_verified": sorted(evidenced),
        "conditions_declared_without_evidence": missing,
        "records": records,
        "workbook": workbook,
        "csv_all": paths["all"],
        "csv_summary": paths["summary"],
        "figures_dir": out_dir / "figures",
    }
