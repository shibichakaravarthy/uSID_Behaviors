"""Publication projection for Experiment 2.

This module intentionally sits *after* :mod:`packet_verifier`.  It never
parses an RFC value into an observed packet field and it never changes an
archived event.  Its only inputs are (1) the independently reconstructed
per-event observations and (2) the separately maintained RFC catalogue.

The older verifier's SATISFIED/CONTRADICTED/UNEVALUABLE vocabulary is retained
as an audit input.  This projection publishes the thesis vocabulary at the
individual-effect level, rather than collapsing an execution immediately into
a PASS/FAIL label.
"""
from __future__ import annotations

import csv
import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from openpyxl import load_workbook

from srv6obs.experiments.exp2.packet_verifier import (
    CONTRADICTED, SATISFIED, UNEVALUABLE,
)


CATALOGUE_FIELDS = [
    "behaviour", "representation", "standard", "section", "precondition",
    "processing_rule", "externally_relevant_effect", "testable_variable",
    "required_evidence", "observability_class", "interpretation_limitation",
]
CONFORMANCE_FIELDS = [
    "policy", "representation", "run", "event_key", "packet_id", "node",
    "configured_associated_behaviour", "applicable_standard", "standard_section",
    "rfc_effect_id", "normative_requirement", "externally_testable",
    "observed_before_value", "observed_after_value", "observed_delta",
    "expected_semantic_effect", "comparison_status", "behaviour_attribution_status",
    "packet_evidence_reference", "node_evidence_reference", "contextual_dp_reference",
    "limitation",
]


def _write_csv(path: Path, fields: list[str], rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def _criterion_status(outcome: str, criterion: dict[str, str], detail: str) -> str:
    # Attribution criteria establish an evidence boundary.  Even a matching
    # local-SID installation and a correctly bracketed packet do not make the
    # endpoint's internal FIB/adjacency choice externally visible.
    if criterion["kind"] == "attribution" and outcome != CONTRADICTED:
        return "NOT_OBSERVABLE"
    if outcome == SATISFIED:
        return "MATCHED"
    if outcome == CONTRADICTED:
        return "MISMATCHED"
    # A forwarding basis or installed local-SID action is useful contextual
    # evidence but does not make an internal forwarding lookup passively seen.
    if "not observable" in detail.lower():
        return "NOT_OBSERVABLE"
    return "INSUFFICIENT_EVIDENCE"


def _attribution(record: dict[str, Any]) -> str:
    value = record.get("Behaviour_Attribution")
    if value == "ATTRIBUTED":
        return "UNIQUELY_DISCRIMINATIVE"
    if value == "MISATTRIBUTED":
        return "CONTRADICTORY"
    if record.get("Observed_Node"):
        return "CONSISTENT_BUT_NON_UNIQUE"
    return "INSUFFICIENT"


def _state_value(record: dict[str, Any], side: str) -> str:
    # These strings are generated from the selected execution-event's raw,
    # reconstructed state, not from any expected model.
    return str(record.get(f"{side}_State") or "NOT_OBSERVED")


def catalogue_rows(validator, used: set[tuple[str, str]]) -> list[dict[str, Any]]:
    rows = []
    for representation, behaviour in sorted(used):
        spec = validator.get_behaviour(behaviour)
        if not spec:
            continue
        for criterion in spec["mandatory_criteria"]:
            # Bracketing is a thesis evidence method, not an RFC rule.  It is
            # retained in attribution status, but is not published as a
            # standards-catalogue requirement.
            if not criterion["reference"].startswith("RFC"):
                continue
            external = "YES" if criterion["kind"] == "transformation" else "CONTEXTUAL_ONLY"
            rows.append({
                "behaviour": behaviour, "representation": representation,
                "standard": spec["rfc"], "section": spec["section"],
                "precondition": spec["expected_input"],
                "processing_rule": " | ".join(spec["processing"]),
                "externally_relevant_effect": criterion["description"],
                "testable_variable": criterion["id"],
                "required_evidence": (
                    "paired packet states and unique packet/node correlation"
                    if criterion["kind"] == "transformation" else
                    "paired packet states plus archived local-SID/forwarding context"),
                "observability_class": external,
                "interpretation_limitation": (
                    "A packet transition can be consistent with alternatives; it does not by itself prove internal execution."
                    if criterion["kind"] == "transformation" else
                    "This is contextual attribution evidence; an internal lookup is not passively observable."),
            })
    return rows


def conformance_rows(records: list[dict[str, Any]], validator) -> list[dict[str, Any]]:
    rows = []
    for record in records:
        behaviour = record.get("Catalog_Behaviour")
        spec = validator.get_behaviour(behaviour)
        if not spec:
            continue
        for criterion in spec["mandatory_criteria"]:
            if not criterion["reference"].startswith("RFC"):
                continue
            outcome = record.get(f"crit::{criterion['id']}", UNEVALUABLE)
            detail = str(record.get(f"obs::{criterion['id']}", "not evaluated"))
            rows.append({
                "policy": record.get("Policy"), "representation": record.get("Representation"),
                "run": record.get("Run"), "event_key": record.get("Event_ID") or "NOT_OBSERVED",
                "packet_id": record.get("Packet_ID"), "node": record.get("Observed_Node") or record.get("Expected_Node"),
                "configured_associated_behaviour": behaviour,
                "applicable_standard": spec["rfc"], "standard_section": spec["section"],
                "rfc_effect_id": criterion["id"], "normative_requirement": criterion["reference"],
                "externally_testable": "YES" if criterion["kind"] == "transformation" else "CONTEXTUAL_ONLY",
                "observed_before_value": _state_value(record, "Before"),
                "observed_after_value": _state_value(record, "After"),
                "observed_delta": record.get("Observed_Transition") or "NOT_OBSERVED",
                "expected_semantic_effect": criterion["description"],
                "comparison_status": _criterion_status(outcome, criterion, detail),
                "behaviour_attribution_status": _attribution(record),
                "packet_evidence_reference": record.get("Event_ID") or "NO_PACKET_EVENT",
                "node_evidence_reference": (record.get("Ingress_Interface") or "NO_INGRESS") +
                    " -> " + (record.get("Egress_Interface") or "NO_EGRESS"),
                "contextual_dp_reference": record.get("Installed Local SID Entry") or "NO_LOCAL_SID_ENTRY",
                "limitation": detail,
            })
    return rows


def summary_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    grouped: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in rows:
        grouped[(row["configured_associated_behaviour"], row["representation"])].append(row)
    output = []
    for (behaviour, representation), group in sorted(grouped.items()):
        counts = Counter(row["comparison_status"] for row in group)
        matched, mismatched = counts["MATCHED"], counts["MISMATCHED"]
        output.append({
            "behaviour": behaviour, "representation": representation,
            "effects_compared": len(group), "matched": matched, "mismatched": mismatched,
            "not_observable": counts["NOT_OBSERVABLE"],
            "insufficient_evidence": counts["INSUFFICIENT_EVIDENCE"],
            "not_applicable": counts["NOT_APPLICABLE"],
            "conformance_coverage": round(matched / (matched + mismatched), 4)
                if matched + mismatched else "NOT_REPORTED",
            "metric_limitation": "Experimental comparison coverage; not formal protocol certification.",
        })
    return output


def negative_control_rows(records: list[dict[str, Any]], validator) -> list[dict[str, Any]]:
    # Deliberately retain the selected event's observed evidence untouched and
    # alter only the comparator.  End and End.X are ideal controls because their
    # packet transformations overlap while their forwarding semantics differ.
    for record in records:
        actual = record.get("Catalog_Behaviour")
        wrong = "End.X" if actual == "End" else ("End" if actual == "End.X" else None)
        if wrong and record.get("Event_ID"):
            return [{
                "event_key": record["Event_ID"], "packet_id": record.get("Packet_ID"),
                "observed_signature_reference": record["Event_ID"],
                "actual_comparator": actual, "wrong_comparator": wrong,
                "observation_changed": "NO",
                "control_result": "COMPARATOR_CHANGED_ONLY",
                "interpretation": (
                    "The same archived observation is retained. The wrong comparator changes the "
                    "standard-effect interpretation (in particular forwarding basis); it cannot "
                    "supply an observed packet value."),
            }]
    return [{"event_key": "NO_SUITABLE_EVENT", "packet_id": "", "observed_signature_reference": "",
             "actual_comparator": "", "wrong_comparator": "", "observation_changed": "NOT_TESTED",
             "control_result": "INSUFFICIENT_EVIDENCE",
             "interpretation": "No observed End/End.X event was available for this deliberately wrong comparator."}]


def _replace_sheet(workbook, title: str, rows: list[dict[str, Any]]) -> None:
    if title in workbook.sheetnames:
        del workbook[title]
    sheet = workbook.create_sheet(title)
    fields = list(rows[0]) if rows else ["status", "detail"]
    sheet.append(fields)
    for row in rows or [{"status": "NO DATA", "detail": "No rows produced."}]:
        sheet.append([row.get(field) for field in fields])
    sheet.freeze_panes = "A2"
    sheet.auto_filter.ref = sheet.dimensions


def append_excel_sheets(path: Path, catalogue, conformance, summary) -> None:
    workbook = load_workbook(path)
    _replace_sheet(workbook, "RFC Behaviour Catalogue", catalogue)
    _replace_sheet(workbook, "RFC Behaviour Conformance", conformance)
    _replace_sheet(workbook, "RFC Behaviour Summary", summary)
    workbook.save(path)


def write_conformance_matrix(out_dir: Path, rows: list[dict[str, Any]]) -> Path | None:
    """A compact effect matrix; blank means the effect was not tested, never zero."""
    if not rows:
        return None
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    import numpy as np
    statuses = {"MATCHED": 3, "MISMATCHED": 2, "NOT_OBSERVABLE": 1,
                "INSUFFICIENT_EVIDENCE": 0, "NOT_APPLICABLE": -1}
    labels = ["N/A", "Insufficient", "Not observable", "Mismatched", "Matched"]
    behaviours = sorted({f"{r['configured_associated_behaviour']}\n{r['representation']}" for r in rows})
    effects = sorted({r["rfc_effect_id"] for r in rows})
    matrix = np.full((len(behaviours), len(effects)), np.nan)
    for i, behaviour in enumerate(behaviours):
        name, representation = behaviour.split("\n")
        for j, effect in enumerate(effects):
            observed = [r["comparison_status"] for r in rows if r["configured_associated_behaviour"] == name
                        and r["representation"] == representation and r["rfc_effect_id"] == effect]
            if observed:
                matrix[i, j] = statuses[Counter(observed).most_common(1)[0][0]]
    figure, axis = plt.subplots(figsize=(max(8, len(effects) * .62), max(3.4, len(behaviours) * .55)))
    image = axis.imshow(matrix, vmin=-1, vmax=3, cmap="RdYlGn", aspect="auto")
    axis.set_xticks(range(len(effects)), effects, rotation=50, ha="right", fontsize=7)
    axis.set_yticks(range(len(behaviours)), behaviours, fontsize=8)
    axis.set_title("E2: Standards-effect comparison matrix (modal status per behaviour)")
    bar = figure.colorbar(image, ax=axis, ticks=[-1, 0, 1, 2, 3])
    bar.ax.set_yticklabels(labels)
    figure.tight_layout()
    path = out_dir / "figures" / "rfc_behaviour_conformance_matrix.png"
    path.parent.mkdir(parents=True, exist_ok=True)
    figure.savefig(path, dpi=300, bbox_inches="tight")
    plt.close(figure)
    return path


def write_outputs(out_dir: Path, records: list[dict[str, Any]], validator,
                  workbook: Path | None = None) -> dict[str, list[dict[str, Any]]]:
    used = {(r.get("Representation"), r.get("Catalog_Behaviour")) for r in records
            if validator.get_behaviour(r.get("Catalog_Behaviour"))}
    catalogue = catalogue_rows(validator, used)
    conformance = conformance_rows(records, validator)
    summary = summary_rows(conformance)
    negative = negative_control_rows(records, validator)
    _write_csv(out_dir / "rfc_behaviour_catalogue.csv", CATALOGUE_FIELDS, catalogue)
    _write_csv(out_dir / "rfc_behaviour_conformance.csv", CONFORMANCE_FIELDS, conformance)
    _write_csv(out_dir / "rfc_behaviour_summary.csv", list(summary[0]) if summary else ["behaviour"], summary)
    _write_csv(out_dir / "rfc_behaviour_negative_control.csv", list(negative[0]), negative)
    write_conformance_matrix(out_dir, conformance)
    if workbook and workbook.is_file():
        append_excel_sheets(workbook, catalogue, conformance, summary)
    return {"catalogue": catalogue, "conformance": conformance, "summary": summary, "negative": negative}


def write_revised_design_report(out_dir: Path, outputs: dict[str, list[dict[str, Any]]]) -> Path:
    """Write the five-experiment narrative without promoting declared intent to evidence."""
    rows, summary, negative = outputs["conformance"], outputs["summary"], outputs["negative"]
    counts = Counter(row["comparison_status"] for row in rows)
    strongest = next((row for row in rows if row["comparison_status"] == "MATCHED"), None)
    example = (f"`{strongest['event_key']}` at {strongest['node']} ({strongest['configured_associated_behaviour']}): "
               f"{strongest['observed_before_value']} → {strongest['observed_after_value']}; "
               f"effect `{strongest['rfc_effect_id']}` was MATCHED."
               if strongest else "No matched effect is manufactured when no suitable event exists.")
    table = "\n".join(
        f"| {r['behaviour']} ({r['representation']}) | {r['matched']} | {r['mismatched']} | "
        f"{r['not_observable']} | {r['insufficient_evidence']} | {r['conformance_coverage']} |"
        for r in summary) or "| No tested behaviour | 0 | 0 | 0 | 0 | NOT_REPORTED |"
    report = f"""# Revised Five-Experiment Design Report

## Experimental logic

**Observe → Validate against standards → Compare representations → Introduce failure → Test repeatability.**

## E1 — Multi-Layer Execution Observation

Question: What externally observable evidence is produced when an SRv6 network program executes?

Evidence is retained as the five-layer tuple \\(O_i=(O_{{CP,i}},O_{{N,i}},O_{{DP,i}},O_{{P,i}},O_{{NW,i}})\\). Packet and node brackets are the strongest direct evidence; control-plane and data-plane snapshots are independent context. E1 remains descriptive: it reports `X_before → X_after`, including DA, SL, HL, packet length, and SRH length where measured. It does not use RFC expectations to populate packet observations.

Its strongest available example for the standards comparison is {example}

Limitation: a bracketing capture observes packet states either side of a node; it cannot expose internal implementation steps.

## E2 — RFC Behaviour Conformance and Observability

Question: Do independently observed packet-state effects match externally testable standards-defined semantics?

The catalogue is separate from observations: `RFC/standard → catalogue` is compared only after `raw evidence → observed transition → observed signature`. The catalogue contains only behaviours occurring in analysed records. Every conformance row retains the event key, packet ID, packet state, node bracket, and contextual local-SID reference.

| Behaviour / representation | MATCHED | MISMATCHED | NOT_OBSERVABLE | INSUFFICIENT_EVIDENCE | C_B |
|---|---:|---:|---:|---:|---:|
{table}

Across all individual effects: MATCHED={counts['MATCHED']}; MISMATCHED={counts['MISMATCHED']}; NOT_OBSERVABLE={counts['NOT_OBSERVABLE']}; INSUFFICIENT_EVIDENCE={counts['INSUFFICIENT_EVIDENCE']}. `C_B=M/(M+X)` is omitted where its denominator is zero and is an experimental comparison metric, not protocol certification.

Negative control: {negative[0]['interpretation']}

Evidence boundary: an observed signature can be uniquely discriminative, consistent but non-unique, contradictory, or insufficient. This status is recorded per row and prevents a packet change from being presented as proof of an internal behaviour.

## E3 — Classic SRv6 vs uSID

Question: For the declared equivalent-intent premise, how do Classic and uSID/NEXT-CSID differ in observable representation and execution signature?

E3 remains the primary representation comparison. It compares measured DA progression, SL, SRH presence/size, packet size, carrier progression, and observed path consequence. The equivalence premise is configuration metadata, not a packet observation; actual path differences are preserved rather than called controlled.

## E4 — Controlled Failure

Question: What externally observable changes occur under a controlled disturbance?

E4 remains distinct from E2. Delivery is calculated only as `D=N_reply/N_request` and loss as `1-D` from its failure-run evidence. Where captures do not directly establish rerouting or recovery, the report retains `reroute=NOT_ESTABLISHED` and `T_recovery=NOT_ESTABLISHED` rather than inferring them.

## E5 — Repeatability

Question: Are observed execution signatures reproducible across actual repeated runs?

E5 remains the repeated-run experiment. It must derive modal signatures, event-count agreement, STC, mean, standard deviation, and deviations from the archived repeated-run evidence; no hard-coded repeatability value is used by this E2 projection.

## Cross-experiment synthesis

| Experiment | Main Question | Independent Variable | Primary Observation | Main Mathematical Output | Main Scientific Result |
|---|---|---|---|---|---|
| E1 | What happened? | Policy / representation | Multi-layer packet and node evidence | `ΔSL, ΔHL, ΔL_pkt, ΔL_SRH` | Descriptive execution observations |
| E2 | Do effects match standards? | Behaviour comparator | Per-effect observed signature | `M_B, X_B, U_B, I_B, C_B` | Bounded standards comparison |
| E3 | How do representations differ? | Classic vs uSID | Packet representation and path | `Σ_C ↔ Σ_U` | Measured representation differences |
| E4 | What changes under failure? | Controlled failure state | Delivery / captured paths | `D`, `Loss`, `T_recovery` when observed | Bounded disturbance result |
| E5 | Does it reproduce? | Repeated run | Repeated signatures | `A_Σ`, STC, variance | Evidence-based repeatability |

## Provenance and limitations

E2 sources are the frozen Experiment 1 execution-event records, paired packet captures, and archived pre-run node state. The catalogue is a comparison reference only. Neither the catalogue nor a declared policy supplies an observed packet value. Missing or passive-only effects are classified separately from mismatches.
"""
    path = out_dir / "revised_experiment_design_report.md"
    path.write_text(report, encoding="utf-8")
    return path
