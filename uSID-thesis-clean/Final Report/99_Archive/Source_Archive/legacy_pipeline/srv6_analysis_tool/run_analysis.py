#!/usr/bin/env python3
"""The single entrypoint of the SRv6 observability analysis.

    python run_analysis.py --evidence-dir ../extracted_data --output-dir ../results

Reads the immutable derived evidence, runs every analysis stage once, and writes
Excel workbooks. It writes nothing into the evidence tree and it produces no
figures: the workbook carries the numbers from which figures are drawn by hand.
"""

from __future__ import annotations

import argparse
import datetime as dt
import sys
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent))

from srv6analysis import __version__
from srv6analysis.config import AnalysisConfig, NA
from srv6analysis.correlation import (
    attach_node_state, build_brackets, build_journeys, journey_summary,
    node_state_availability,
)
from srv6analysis.excel_output import (
    new_workbook, save, write_blocks, write_readme, write_table,
    write_table_with_formula,
)
from srv6analysis import figuredata as FD
from srv6analysis import metrics as M
from srv6analysis import quality as Q
from srv6analysis.extraction import detect_experiment_matrix, extract
from srv6analysis.observability import build_claims
from srv6analysis.transition import add_not_observed_rows, build_transitions

BASELINE = "none"


def parameter_applicability_table(config: AnalysisConfig) -> pd.DataFrame:
    rows = []
    for parameter in config.parameters:
        rows.append({
            "parameter": parameter.name,
            "group": parameter.group,
            "kind": parameter.kind,
            "Classic": "Applicable" if parameter.applies_to("Classic") else "N/A",
            "NEXT-CSID": "Applicable" if parameter.applies_to("NEXT-CSID") else "N/A",
            "in_claim_inventory": "yes" if parameter.claim_parameter else "no",
            "transition_record_name": parameter.transition_name or NA,
            "declared_rule_name": parameter.expected_rule_name or NA,
            "description": parameter.description,
            "basis_for_applicability": parameter.basis or "",
        })
    for entry in config.declared_but_not_extracted:
        rows.append({
            "parameter": entry["name"], "group": "declared_not_extracted", "kind": "",
            "Classic": "Applicable", "NEXT-CSID": "Applicable",
            "in_claim_inventory": "no", "transition_record_name": "NOT_OBSERVED",
            "declared_rule_name": entry["expected_rule_name"],
            "description": "constrained by the declared model but not emitted as a transition record",
            "basis_for_applicability": " ".join(entry["reason"].split()),
        })
    return pd.DataFrame(rows)


def claim_type_table(config: AnalysisConfig) -> pd.DataFrame:
    return pd.DataFrame([{
        "claim_type": claim.id,
        "title": claim.title,
        "axis": claim.axis,
        "highest_class_possible": claim.max_class,
        "required_evidence": ", ".join(
            config.evidence_sources.get(e, e) for e in claim.required_evidence),
        "rationale": claim.rationale,
    } for claim in config.claim_types.values()])


def evidence_matrix(claims: pd.DataFrame) -> pd.DataFrame:
    tick = {"yes": "Y", "no": ""}
    out = claims.copy()
    return pd.DataFrame({
        "Claim": out["claim"],
        "Claim_type": out["claim_type"],
        "Policy": out["policy_id"],
        "Representation": out["representation"],
        "Run": out["run_id"],
        "Node": out["node"],
        "Expected_step": out["expected_step"],
        "Required_evidence": out["claim_type"].map({
            "PARAM_STATE": "packet capture at the node",
            "PARAM_TRANSITION": "packet capture on both links of the node",
            "NODE_ATTRIBUTION": "both captures plus declared topology",
            "EXEC_ATTRIBUTION": "control plane, data plane, both captures, topology, downstream observation",
            "STEP_ATTRIBUTION": "both captures, topology, declared program",
        }),
        "Control_plane": out["evidence_control_plane"].map(tick),
        "Data_plane": out["evidence_data_plane"].map(tick),
        "PCAP_in": out["evidence_pcap_in"].map(tick),
        "PCAP_out": out["evidence_pcap_out"].map(tick),
        "Multi_point": out["evidence_multi_point"].map(tick),
        "Observability_class": out["observability_class"],
        "Reason": out["reason"],
        "Packets_supporting": out["packets_supporting"],
        "Source_reference": out["source_reference"],
    })


def data_dictionary(config: AnalysisConfig) -> pd.DataFrame:
    entries = [
        ("policy_id", "Logical network program identifier, P1-P5.", "string", "P1..P5",
         "declared in experiments/programs/", "declared"),
        ("representation", "Normalised encoding name.", "string", "Classic | NEXT-CSID",
         "run.yaml representation token, normalised", "declared"),
        ("representation_original", "The source's own token, preserved unchanged.",
         "string", "classic | usid", "run.yaml", "declared"),
        ("run_id", "One execution of one experiment.", "string", "any",
         "run.yaml", "declared"),
        ("node", "Node the change is attributed to, or NOT_ESTABLISHABLE.", "string",
         "topology node name", "declared topology intersected with two capture points",
         "reconstructed"),
        ("change_status", "Comparability of a before/after pair.", "string",
         "CHANGED | UNCHANGED | NOT_APPLICABLE | NOT_OBSERVED | NOT_COMPARABLE",
         "computed from the pair", "derived"),
        ("observability_class", "How a claim is established.", "string",
         "DIRECT | INDIRECT | NOT_ESTABLISHABLE", "claim inventory rules", "derived"),
        ("N_D", "Claims directly observable.", "count", ">= 0", "claim classification", "derived"),
        ("N_I", "Claims uniquely reconstructable by correlation.", "count", ">= 0",
         "claim classification", "derived"),
        ("N_U", "Claims not uniquely establishable.", "count", ">= 0",
         "claim classification", "derived"),
        ("N_required", "N_D + N_I + N_U.", "count", ">= 1", "identity", "derived"),
        ("C_obs_pct", "(N_D + N_I) / N_required x 100. Eq. 4.13.", "percent", "0-100",
         "observability coverage", "derived"),
        ("C_trace_pct", "matched expected steps / expected steps x 100. Eq. 4.12.",
         "percent", "0-100", "trace coverage under rule C1-C6", "derived"),
        ("visibility_pct", "directly observed / applicable observations x 100.",
         "percent", "0-100", "parameter visibility", "derived"),
        ("attribution_pct", "(direct + indirect) / applicable claims x 100.", "percent",
         "0-100", "execution attribution", "derived"),
        ("change_rate_pct", "changed / comparable x 100; comparable excludes "
         "NOT_APPLICABLE, NOT_OBSERVED and NOT_COMPARABLE.", "percent", "0-100",
         "parameter change rate", "derived"),
        ("packet_delivery_ratio_pct", "received / sent x 100. Context only; the thesis "
         "excludes delivery from execution evidence.", "percent", "0-100",
         "ping(8) summary", "observed"),
        ("correlation_method", "How two observations were joined into one packet.",
         "string", "icmp_identifier_sequence", "extraction", "derived"),
        ("source_reference", "Capture file and frame the value rests on.", "string",
         "path#frame", "extraction provenance", "observed"),
    ]
    rows = [{
        "field": field, "description": description, "data_type": kind,
        "allowed_values": allowed, "source": source, "derived_or_observed": nature,
    } for field, description, kind, allowed, source, nature in entries]
    for parameter in config.parameters:
        rows.append({
            "field": parameter.name,
            "description": parameter.description,
            "data_type": parameter.kind,
            "allowed_values": "observed value, or NOT_APPLICABLE where the "
                              "representation does not define it",
            "source": "packet capture, decoded twice and cross-checked",
            "derived_or_observed": "observed",
        })
    return pd.DataFrame(rows)


def run(evidence_dir: Path, output_dir: Path, config_dir: Path,
        scope: str) -> dict[str, pd.DataFrame]:
    config = AnalysisConfig(config_dir)
    evidence = extract(evidence_dir)

    matrix = detect_experiment_matrix(evidence)
    journeys = build_journeys(evidence)
    journeys_summary = journey_summary(journeys)
    brackets = attach_node_state(build_brackets(evidence), node_state_availability(evidence))
    transitions = add_not_observed_rows(
        build_transitions(evidence, brackets, config), brackets, config)
    claims = build_claims(evidence, brackets, transitions, config)

    baseline_runs = set(evidence.runs.loc[evidence.runs["fault_condition"].eq(BASELINE), "run_id"])
    if scope == "baseline":
        claims_scope = claims[claims["run_id"].isin(baseline_runs)]
        transitions_scope = transitions[transitions["run_id"].isin(baseline_runs)]
    else:
        claims_scope, transitions_scope = claims, transitions

    coverage = M.observability_coverage(claims_scope)
    visibility = M.parameter_visibility(claims_scope)
    visibility_na = M.parameter_visibility_not_applicable(
        config, sorted(evidence.runs["policy_id"].unique()))
    attribution = M.execution_attribution(claims_scope)
    changes = M.change_rates(transitions_scope)
    trace_all, trace_detail = M.trace_coverage(evidence, transitions, config)
    trace = trace_all[trace_all["run_id"].isin(baseline_runs)] if scope == "baseline" else trace_all
    delivery = M.delivery_metrics(evidence)
    size_control = M.srh_size_control(evidence, transitions_scope)

    dq = Q.data_quality(evidence, transitions, claims, journeys, config)
    sanity = Q.sanity_checks(coverage, visibility, attribution, changes, trace, claims_scope)
    missing = Q.missing_data(evidence, transitions_scope, claims_scope)

    return {
        "config": config, "evidence": evidence, "matrix": matrix,
        "journeys": journeys, "journeys_summary": journeys_summary,
        "brackets": brackets, "transitions": transitions,
        "transitions_scope": transitions_scope,
        "claims": claims, "claims_scope": claims_scope,
        "coverage": coverage, "visibility": visibility, "visibility_na": visibility_na,
        "attribution": attribution, "changes": changes,
        "trace": trace, "trace_all": trace_all, "trace_detail": trace_detail,
        "delivery": delivery, "size_control": size_control,
        "dq": dq, "sanity": sanity, "missing": missing,
        "baseline_runs": baseline_runs,
    }


SHEETS = [
    ("00_README", "What the workbook is, how the three observability classes are defined, and the sheet index."),
    ("01_EXPERIMENT_INVENTORY", "The experiment matrix actually present in the archive, and every run with its condition."),
    ("02_POLICY_MATRIX", "The five logical programs, their declared node and SID sequences, and their two encodings."),
    ("03_PARAMETER_APPLICABILITY", "Which parameters each representation defines, and the basis for each judgement."),
    ("04_CONTROL_PLANE", "SIDs and behaviours installed at each node, per run."),
    ("05_DATA_PLANE", "Forwarding entries, FIB matches and egress interfaces at each node."),
    ("06_PACKET_OBSERVATIONS", "One row per correlated observation of one packet at one point."),
    ("07_PACKET_JOURNEYS", "One row per reconstructed journey, with its correlation method and status."),
    ("08_STATE_TRANSITIONS", "Before -> node -> after, per parameter, with the corrected change status."),
    ("09_EVIDENCE_MATRIX", "Every claim, the evidence bearing on it, its class and the reason."),
    ("10_OBSERVABILITY_CLAIMS", "N_D, N_I, N_U, C_D, C_I, C_U and C_obs, with the identity check."),
    ("11_PARAMETER_VISIBILITY", "V_p per parameter. Directly observed over applicable observations."),
    ("12_EXECUTION_ATTRIBUTION", "A_p per attribution claim type. Kept separate from visibility by design."),
    ("13_TRACE_COVERAGE", "C_trace with the full matching rule and a per-step verdict for every criterion."),
    ("14_CHANGE_RATES", "Changed over comparable, with every excluded category counted separately."),
    ("15_PERFORMANCE", "Delivery counters, and an explicit list of what was not measured."),
    ("16_CLASSIC_VS_USID", "Side-by-side comparison, common parameters only, with the specific ones apart."),
    ("17_FIGURE_DATA", "Ready-to-chart blocks for every figure the evidence supports."),
    ("18_TABLE_DATA", "Thesis tables 1-11 as data."),
    ("19_DATA_QUALITY", "PASS / WARNING / ERROR about the evidence, plus result sanity checks."),
    ("20_MISSING_DATA", "What is absent, why, and what it costs the analysis."),
    ("21_DATA_DICTIONARY", "Every field, its meaning, unit, allowed values and provenance."),
]


def build_workbook(state: dict, evidence_dir: Path) -> "Workbook":
    config, evidence = state["config"], state["evidence"]
    workbook = new_workbook()
    generated = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    write_readme(workbook.create_sheet("00_README"), SHEETS, generated, str(evidence_dir))

    sheet = workbook.create_sheet("01_EXPERIMENT_INVENTORY")
    row = write_table(sheet, state["matrix"], 1,
                      "Experiment matrix detected in the archive",
                      "Five policies by two representations. Presence is detected, never assumed.")
    write_table(sheet, evidence.runs.drop(columns=["dataset"], errors="ignore"), row,
                "Every run, with its conditions and provenance")

    sheet = workbook.create_sheet("02_POLICY_MATRIX")
    row = write_table(sheet, evidence.policies.drop(columns=["dataset"], errors="ignore"), 1,
                      "Declared logical programs and their two encodings",
                      "Both encodings decode to the same logical program (Eq. 4.4).")
    write_table(sheet, evidence.expected.drop(columns=["dataset", "evidence_text"], errors="ignore"),
                row, "Expected execution trace, generated before any capture was opened",
                "Never derived from observation; that is what keeps the comparison non-circular.")

    sheet = workbook.create_sheet("03_PARAMETER_APPLICABILITY")
    row = write_table(sheet, parameter_applicability_table(config), 1,
                      "Parameter applicability matrix",
                      "N/A means the representation does not define the parameter. It is not a zero.")
    write_table(sheet, claim_type_table(config), row,
                "Claim inventory: what each claim type requires before it can be established")

    write_table(workbook.create_sheet("04_CONTROL_PLANE"),
                evidence.control_plane.drop(columns=["dataset"], errors="ignore"), 1,
                "Control-plane evidence", "SIDs and behaviours installed at each node.")
    write_table(workbook.create_sheet("05_DATA_PLANE"),
                evidence.data_plane.drop(columns=["dataset"], errors="ignore"), 1,
                "Data-plane evidence", "Forwarding state at each node.")
    write_table(workbook.create_sheet("06_PACKET_OBSERVATIONS"),
                state["journeys"].drop(columns=["dataset"], errors="ignore"), 1,
                "Correlated packet observations",
                "One row per observation of one packet at one point, with its correlation basis.")
    write_table(workbook.create_sheet("07_PACKET_JOURNEYS"), state["journeys_summary"], 1,
                "Reconstructed packet journeys",
                "Node sequence per correlated packet, with the join key and its status.")
    write_table(workbook.create_sheet("08_STATE_TRANSITIONS"), state["transitions"], 1,
                "State transitions: before -> node processing interval -> after",
                "change_status distinguishes CHANGED, UNCHANGED, NOT_APPLICABLE, NOT_OBSERVED "
                "and NOT_COMPARABLE. Only the first two enter a change-rate denominator.")
    write_table(workbook.create_sheet("09_EVIDENCE_MATRIX"), evidence_matrix(state["claims"]), 1,
                "Evidence matrix: every claim and what establishes it",
                "Y marks evidence present. The class follows from the claim type and the evidence, "
                "not from whether a field decoded.")

    sheet = workbook.create_sheet("10_OBSERVABILITY_CLAIMS")
    row = write_table_with_formula(
        sheet, state["coverage"], "C_obs_pct", ["N_D", "N_I"], "N_required", 100, 1,
        "Observability coverage, Eq. 4.13",
        "C_obs = (N_D + N_I) / N_required, written into the cell as a live formula over "
        "the N_D, N_I and N_required columns beside it. Editing a count re-derives the "
        "percentage, so the reported value can be audited in place.")
    write_table(sheet, M.observability_coverage(
        state["claims_scope"], ("policy_id", "representation", "claim_type")), row,
        "The same coverage, broken down by claim type",
        "Shows which claim families carry the Direct share and which carry the Indirect share.")

    sheet = workbook.create_sheet("11_PARAMETER_VISIBILITY")
    row = write_table_with_formula(
        sheet, state["visibility"], "visibility_pct", "directly_observed",
        "applicable_observations", 100, 1,
        "Parameter visibility V_p",
        "Directly observed over applicable observations. NOT_APPLICABLE observations never "
        "enter the denominator.")
    write_table(sheet, state["visibility_na"], row,
                "Parameters excluded as NOT_APPLICABLE",
                "Listed so that an absent parameter is visibly excluded rather than silently zero.")

    write_table_with_formula(
        workbook.create_sheet("12_EXECUTION_ATTRIBUTION"), state["attribution"],
        "attribution_pct", ["direct_attribution", "indirect_attribution"],
        "applicable_claims", 100, 1,
        "Execution attribution A_p",
        "Separate from parameter visibility. No attribution claim is DIRECT: no field on the "
        "wire names the instruction that ran.")

    sheet = workbook.create_sheet("13_TRACE_COVERAGE")
    row = write_table_with_formula(
        sheet, state["trace"].drop(columns=["matching_rule"], errors="ignore"),
        "C_trace_pct", "N_matched_steps", "N_expected_steps", 100, 1,
        "Trace coverage C_trace, Eq. 4.12",
        "A step counts as matched only under the full rule below. Evidence missing and "
        "declared rule contradicted are counted separately, because C_trace alone cannot "
        "distinguish a gap in the capture plan from a contradiction of the model.")
    rule = pd.DataFrame({"criterion": [c.split(" ", 1)[0] for c in M.MATCH_CRITERIA],
                         "requirement": [c.split(" ", 1)[1] for c in M.MATCH_CRITERIA]})
    row = write_table(sheet, rule, row, "The matching rule, in full")
    write_table(sheet, state["trace_detail"], row,
                "Per-step verdict, one row per expected step of every run")

    sheet = workbook.create_sheet("14_CHANGE_RATES")
    write_table_with_formula(
        sheet, state["changes"], "change_rate_pct", "changed", "comparable_transitions",
        100, 1, "Parameter change rate",
        "Comparable excludes NOT_APPLICABLE, NOT_OBSERVED and NOT_COMPARABLE. A parameter "
        "crossing an applicability boundary is not a change of its value.")

    sheet = workbook.create_sheet("15_PERFORMANCE")
    row = write_table_with_formula(
        sheet, state["delivery"], "packet_delivery_ratio_pct", "packets_received",
        "packets_sent", 100, 1, "Delivery counters",
        "Recorded because it was measured, and flagged because the thesis excludes it from "
        "execution evidence (section 4.1). Never used in an attribution denominator.")
    row = write_table(sheet, M.throughput_not_measured(), row,
                      "Metrics the brief lists that this experiment did not measure",
                      "Named rather than silently omitted, and never estimated.")
    write_table(sheet, state["size_control"], row,
                "Structural size control, Eq. 4.5 and Eq. 4.6",
                "Header size is a control on the representation, never a contribution.")

    sheet = workbook.create_sheet("16_CLASSIC_VS_USID")
    coverage = state["coverage"]
    side = coverage.pivot_table(index="policy_id", columns="representation",
                                values=["C_obs_pct", "C_D_pct", "C_I_pct", "C_U_pct"])
    side.columns = [f"{a} {b}" for a, b in side.columns]
    row = write_table(sheet, side.reset_index(), 1,
                      "Observability coverage side by side",
                      "Both columns share one denominator definition, so they are comparable.")
    trace_side = state["trace"].pivot_table(index="policy_id", columns="representation",
                                            values="C_trace_pct")
    row = write_table(sheet, trace_side.reset_index(), row, "Trace coverage side by side")
    common = [p.name for p in config.common_parameters()]
    shared = state["visibility"][state["visibility"]["parameter"].isin(common)]
    shared_side = shared.pivot_table(index=["parameter", "policy_id"],
                                     columns="representation", values="visibility_pct")
    row = write_table(sheet, shared_side.reset_index(), row,
                      "Parameter visibility, parameters applicable to BOTH representations",
                      "Only these may be compared directly.")
    specific = state["visibility"][~state["visibility"]["parameter"].isin(common)]
    write_table(sheet, specific, row,
                "Representation-specific parameters, reported separately",
                "Carrier, active uSID and uSID argument exist only under NEXT-CSID. Placing "
                "them beside a Classic column would invent a comparison.")

    blocks = FD.build_figure_blocks(
        state["coverage"], state["visibility"], state["attribution"], state["changes"],
        state["trace"], state["claims_scope"], state["transitions_scope"],
        state["delivery"], config)
    sheet = workbook.create_sheet("17_FIGURE_DATA")
    row = write_table(sheet, FD.figure_index(blocks), 1, "Figure index",
                      "Every figure the evidence supports, with its axes and unit.")
    row = write_table(sheet, FD.unsupported_figures(state["coverage"], state["trace"]), row,
                      "Figures the brief proposes that this evidence does not support",
                      "Listed with the reason rather than produced from insufficient data.")
    write_blocks_at(sheet, blocks, row)

    table_blocks = FD.build_table_blocks(
        state["matrix"], parameter_applicability_table(config), state["transitions_scope"],
        state["claims_scope"], state["coverage"], state["visibility"], state["attribution"],
        state["trace"], state["delivery"], state["changes"])
    sheet = workbook.create_sheet("18_TABLE_DATA")
    write_blocks_at(sheet, table_blocks, 1)

    sheet = workbook.create_sheet("19_DATA_QUALITY")
    row = write_table(sheet, state["dq"], 1, "Data quality",
                      "PASS / WARNING / ERROR about the evidence. Never a thesis verdict.")
    write_table(sheet, state["sanity"], row, "Result sanity checks",
                "Results that look suspicious as results. Warnings for human review, never suppressed.")

    write_table(workbook.create_sheet("20_MISSING_DATA"), state["missing"], 1,
                "Missing and inapplicable data",
                "What is absent, why, and what the analysis does about it.")
    write_table(workbook.create_sheet("21_DATA_DICTIONARY"), data_dictionary(config), 1,
                "Data dictionary")
    return workbook


def write_blocks_at(sheet, blocks, start_row: int) -> None:
    from srv6analysis.excel_output import write_table as _write
    row = start_row
    for block in blocks:
        caption = "  |  ".join(
            part for part in (
                f"X: {block.x_axis}" if block.x_axis else "",
                f"Y: {block.y_axis}" if block.y_axis else "",
                f"Unit: {block.unit}" if block.unit else "",
                block.note,
            ) if part
        )
        row = _write(sheet, block.table, start_row=row,
                     title=f"{block.figure_id} - {block.title}", caption=caption)


def main() -> int:
    here = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence-dir", default=str(here.parent / "extracted_data"),
                        help="directory holding the derived evidence CSVs (read only)")
    parser.add_argument("--output-dir", default=str(here.parent / "results"),
                        help="where the workbooks are written")
    parser.add_argument("--config-dir", default=str(here / "config"))
    parser.add_argument("--scope", choices=("baseline", "all"), default="baseline",
                        help="baseline restricts headline metrics to fault_condition = none; "
                             "controlled-fault runs are always analysed and reported")
    arguments = parser.parse_args()

    evidence_dir = Path(arguments.evidence_dir)
    output_dir = Path(arguments.output_dir) / "excel"

    print(f"SRv6 analysis engine {__version__}")
    print(f"  evidence : {evidence_dir}")
    print(f"  output   : {output_dir}")
    print(f"  scope    : {arguments.scope}")

    state = run(evidence_dir, output_dir, Path(arguments.config_dir), arguments.scope)

    workbook = build_workbook(state, evidence_dir)
    main_path = save(workbook, output_dir / "SRv6_Analysis_Results.xlsx")

    config = state["config"]
    figure_workbook = new_workbook()
    blocks = FD.build_figure_blocks(
        state["coverage"], state["visibility"], state["attribution"], state["changes"],
        state["trace"], state["claims_scope"], state["transitions_scope"],
        state["delivery"], config)
    sheet = figure_workbook.create_sheet("FIGURE_INDEX")
    row = write_table(sheet, FD.figure_index(blocks), 1, "Figure index")
    write_table(sheet, FD.unsupported_figures(state["coverage"], state["trace"]), row,
                "Not supported by this evidence")
    for block in blocks:
        name = block.figure_id.replace("-", "_")[:31]
        write_table(figure_workbook.create_sheet(name), block.table, 1,
                    f"{block.figure_id} - {block.title}",
                    f"X: {block.x_axis}  |  Y: {block.y_axis}  |  Unit: {block.unit}"
                    + (f"  |  {block.note}" if block.note else ""))
    figure_path = save(figure_workbook, output_dir / "SRv6_Figure_Data.xlsx")

    table_workbook = new_workbook()
    table_blocks = FD.build_table_blocks(
        state["matrix"], parameter_applicability_table(config), state["transitions_scope"],
        state["claims_scope"], state["coverage"], state["visibility"], state["attribution"],
        state["trace"], state["delivery"], state["changes"])
    for block in table_blocks:
        name = block.figure_id.replace("-", "_")[:31]
        write_table(table_workbook.create_sheet(name), block.table, 1,
                    f"{block.figure_id} - {block.title}")
    table_path = save(table_workbook, output_dir / "SRv6_Table_Data.xlsx")

    dictionary_workbook = new_workbook()
    write_table(dictionary_workbook.create_sheet("DATA_DICTIONARY"),
                data_dictionary(config), 1, "Data dictionary")
    write_table(dictionary_workbook.create_sheet("PARAMETER_APPLICABILITY"),
                parameter_applicability_table(config), 1, "Parameter applicability")
    write_table(dictionary_workbook.create_sheet("CLAIM_TYPES"),
                claim_type_table(config), 1, "Claim inventory")
    docs = Path(arguments.output_dir).parent / "docs"
    dictionary_path = save(dictionary_workbook, docs / "DATA_DICTIONARY.xlsx")

    errors = state["dq"][state["dq"]["status"].eq("ERROR")]
    warnings = pd.concat([
        state["dq"][state["dq"]["status"].eq("WARNING")],
        state["sanity"][state["sanity"]["status"].eq("WARNING")],
    ])

    print()
    print(f"  claims classified      : {len(state['claims'])} "
          f"({len(state['claims_scope'])} in scope)")
    print(f"  state transitions      : {len(state['transitions'])}")
    print(f"  journeys reconstructed : {len(state['journeys_summary'])}")
    print(f"  data-quality errors    : {len(errors)}")
    print(f"  warnings for review    : {len(warnings)}")
    for _, warning in warnings.iterrows():
        print(f"      {warning['check_id']}: {warning['description']}")
    print()
    for path in (main_path, figure_path, table_path, dictionary_path):
        print(f"  wrote {path}")
    return 1 if len(errors) else 0


if __name__ == "__main__":
    raise SystemExit(main())
