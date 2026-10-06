"""Stage 7 - figure and table source data.

No figure is drawn here, and none is drawn anywhere else in this tool. This
stage lays out the numbers as clean rectangular blocks so that a block can be
selected in Excel and turned into a chart with Insert > Chart, without any
further calculation.

Each block is preceded by a header row naming the figure, its axes and its
unit, and a figure is only emitted when the evidence supports it. Blocks the
data cannot justify are listed in the index with the reason they are absent
rather than filled with zeroes.
"""

from __future__ import annotations

import pandas as pd

from .config import DIRECT, INDIRECT, NOT_EST, NA, AnalysisConfig

CLASSIC, NEXT_CSID = "Classic", "NEXT-CSID"


class Block:
    """One selectable rectangle of numbers, with its own caption."""

    def __init__(self, figure_id, title, x_axis, y_axis, unit, table: pd.DataFrame,
                 note: str = ""):
        self.figure_id = figure_id
        self.title = title
        self.x_axis = x_axis
        self.y_axis = y_axis
        self.unit = unit
        self.table = table
        self.note = note


def _pivot(frame, index, columns, values):
    out = frame.pivot_table(index=index, columns=columns, values=values, aggfunc="mean")
    out = out.reindex(columns=[c for c in (CLASSIC, NEXT_CSID) if c in out.columns])
    return out.reset_index()


def build_figure_blocks(coverage, visibility, attribution, changes, trace,
                        claims, transitions, delivery, config: AnalysisConfig) -> list[Block]:
    blocks: list[Block] = []

    # FIG-01 observability coverage, Classic vs NEXT-CSID, across policies
    table = _pivot(coverage, "policy_id", "representation", "C_obs_pct")
    blocks.append(Block(
        "FIG-01", "Observability coverage C_obs, Classic vs NEXT-CSID, P1-P5",
        "Policy", "C_obs (%)", "percent", table,
        "C_obs = (N_D + N_I) / N_required. Both series share one denominator "
        "definition, so the columns are directly comparable."))

    # FIG-02 D / I / U composition per policy and representation
    composition = coverage.assign(
        series=coverage["policy_id"] + " " + coverage["representation"]
    )[["series", "C_D_pct", "C_I_pct", "C_U_pct"]].rename(columns={
        "C_D_pct": "Direct", "C_I_pct": "Indirect", "C_U_pct": "Not establishable"})
    blocks.append(Block(
        "FIG-02", "Direct / Indirect / Not establishable composition",
        "Policy and representation", "Share of required claims (%)", "percent",
        composition, "Stacked column; the three series sum to 100 % by construction."))

    # FIG-03 parameter visibility across policies
    visible = visibility[visibility["applicable_observations"] > 0]
    table = visible.pivot_table(
        index="parameter", columns=["policy_id", "representation"],
        values="visibility_pct", aggfunc="mean")
    table.columns = [f"{p} {r}" for p, r in table.columns]
    blocks.append(Block(
        "FIG-03", "Parameter visibility V_p across policies",
        "Parameter", "Visibility (%)", "percent", table.reset_index(),
        "An empty cell means the parameter does not apply to that representation. "
        "It is not a zero and must not be plotted as one."))

    # FIG-04 execution attribution across policies
    exec_only = attribution[attribution["program_claim"].eq("EXEC_ATTRIBUTION")]
    table = _pivot(exec_only, "policy_id", "representation", "attribution_pct")
    blocks.append(Block(
        "FIG-04", "Execution attribution A_p across policies",
        "Policy", "Attribution (%)", "percent", table,
        "Separate from FIG-03 by design: a parameter can be fully visible while "
        "the instruction that changed it is not attributable."))

    # FIG-05 parameter change-rate matrix
    matrix = changes[changes["comparable_transitions"] > 0].pivot_table(
        index="parameter", columns=["policy_id", "representation"],
        values="change_rate_pct", aggfunc="mean")
    matrix.columns = [f"{p} {r}" for p, r in matrix.columns]
    blocks.append(Block(
        "FIG-05", "Parameter change rate matrix (heatmap source)",
        "Policy and representation", "Parameter", "percent", matrix.reset_index(),
        "Denominator excludes NOT_APPLICABLE, NOT_OBSERVED and NOT_COMPARABLE. "
        "Blank cells are inapplicable, not zero."))

    # FIG-06 execution-state evolution across nodes, one series per parameter
    for representation in (CLASSIC, NEXT_CSID):
        subset = transitions[
            transitions["representation"].eq(representation)
            & transitions["policy_id"].eq("P5")
            & transitions["change_status"].isin(["CHANGED", "UNCHANGED"])
        ]
        if subset.empty:
            continue
        evolution = subset.pivot_table(
            index="observation_step_before", columns="parameter_name",
            values="after_value", aggfunc="first")
        blocks.append(Block(
            f"FIG-06{'a' if representation == CLASSIC else 'b'}",
            f"Execution-state evolution across observation points, P5 {representation}",
            "Observation step", "Observed value", "mixed", evolution.reset_index(),
            "P5 is used because it is the longest program and therefore shows the "
            "most steps. Values are categorical for addresses and numeric for counters."))

    # FIG-07 Classic vs NEXT-CSID state evolution, common parameters only
    common = [p.name for p in config.common_parameters()]
    subset = transitions[
        transitions["policy_id"].eq("P5")
        & transitions["parameter_name"].isin(common)
        & transitions["change_status"].isin(["CHANGED", "UNCHANGED"])
    ]
    if not subset.empty:
        side = subset.pivot_table(
            index=["parameter_name", "observation_step_before"],
            columns="representation", values="after_value", aggfunc="first")
        blocks.append(Block(
            "FIG-07", "Classic vs NEXT-CSID observed state, common parameters, P5",
            "Parameter and observation step", "Observed value", "mixed",
            side.reset_index(),
            "Only parameters applicable to both representations appear here. "
            "Carrier and active uSID are Classic-inapplicable and are reported in FIG-03."))

    # FIG-08 multi-point evidence availability per node
    per_node = claims.groupby(["node", "observability_class"]).size().unstack(fill_value=0)
    for column in (DIRECT, INDIRECT, NOT_EST):
        if column not in per_node.columns:
            per_node[column] = 0
    per_node = per_node[[DIRECT, INDIRECT, NOT_EST]].rename(columns={
        DIRECT: "Direct", INDIRECT: "Indirect", NOT_EST: "Not establishable"})
    blocks.append(Block(
        "FIG-08", "Claim classification by observed node",
        "Node", "Claims", "count", per_node.reset_index(),
        "Shows where in the topology attribution succeeds and where it does not."))

    # FIG-09 trace coverage across policies
    table = _pivot(trace, "policy_id", "representation", "C_trace_pct")
    blocks.append(Block(
        "FIG-09", "Trace coverage C_trace across policies",
        "Policy", "C_trace (%)", "percent", table,
        "Matching rule C1-C6 is stated in the TRACE_COVERAGE sheet. A step is not "
        "matched merely because a similar field value exists somewhere."))

    # FIG-09b why steps were not matched
    outcome = trace[["policy_id", "representation", "N_matched_steps",
                     "N_evidence_missing", "N_rule_contradicted"]].copy()
    outcome["series"] = outcome["policy_id"] + " " + outcome["representation"]
    blocks.append(Block(
        "FIG-09b", "Expected-step outcomes: matched, evidence missing, rule contradicted",
        "Policy and representation", "Expected steps", "count",
        outcome[["series", "N_matched_steps", "N_evidence_missing", "N_rule_contradicted"]],
        "Separates a limit of the capture plan from a contradiction of the declared "
        "model. C_trace alone cannot distinguish the two."))

    # FIG-10 delivery counters, only if measured
    measured = delivery[delivery["packets_sent"].notna()]
    if not measured.empty:
        table = measured.assign(
            series=measured["policy_id"] + " " + measured["representation"]
        )[["series", "fault_condition", "packets_sent", "packets_received",
           "packet_delivery_ratio_pct"]]
        blocks.append(Block(
            "FIG-10", "Delivery counters by run (context only)",
            "Policy and representation", "Packets / ratio", "count and percent", table,
            "The thesis excludes delivery from execution evidence (section 4.1). "
            "Plot only as context, never as evidence that an instruction ran."))

    return blocks


def figure_index(blocks: list[Block]) -> pd.DataFrame:
    rows = [{
        "Figure_ID": b.figure_id, "Figure_Title": b.title, "X_axis": b.x_axis,
        "Y_axis": b.y_axis, "Unit": b.unit, "Rows": len(b.table),
        "Series": ", ".join(str(c) for c in b.table.columns[1:]),
        "Note": b.note, "Status": "supported by evidence",
    } for b in blocks]
    return pd.DataFrame(rows)


def unsupported_figures(coverage, trace) -> pd.DataFrame:
    """Figures the brief proposes that this evidence cannot justify."""
    rows = []
    if trace["run_id"].nunique() == len(trace):
        rows.append({
            "Figure_ID": "FIG-XX", "Figure_Title": "Variability across repeated runs",
            "Status": "NOT SUPPORTED",
            "Reason": (
                "each condition was run once (r = 1). Eq. 4.14 is undefined at r = 1 "
                "and a single measurement carries no dispersion, so no error bars, "
                "confidence intervals or standard deviations are produced"
            ),
        })
    rows.append({
        "Figure_ID": "FIG-YY", "Figure_Title": "Throughput / latency comparison",
        "Status": "NOT SUPPORTED",
        "Reason": (
            "timing-dependent quantities are excluded from the experimental design "
            "(thesis sections 4.1 and 4.10.4); none was measured, and none is estimated"
        ),
    })
    rows.append({
        "Figure_ID": "FIG-ZZ",
        "Figure_Title": "Single-point versus multi-point observability difference",
        "Status": "NOT SUPPORTED",
        "Reason": (
            "the one-point observation condition was withdrawn from the study, so the "
            "pair Eq. 4.17 is defined over does not exist in the archive. The "
            "controlled-fault run with a removed observation point is the nearest "
            "available evidence and is reported in its own block instead"
        ),
    })
    return pd.DataFrame(rows)


def build_table_blocks(matrix, applicability, transitions, claims, coverage,
                       visibility, attribution, trace, delivery, changes) -> list[Block]:
    """Thesis tables 1-10, as data."""
    blocks = []
    blocks.append(Block("TAB-01", "Experiment matrix", "", "", "", matrix))
    blocks.append(Block("TAB-02", "Parameter applicability", "", "", "", applicability))

    observed_transitions = (
        transitions[transitions["change_status"].isin(["CHANGED", "UNCHANGED"])]
        .groupby(["policy_id", "representation", "node", "parameter_name"])
        .agg(before=("before_value", "first"), after=("after_value", "first"),
             status=("change_status", "first"), observations=("packet_id", "nunique"))
        .reset_index()
    )
    blocks.append(Block("TAB-03", "Observed parameter transitions", "", "", "",
                        observed_transitions))

    evidence_per_claim = (
        claims.groupby(["claim_type", "evidence_control_plane", "evidence_data_plane",
                        "evidence_pcap_in", "evidence_pcap_out", "evidence_multi_point",
                        "observability_class"])
        .size().reset_index(name="claims")
    )
    blocks.append(Block("TAB-04", "Evidence sources per claim", "", "", "",
                        evidence_per_claim))
    blocks.append(Block("TAB-05", "Direct / Indirect / Not establishable results", "", "", "",
                        coverage))
    blocks.append(Block("TAB-06", "Parameter visibility", "", "", "", visibility))
    blocks.append(Block("TAB-07", "Execution attribution", "", "", "", attribution))
    blocks.append(Block("TAB-08", "Trace coverage", "", "", "",
                        trace.drop(columns=["matching_rule"], errors="ignore")))

    comparison = coverage.pivot_table(
        index="policy_id", columns="representation",
        values=["C_obs_pct", "C_D_pct", "C_I_pct", "C_U_pct"])
    comparison.columns = [f"{a} {b}" for a, b in comparison.columns]
    blocks.append(Block("TAB-09", "Classic vs NEXT-CSID comparison", "", "", "",
                        comparison.reset_index()))
    blocks.append(Block("TAB-10", "Delivery counters (context, not execution evidence)",
                        "", "", "", delivery))
    blocks.append(Block("TAB-11", "Parameter change rates", "", "", "", changes))
    return blocks
