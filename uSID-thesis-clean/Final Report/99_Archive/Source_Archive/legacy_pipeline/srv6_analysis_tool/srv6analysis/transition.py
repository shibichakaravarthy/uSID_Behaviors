"""Stage 3 - state transitions.

BEFORE -> NODE PROCESSING INTERVAL -> AFTER, one row per (bracket, parameter).

This stage carries the correction the previous implementation most needed. It
distinguishes five statuses, and only two of them are comparable:

    CHANGED         both sides observed, values differ
    UNCHANGED       both sides observed, values identical
    NOT_APPLICABLE  the parameter does not exist under this representation, or
                    does not exist on either side of this bracket
    NOT_OBSERVED    the parameter is applicable but no evidence records it
    NOT_COMPARABLE  the parameter exists on one side only - an applicability
                    boundary such as encapsulation or decapsulation, which is a
                    change in the *packet structure*, not a change in the value
                    of that parameter

Counting a value -> NOT_APPLICABLE crossing as a change inflates change rates
and makes a Classic run appear to have a uSID carrier that "did not change".
Neither crossing enters any denominator here.

Observation is kept separate from interpretation. A row states that the
Destination Address went from one value to another. It does not state that an
instruction executed; that claim is built, with its own evidence requirements,
in ``observability.py``.
"""

from __future__ import annotations

import pandas as pd

from .config import (
    CHANGED, NA, NOT_COMPARABLE, NOT_OBS, UNCHANGED,
    AnalysisConfig, is_sentinel,
)
from .correlation import BRACKET_KEYS
from .extraction import Evidence

_STATUS_REASONS = {
    CHANGED: "both sides observed and the values differ",
    UNCHANGED: "both sides observed and the values are identical",
    NOT_COMPARABLE: (
        "the parameter is present on one side of the bracket only; this is an "
        "applicability boundary (encapsulation or decapsulation), not a change "
        "of the parameter's value, and it is excluded from the denominator"
    ),
    NA: "the parameter does not exist in this representation at this bracket",
    NOT_OBS: "the parameter is applicable here but no observation records it",
}


def _status(before, after) -> str:
    before_absent, after_absent = is_sentinel(before), is_sentinel(after)
    if before_absent and after_absent:
        return NA
    if before_absent != after_absent:
        return NOT_COMPARABLE
    return UNCHANGED if str(before).strip() == str(after).strip() else CHANGED


def build_transitions(evidence: Evidence, brackets: pd.DataFrame,
                      config: AnalysisConfig) -> pd.DataFrame:
    """Per-bracket, per-parameter transition records with corrected statuses."""
    raw = evidence.transitions_raw.copy()

    known = {p.transition_name for p in config.parameters if p.transition_name}
    unknown = set(raw["parameter"].unique()) - known
    if unknown:
        raise ValueError(
            f"transition parameters absent from config/parameters.yaml: {sorted(unknown)}. "
            "Applicability must be declared, not inferred."
        )

    raw["parameter_name"] = raw["parameter"].map(
        {p.transition_name: p.name for p in config.parameters if p.transition_name}
    )
    raw["parameter_group"] = raw["parameter_name"].map(
        {p.name: p.group for p in config.parameters}
    )
    raw["parameter_kind"] = raw["parameter_name"].map(
        {p.name: p.kind for p in config.parameters}
    )

    applicable = {
        (p.name, representation): p.applies_to(representation)
        for p in config.parameters
        for representation in ("Classic", "NEXT-CSID")
    }
    raw["applicable"] = [
        applicable.get((name, rep), False)
        for name, rep in zip(raw["parameter_name"], raw["representation"])
    ]

    statuses = []
    for before, after, is_applicable in zip(
        raw["before_value"], raw["after_value"], raw["applicable"]
    ):
        statuses.append(_status(before, after) if is_applicable else NA)
    raw["change_status"] = statuses
    raw["change_status_reason"] = raw["change_status"].map(_STATUS_REASONS)
    raw.loc[~raw["applicable"], "change_status_reason"] = (
        "the parameter is not applicable to this representation and is excluded "
        "from every denominator for it"
    )

    # Numeric delta, only where a magnitude exists on both sides (FORMULAS section 10:
    # an address has no magnitude, so no percentage of one is computed).
    before_num = pd.to_numeric(raw["before_value"], errors="coerce")
    after_num = pd.to_numeric(raw["after_value"], errors="coerce")
    numeric_row = raw["parameter_kind"].eq("numeric") & raw["change_status"].isin(
        [CHANGED, UNCHANGED]
    )
    raw["delta"] = (after_num - before_num).where(numeric_row)
    raw["delta_pct"] = (
        (after_num - before_num) / before_num * 100
    ).where(numeric_row & before_num.ne(0))

    # The extraction's own change flag is retained so the correction is auditable
    # rather than asserted.
    raw["change_observed_as_extracted"] = raw["change_observed"]
    raw["correction_applied"] = (
        (raw["change_observed"].eq("yes") & raw["change_status"].ne(CHANGED))
        | (raw["change_observed"].eq("no") & raw["change_status"].eq(CHANGED))
    ).map({True: "yes", False: "no"})

    attribution = brackets.set_index(BRACKET_KEYS)[
        ["node_attribution", "node_attribution_reason",
         "control_plane_evidence", "data_plane_evidence"]
    ]
    raw_indexed = raw.copy()
    raw_indexed.loc[raw_indexed["node_attribution_method"].ne(
        "declared topology: the two observation-point links share exactly one node"
    ), "node"] = "NOT_ESTABLISHABLE"
    out = raw_indexed.merge(
        attribution.reset_index(), on=BRACKET_KEYS, how="left"
    )

    columns = [
        "policy_id", "representation", "representation_original", "run_id",
        "packet_id", "probe_direction", "node", "node_attribution",
        "node_attribution_reason", "observation_step_before", "observation_step_after",
        "observation_point_before", "observation_point_after",
        "parameter_name", "parameter_group", "parameter_kind", "applicable",
        "before_value", "after_value", "change_status", "change_status_reason",
        "delta", "delta_pct", "change_observed_as_extracted", "correction_applied",
        "control_plane_evidence", "data_plane_evidence",
        "source_before", "source_after",
    ]
    return out[columns].reset_index(drop=True)


def add_not_observed_rows(transitions: pd.DataFrame, brackets: pd.DataFrame,
                          config: AnalysisConfig) -> pd.DataFrame:
    """Emit an explicit NOT_OBSERVED row for every applicable parameter that the
    evidence does not record at a bracket.

    Without this, a parameter that was never captured would simply be absent and
    would silently shrink the denominator instead of being reported as missing.
    """
    present = set(
        zip(transitions["run_id"], transitions["packet_id"],
            transitions["observation_step_before"], transitions["parameter_name"])
    )
    rows = []
    for bracket in brackets.itertuples(index=False):
        for parameter in config.applicable(bracket.representation):
            key = (bracket.run_id, bracket.packet_id,
                   bracket.observation_step_before, parameter.name)
            if key in present:
                continue
            rows.append({
                "policy_id": bracket.policy_id,
                "representation": bracket.representation,
                "representation_original": bracket.representation_original,
                "run_id": bracket.run_id,
                "packet_id": bracket.packet_id,
                "probe_direction": bracket.probe_direction,
                "node": bracket.node,
                "node_attribution": bracket.node_attribution,
                "node_attribution_reason": bracket.node_attribution_reason,
                "observation_step_before": bracket.observation_step_before,
                "observation_step_after": bracket.observation_step_after,
                "observation_point_before": bracket.observation_point_before,
                "observation_point_after": bracket.observation_point_after,
                "parameter_name": parameter.name,
                "parameter_group": parameter.group,
                "parameter_kind": parameter.kind,
                "applicable": True,
                "before_value": NOT_OBS,
                "after_value": NOT_OBS,
                "change_status": NOT_OBS,
                "change_status_reason": _STATUS_REASONS[NOT_OBS],
                "delta": None,
                "delta_pct": None,
                "change_observed_as_extracted": NOT_OBS,
                "correction_applied": "no",
                "control_plane_evidence": bracket.control_plane_evidence,
                "data_plane_evidence": bracket.data_plane_evidence,
                "source_before": NOT_OBS,
                "source_after": NOT_OBS,
            })
    if not rows:
        return transitions
    return pd.concat([transitions, pd.DataFrame(rows)], ignore_index=True)
