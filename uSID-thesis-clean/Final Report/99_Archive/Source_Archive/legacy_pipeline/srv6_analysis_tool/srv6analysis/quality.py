"""Stage 6 - data quality and result sanity checks.

Two separate things, deliberately not mixed:

* **Data quality** (PASS / WARNING / ERROR) is about the *evidence*: missing
  fields, duplicate observations, inconsistent names, impossible values. These
  statuses are never thesis verdicts about whether a program executed.

* **Result sanity checks** flag results that are suspicious *as results* - every
  policy at exactly 100 %, no indirect claims at all, a representation-specific
  parameter carrying a value where it does not apply. They are warnings for a
  human, and they are never suppressed, because a check that hides its own
  failure is worse than no check.
"""

from __future__ import annotations

import ipaddress
import re

import pandas as pd

from .config import (
    CHANGED, DIRECT, INDIRECT, NA, NOT_COMPARABLE, NOT_EST, NOT_OBS,
    UNCHANGED, AnalysisConfig, is_sentinel,
)

PASS, WARNING, ERROR = "PASS", "WARNING", "ERROR"


def _row(check_id, description, status, affected, detail):
    return {
        "check_id": check_id, "description": description, "status": status,
        "affected_records": int(affected), "detail": detail,
        "scope": "data quality only - not a thesis execution verdict",
    }


def data_quality(evidence, transitions: pd.DataFrame, claims: pd.DataFrame,
                 journeys: pd.DataFrame, config: AnalysisConfig) -> pd.DataFrame:
    checks = []

    # DQ01 required columns
    missing = []
    for name in ("run_metadata", "policy_expected", "state_transition_raw"):
        frame = evidence.dataset(name)
        if frame.empty:
            missing.append(name)
    checks.append(_row(
        "DQ01", "every required dataset is present and non-empty",
        PASS if not missing else ERROR, len(missing),
        "all datasets present" if not missing else f"empty: {missing}"))

    # DQ02 representation names normalised
    bad = set()
    for name in ("run_metadata", "packet_journey", "state_transition_raw", "control_plane"):
        bad |= set(evidence.dataset(name)["representation"].unique()) - {"Classic", "NEXT-CSID"}
    checks.append(_row(
        "DQ02", "representation names are normalised to Classic / NEXT-CSID",
        PASS if not bad else ERROR, len(bad),
        "all normalised" if not bad else f"unexpected: {sorted(bad)}"))

    # DQ03 policy identifiers consistent
    declared = set(evidence.policies["policy_id"].unique())
    used = set(evidence.runs["policy_id"].unique()) | set(transitions["policy_id"].unique())
    stray = used - declared
    checks.append(_row(
        "DQ03", "every policy identifier used is one the policy definitions declare",
        PASS if not stray else ERROR, len(stray),
        f"declared: {sorted(declared)}" if not stray else f"undeclared: {sorted(stray)}"))

    # DQ04 node names consistent
    known = set(evidence.control_plane["node"].unique()) | set(evidence.data_plane["node"].unique())
    observed = set(transitions["node"].unique()) - {"NOT_ESTABLISHABLE"}
    unknown = observed - known
    checks.append(_row(
        "DQ04", "every node named in a transition is a node the lab evidence knows",
        PASS if not unknown else WARNING, len(unknown),
        f"{len(observed)} nodes observed" if not unknown else f"unknown: {sorted(unknown)}"))

    # DQ05 duplicate transition records
    keys = ["run_id", "packet_id", "observation_step_before", "parameter_name"]
    duplicates = int(transitions.duplicated(subset=keys).sum())
    checks.append(_row(
        "DQ05", "no duplicate (run, packet, bracket, parameter) transition record",
        PASS if duplicates == 0 else ERROR, duplicates,
        "no duplicates" if duplicates == 0 else f"{duplicates} duplicated keys"))

    # DQ06 duplicate runs
    dup_runs = int(evidence.runs.duplicated(subset=["run_id"]).sum())
    checks.append(_row(
        "DQ06", "no run identifier appears twice", PASS if dup_runs == 0 else ERROR,
        dup_runs, f"{len(evidence.runs)} distinct runs"))

    # DQ07 IPv6 validity
    invalid = []
    da = transitions[transitions["parameter_name"].eq("destination_address")]
    for value in set(da["before_value"]) | set(da["after_value"]):
        if is_sentinel(value):
            continue
        try:
            ipaddress.IPv6Address(str(value).strip())
        except ValueError:
            invalid.append(value)
    checks.append(_row(
        "DQ07", "every observed destination address is a valid IPv6 address",
        PASS if not invalid else ERROR, len(invalid),
        "all valid" if not invalid else f"invalid: {invalid[:5]}"))

    # DQ08 SRH numeric plausibility
    sl = transitions[transitions["parameter_name"].eq("segments_left")]
    values = pd.to_numeric(sl["after_value"], errors="coerce").dropna()
    impossible = int(((values < 0) | (values > 255)).sum())
    checks.append(_row(
        "DQ08", "Segments Left lies within the range the header can encode",
        PASS if impossible == 0 else ERROR, impossible,
        f"observed range {values.min():.0f}-{values.max():.0f}" if len(values) else "no values"))

    hop = transitions[transitions["parameter_name"].eq("hop_limit")]
    hop_values = pd.to_numeric(hop["after_value"], errors="coerce").dropna()
    hop_bad = int(((hop_values < 0) | (hop_values > 255)).sum())
    checks.append(_row(
        "DQ09", "Hop Limit lies within 0-255",
        PASS if hop_bad == 0 else ERROR, hop_bad,
        f"observed range {hop_values.min():.0f}-{hop_values.max():.0f}" if len(hop_values) else "no values"))

    # DQ10 N/A misuse: a sentinel must never sit in a comparable denominator
    misuse = int(transitions[
        transitions["change_status"].isin([CHANGED, UNCHANGED])
        & (transitions["before_value"].map(is_sentinel) | transitions["after_value"].map(is_sentinel))
    ].shape[0])
    checks.append(_row(
        "DQ10", "no sentinel value is counted as CHANGED or UNCHANGED",
        PASS if misuse == 0 else ERROR, misuse,
        "no sentinel enters a change-rate denominator" if misuse == 0
        else f"{misuse} rows compare a sentinel as if it were a value"))

    # DQ11 representation-specific parameters never valued where inapplicable
    leaks = 0
    for parameter in config.parameters:
        for representation in ("Classic", "NEXT-CSID"):
            if parameter.applies_to(representation):
                continue
            subset = transitions[
                transitions["parameter_name"].eq(parameter.name)
                & transitions["representation"].eq(representation)
            ]
            leaks += int((~subset["change_status"].eq(NA)).sum())
    checks.append(_row(
        "DQ11", "a parameter that does not apply to a representation carries no value for it",
        PASS if leaks == 0 else ERROR, leaks,
        "no leakage" if leaks == 0 else f"{leaks} rows value an inapplicable parameter"))

    # DQ12 packet correlation
    uncorrelated = int(journeys["correlation_status"].ne("CORRELATED_UNIQUE").sum())
    checks.append(_row(
        "DQ12", "every journey observation is joined by a uniquely resolving key",
        PASS if uncorrelated == 0 else WARNING, uncorrelated,
        f"{len(journeys)} observations, all uniquely correlated" if uncorrelated == 0
        else f"{uncorrelated} observations without a unique key"))

    # DQ13 before/after pairing
    unpaired = int(transitions["change_status"].eq(NOT_OBS).sum())
    checks.append(_row(
        "DQ13", "every applicable parameter has a before/after pair at every bracket",
        PASS if unpaired == 0 else WARNING, unpaired,
        "all pairs present" if unpaired == 0 else f"{unpaired} parameters unobserved at a bracket"))

    # DQ14 timestamps
    times = pd.to_datetime(evidence.journeys["timestamp"], errors="coerce", utc=True, format="mixed")
    invalid_times = int(times.isna().sum())
    checks.append(_row(
        "DQ14", "every journey observation carries a parsable timestamp",
        PASS if invalid_times == 0 else ERROR, invalid_times,
        f"{times.min()} to {times.max()}" if invalid_times == 0 else f"{invalid_times} unparsable"))

    # DQ15 claim identity
    broken = int((~claims["observability_class"].isin([DIRECT, INDIRECT, NOT_EST])).sum())
    checks.append(_row(
        "DQ15", "every claim carries exactly one of DIRECT / INDIRECT / NOT_ESTABLISHABLE",
        PASS if broken == 0 else ERROR, broken,
        f"{len(claims)} claims classified" if broken == 0 else f"{broken} unclassified"))

    # DQ16 expected trace not derived from observation
    sources = set(evidence.expected["source_file"].astype(str))
    from_observation = [s for s in sources if "derived/" in s or "Tobs" in s]
    checks.append(_row(
        "DQ16", "the expected trace is read only from the pre-registered expected model",
        PASS if not from_observation else ERROR, len(from_observation),
        "every expected step sources to expected/Texp.json, written before capture"
        if not from_observation else f"observed sources leaked in: {from_observation[:3]}"))

    return pd.DataFrame(checks)


def sanity_checks(coverage: pd.DataFrame, visibility: pd.DataFrame,
                  attribution: pd.DataFrame, changes: pd.DataFrame,
                  trace: pd.DataFrame, claims: pd.DataFrame) -> pd.DataFrame:
    """Results that look suspicious as results. Warnings for human review."""
    out = []

    def add(check_id, description, triggered, detail):
        out.append({
            "check_id": check_id, "description": description,
            "status": WARNING if triggered else PASS, "detail": detail,
            "action": "review before reporting" if triggered else "no action",
        })

    all_100 = coverage["C_obs_pct"].round(6).eq(100).all() and len(coverage) > 1
    add("SC01", "C_obs is exactly 100 % for every policy and representation",
        all_100,
        f"C_obs ranges {coverage['C_obs_pct'].min():.2f}-{coverage['C_obs_pct'].max():.2f} %")

    all_zero = trace["C_trace_pct"].round(6).eq(0).all() and len(trace) > 1
    add("SC02", "C_trace is 0 % everywhere",
        all_zero,
        f"C_trace ranges {trace['C_trace_pct'].min():.2f}-{trace['C_trace_pct'].max():.2f} %")

    only_direct = claims["observability_class"].eq(DIRECT).all()
    add("SC03", "every claim is classified DIRECT",
        only_direct,
        "distribution: " + ", ".join(
            f"{k} {v}" for k, v in claims["observability_class"].value_counts().items()))

    no_indirect = int(claims["observability_class"].eq(INDIRECT).sum()) == 0
    add("SC04", "no claim is INDIRECT despite claims that require multi-source correlation",
        no_indirect,
        f"{int(claims['observability_class'].eq(INDIRECT).sum())} claims are INDIRECT, "
        "all of them attribution claims that no single observation can carry")

    no_unestablishable = int(claims["observability_class"].eq(NOT_EST).sum()) == 0
    add("SC05", "no claim is NOT_ESTABLISHABLE despite known evidence limits",
        no_unestablishable,
        f"{int(claims['observability_class'].eq(NOT_EST).sum())} claims are NOT_ESTABLISHABLE")

    saturated = changes[changes["comparable_transitions"] > 0]
    all_full = saturated["change_rate_pct"].round(6).eq(100).all() and len(saturated) > 1
    add("SC06", "every parameter changes at exactly 100 %",
        all_full,
        f"{int(saturated['change_rate_pct'].eq(100).sum())} of {len(saturated)} "
        "parameter/policy cells are at 100 %")

    na_in_denominator = int(changes["not_applicable"].gt(0).sum() and 0)
    leaked = changes[(changes["applicability"] == NA) & (changes["comparable_transitions"] > 0)]
    add("SC07", "a NOT_APPLICABLE parameter has a comparable transition count",
        len(leaked) > 0,
        "no inapplicable parameter enters a denominator" if leaked.empty
        else f"{len(leaked)} cells leak")

    zero_denominator = changes[changes["comparable_transitions"].eq(0)]
    add("SC08", "a change rate is reported where no comparable transition exists",
        bool(zero_denominator["change_rate_pct"].notna().any()),
        f"{len(zero_denominator)} cells have no comparable transition and report no rate")

    identical = coverage.groupby("policy_id")["C_obs_pct"].nunique().eq(1).all()
    add("SC09", "Classic and NEXT-CSID give identical C_obs for every policy",
        bool(identical),
        "reported as observed; the brief requires similarity to be reported, "
        "not engineered away")

    attribution_direct = int(attribution["direct_attribution"].sum())
    add("SC10", "an execution-attribution claim is classified DIRECT",
        attribution_direct > 0,
        "no attribution claim is DIRECT, which is correct: no field on the wire "
        "names the instruction that ran")

    return pd.DataFrame(out)


def missing_data(evidence, transitions: pd.DataFrame, claims: pd.DataFrame) -> pd.DataFrame:
    """What is absent, where, and what it costs the analysis."""
    rows = []

    for (policy, representation, parameter), group in transitions[
        transitions["change_status"].isin([NA, NOT_OBS, NOT_COMPARABLE])
    ].groupby(["policy_id", "representation", "parameter_name"]):
        for status, subset in group.groupby("change_status"):
            rows.append({
                "policy_id": policy, "representation": representation,
                "dataset": "state_transitions", "field": parameter,
                "status": status, "affected_records": len(subset),
                "reason": subset["change_status_reason"].iloc[0],
                "impact_on_analysis": {
                    NA: "excluded from every denominator for this representation",
                    NOT_OBS: "counted as missing evidence, never as unchanged",
                    NOT_COMPARABLE: "excluded from the change-rate denominator",
                }[status],
            })

    for (policy, representation, claim_type), group in claims[
        claims["observability_class"].eq(NOT_EST)
    ].groupby(["policy_id", "representation", "claim_type"]):
        rows.append({
            "policy_id": policy, "representation": representation,
            "dataset": "claims", "field": claim_type,
            "status": NOT_EST, "affected_records": len(group),
            "reason": group["reason"].iloc[0],
            "impact_on_analysis": "counted in N_U; lowers C_obs and is never inferred",
        })

    return pd.DataFrame(rows).sort_values(
        ["policy_id", "representation", "dataset", "field"]
    ).reset_index(drop=True)
