"""Stage 5 - metrics.

Parameter visibility, execution attribution, observability coverage, trace
coverage, parameter change rates, structural size control and delivery
counters. Numerator and denominator are kept on every row so that each
percentage in the workbook can be re-derived by hand.

The two coverage families are deliberately NOT combined:

    V_p = directly observed / applicable observations       (visibility)
    A_p = uniquely attributable / applicable claims          (attribution)

A parameter can be perfectly visible while the instruction that changed it is
not attributable at all. Averaging the two would hide exactly the result the
study is about.
"""

from __future__ import annotations

import ipaddress
import re

import pandas as pd

from .config import (
    CHANGED, DIRECT, INDIRECT, NA, NOT_COMPARABLE, NOT_EST, NOT_OBS,
    UNCHANGED, AnalysisConfig, FORWARD_TOKEN, is_sentinel,
)
from .observability import FIRST_EXECUTION_STEP

UNCONSTRAINED = "UNCONSTRAINED"
CLASSIC_NAME = "Classic"


# ---------------------------------------------------------------------------
# Parameter visibility (brief section 24)
# ---------------------------------------------------------------------------

def parameter_visibility(claims: pd.DataFrame) -> pd.DataFrame:
    """V_p per (policy, representation, parameter), over PARAM_STATE claims.

    NOT_APPLICABLE observations never reach this table: a claim is only emitted
    for a parameter the representation defines, so the denominator is already
    free of them.
    """
    subset = claims[claims["claim_type"].eq("PARAM_STATE")]
    rows = []
    for (policy, representation, parameter), group in subset.groupby(
        ["policy_id", "representation", "parameter"]
    ):
        applicable = len(group)
        direct = int(group["observability_class"].eq(DIRECT).sum())
        indirect = int(group["observability_class"].eq(INDIRECT).sum())
        not_established = int(group["observability_class"].eq(NOT_EST).sum())
        rows.append({
            "policy_id": policy,
            "representation": representation,
            "parameter": parameter,
            "applicable_observations": applicable,
            "directly_observed": direct,
            "indirectly_established": indirect,
            "not_observed": not_established,
            "visibility_pct": 100 * direct / applicable if applicable else None,
        })
    return pd.DataFrame(rows).sort_values(
        ["policy_id", "representation", "parameter"]
    ).reset_index(drop=True)


def parameter_visibility_not_applicable(config: AnalysisConfig,
                                        policies: list[str]) -> pd.DataFrame:
    """Explicit NOT_APPLICABLE rows, so a reader can see that a parameter was
    excluded rather than measured at zero."""
    rows = []
    for policy in policies:
        for representation in ("Classic", "NEXT-CSID"):
            for parameter in config.parameters:
                if parameter.applies_to(representation) or not parameter.claim_parameter:
                    continue
                rows.append({
                    "policy_id": policy,
                    "representation": representation,
                    "parameter": parameter.name,
                    "applicable_observations": 0,
                    "directly_observed": 0,
                    "indirectly_established": 0,
                    "not_observed": 0,
                    "visibility_pct": None,
                    "status": NA,
                    "reason": (
                        f"{parameter.name} is not defined under {representation}; "
                        "it is excluded from the denominator and is not a zero"
                    ),
                })
    return pd.DataFrame(rows)


# ---------------------------------------------------------------------------
# Execution attribution (brief section 25)
# ---------------------------------------------------------------------------

ATTRIBUTION_TYPES = ("EXEC_ATTRIBUTION", "NODE_ATTRIBUTION", "STEP_ATTRIBUTION")


def execution_attribution(claims: pd.DataFrame) -> pd.DataFrame:
    """A_p per (policy, representation, claim type)."""
    subset = claims[claims["claim_type"].isin(ATTRIBUTION_TYPES)]
    rows = []
    for (policy, representation, claim_type), group in subset.groupby(
        ["policy_id", "representation", "claim_type"]
    ):
        applicable = len(group)
        direct = int(group["observability_class"].eq(DIRECT).sum())
        indirect = int(group["observability_class"].eq(INDIRECT).sum())
        not_established = int(group["observability_class"].eq(NOT_EST).sum())
        attributed = direct + indirect
        reasons = sorted(set(group.loc[group["observability_class"].eq(NOT_EST), "reason"]))
        rows.append({
            "policy_id": policy,
            "representation": representation,
            "program_claim": claim_type,
            "applicable_claims": applicable,
            "direct_attribution": direct,
            "indirect_attribution": indirect,
            "not_establishable": not_established,
            "attribution_pct": 100 * attributed / applicable if applicable else None,
            "reason": reasons[0] if reasons else "every claim of this type is attributable",
        })
    return pd.DataFrame(rows).sort_values(
        ["policy_id", "representation", "program_claim"]
    ).reset_index(drop=True)


# ---------------------------------------------------------------------------
# Observability coverage, Eq. 4.13
# ---------------------------------------------------------------------------

def observability_coverage(claims: pd.DataFrame,
                           by: tuple[str, ...] = ("policy_id", "representation")) -> pd.DataFrame:
    rows = []
    for key, group in claims.groupby(list(by)):
        key = key if isinstance(key, tuple) else (key,)
        n_d = int(group["observability_class"].eq(DIRECT).sum())
        n_i = int(group["observability_class"].eq(INDIRECT).sum())
        n_u = int(group["observability_class"].eq(NOT_EST).sum())
        n_req = n_d + n_i + n_u
        if n_req != len(group):
            raise ValueError("a claim carries a class outside D / I / U")
        rows.append({
            **dict(zip(by, key)),
            "N_required": n_req,
            "N_D": n_d,
            "N_I": n_i,
            "N_U": n_u,
            "C_D_pct": 100 * n_d / n_req if n_req else None,
            "C_I_pct": 100 * n_i / n_req if n_req else None,
            "C_U_pct": 100 * n_u / n_req if n_req else None,
            "C_obs_pct": 100 * (n_d + n_i) / n_req if n_req else None,
            "identity_check": "N_D + N_I + N_U == N_required"
                              if n_d + n_i + n_u == n_req else "FAILED",
        })
    return pd.DataFrame(rows).reset_index(drop=True)


# ---------------------------------------------------------------------------
# Trace coverage, Eq. 4.12 - with an explicit, documented matching rule
# ---------------------------------------------------------------------------

#: A step counts as matched only when every one of these holds. The rule is
#: stated here, tested in tests/, and reproduced in the workbook, because a
#: coverage figure whose matching rule is unstated is not a measurement.
MATCH_CRITERIA = (
    "C1 a unique-node bracket exists at the node the declared program names for this step",
    "C2 the bracket belongs to a forward-direction probe of this policy and representation",
    "C3 every constrained declared transition rule for the step is satisfied by the observed before/after pair",
    "C4 where the expected model constrains the destination address, the observed value after the node equals it",
    "C5 where the expected model constrains Segments Left, the observed value after the node equals it",
    "C6 the bracket occurs later in the journey than the bracket matched to the preceding step",
)


def _normalise_address(value: str) -> str:
    try:
        return str(ipaddress.IPv6Address(str(value).strip()))
    except ValueError:
        return str(value).strip()


def _rule_satisfied(rule: str, status: str, before, after) -> tuple[bool | None, str]:
    """Evaluate one declared transition rule against one observed pair.

    Returns (satisfied, detail); ``None`` means the rule states no checkable
    relation, and such rules never make a step fail and never make it pass.
    """
    if rule == UNCONSTRAINED:
        return None, "the declared model constrains nothing here"
    if rule == "UNCHANGED":
        if status not in (CHANGED, UNCHANGED):
            return None, f"no comparable pair ({status})"
        return status == UNCHANGED, f"{before} -> {after}"
    if rule in ("DECREMENT", "GROWS", "SHRINKS"):
        if status not in (CHANGED, UNCHANGED):
            return None, f"no comparable pair ({status})"
        try:
            b, a = float(before), float(after)
        except (TypeError, ValueError):
            return None, "values have no magnitude"
        if rule == "DECREMENT":
            return a == b - 1, f"{before} -> {after}"
        if rule == "GROWS":
            return a > b, f"{before} -> {after}"
        return a < b, f"{before} -> {after}"
    if rule == "APPEARS":
        return (str(before).lower() in ("false", "0") and str(after).lower() in ("true", "1")), \
               f"{before} -> {after}"
    if rule == "REMOVED":
        # Either the field itself goes away (a one-sided applicability boundary)
        # or a boolean presence flag falls.
        if status == NOT_COMPARABLE:
            return True, f"{before} -> {after} (parameter ceases to exist)"
        if str(before).lower() in ("true", "1") and str(after).lower() in ("false", "0"):
            return True, f"{before} -> {after}"
        return False, f"{before} -> {after}"
    if rule == "INDEXED":
        if status not in (CHANGED, UNCHANGED):
            return None, f"no comparable pair ({status})"
        return status == CHANGED, f"{before} -> {after}"
    if rule == "CSID_DESTINATION":
        if status not in (CHANGED, UNCHANGED):
            return None, f"no comparable pair ({status})"
        return status == CHANGED, f"carrier shift {before} -> {after}"
    if rule == "CSID_SEGMENTS_LEFT":
        # The distinguishing NEXT-CSID observation, and it has two legitimate
        # forms. While the active carrier still holds micro-instructions, the
        # carrier shifts inside the Destination Address and conventional
        # Segments Left does not move - often it does not exist at all, because
        # a one-carrier program emits no SRH (Eq. 4.6). When the carrier is
        # exhausted (DA.Argument = 0), RFC 9800 section 4.1.1 copies the next
        # 128-bit Segment List entry into the Destination Address, and that
        # step does decrement Segments Left exactly as classic End would.
        # Accepting only the first form would score the carrier-exhaustion step
        # of every multi-carrier program as a mismatch.
        if status in (NA, NOT_COMPARABLE, NOT_OBS):
            return True, f"no SRH is present, so Segments Left does not exist ({status})"
        if status == UNCHANGED:
            return True, f"carrier shifted inside the destination address; {before} -> {after}"
        try:
            b, a = float(before), float(after)
        except (TypeError, ValueError):
            return False, f"{before} -> {after}"
        if a == b - 1:
            return True, (
                f"active carrier exhausted, next Segment List entry loaded; {before} -> {after}"
            )
        return False, f"{before} -> {after}"
    return None, f"rule {rule} states no checkable relation between two observations"


def _parse_rules(text: str) -> dict[str, str]:
    if not text or text == NA:
        return {}
    out = {}
    for part in str(text).split(";"):
        part = part.strip()
        if "=" in part:
            key, value = part.split("=", 1)
            out[key.strip()] = value.strip()
    return out


def trace_coverage(evidence, transitions: pd.DataFrame,
                   config: AnalysisConfig) -> tuple[pd.DataFrame, pd.DataFrame]:
    """C_trace per (policy, representation, run), plus the per-step detail.

    The expected trace is read only from ``policy_expected``, which the run
    archive generated from the declared program and the behaviour catalogue
    before any capture was opened. Nothing observed is ever written back into
    it, so the comparison cannot become circular.
    """
    expected = evidence.expected.copy()
    expected["step_num"] = pd.to_numeric(expected["step"], errors="coerce")
    steps = expected[expected["step_num"] >= FIRST_EXECUTION_STEP]

    rule_to_parameter = {
        p.expected_rule_name: p.name
        for p in config.parameters if p.expected_rule_name
    }
    not_extracted = {
        entry["expected_rule_name"]: entry["reason"]
        for entry in config.declared_but_not_extracted
    }

    forward = transitions[transitions["probe_direction"].eq(FORWARD_TOKEN)]
    observed = {
        key: group for key, group in forward.groupby(["run_id", "node"])
    }

    runs = evidence.runs.set_index("run_id").to_dict("index")
    detail_rows, summary_rows = [], []

    for (policy, representation), policy_steps in steps.groupby(["policy_id", "representation"]):
        run_ids = [
            run_id for run_id, meta in runs.items()
            if meta["policy_id"] == policy and meta["representation"] == representation
        ]
        for run_id in run_ids:
            previous_position = -1
            matched = 0
            ordered = policy_steps.sort_values("step_num")
            for step in ordered.itertuples(index=False):
                node = step.expected_node
                group = observed.get((run_id, node))
                criteria: dict[str, str] = {}
                if group is None or group.empty:
                    criteria["C1"] = "FAIL: no unique-node bracket at this node"
                    step_matched = False
                    position = None
                else:
                    criteria["C1"] = "PASS"
                    criteria["C2"] = "PASS"
                    position = pd.to_numeric(
                        group["observation_step_before"], errors="coerce"
                    ).min()
                    per_parameter = {
                        row.parameter_name: row
                        for row in group.drop_duplicates(subset=["parameter_name"]).itertuples(index=False)
                    }
                    rules = _parse_rules(step.expected_transition)
                    failures, checked, unchecked = [], 0, []
                    for rule_name, rule in rules.items():
                        if rule_name in not_extracted:
                            unchecked.append(f"{rule_name}={rule} (not extracted)")
                            continue
                        parameter = rule_to_parameter.get(rule_name)
                        row = per_parameter.get(parameter) if parameter else None
                        if row is None:
                            unchecked.append(f"{rule_name}={rule} (no observation)")
                            continue
                        ok, detail = _rule_satisfied(
                            rule, row.change_status, row.before_value, row.after_value
                        )
                        if ok is None:
                            unchecked.append(f"{rule_name}={rule} ({detail})")
                        else:
                            checked += 1
                            if not ok:
                                failures.append(f"{rule_name}={rule}: {detail}")
                    criteria["C3"] = "PASS" if not failures else "FAIL: " + "; ".join(failures)

                    # C4 and C5 test the state the packet carries AFTER the node.
                    # That state is well defined even where the parameter crosses
                    # an applicability boundary at this very node: at encapsulation
                    # Segments Left does not exist before and does exist after, and
                    # the value after is exactly what the expected model constrains.
                    da_row = per_parameter.get("destination_address")
                    if step.expected_da in (UNCONSTRAINED, NA, ""):
                        criteria["C4"] = "N/A: destination unconstrained at this step"
                    elif da_row is None or is_sentinel(da_row.after_value):
                        criteria["C4"] = "FAIL: destination not observed after this node"
                    else:
                        want = _normalise_address(step.expected_da)
                        got = _normalise_address(da_row.after_value)
                        criteria["C4"] = "PASS" if want == got else f"FAIL: expected {want}, observed {got}"

                    sl_row = per_parameter.get("segments_left")
                    if step.expected_sl in (UNCONSTRAINED, NA, ""):
                        criteria["C5"] = "N/A: Segments Left unconstrained at this step"
                    elif sl_row is None or is_sentinel(sl_row.after_value):
                        criteria["C5"] = (
                            "FAIL: the expected model constrains Segments Left here, "
                            "but no value is observed after this node"
                        )
                    else:
                        criteria["C5"] = (
                            "PASS" if str(sl_row.after_value).strip() == str(step.expected_sl).strip()
                            else f"FAIL: expected {step.expected_sl}, observed {sl_row.after_value}"
                        )

                    criteria["C6"] = (
                        "PASS" if position is not None and position > previous_position
                        else f"FAIL: bracket at position {position} does not follow position {previous_position}"
                    )
                    step_matched = all(
                        v.startswith("PASS") or v.startswith("N/A")
                        for v in criteria.values()
                    )
                    if step_matched:
                        previous_position = position

                # Why a step failed matters as much as that it failed. A step the
                # evidence cannot reach is a statement about the capture plan; a
                # step where the evidence is present and contradicts the declared
                # rule is a statement about the declared model or the substrate.
                # C_trace alone cannot distinguish them, so the outcome is
                # recorded alongside it.
                if step_matched:
                    outcome = "MATCHED"
                elif criteria.get("C1", "").startswith("FAIL"):
                    outcome = "EVIDENCE_MISSING"
                elif any(v.startswith("FAIL: ") and "not observed" in v
                         for v in criteria.values()):
                    outcome = "EVIDENCE_MISSING"
                else:
                    outcome = "RULE_CONTRADICTED"

                matched += int(step_matched)
                detail_rows.append({
                    "policy_id": policy, "representation": representation, "run_id": run_id,
                    "fault_condition": runs[run_id]["fault_condition"],
                    "expected_step": int(step.step_num), "expected_node": node,
                    "expected_behaviour": step.expected_behavior,
                    "expected_da": step.expected_da, "expected_sl": step.expected_sl,
                    "declared_transition_rules": step.expected_transition,
                    "matched": "yes" if step_matched else "no",
                    "match_outcome": outcome,
                    **{f"criterion_{k}": v for k, v in sorted(criteria.items())},
                    "unchecked_rules": "; ".join(unchecked) if group is not None and not group.empty else NOT_OBS,
                    "expected_trace_source": step.source_file,
                })
            total = len(ordered)
            outcomes = [
                row["match_outcome"] for row in detail_rows
                if row["run_id"] == run_id
            ]
            summary_rows.append({
                "policy_id": policy, "representation": representation, "run_id": run_id,
                "fault_condition": runs[run_id]["fault_condition"],
                "N_expected_steps": total,
                "N_matched_steps": matched,
                "N_evidence_missing": outcomes.count("EVIDENCE_MISSING"),
                "N_rule_contradicted": outcomes.count("RULE_CONTRADICTED"),
                "C_trace_pct": 100 * matched / total if total else None,
                "matching_rule": " | ".join(MATCH_CRITERIA),
            })

    return pd.DataFrame(summary_rows), pd.DataFrame(detail_rows)


# ---------------------------------------------------------------------------
# Parameter change rate (brief section 26)
# ---------------------------------------------------------------------------

def change_rates(transitions: pd.DataFrame) -> pd.DataFrame:
    """ChangeRate_p = changed / comparable, where comparable excludes
    NOT_APPLICABLE, NOT_OBSERVED and NOT_COMPARABLE."""
    rows = []
    keys = ["policy_id", "representation", "parameter_name"]
    for (policy, representation, parameter), group in transitions.groupby(keys):
        counts = group["change_status"].value_counts()
        changed = int(counts.get(CHANGED, 0))
        unchanged = int(counts.get(UNCHANGED, 0))
        comparable = changed + unchanged
        not_applicable = int(counts.get(NA, 0))
        not_observed = int(counts.get(NOT_OBS, 0))
        not_comparable = int(counts.get(NOT_COMPARABLE, 0))
        applicable = group["applicable"].astype(bool).any()
        rows.append({
            "policy_id": policy,
            "representation": representation,
            "parameter": parameter,
            "applicability": "applicable" if applicable else NA,
            "comparable_transitions": comparable,
            "changed": changed,
            "unchanged": unchanged,
            "not_applicable": not_applicable,
            "not_observed": not_observed,
            "not_comparable": not_comparable,
            "total_rows": len(group),
            "change_rate_pct": 100 * changed / comparable if comparable else None,
            "note": (
                "no comparable transition; the parameter does not exist under this "
                "representation and no rate is defined"
                if not comparable else ""
            ),
        })
    return pd.DataFrame(rows).sort_values(
        ["policy_id", "representation", "parameter"]
    ).reset_index(drop=True)


# ---------------------------------------------------------------------------
# Structural size control (Eq. 4.5 / 4.6) - a control, never a finding
# ---------------------------------------------------------------------------

def srh_size_control(evidence, transitions: pd.DataFrame) -> pd.DataFrame:
    """Observed SRH size against the size the representation predicts.

    Emits a row for every case in the matrix, including the NEXT-CSID cases that
    carry no SRH at all. An absent header is a size of *no header*, not a header
    of size zero, and leaving those cases out of the table would make the
    compressed representation look unmeasured rather than measured as absent.
    """
    policies = evidence.policies.set_index(["policy_id", "representation"]).to_dict("index")
    forward = transitions[transitions["probe_direction"].eq(FORWARD_TOKEN)]
    srh = forward[forward["parameter_name"].eq("srh_length")]
    present = forward[forward["parameter_name"].eq("srh_present")]

    rows = []
    for (policy, representation), group in srh.groupby(["policy_id", "representation"]):
        comparable = group[group["change_status"].isin([CHANGED, UNCHANGED])]
        observed = sorted({
            int(float(v)) for v in comparable["after_value"]
            if str(v).replace(".", "").isdigit()
        })
        in_domain = present[
            present["policy_id"].eq(policy) & present["representation"].eq(representation)
        ]
        any_srh = in_domain["after_value"].astype(str).str.lower().eq("true").any()

        definition = policies.get((policy, representation), {})
        n = int(definition.get("instruction_count", 0) or 0)

        if representation == CLASSIC_NAME:
            predicted = 8 + 16 * n
            equation = "4.5 (classic): L_srh = 8 + 16n"
            carriers = NA
        else:
            predicted = None
            equation = "4.6 (uSID): L_srh = 0 for m = 1, else 8 + 16(m - 1)"
            # m follows from the observed size: one active carrier in the
            # destination address, plus one Segment List entry per further carrier.
            if not any_srh:
                carriers = 1
            elif observed:
                carriers = int((max(observed) - 8) / 16) + 1
            else:
                carriers = NOT_OBS

        if not observed and not any_srh:
            observed_text = "no SRH present at any in-domain observation point"
            agreement = (
                "consistent with Eq. 4.6 at m = 1: the program is carried entirely in "
                "the destination address and emits no SRH"
                if representation != CLASSIC_NAME else "no SRH observed"
            )
        else:
            observed_text = "; ".join(str(v) for v in observed) if observed else NOT_OBS
            if predicted is not None:
                agreement = "agrees with Eq. 4.5" if observed == [predicted] else "differs from Eq. 4.5"
            elif carriers not in (NA, NOT_OBS) and observed:
                expected_usid = 0 if carriers == 1 else 8 + 16 * (carriers - 1)
                agreement = ("agrees with Eq. 4.6" if observed == [expected_usid]
                             else "differs from Eq. 4.6")
            else:
                agreement = "see note"

        rows.append({
            "policy_id": policy,
            "representation": representation,
            "instruction_count_n": n,
            "srh_present_observed": "yes" if any_srh else "no",
            "observed_srh_bytes": observed_text,
            "observed_carrier_count_m": carriers,
            "predicted_srh_bytes_classic_eq_4_5": predicted,
            "equation": equation,
            "agreement": agreement,
            "note": (
                "reported as a control on the representation, never as a contribution "
                "(FORMULAS section 5). The effective slot count k_eff is determined "
                "separately by characterise.py, which needs the per-carrier slot "
                "occupancy that the flat evidence CSVs do not carry."
            ),
        })
    return pd.DataFrame(rows).sort_values(["policy_id", "representation"]).reset_index(drop=True)


# ---------------------------------------------------------------------------
# Delivery counters (brief section 20)
# ---------------------------------------------------------------------------

def delivery_metrics(evidence) -> pd.DataFrame:
    """Packets sent and received, and the ratios derived from them.

    Reported because the brief asks for it, and flagged because the thesis
    excludes it: section 4.1 states that delivery does not equate to observation
    of execution, and every run's ``verification.json`` names ``raw/traffic/``
    under ``not_read``. These rows are context, never evidence that an
    instruction ran, and they are kept out of every attribution denominator.
    """
    runs = evidence.runs
    rows = []
    for run in runs.itertuples(index=False):
        sent = pd.to_numeric(run.packet_count_sent, errors="coerce")
        received = pd.to_numeric(run.packet_count_received, errors="coerce")
        duration = pd.to_numeric(run.duration, errors="coerce")
        pdr = 100 * received / sent if sent else None
        rows.append({
            "policy_id": run.policy_id,
            "representation": run.representation,
            "run_id": run.run_id,
            "fault_condition": run.fault_condition,
            "traffic_type": run.traffic_type,
            "packet_size_bytes": run.packet_size,
            "packets_sent": int(sent) if pd.notna(sent) else None,
            "packets_received": int(received) if pd.notna(received) else None,
            "packets_lost": int(sent - received) if pd.notna(sent) and pd.notna(received) else None,
            "packet_delivery_ratio_pct": pdr,
            "packet_loss_pct": 100 - pdr if pdr is not None else None,
            "observation_duration_s": duration if pd.notna(duration) else None,
            "measurement_method": "ping(8) summary inside the declared source container",
            "status_in_thesis": "EXCLUDED FROM EXECUTION EVIDENCE (thesis section 4.1)",
            "note": (
                "delivery outcome is recorded but is not read by verification: a packet "
                "arriving does not show which instructions ran, and a packet not arriving "
                "does not show which did not"
            ),
            "source_file": run.source_file,
        })
    frame = pd.DataFrame(rows)
    return frame.sort_values(["policy_id", "representation", "run_id"]).reset_index(drop=True)


def throughput_not_measured() -> pd.DataFrame:
    """Metrics the brief lists that this experiment did not measure.

    Named explicitly rather than silently omitted, and never estimated from a
    quantity that was measured for another purpose.
    """
    excluded = [
        ("throughput", "no sustained-rate generator was run; ping(8) sends a fixed small count"),
        ("latency / round-trip time", "thesis section 4.1: forwarding, generation and capture share one CPU"),
        ("jitter", "same shared-scheduler limitation as latency"),
        ("packet rate", "no rate was configured or measured"),
        ("bytes received", "the traffic tool reports packet counts, not byte counts"),
        ("recovery time", "no failure-and-recovery timing experiment was performed"),
    ]
    return pd.DataFrame([
        {"metric": metric, "status": "NOT_MEASURED", "reason": reason,
         "action": "not computed, not estimated, not reported as zero"}
        for metric, reason in excluded
    ])
