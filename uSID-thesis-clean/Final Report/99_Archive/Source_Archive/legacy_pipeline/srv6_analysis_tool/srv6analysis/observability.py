"""Stage 4 - observability classification.

Builds the **claim inventory** and classifies each claim DIRECT, INDIRECT or
NOT_ESTABLISHABLE. This is the stage the previous implementation got wrong: it
classified a claim DIRECT whenever a packet field was non-empty, so no claim was
ever INDIRECT and C_obs was a restatement of "the PCAP decoded".

The correction rests on one distinction (brief section 8):

    a parameter changed        !=      the instruction that changed it is observable

A claim is DIRECT only when the proposition it makes is itself represented in a
single observation. "Segments Left was 3 here" is such a proposition. "R2
executed End on SID2" is not: no field on the wire names the instruction that
ran, so that claim is at best INDIRECT, and only when control-plane state,
forwarding state, the packet entering, the packet leaving, and a unique node
attribution all agree. Where any of those is missing, or where more than one
node could account for the change, the claim is NOT_ESTABLISHABLE - never the
most likely candidate (thesis section 4.7, uniqueness applied literally).

Scope. Claims are made about the DECLARED program, so the claim inventory is
built over forward-direction probes only. Return traffic is evidence about an
undeclared reverse program; it is analysed and reported separately rather than
dropped.
"""

from __future__ import annotations

import pandas as pd

from .config import (
    CHANGED, DIRECT, INDIRECT, NA, NOT_COMPARABLE, NOT_EST, NOT_OBS,
    UNCHANGED, AnalysisConfig, FORWARD_TOKEN,
)

#: The step-0 state precedes any instruction; it is the input to the program,
#: not an execution of it, and is excluded from every step-indexed count.
FIRST_EXECUTION_STEP = 1


def _expected_steps(evidence, config) -> pd.DataFrame:
    """Expected execution steps, from the pre-registered expected trace only."""
    expected = evidence.expected.copy()
    expected["step_num"] = pd.to_numeric(expected["step"], errors="coerce")
    steps = expected[expected["step_num"] >= FIRST_EXECUTION_STEP].copy()
    return steps.reset_index(drop=True)


def _program_node_multiplicity(steps: pd.DataFrame) -> dict:
    """How many declared steps name each node, per (policy, representation).

    A node named at more than one step cannot have an observed transition
    assigned to a single step by node identity alone.
    """
    counts = (
        steps.groupby(["policy_id", "representation", "expected_node"])
        .size()
        .to_dict()
    )
    return counts


def build_claims(evidence, brackets: pd.DataFrame, transitions: pd.DataFrame,
                 config: AnalysisConfig) -> pd.DataFrame:
    """One row per claim: what is asserted, what evidence bears on it, and why
    it lands in the class it does."""
    steps = _expected_steps(evidence, config)
    multiplicity = _program_node_multiplicity(steps)

    forward = transitions[transitions["probe_direction"].eq(FORWARD_TOKEN)]
    forward_brackets = brackets[brackets["probe_direction"].eq(FORWARD_TOKEN)]

    # Per (run, node): does a unique-node bracket exist, and with what support?
    bracket_index = (
        forward_brackets[forward_brackets["node_attribution"].eq("UNIQUE")]
        .groupby(["run_id", "node"])
        .agg(
            packets_bracketed=("packet_id", "nunique"),
            observation_point_before=("observation_point_before", "first"),
            observation_point_after=("observation_point_after", "first"),
            control_plane_evidence=("control_plane_evidence", "first"),
            data_plane_evidence=("data_plane_evidence", "first"),
            cp_behaviours=("cp_behaviours", "first"),
            cp_sids=("cp_sids", "first"),
            dp_actions=("dp_actions", "first"),
            dp_local_sids=("dp_local_sids", "first"),
            dp_egress=("dp_egress", "first"),
            source_before=("source_before", "first"),
            source_after=("source_after", "first"),
        )
        .to_dict("index")
    )

    # Journeys reaching beyond a node, for the "next-node observation" requirement.
    journeys = evidence.journeys
    journeys = journeys[journeys["probe_direction"].eq(FORWARD_TOKEN)]
    downstream = (
        journeys.groupby(["run_id", "node"])["next_node"]
        .agg(lambda s: "; ".join(sorted({v for v in s.astype(str) if v and v != "NOT_APPLICABLE"})))
        .to_dict()
    )

    # Observed transition state per (run, node, parameter).
    observed = (
        forward.groupby(["run_id", "node", "parameter_name"])
        .agg(
            statuses=("change_status", lambda s: set(s)),
            after_values=("after_value", lambda s: sorted(set(s))[:3]),
            before_values=("before_value", lambda s: sorted(set(s))[:3]),
            packets=("packet_id", "nunique"),
            source_before=("source_before", "first"),
            source_after=("source_after", "first"),
        )
        .to_dict("index")
    )

    # Destination addresses seen anywhere in the run, for the indirect DA rule.
    da_seen = (
        forward[forward["parameter_name"].eq("destination_address")]
        .groupby("run_id")
        .agg(values=("after_value", lambda s: set(s.astype(str))))
        .to_dict("index")
    )

    runs = evidence.runs.set_index("run_id").to_dict("index")
    rows: list[dict] = []

    for step in steps.itertuples(index=False):
        policy, representation = step.policy_id, step.representation
        node = step.expected_node
        step_number = int(step.step_num)
        run_ids = [
            run_id for run_id, meta in runs.items()
            if meta["policy_id"] == policy and meta["representation"] == representation
        ]
        for run_id in run_ids:
            meta = runs[run_id]
            bracket = bracket_index.get((run_id, node))
            has_bracket = bracket is not None
            cp = bracket["control_plane_evidence"] if has_bracket else "no"
            dp = bracket["data_plane_evidence"] if has_bracket else "no"
            next_node = downstream.get((run_id, node), "")
            common = {
                "policy_id": policy,
                "representation": representation,
                "run_id": run_id,
                "fault_condition": meta["fault_condition"],
                "expected_step": step_number,
                "node": node,
                "expected_behaviour": step.expected_behavior,
                "expected_sid": step.expected_sid,
                "packets_supporting": bracket["packets_bracketed"] if has_bracket else 0,
                "evidence_control_plane": cp,
                "evidence_data_plane": dp,
                "evidence_pcap_in": "yes" if has_bracket else "no",
                "evidence_pcap_out": "yes" if has_bracket else "no",
                "evidence_multi_point": "yes" if (has_bracket and next_node) else "no",
                "observation_point_before": bracket["observation_point_before"] if has_bracket else NOT_OBS,
                "observation_point_after": bracket["observation_point_after"] if has_bracket else NOT_OBS,
                "source_reference": (
                    f"{bracket['source_before']} | {bracket['source_after']}"
                    if has_bracket else NOT_OBS
                ),
            }

            # ---- A. parameter-state claims (parameter visibility) ----------
            for parameter in config.claim_parameters(representation):
                key = (run_id, node, parameter.name)
                record = observed.get(key)
                statuses = record["statuses"] if record else set()
                observable = bool(statuses & {CHANGED, UNCHANGED, NOT_COMPARABLE})
                if observable:
                    cls, reason = DIRECT, (
                        "the value is carried in a frame captured on a link of this "
                        "node, so the proposition is represented in one observation"
                    )
                elif statuses == {NA}:
                    cls, reason = None, (
                        "the parameter does not exist in this representation at this "
                        "step; excluded from the claim inventory rather than counted"
                    )
                elif parameter.name == "destination_address" and not has_bracket:
                    seen = da_seen.get(run_id, {}).get("values", set())
                    if any(str(v).startswith(str(step.expected_da).split("::")[0])
                           for v in seen if step.expected_da not in ("", "UNCONSTRAINED")):
                        cls, reason = INDIRECT, (
                            "no capture is placed at this step, but an address captured "
                            "elsewhere in the journey leads with this node's identifier, "
                            "so the destination the packet carried here follows uniquely "
                            "from the evidence"
                        )
                    else:
                        cls, reason = NOT_EST, (
                            "no capture is placed at this step and no captured address "
                            "identifies the destination the packet carried here"
                        )
                else:
                    cls, reason = NOT_EST, (
                        "no frame captured on a link of this node records this parameter"
                    )
                if cls is None:
                    continue
                rows.append({
                    **common,
                    "claim_type": "PARAM_STATE",
                    "axis": "parameter_visibility",
                    "parameter": parameter.name,
                    "claim": f"{parameter.name} had a determinate value at step {step_number} ({node}).",
                    "observability_class": cls,
                    "reason": reason,
                })

            # ---- B. parameter-transition claims (state-transition visibility)
            for parameter in config.claim_parameters(representation):
                key = (run_id, node, parameter.name)
                record = observed.get(key)
                statuses = record["statuses"] if record else set()
                if not statuses or statuses <= {NA}:
                    continue  # not a well-formed claim under this representation
                if statuses & {CHANGED, UNCHANGED}:
                    cls, reason = DIRECT, (
                        "frames captured on both links of this node record the "
                        "parameter, so the before/after pair is observed directly"
                    )
                elif statuses <= {NOT_COMPARABLE}:
                    continue  # applicability boundary: no transition claim exists
                else:
                    cls, reason = NOT_EST, (
                        "no before/after pair is available for this parameter at this node"
                    )
                rows.append({
                    **common,
                    "claim_type": "PARAM_TRANSITION",
                    "axis": "state_transition_visibility",
                    "parameter": parameter.name,
                    "claim": f"{parameter.name} transitioned across {node} at step {step_number}.",
                    "observability_class": cls,
                    "reason": reason,
                })

            # ---- C. node attribution ---------------------------------------
            if has_bracket:
                cls, reason = INDIRECT, (
                    "no packet carries the identity of the node that modified it; the "
                    "node follows uniquely from intersecting the two observation-point "
                    "links against the declared topology"
                )
            else:
                cls, reason = NOT_EST, (
                    "no pair of captures brackets this node, so more than one node "
                    "could account for any observed change"
                )
            rows.append({
                **common,
                "claim_type": "NODE_ATTRIBUTION",
                "axis": "node_attribution",
                "parameter": "NOT_APPLICABLE",
                "claim": f"The change observed at step {step_number} occurred at {node}.",
                "observability_class": cls,
                "reason": reason,
            })

            # ---- D. execution attribution ----------------------------------
            missing = [
                name for name, present in (
                    ("packet entering the node", has_bracket),
                    ("packet leaving the node", has_bracket),
                    ("unique node attribution", has_bracket),
                    ("control-plane SID and behaviour at the node", cp == "yes"),
                    ("forwarding state at the node", dp == "yes"),
                    ("observation of the packet beyond the node", bool(next_node)),
                ) if not present
            ]
            if missing:
                cls = NOT_EST
                reason = (
                    "the claim names an instruction, which no field on the wire "
                    "carries; establishing it requires all of control-plane state, "
                    "forwarding state, the packet before and after, and a unique node. "
                    "Absent here: " + "; ".join(sorted(set(missing)))
                )
            else:
                cls = INDIRECT
                reason = (
                    "never direct: no observation names the instruction that ran. The "
                    "claim follows uniquely from correlating the SID and behaviour "
                    "installed at the node, the forwarding entry a packet of this form "
                    "matches, the packet entering, the packet leaving, and the packet "
                    "observed beyond the node"
                )
            rows.append({
                **common,
                "claim_type": "EXEC_ATTRIBUTION",
                "axis": "execution_attribution",
                "parameter": "NOT_APPLICABLE",
                "claim": (
                    f"{node} executed {step.expected_behavior} on SID "
                    f"{step.expected_sid} and forwarded the packet."
                ),
                "observability_class": cls,
                "reason": reason,
            })

            # ---- E. program-step attribution -------------------------------
            names_node = multiplicity.get((policy, representation, node), 0)
            if not has_bracket:
                cls, reason = NOT_EST, (
                    "no bracket places any observed transition at this node, so no "
                    "observation can be assigned to this declared step"
                )
            elif names_node == 1:
                cls, reason = INDIRECT, (
                    "the declared program names this node at exactly one step, and the "
                    "node is established by the bracket, so the observed transition "
                    "corresponds to this step and to no other"
                )
            else:
                cls, reason = NOT_EST, (
                    f"the declared program names {node} at {names_node} steps; node "
                    "identity alone does not determine which of them an observed "
                    "transition realises"
                )
            rows.append({
                **common,
                "claim_type": "STEP_ATTRIBUTION",
                "axis": "program_step_attribution",
                "parameter": "NOT_APPLICABLE",
                "claim": f"The transition at {node} realises declared step {step_number} of {policy}.",
                "observability_class": cls,
                "reason": reason,
            })

    claims = pd.DataFrame(rows)
    claims["claim_id"] = [
        f"{r.policy_id}|{r.representation}|{r.run_id}|S{r.expected_step}|{r.claim_type}|{r.parameter}"
        for r in claims.itertuples(index=False)
    ]
    ordered = [
        "claim_id", "policy_id", "representation", "run_id", "fault_condition",
        "expected_step", "node", "expected_behaviour", "expected_sid",
        "claim_type", "axis", "parameter", "claim",
        "evidence_control_plane", "evidence_data_plane", "evidence_pcap_in",
        "evidence_pcap_out", "evidence_multi_point",
        "observability_class", "reason", "packets_supporting",
        "observation_point_before", "observation_point_after", "source_reference",
    ]
    return claims[ordered]
