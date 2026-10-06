"""The three thesis-ready tables.

Each is a projection of a dataset already written under ``derived/``; none
recomputes anything. That is what makes "the table matches the master data" a
property of the code rather than a claim in a checklist.
"""

from __future__ import annotations

from typing import Any

from srv6obs.experiments.exp3.dataset import POLICIES, REPRESENTATIONS

REPRESENTATION_LABEL = {"classic": "Classic SRv6", "usid": "NEXT-CSID / uSID"}

#: The properties that carry PROGRAM PROGRESSION. Table 2 is about how the same
#: logical instruction is advanced, so only these decide whether the two
#: standards use a different mechanism. Length differs between the arms at every
#: step because the encodings differ in size — that is Table 1's subject, and
#: reading it here would report a mechanism difference at H.Encaps and at the
#: terminal decapsulation, where the two arms do exactly the same thing.
PROGRESSION_PROPERTIES = ("DA", "SL", "SegmentList", "Carrier")


def table_01_structural(structure: list[dict[str, Any]],
                        comparison: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Structural comparison. One row per condition, paired by policy.

    "Reduction vs Classic" is the SR-program-byte reduction, against the one
    denominator named in the column heading. It is blank on the Classic rows,
    because a quantity is not reduced against itself.
    """
    reduction = {row["policy_id"]: row["sr_program_reduction_percent"]
                 for row in comparison}
    by_key = {(row["policy_id"], row["representation"]): row for row in structure}
    out = []
    for policy in POLICIES:
        for representation in REPRESENTATIONS:
            row = by_key.get((policy, representation))
            if not row:
                continue
            out.append({
                "Policy": policy,
                "Logical instructions (count)": row["logical_instructions_N"],
                "Representation": REPRESENTATION_LABEL[representation],
                "SRH present": "yes" if row["srh_present"] else "no",
                "SRH (bytes)": row["srh_bytes"],
                "Segment / carrier count": row["segment_or_carrier_count"],
                "Segment / carrier unit": row["segment_or_carrier_unit"],
                "SR-program (bytes)": row["sr_program_bytes"],
                "Outer IPv6 packet (bytes)": row["ipv6_packet_bytes"],
                "Baseline inner packet (bytes)": row["baseline_bytes"],
                "Encapsulation overhead (bytes)": row["overhead_bytes"],
                "SR-program reduction vs Classic (%)":
                    (reduction.get(policy) if representation == "usid" else None),
                "Observations (count)": row["observations_N"],
                "All observations identical":
                    "yes" if row["all_observations_identical"] else "no",
            })
    return out


def table_02_execution_signature(signatures: list[dict[str, Any]],
                                 pairs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Behaviour-level execution signature, Classic against uSID.

    The RFC column states the relationship between the two arms' standardised
    expectations, taken from the EXP2 join: identical where both RFCs demand the
    same thing of the same property, and different where each RFC specifies a
    different mechanism for the same logical progression.
    """
    # A DIFFERENT MECHANISM means the two standards make the same logical
    # progression appear in different fields — which is what shows up as a
    # different OBSERVED signature. It does not mean the expected VALUES differ:
    # the two arms encode different SIDs for the same instruction, so their
    # expected values differ at every step under both standards, and treating
    # that as a mechanism difference would report one at H.Encaps, where both
    # arms do exactly the same thing.
    relationship: dict[tuple[str, int], list[str]] = {}
    standards: dict[tuple[str, int], tuple[str | None, str | None]] = {}
    for pair in pairs:
        key = (pair["policy_id"], pair["logical_step"])
        if pair["classic_rfc"] and pair["usid_rfc"] and key not in standards:
            standards[key] = (pair["classic_rfc"], pair["usid_rfc"])
        if pair["property"] not in PROGRESSION_PROPERTIES:
            continue
        if not pair["property_present_in_both_arms"]:
            continue
        if pair["observed_signature_identical"]:
            continue
        relationship.setdefault(key, []).append(pair["property"])

    conformant: dict[tuple[str, int], bool] = {}
    for pair in pairs:
        key = (pair["policy_id"], pair["logical_step"])
        value = pair["both_correspond_to_their_own_rfc"]
        if value is None:
            continue
        conformant[key] = conformant.get(key, True) and bool(value)

    out = []
    for row in signatures:
        key = (row["policy_id"], row["logical_step"])
        differing = relationship.get(key)
        classic_rfc, usid_rfc = standards.get(key, (None, None))
        arms = (f"Classic under {classic_rfc}, uSID under {usid_rfc}"
                if classic_rfc and usid_rfc and classic_rfc != usid_rfc
                else f"both under {classic_rfc}" if classic_rfc else "")
        if differing:
            rfc_text = (f"{arms}: each standard makes the same logical progression "
                        f"appear in a different field ("
                        + ", ".join(sorted(differing)) + ")")
        else:
            rfc_text = (f"{arms}: the same transformation of the same fields is "
                        f"expected and observed under both")
        if key in conformant:
            rfc_text += ("; both arms correspond to their own standard"
                         if conformant[key] else
                         "; a property departs from its own standard — see "
                         "04_RFC_Comparison")
        out.append({
            "Policy": row["policy_id"],
            "Step": row["logical_step"],
            "Behaviour": row["behaviour"],
            "Node": row["node"],
            "Classic observable transformation":
                f"{row['classic_observed_transformation']} — {row['classic_signature']}",
            "uSID observable transformation":
                f"{row['usid_observed_transformation']} — {row['usid_signature']}",
            "RFC semantic relationship": rfc_text,
            "Key representation difference": row["key_representation_difference"],
            "Classic executions (count)": row["classic_N"],
            "uSID executions (count)": row["usid_N"],
        })
    return out


def table_03_observability(coverage: list[dict[str, Any]],
                           matrix: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Observability comparison, with the additional evidence each arm needs."""
    # Two kinds of gap, and both belong in the column. A question settled
    # STRUCTURALLY needs a second observation point at the node (both arms need
    # it, for the transformation and the forwarding decision); one settled by
    # search needs an EARLIER observation of the same packet, and only the arm
    # that lost the evidence needs it.
    needed: dict[tuple[str, str], list[str]] = {}
    structural: dict[tuple[str, str], list[str]] = {}
    for row in matrix:
        if row["evidence_scope"] != "packet_local" or row["V"] != 0:
            continue
        key = (row["policy_id"], row["representation"])
        target = (structural if str(row["decision_basis"]).startswith("STRUCTURAL")
                  else needed)
        label = row["state_question"]
        if label not in target.setdefault(key, []):
            target[key].append(label)

    out = []
    for row in coverage:
        if row["policy_id"] == "all":
            continue
        key = (row["policy_id"], row["representation"])
        extra, both_arms = needed.get(key, []), structural.get(key, [])
        clauses = []
        if both_arms:
            clauses.append("a second observation point at the node, to establish "
                           + " and ".join(sorted(both_arms)).lower()
                           + " (needed by both representations)")
        if extra:
            clauses.append("an earlier observation of the same packet, to "
                           "establish " + " and ".join(sorted(extra)).lower())
        out.append({
            "Policy": row["policy_id"],
            "Representation": REPRESENTATION_LABEL[row["representation"]],
            "Logical states (instruction x question pairs)":
                row["instruction_question_pairs_N"],
            "Not applicable (count)": row["not_applicable_pairs_N"],
            "Applicable states (denominator)": row["applicable_pairs_N"],
            "Packet-locally reconstructable (count)": row["packet_local_established_N"],
            "Distributed reconstructable (count)": row["distributed_established_N"],
            "Packet-local coverage (%)": row["packet_local_coverage_percent"],
            "Distributed coverage (%)": row["distributed_coverage_percent"],
            "Additional coverage from distributed evidence (percentage points)":
                row["delta_instrumentation_percent"],
            "Additional evidence required":
                "; ".join(clauses) or "none — every state is establishable from "
                                      "one frame",
        })
    return out
