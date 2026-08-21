#!/usr/bin/env python3
"""Comparing what a behaviour was required to do against what it did.

The comparison is per field, and the field table is the result. A verdict is
computed from that table afterwards and never in place of it: a rule that
reports only PASS has discarded the nine field comparisons that justified it,
and the justification is the part a reader needs.

Four outcomes per field:

    MATCH           both sides known, and the observed change is the required one
    MISMATCH        both sides known, and it is not
    UNDETERMINED    at least one side was never observed, so nothing is decided
    NOT_APPLICABLE  the field cannot exist here, and its absence is correct

The node verdict is the worst outcome over its fields, under
MISMATCH > UNDETERMINED > MATCH, with NOT_APPLICABLE contributing nothing. This
is what makes "the evidence contradicts the plan" and "the evidence needed was
never collected" structurally different answers rather than a matter of policy:
an unobserved field can never produce a FAIL, and a contradicted one can never
be softened into an INCOMPLETE.
"""

import sys
from pathlib import Path

_SCRIPTS_ROOT = Path(__file__).resolve().parents[1]
if str(_SCRIPTS_ROOT) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_ROOT))

from models import transition  # noqa: E402
from models.observation import NOT_APPLICABLE as EVIDENCE_NA  # noqa: E402

MATCH = "MATCH"
MISMATCH = "MISMATCH"
UNDETERMINED = "UNDETERMINED"
NOT_APPLICABLE = "NOT_APPLICABLE"

# Worst-first, so a single contradicted field cannot be averaged away by many
# matching ones.
OUTCOME_SEVERITY = {
    MATCH: 0,
    NOT_APPLICABLE: 0,
    UNDETERMINED: 1,
    MISMATCH: 2,
}

PASS = "PASS"
INCOMPLETE = "INCOMPLETE"
FAIL = "FAIL"

VERDICT_OF_OUTCOME = {
    MATCH: PASS,
    NOT_APPLICABLE: PASS,
    UNDETERMINED: INCOMPLETE,
    MISMATCH: FAIL,
}


def _compare_field(name, rule, before, after):
    """One field's outcome, with the expectation that produced it.

    Returns a record carrying the observed pair, the required value and the
    outcome, so that a reader can check the judgement rather than trust it.
    """
    record = {
        "field": name,
        "rule": rule,
        "observed_before": before.get(name) if before else None,
        "observed_after": after.get(name) if after else None,
        "expected_after": None,
        "outcome": UNDETERMINED,
    }

    if before is None or after is None:
        record["reason"] = "one side of the node was not captured"
        return record

    kind, expected = transition.expected_value(rule, name, before)
    record["expected_after"] = expected

    before_known = before.is_known(name)
    after_known = after.is_known(name)

    # Both sides agreeing the field cannot exist is a definite statement.
    if (not before_known and not after_known
            and before.evidence_of(name) == EVIDENCE_NA
            and after.evidence_of(name) == EVIDENCE_NA):
        record["outcome"] = NOT_APPLICABLE
        record["reason"] = "the field cannot exist at this observation point"
        return record

    if kind == "ABSENT":
        # A removal is decided by the *after* side alone, so a missing before is
        # not an obstacle to deciding it.
        if not after_known and after.evidence_of(name) == EVIDENCE_NA:
            record["outcome"] = MATCH
            record["reason"] = "the field is absent, as the behaviour requires"
        elif after_known and after.get(name) in (None, False):
            record["outcome"] = MATCH
            record["reason"] = "the field is absent, as the behaviour requires"
        elif after_known:
            record["outcome"] = MISMATCH
            record["reason"] = "the field survived a behaviour that must remove it"
        else:
            record["reason"] = "the egress side carries no evidence for this field"
        return record

    if kind == "PRESENT":
        if after_known and after.get(name):
            record["outcome"] = MATCH
            record["reason"] = "the field is present, as the behaviour requires"
        elif after_known:
            record["outcome"] = MISMATCH
            record["reason"] = "the behaviour must introduce this field and did not"
        else:
            record["reason"] = "the egress side carries no evidence for this field"
        return record

    if kind in ("GROWS", "SHRINKS"):
        if not (before_known and after_known):
            record["reason"] = "both sides are needed to compare sizes"
            return record
        grew = after.get(name) > before.get(name)
        wanted = (kind == "GROWS")
        record["outcome"] = MATCH if grew == wanted else MISMATCH
        record["reason"] = ("the packet changed size in the required direction"
                            if grew == wanted else
                            "the packet changed size in the wrong direction")
        return record

    if kind == "FREE":
        record["outcome"] = NOT_APPLICABLE
        record["reason"] = "this behaviour places no requirement on the field"
        return record

    if not (before_known and after_known):
        record["reason"] = "the field was not observed on both sides of the node"
        return record

    if after.get(name) == expected:
        record["outcome"] = MATCH
        record["reason"] = "the observed value is the one the behaviour requires"
    else:
        record["outcome"] = MISMATCH
        record["reason"] = "the observed value is not the one the behaviour requires"
    return record


def compare_execution(execution):
    """Every field of one node execution, compared against its behaviour.

    An execution whose behaviour is unknown to the transition model yields all
    fields UNDETERMINED rather than an error or an invented expectation. A
    laboratory may install a behaviour this model has not been taught, and the
    honest answer is that nothing can be decided about it.
    """
    behaviour = execution.behaviour
    known = transition.is_known(behaviour)
    rules = transition.rules_for(behaviour) if known else {}

    fields = []
    if not known:
        for name in sorted(execution.differences):
            fields.append({
                "field": name,
                "rule": None,
                "observed_before": execution.differences[name].get("before"),
                "observed_after": execution.differences[name].get("after"),
                "expected_after": None,
                "outcome": UNDETERMINED,
                "reason": (f"no expectation is defined for behaviour "
                           f"{behaviour!r}"),
            })
    else:
        for name in sorted(rules):
            fields.append(_compare_field(name, rules[name],
                                         execution.ingress, execution.egress))

    worst = MATCH
    for record in fields:
        if OUTCOME_SEVERITY[record["outcome"]] > OUTCOME_SEVERITY[worst]:
            worst = record["outcome"]

    counts = {}
    for record in fields:
        counts[record["outcome"]] = counts.get(record["outcome"], 0) + 1

    return {
        "packet_id": execution.packet_id,
        "node": execution.node,
        "behaviour": behaviour,
        "behaviour_known": known,
        "reference": (transition.BEHAVIOURS[behaviour]["reference"]
                      if known else None),
        "interface_in": execution.interface_in(),
        "interface_out": execution.interface_out(),
        "fields": fields,
        "counts": counts,
        "verdict": VERDICT_OF_OUTCOME[worst],
    }


def compare_journey(journey):
    """Every node execution in one packet's journey."""
    return [compare_execution(execution) for execution in journey.executions]


def observability(comparisons):
    """How each attribute was obtained, counted over executions.

    This is the measured form of the observability question: for attribute a and
    encoding e, the share of executions at which a was decidable from evidence
    rather than left undetermined. Reported per field so that a claim about
    "observability" can name which part of the program it concerns.
    """
    tally = {}
    for comparison in comparisons:
        for record in comparison["fields"]:
            counts = tally.setdefault(record["field"], {})
            counts[record["outcome"]] = counts.get(record["outcome"], 0) + 1

    matrix = {}
    for name, counts in tally.items():
        decidable = counts.get(MATCH, 0) + counts.get(MISMATCH, 0)
        total = decidable + counts.get(UNDETERMINED, 0)
        matrix[name] = {
            "counts": counts,
            "decidable": decidable,
            "relevant": total,
            "omega": round(decidable / total, 4) if total else None,
        }
    return matrix


def verdict_of(comparisons):
    """The worst verdict over a set of comparisons, with its tally."""
    severity = {PASS: 0, INCOMPLETE: 1, FAIL: 2}
    worst = PASS
    counts = {}
    for comparison in comparisons:
        verdict = comparison["verdict"]
        counts[verdict] = counts.get(verdict, 0) + 1
        if severity[verdict] > severity[worst]:
            worst = verdict
    return worst, counts
