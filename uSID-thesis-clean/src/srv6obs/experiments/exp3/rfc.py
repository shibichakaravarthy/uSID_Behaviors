"""Dimension C: does each representation stay within its own RFC semantics?

EXP3 does not re-derive the RFC model. Experiment 2 already computed, for every
one of the 264 000 property comparisons in the corpus, the expected post-state
from the packet's legitimate pre-execution state and the RFC rule, and compared
it to the observed post-state. That published dataset is read here and
re-aggregated along EXP3's axis — the same logical instruction under the two
representations — so the RFC verdict a reader sees in Chapter 5 is the same one
Chapter 4 established.

Reading it this way keeps three things apart, which is the point of the
dimension:

    logical behaviour semantics    what End.X means
    representation mechanics       how the encoding advances the program
    observable packet signature    which field is seen to change

Classic and NEXT-CSID transform DIFFERENT FIELDS to express the SAME logical
progression. That is not a conformance failure in either direction; it is what
each RFC specifies. A difference is only a failure if the arm departs from ITS
OWN standard, which is what the correspondence indicator measures.
"""

from __future__ import annotations

import collections
import csv
from typing import Any

from srv6obs.final.corpus import ROOT

EXP2_COMPARISON = (ROOT / "results" / "FINAL" / "EXP2" / "data"
                   / "EXP2_Normalized_Comparison.csv")
EXP2_INTEGRITY = (ROOT / "results" / "FINAL" / "EXP2" / "data"
                  / "EXP2_Data_Integrity.csv")


def available() -> bool:
    return EXP2_COMPARISON.is_file()


def characterisation(run_ids: set[str]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Per (policy, instruction, representation, property): the RFC verdict.

    Only rows whose Run ID names a run in EXP3's own corpus are read, so the two
    experiments are demonstrably reporting on the same evidence rather than on
    overlapping subsets. The count of rows skipped for that reason is returned.
    """
    grouped: dict[tuple, dict[str, Any]] = {}
    skipped = 0
    read = 0
    with EXP2_COMPARISON.open(newline="") as handle:
        for record in csv.DictReader(handle):
            run_id = record["Run ID"].rsplit(":", 1)[-1]
            if run_id not in run_ids:
                skipped += 1
                continue
            read += 1
            key = (record["Policy"], int(record["Instruction Index"]),
                   record["Representation"], record["Property"])
            row = grouped.get(key)
            if row is None:
                row = grouped[key] = {
                    "policy_id": record["Policy"],
                    "logical_step": int(record["Instruction Index"]),
                    "representation": record["Representation"],
                    "node": record["Node"],
                    "behaviour": record["Behaviour"],
                    "base_behaviour": record["Base Behaviour"],
                    "compression": record["Compression"],
                    "rfc": record["RFC"],
                    "rfc_section": record["RFC Section"],
                    "property": record["Property"],
                    "rfc_expected": record["RFC Expected Value/Relation"],
                    "observed_transformation": record["Observed Transformation"],
                    "comparison_type": record["Comparison Type"],
                    "comparisons_N": 0,
                    "with_evidence_N": 0,
                    "corresponding_N": 0,
                    "evidence_source": record["Capture Reference"],
                    "notes": record["Notes"],
                }
            row["comparisons_N"] += 1
            row["with_evidence_N"] += 1 if record["Evidence Available"] == "1" else 0
            row["corresponding_N"] += 1 if record["Correspondence Indicator"] == "1" else 0

    rows = []
    for key in sorted(grouped):
        row = grouped[key]
        row["correspondence_percent"] = (
            row["corresponding_N"] / row["with_evidence_N"] * 100.0
            if row["with_evidence_N"] else None)
        row["corresponds"] = (row["corresponding_N"] == row["with_evidence_N"]
                              if row["with_evidence_N"] else None)
        rows.append(row)

    account = {
        "source": str(EXP2_COMPARISON.relative_to(ROOT)),
        "comparisons_read_N": read,
        "comparisons_skipped_not_in_exp3_corpus_N": skipped,
        "runs_in_exp3_corpus_N": len(run_ids),
        "aggregated_rows_N": len(rows),
    }
    return rows, account


def paired(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The two arms of each logical instruction, side by side.

    A property present in one arm and absent from the other is reported as
    absent, not as a failure: Segments Left is not a property of a P03-uSID
    packet at all, and a blank cell says exactly that.
    """
    by_key: dict[tuple, dict[str, dict[str, Any]]] = collections.defaultdict(dict)
    for row in rows:
        by_key[(row["policy_id"], row["logical_step"],
                row["property"])][row["representation"]] = row

    out = []
    for key in sorted(by_key):
        policy, step, prop = key
        arms = by_key[key]
        classic, usid = arms.get("classic"), arms.get("usid")
        anchor = classic or usid
        out.append({
            "policy_id": policy,
            "logical_step": step,
            "property": prop,
            "node": anchor["node"],
            "classic_behaviour": classic["behaviour"] if classic else None,
            "usid_behaviour": usid["behaviour"] if usid else None,
            "classic_rfc": f"{classic['rfc']} §{classic['rfc_section']}" if classic else None,
            "usid_rfc": f"{usid['rfc']} §{usid['rfc_section']}" if usid else None,
            "classic_rfc_expected": classic["rfc_expected"] if classic else None,
            "usid_rfc_expected": usid["rfc_expected"] if usid else None,
            "classic_observed": classic["observed_transformation"] if classic else None,
            "usid_observed": usid["observed_transformation"] if usid else None,
            "classic_comparisons_N": classic["comparisons_N"] if classic else 0,
            "usid_comparisons_N": usid["comparisons_N"] if usid else 0,
            "classic_correspondence_percent":
                classic["correspondence_percent"] if classic else None,
            "usid_correspondence_percent":
                usid["correspondence_percent"] if usid else None,
            "property_present_in_both_arms": bool(classic and usid),
            "rfc_expectation_identical":
                (classic["rfc_expected"] == usid["rfc_expected"])
                if (classic and usid) else None,
            "observed_signature_identical":
                (classic["observed_transformation"] == usid["observed_transformation"])
                if (classic and usid) else None,
            "both_correspond_to_their_own_rfc":
                (bool(classic["corresponds"]) and bool(usid["corresponds"]))
                if (classic and usid) else None,
            "notes": (classic or usid)["notes"] or None,
        })
    return out


def deviations(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Every property that did NOT correspond to its RFC, with its denominator.

    Reported in full, not summarised. A deviation that appears in both arms is
    a property of the implementation, not of the representation, and telling the
    two apart is the whole reason this table exists.
    """
    failing = [row for row in rows if row["corresponds"] is False]
    by_signature: dict[tuple, list[dict[str, Any]]] = collections.defaultdict(list)
    for row in failing:
        by_signature[(row["policy_id"], row["logical_step"], row["property"],
                      row["rfc_expected"], row["observed_transformation"])].append(row)

    out = []
    for key in sorted(by_signature):
        group = by_signature[key]
        arms = sorted({row["representation"] for row in group})
        anchor = group[0]
        out.append({
            "policy_id": anchor["policy_id"],
            "logical_step": anchor["logical_step"],
            "node": anchor["node"],
            "behaviour": anchor["base_behaviour"],
            "property": anchor["property"],
            "rfc": f"{anchor['rfc']} §{anchor['rfc_section']}",
            "rfc_expected": anchor["rfc_expected"],
            "observed": anchor["observed_transformation"],
            "representations_affected": ", ".join(arms),
            "affects_both_representations": len(arms) == 2,
            "non_corresponding_N": sum(row["with_evidence_N"] - row["corresponding_N"]
                                       for row in group),
            "comparisons_with_evidence_N": sum(row["with_evidence_N"] for row in group),
            "attribution": ("representation-independent: the same deviation appears "
                            "under both encodings, so it is a property of the "
                            "encapsulation implementation, not of the representation"
                            if len(arms) == 2 else
                            f"appears only under {arms[0]}"),
            "notes": anchor["notes"] or None,
        })
    return out


def summary(rows: list[dict[str, Any]], pairs: list[dict[str, Any]],
            deviation_rows: list[dict[str, Any]]) -> dict[str, Any]:
    per_arm = {}
    for representation in ("classic", "usid"):
        selected = [row for row in rows if row["representation"] == representation]
        with_evidence = sum(row["with_evidence_N"] for row in selected)
        corresponding = sum(row["corresponding_N"] for row in selected)
        per_arm[representation] = {
            "properties_N": len(selected),
            "comparisons_with_evidence_N": with_evidence,
            "corresponding_N": corresponding,
            "correspondence_percent": (corresponding / with_evidence * 100.0
                                       if with_evidence else None),
        }
    both = [row for row in pairs if row["property_present_in_both_arms"]]
    return {
        "classic": per_arm["classic"],
        "usid": per_arm["usid"],
        "properties_compared_in_both_arms_N": len(both),
        "rfc_expectation_identical_N": sum(1 for row in both
                                           if row["rfc_expectation_identical"]),
        "observed_signature_identical_N": sum(1 for row in both
                                              if row["observed_signature_identical"]),
        "both_arms_conformant_N": sum(1 for row in both
                                      if row["both_correspond_to_their_own_rfc"]),
        "deviation_signatures_N": len(deviation_rows),
        "deviations_affecting_both_arms_N": sum(1 for row in deviation_rows
                                                if row["affects_both_representations"]),
    }
