"""Experiment 2, stage C — aggregation and the workbook.

``build_tables`` is the single place where any number in Experiment 2 is
computed. The workbook writes those tables, and the figures read the same
tables, so a value on a chart is a value in a sheet by construction rather than
by coincidence.

The workbook keeps the four things the methodology insists are different —
what was RAW, what was EXPECTED, what was DERIVED and what the VERDICT was — in
separate columns and separate sheets. Nothing overwrites an observation.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

import pandas as pd

import yaml

VERDICTS = ("PASS", "FAIL", "INCONCLUSIVE")

VERDICT_RULES = [
    {"Verdict": "PASS",
     "Rule": "every mandatory criterion of the behaviour is SATISFIED, both the transformation "
             "criteria and the attribution criteria",
     "Explicitly Not Sufficient": "a matching packet field; a decrement of Segments Left; a FIB "
                                  "entry existing; the probe reaching its destination"},
    {"Verdict": "FAIL",
     "Rule": "at least one mandatory criterion is CONTRADICTED — observed, and observed to be "
             "the opposite of what the specification requires",
     "Explicitly Not Sufficient": "n/a"},
    {"Verdict": "INCONCLUSIVE",
     "Rule": "no criterion is contradicted, but at least one is UNEVALUABLE — the evidence "
             "needed to decide it was not captured, or does not uniquely establish the execution",
     "Explicitly Not Sufficient": "missing evidence never becomes a PASS"},
]


# ---------------------------------------------------------------------------
# Aggregation
# ---------------------------------------------------------------------------

def build_tables(results: list[dict[str, Any]], *, repo_root: Path,
                 inventory: list[dict[str, Any]], missing: list[dict[str, Any]],
                 rfc_validations: list[dict[str, Any]], rfc_rules: list[dict[str, Any]],
                 programs: list[dict[str, Any]], conditions: list[dict[str, Any]],
                 population_audits: list[dict[str, Any]],
                 attribution_audits: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute every table Experiment 2 reports. One source for sheets and figures."""
    tables: dict[str, Any] = {
        "inventory": inventory,
        "missing": missing,
        "rfc_validation": rfc_validations,
        "rfc_rules": rfc_rules,
        "programs": programs,
        "conditions": conditions,
        "population": population_audits,
        "attribution": attribution_audits,
        "verdict_rules": VERDICT_RULES,
        "catalogue": _catalogue_rows(repo_root, rfc_validations),
        "records": results,
    }

    declared_steps = {(p["Policy"], p["Representation"]): p["Declared Execution Steps (S)"]
                      for p in programs}

    # --- per SID (policy x representation x step) --------------------------
    per_sid: list[dict[str, Any]] = []
    grouped: dict[tuple, list[dict[str, Any]]] = defaultdict(list)
    for record in results:
        grouped[(record["Policy"], record["Representation"], record["Step"])].append(record)

    for key in sorted(grouped):
        group = grouped[key]
        policy, representation, step = key
        total = len(group)
        counts = Counter(r["Final_Verdict"] for r in group)
        transformation = Counter(r["Packet_Transformation"] for r in group)
        attribution = Counter(r["Behaviour_Attribution"] for r in group)
        observed = sum(1 for r in group if r["Observed_Node"])
        first = group[0]
        row = {
            "Policy": policy,
            "Representation": representation,
            "Step": step,
            "Expected_Node": first["Expected_Node"],
            "Declared_Behaviour": first["Declared_Behaviour"],
            "Catalog_Behaviour": first["Catalog_Behaviour"],
            "Installed_Behaviour": _mode(r["Installed_Behaviour"] for r in group),
            "Specification": first["Specification"],
            "Packets Analysed (N)": total,
            "Executions Observed": observed,
            "Transition Coverage %": _pct(observed, total),
        }
        for verdict in VERDICTS:
            row[verdict] = int(counts.get(verdict, 0))
        for verdict in VERDICTS:
            row[f"{verdict} %"] = _pct(counts.get(verdict, 0), total)
        row["Verdicts Sum"] = sum(int(counts.get(v, 0)) for v in VERDICTS)
        row["Percent Sum"] = round(sum(row[f"{v} %"] for v in VERDICTS), 2)
        row["Transformation MATCH"] = int(transformation.get("MATCH", 0))
        row["Transformation MISMATCH"] = int(transformation.get("MISMATCH", 0))
        row["Transformation UNOBSERVED"] = int(transformation.get("UNOBSERVED", 0))
        row["Attribution ATTRIBUTED"] = int(attribution.get("ATTRIBUTED", 0))
        row["Attribution MISATTRIBUTED"] = int(attribution.get("MISATTRIBUTED", 0))
        row["Attribution INCONCLUSIVE"] = int(attribution.get("INCONCLUSIVE", 0))
        row["Mean Match Score %"] = round(
            sum(r["Match_Score_Percent"] for r in group) / total, 2) if total else 0.0
        row["Label"] = f"{policy}/{representation}\nS{step} {first['Catalog_Behaviour']}"
        per_sid.append(row)
    tables["per_sid"] = per_sid

    # --- per criterion -----------------------------------------------------
    per_criterion: list[dict[str, Any]] = []
    for key in sorted(grouped):
        group = grouped[key]
        first = group[0]
        criterion_ids = sorted({c[6:] for r in group for c in r if c.startswith("crit::")})
        for criterion in criterion_ids:
            outcomes = Counter(r.get(f"crit::{criterion}") for r in group)
            per_criterion.append({
                "Policy": key[0], "Representation": key[1], "Step": key[2],
                "Expected_Node": first["Expected_Node"],
                "Catalog_Behaviour": first["Catalog_Behaviour"],
                "Criterion": criterion,
                "SATISFIED": int(outcomes.get("SATISFIED", 0)),
                "CONTRADICTED": int(outcomes.get("CONTRADICTED", 0)),
                "UNEVALUABLE": int(outcomes.get("UNEVALUABLE", 0)),
                "Representative Observation": next(
                    (r[f"obs::{criterion}"] for r in group
                     if r.get(f"crit::{criterion}") != "SATISFIED"),
                    group[0].get(f"obs::{criterion}", "")),
            })
    tables["per_criterion"] = per_criterion

    # --- per policy/representation ----------------------------------------
    per_policy: list[dict[str, Any]] = []
    by_condition: dict[tuple, list[dict[str, Any]]] = defaultdict(list)
    for record in results:
        by_condition[(record["Policy"], record["Representation"])].append(record)
    for key in sorted(by_condition):
        group = by_condition[key]
        steps = declared_steps.get(key, len({r["Step"] for r in group}))
        opportunities = 100 * steps
        counts = Counter(r["Final_Verdict"] for r in group)
        row = {
            "Policy": key[0], "Representation": key[1],
            "SIDs In Policy (S)": steps,
            "Packets (N)": 100,
            "Expected Execution Opportunities (100 x S)": opportunities,
            "Execution Records Produced": len(group),
            "Denominator Sound": "YES" if len(group) == opportunities else "NO",
        }
        for verdict in VERDICTS:
            row[verdict] = int(counts.get(verdict, 0))
        for verdict in VERDICTS:
            row[f"{verdict} %"] = _pct(counts.get(verdict, 0), opportunities)
        row["Percent Sum"] = round(sum(row[f"{v} %"] for v in VERDICTS), 2)
        row["Mean Match Score %"] = round(
            sum(r["Match_Score_Percent"] for r in group) / len(group), 2) if group else 0.0
        per_policy.append(row)
    tables["per_policy"] = per_policy

    # --- observation coverage ---------------------------------------------
    coverage: list[dict[str, Any]] = []
    for key in sorted(by_condition):
        group = by_condition[key]
        steps = declared_steps.get(key, len({r["Step"] for r in group}))
        packets = {r["Packet_ID"] for r in group}
        fully = sum(1 for packet in packets
                    if all(r["Observed_Node"] for r in group if r["Packet_ID"] == packet))
        observed_transitions = sum(1 for r in group if r["Observed_Node"])
        points = {(r["Expected_Node"], r["Ingress_Interface"]) for r in group if r["Observed_Node"]}
        points |= {(r["Expected_Node"], r["Egress_Interface"]) for r in group if r["Observed_Node"]}
        coverage.append({
            "Policy": key[0], "Representation": key[1],
            "Packets Generated": 100,
            "Packets In Population": len(packets),
            "Packet Coverage %": _pct(len(packets), 100),
            "Packets With Every Transition Observed": fully,
            "Complete-Journey Coverage %": _pct(fully, 100),
            "Transitions Expected (100 x S)": 100 * steps,
            "Transitions Observed": observed_transitions,
            "Transition Coverage %": _pct(observed_transitions, 100 * steps),
            "Distinct Observation Points Used": len(points),
        })
    tables["coverage"] = coverage

    # --- the dataset audit -------------------------------------------------
    verdict_counts = Counter(r["Final_Verdict"] for r in results)
    duplicate_keys = [k for k, n in Counter(
        (r["Policy"], r["Representation"], r["Packet_ID"], r["Step"]) for r in results
    ).items() if n > 1]
    expected_total = sum(100 * declared_steps[k] for k in declared_steps)
    audit = [
        {"Quantity": "Policies", "Value": len({p["Policy"] for p in programs})},
        {"Quantity": "Policy/representation combinations", "Value": len(programs)},
        {"Quantity": "Packets per condition", "Value": ", ".join(
            sorted({str(a["Packets Found"]) for a in population_audits}))},
        {"Quantity": "Total experiment packets", "Value": sum(
            a["Packets Found"] for a in population_audits)},
        {"Quantity": "SIDs per policy/representation", "Value": "; ".join(
            f"{p['Policy']}/{p['Representation']}={p['Declared Execution Steps (S)']}"
            for p in programs)},
        {"Quantity": "Total SID execution records expected", "Value": expected_total},
        {"Quantity": "Total SID execution records produced", "Value": len(results)},
        {"Quantity": "PASS", "Value": int(verdict_counts.get("PASS", 0))},
        {"Quantity": "FAIL", "Value": int(verdict_counts.get("FAIL", 0))},
        {"Quantity": "INCONCLUSIVE", "Value": int(verdict_counts.get("INCONCLUSIVE", 0))},
        {"Quantity": "Missing execution records", "Value": expected_total - len(results)},
        {"Quantity": "Duplicate (packet, step) records", "Value": len(duplicate_keys)},
        {"Quantity": "Missing packet IDs", "Value": "; ".join(
            f"{a['Policy']}/{a['Representation']}: {a['Missing Packet IDs']}"
            for a in population_audits if a.get("Missing Packet IDs")) or "none"},
        {"Quantity": "Duplicate packet IDs", "Value": "; ".join(
            f"{a['Policy']}/{a['Representation']}: {a['Duplicate Packet IDs']}"
            for a in population_audits if a.get("Duplicate Packet IDs")) or "none"},
    ]
    tables["audit"] = audit

    # --- the graph source table -------------------------------------------
    graph_rows = []
    for row in per_sid:
        graph_rows.append({
            "Figure": "graph1_match_percentage / graph2_verification_rate / "
                      "graph3_verdict_counts / graph5_expected_vs_observed / graph6_per_policy",
            "Label": row["Label"].replace("\n", " "),
            "Policy": row["Policy"], "Representation": row["Representation"],
            "Step": row["Step"], "Catalog_Behaviour": row["Catalog_Behaviour"],
            "Denominator (N)": row["Packets Analysed (N)"],
            "Mean Match Score %": row["Mean Match Score %"],
            "PASS": row["PASS"], "FAIL": row["FAIL"], "INCONCLUSIVE": row["INCONCLUSIVE"],
            "PASS %": row["PASS %"], "FAIL %": row["FAIL %"],
            "INCONCLUSIVE %": row["INCONCLUSIVE %"],
        })
    tables["graph_data"] = graph_rows
    return tables


def _catalogue_rows(repo_root: Path, rfc_validations):
    path = Path(repo_root) / "catalogue" / "behaviours.yaml"
    if not path.is_file():
        return []
    catalogue = (yaml.safe_load(path.read_text()) or {}).get("catalogue", {})
    wanted = [v["Behaviour"] for v in rfc_validations]
    rows = []
    for name in wanted:
        entry = catalogue.get(name)
        if not entry:
            rows.append({"Behaviour": name, "Present In Catalogue": "NO"})
            continue
        transition = entry.get("transition") or {}
        rows.append({
            "Behaviour": name,
            "Present In Catalogue": "YES",
            "Title": entry.get("title"),
            "Specification": entry.get("specification"),
            "Section": entry.get("section"),
            "IANA Codepoint": entry.get("iana_codepoint"),
            "Summary": entry.get("summary"),
            "Forwards Carrier": entry.get("forwards_carrier"),
            "Binds Interface": entry.get("binds_interface"),
            "Terminates": transition.get("terminates"),
            "Forwarding Basis": transition.get("forwarding_basis"),
            "Transition Rules": "; ".join(
                f"{k}={v}" for k, v in sorted((transition.get("rules") or {}).items())),
            "Compression": entry.get("compression"),
        })
    return rows


def _pct(numerator, denominator):
    return round(numerator / denominator * 100, 2) if denominator else 0.0


def _mode(values):
    counts = Counter(v for v in values if v)
    return counts.most_common(1)[0][0] if counts else ""


# ---------------------------------------------------------------------------
# The workbook
# ---------------------------------------------------------------------------

#: What an empty sheet means. An empty "missing evidence" sheet is a result,
#: not a gap, and must not read like one.
_EMPTY_NOTES = {
    "missing": "no required Experiment 1 artefact is absent for any condition; every "
               "condition was analysed on complete evidence",
}

_SHEETS = [
    ("01_Experiment_Metadata", "metadata"),
    ("02_Existing_Topology", "topology"),
    ("03_Existing_Policies", "programs"),
    ("04_EXP1_Evidence_Inventory", "inventory"),
    ("05_Existing_Behaviour_Catalog", "catalogue"),
    ("06_RFC_Catalog_Validation", "rfc_validation"),
    ("07_RFC_Execution_Rules", "rfc_rules"),
    ("08_Missing_Evidence", "missing"),
    ("09_Conditions", "conditions"),
    ("10_Packet_Population_Audit", "population"),
    ("11_Declared_Installed_Observed", "attribution"),
    ("12_Criterion_Outcomes", "per_criterion"),
    ("13_Packet_Verification", "records"),
    ("14_SID_100Packet_Summary", "per_sid"),
    ("15_Policy_Summary", "per_policy"),
    ("16_Observation_Coverage", "coverage"),
    ("17_Graph_Data", "graph_data"),
    ("18_Verdict_Rules", "verdict_rules"),
    ("19_Dataset_Audit", "audit"),
]


def generate_excel(results, inventory, missing, rfc_validations, output_path, tables=None,
                   **extra):
    """Write the workbook. ``tables`` is what ``build_tables`` produced."""
    output_path = Path(output_path)
    if tables is None:  # preserved call shape; aggregate on the spot
        tables = build_tables(
            results, repo_root=extra.get("repo_root", output_path.parents[2]),
            inventory=inventory, missing=missing, rfc_validations=rfc_validations,
            rfc_rules=extra.get("rfc_rules", []), programs=extra.get("programs", []),
            conditions=extra.get("conditions", []),
            population_audits=extra.get("population_audits", []),
            attribution_audits=extra.get("attribution_audits", []))
    tables = dict(tables)
    tables.setdefault("metadata", extra.get("metadata", []))
    tables.setdefault("topology", extra.get("topology", []))

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with pd.ExcelWriter(output_path, engine="openpyxl") as writer:
        for sheet_name, key in _SHEETS:
            rows = tables.get(key) or []
            frame = pd.DataFrame(rows) if rows else pd.DataFrame(
                [{"Note": _EMPTY_NOTES.get(key, f"no rows were produced for {key}")}])
            frame.to_excel(writer, sheet_name=sheet_name, index=False)
    return output_path
