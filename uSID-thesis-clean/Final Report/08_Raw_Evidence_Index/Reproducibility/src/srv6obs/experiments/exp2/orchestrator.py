"""Experiment 2 — RFC behaviour verification, end to end.

Reads Experiment 1's archived evidence, grades every declared execution
opportunity against the normative model, and writes the workbook and the
figures. It prints what it found, not that it finished: the counts, the
denominators and any condition it refused to analyse.
"""

from __future__ import annotations

import argparse
import sys
from collections import Counter
from pathlib import Path
from typing import Any

import yaml

from srv6obs.experiments.exp2.evidence_inventory import (
    build_evidence_inventory, condition_summary, identify_missing_evidence, iter_runs,
    program_table, run_label,
)
from srv6obs.experiments.exp2.excel_generator import build_tables, generate_excel
from srv6obs.experiments.exp2.figure_generator import generate_figures
from srv6obs.experiments.exp2.packet_verifier import PacketVerifier
from srv6obs.experiments.exp2.rfc_validator import RFCValidator
from srv6obs.experiments.exp2.conformance_outputs import write_outputs, write_revised_design_report


def select_runs(repo_root: Path) -> list[tuple[str, str, Path]]:
    """One run per policy/representation — the latest, deterministically.

    A condition is 100 packets. Verifying two runs of the same condition and
    pooling them would give 200, so where a condition has more than one archived
    run the most recent is analysed and the others are named in the output
    rather than silently mixed in.
    """
    latest: dict[tuple[str, str], Path] = {}
    for policy, representation, run_dir in iter_runs(repo_root):
        key = (policy, representation)
        if key not in latest or run_dir.name > latest[key].name:
            latest[key] = run_dir
    return [(policy, representation, run_dir)
            for (policy, representation), run_dir in sorted(latest.items())]


def _metadata(repo_root: Path, selected, results, tables) -> list[dict[str, Any]]:
    verdicts = Counter(r["Final_Verdict"] for r in results)
    return [
        {"Field": "Experiment", "Value": "Experiment 2 — RFC behaviour conformance and observability"},
        {"Field": "Question", "Value": "for every candidate behaviour execution, which independently "
                                       "observed effects match the applicable standards catalogue, and which "
                                       "effects are not externally observable?"},
        {"Field": "Unit of analysis", "Value": "one declared execution opportunity — one packet "
                                               "at one instruction of the declared program"},
        {"Field": "Denominator", "Value": "100 packets x S declared instructions, per condition, "
                                          "fixed by the policy before any capture is read"},
        {"Field": "Evidence source", "Value": "Experiment 1 archived runs under results/EXP1; no "
                                              "new capture was taken"},
        {"Field": "Repository root", "Value": str(repo_root)},
        {"Field": "Conditions analysed", "Value": len(selected)},
        {"Field": "Runs analysed", "Value": ", ".join(run.name for _, _, run in selected)},
        {"Field": "Execution records", "Value": len(results)},
        {"Field": "PASS", "Value": int(verdicts.get("PASS", 0))},
        {"Field": "FAIL", "Value": int(verdicts.get("FAIL", 0))},
        {"Field": "INCONCLUSIVE", "Value": int(verdicts.get("INCONCLUSIVE", 0))},
        {"Field": "Forwarding evidence lineage",
         "Value": "the installed local SID behind every record was re-resolved by Experiment 2 "
                  "from raw/node_state/pre, not inherited from Experiment 1's derived field"},
        {"Field": "Raw re-resolution agrees with Experiment 1",
         "Value": tables.get("forwarding_agreement", "not measured")},
        {"Field": "Specifications applied", "Value": "RFC 8986 (endpoint and headend "
                                                     "behaviours), RFC 8754 (the SRH), "
                                                     "RFC 9800 (NEXT-CSID), RFC 8200 (IPv6 "
                                                     "forwarding)"},
    ]


def _topology(repo_root: Path, selected) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for policy, representation, run_dir in selected:
        run_document = {}
        run_yaml = run_dir / "run.yaml"
        if run_yaml.is_file():
            run_document = yaml.safe_load(run_yaml.read_text()) or {}
        completeness = run_dir / "derived" / "capture_completeness.json"
        capture_nodes = ""
        if completeness.is_file():
            import json
            document = json.loads(completeness.read_text())
            capture_nodes = ", ".join(document.get("srv6_capable_nodes_discovered", []))
        rows.append({
            "Policy": policy,
            "Representation": representation,
            "Run": run_label(policy, representation, run_dir),
            "Topology File": ", ".join(
                p.name for p in sorted((run_dir / "inputs" / "topology").glob("*"))),
            "Nodes": ", ".join(sorted((run_document.get("node_roles") or {}))),
            "SR-Capable Nodes": ", ".join(run_document.get("sr_capable_nodes", [])),
            "Capture Scope": (run_document.get("capture") or {}).get("mode", "all_srv6_interfaces"),
            "SR-Capable Nodes Discovered For Capture": capture_nodes,
            "Reused From Experiment 1": "YES — the topology was not modified",
        })
    return rows


def main() -> int:
    parser = argparse.ArgumentParser(description="Experiment 2: RFC behaviour conformance and observability")
    parser.add_argument("--repo-root", required=True, type=Path)
    args = parser.parse_args()

    repo_root = args.repo_root.resolve()
    exp2_dir = repo_root / "results" / "EXP2"
    exp2_dir.mkdir(parents=True, exist_ok=True)

    print("Experiment 2 — RFC behaviour conformance and observability")
    print(f"  repository root: {repo_root}")

    print("\n[1/5] Inventorying Experiment 1 evidence")
    inventory = build_evidence_inventory(repo_root)
    missing = identify_missing_evidence(inventory)
    conditions = condition_summary(inventory)
    programs = program_table(repo_root)
    print(f"  conditions found: {len(conditions)}")
    for condition in conditions:
        print(f"    {condition['Policy']}/{condition['Representation']}: "
              f"{condition['Run Count']} run(s), evidence complete: "
              f"{condition['Evidence Complete']}")
    if missing:
        print(f"  REQUIRED EVIDENCE MISSING in {len(missing)} place(s):")
        for item in missing:
            print(f"    {item['Policy']}/{item['Representation']}: {item['Evidence Required']}")

    print("\n[2/5] Auditing the behaviour catalogue against the normative model")
    validator = RFCValidator(repo_root)
    rfc_validations = validator.validate_catalogue()
    rfc_rules = validator.execution_rules()
    for entry in rfc_validations:
        print(f"    {entry['Behaviour']:<10} {entry['Result']:<14} "
              f"{entry['Specification']}")
    conflicts = [e for e in rfc_validations if e["Result"] in ("CONFLICT", "NOT SUPPORTED")]
    if conflicts:
        print(f"  {len(conflicts)} catalogue entr(ies) conflict with the model — "
              "reported, not rewritten")

    print("\n[3/5] Verifying every declared execution opportunity")
    verifier = PacketVerifier(validator)
    selected = select_runs(repo_root)
    skipped = [run.name for _, _, run in iter_runs(repo_root)
               if run not in {r for _, _, r in selected}]
    if skipped:
        print(f"  additional runs present but not pooled: {', '.join(sorted(skipped))}")
    results: list[dict[str, Any]] = []
    agreement = Counter()
    for policy, representation, run_dir in selected:
        run_results = verifier.verify_run(policy, representation, run_dir)
        for event in verifier._load_events(run_dir):
            transition = event.get("forwarding_transition") or {}
            agreement[bool(transition.get("forwarding_entry_agrees_with_exp1"))] += 1
        audit = verifier.population_audits[-1]
        status = audit["Status"]
        print(f"    {policy}/{representation} ({run_dir.name}): population {status} "
              f"({audit['Packets Found']} packets) x {audit['Declared Instructions']} "
              f"instructions -> {len(run_results)} records")
        if status != "OK":
            print(f"      REFUSED: {audit['Detail']}")
        results.extend(run_results)

    if not results:
        print("\nNo execution records were produced. Nothing is reported.")
        return 1

    print("\n[4/5] Aggregating")
    tables = build_tables(
        results, repo_root=repo_root, inventory=inventory, missing=missing,
        rfc_validations=rfc_validations, rfc_rules=rfc_rules, programs=programs,
        conditions=conditions, population_audits=verifier.population_audits,
        attribution_audits=verifier.attribution_audits)
    total_events = sum(agreement.values())
    tables["forwarding_agreement"] = (
        f"{agreement[True]} of {total_events} reconstructed events "
        f"({agreement[True] / total_events * 100:.2f}%)" if total_events else "not measured")
    tables["metadata"] = _metadata(repo_root, selected, results, tables)
    tables["topology"] = _topology(repo_root, selected)

    for row in tables["per_policy"]:
        print(f"    {row['Policy']}/{row['Representation']}: "
              f"{row['Execution Records Produced']}/"
              f"{row['Expected Execution Opportunities (100 x S)']} records "
              f"(denominator sound: {row['Denominator Sound']}) — "
              f"PASS {row['PASS %']}%  FAIL {row['FAIL %']}%  "
              f"INCONCLUSIVE {row['INCONCLUSIVE %']}%  (sum {row['Percent Sum']}%)")

    unsound = [r for r in tables["per_policy"] if r["Denominator Sound"] != "YES"]
    if unsound:
        print(f"  WARNING: {len(unsound)} condition(s) did not produce 100 x S records")
    bad_sum = [r for r in tables["per_sid"] if abs(r["Percent Sum"] - 100.0) > 0.01
               or r["Verdicts Sum"] != r["Packets Analysed (N)"]]
    if bad_sum:
        print(f"  WARNING: {len(bad_sum)} per-SID row(s) do not sum to the denominator")

    print("\n[5/5] Writing outputs")
    excel_path = exp2_dir / "EXP2_RFC_Behaviour_Verification.xlsx"
    generate_excel(results, inventory, missing, rfc_validations, excel_path, tables=tables)
    print(f"  workbook: {excel_path}")
    multilevel_dir = repo_root / "results" / "multilevel"
    conformance = write_outputs(multilevel_dir, results, validator, workbook=excel_path)
    report_path = write_revised_design_report(multilevel_dir, conformance)
    print(f"  canonical E2 CSVs: {multilevel_dir}")
    print(f"  revised design report: {report_path}")
    figures = generate_figures(results, exp2_dir / "figures", tables=tables)
    for path in figures:
        print(f"  figure:   {path}")

    print("\nDataset audit")
    for row in tables["audit"]:
        print(f"  {row['Quantity']}: {row['Value']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
