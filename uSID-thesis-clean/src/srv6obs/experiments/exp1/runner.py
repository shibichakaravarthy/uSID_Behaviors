#!/usr/bin/env python3
"""Experiment 1 — SRv6 Behaviour-to-Packet Transformation Observation.

This orchestrator manages the execution and analysis for Experiment 1.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(REPO_ROOT / "src"))

from srv6obs import runlog, pipeline
from srv6obs.policy import load_policy
from srv6obs.pipeline import format_dry_run

EXP1_DIR = REPO_ROOT / "results" / "EXP1"

# Monkey-patch run_directory for EXP1 to inject the representation and EXP1 root.
_original_run_directory = pipeline.run_directory
_current_representation = "classic"

def exp1_run_directory(policy_id: str, run_number: int, repo_root: Path) -> Path:
    run_id = f"{policy_id}-{_current_representation}-run_{run_number:03d}"
    return EXP1_DIR / policy_id / _current_representation / run_id

pipeline.run_directory = exp1_run_directory


def exp1_next_run_number(policy_id: str, repo_root: Path) -> int:
    """The next unused run number *within this condition's own directory*.

    `pipeline.next_run_number` counts `results/<policy>/run_NNN`, a tree EXP1
    never writes to. Left unpatched alongside `run_directory` it hands back a
    number this condition has already used, and the run aborts on a directory
    that exists. Numbering per condition also keeps classic and usid runs of the
    same policy from sharing a counter.
    """
    condition_dir = EXP1_DIR / policy_id / _current_representation
    if not condition_dir.is_dir():
        return 1
    pattern = re.compile(rf"{re.escape(policy_id)}-{re.escape(_current_representation)}-run_(\d+)$")
    used = [int(match.group(1)) for child in condition_dir.iterdir()
            if child.is_dir() and (match := pattern.match(child.name))]
    return max(used) + 1 if used else 1


pipeline.next_run_number = exp1_next_run_number


def do_validate() -> int:
    """Validate lab readiness by actually planning every policy E1 covers.

    This previously printed READY unconditionally, having checked nothing.
    """
    print("Validating experiment requirements...")
    failures = []
    # Conditions come from the policy files, which declare their own
    # representations. A hard-coded list silently stops validating a policy
    # the moment one is added.
    from srv6obs.experiments.exp1.verification import declared_conditions
    for policy_id, representation in declared_conditions(REPO_ROOT):
        try:
            pipeline.plan_run(policy_id, representation, REPO_ROOT)
            print(f"  ok   {policy_id} [{representation}]")
        except Exception as error:
            failures.append(f"{policy_id} [{representation}]: {error}")
            print(f"  FAIL {policy_id} [{representation}]: {error}")
    if failures:
        print(f"NOT READY: {len(failures)} condition(s) failed validation")
        return 1
    print("READY")
    return 0


def do_dry_run(policy_id: str, representation: str) -> int:
    """Dry-run the specified policy."""
    global _current_representation
    _current_representation = representation
    plan = pipeline.plan_run(policy_id, representation, REPO_ROOT)
    print(format_dry_run(plan))
    return 0


def run_condition(policy_id: str, representation: str, runs: int,
                  count: int | None = None) -> list[dict]:
    """Execute runs for one condition.

    *count* overrides the probe count the policy declares, for a smoke test.
    The thesis run passes nothing and sends what the policy states, which is the
    same for Classic and uSID because one policy file serves both (§8).
    """
    global _current_representation
    _current_representation = representation
    from srv6obs.run import execute_run
    
    summaries = []
    for i in range(1, runs + 1):
        run_label = f"{policy_id} [{representation}] run {i}/{runs}"
        print(f"\n{'='*60}")
        print(f"  {run_label}")
        print(f"{'='*60}")
        try:
            summary = execute_run(
                policy_id, representation, REPO_ROOT, repetition=i,
                traffic_overrides=({"count": count} if count else None))
            print(f"  ✓ {summary['run_id']} complete")
            summaries.append(summary)
        except Exception as error:
            print(f"  ✗ {run_label} FAILED: {error}")
    return summaries


def do_analyse(run_id: str) -> int:
    """Run E1 specific analysis on an existing run ID."""
    from srv6obs.experiments.exp1.analysis import analyse_exp1_run
    from srv6obs.experiments.exp1.excel import generate_exp1_workbook
    from srv6obs.experiments.exp1.figures import generate_exp1_figures
    from srv6obs.experiments.exp1.report import generate_exp1_report
    
    # Locate run directory
    run_dir = None
    for p in EXP1_DIR.rglob(run_id):
        if p.is_dir():
            run_dir = p
            break
            
    if not run_dir:
        print(f"Error: Could not find run directory for {run_id} in {EXP1_DIR}")
        return 1
        
    print(f"\nAnalysing {run_id} at {run_dir}")
    analysis_data = analyse_exp1_run(run_dir)
    
    excel_path = EXP1_DIR / "EXP1_Master_Analysis.xlsx"
    print(f"Generating Excel: {excel_path}")
    generate_exp1_workbook([analysis_data], excel_path)
    
    fig_dir = run_dir / "figures"
    print(f"Generating Figures in {fig_dir}")
    generate_exp1_figures(analysis_data, fig_dir)
    
    report_path = EXP1_DIR / "EXP1_Report.md"
    print(f"Generating Report: {report_path}")
    generate_exp1_report([analysis_data], report_path)
    
    print("\nAnalysis complete.")
    return 0


def do_analyse_all() -> int:
    """Analyse every run E1 has evidence for, into ONE workbook and figure set.

    ``do_analyse`` writes the master workbook from a single run, so analysing
    one condition replaces the whole thing. The cross-condition tables and
    figures — which are what E1 actually asks — need every condition present at
    once, so they are built here.
    """
    from srv6obs.experiments.exp1.analysis import analyse_exp1_run
    from srv6obs.experiments.exp1.excel import generate_exp1_workbook
    from srv6obs.experiments.exp1.figures import (generate_exp1_comparison_figures,
                                                  generate_exp1_figures)
    from srv6obs.experiments.exp1.report import generate_exp1_report

    run_dirs = sorted({events.parents[1]
                       for events in EXP1_DIR.rglob("derived/execution_events.jsonl")})
    if not run_dirs:
        print(f"error: no run under {EXP1_DIR} has reconstructed execution events",
              file=sys.stderr)
        return 1

    results = []
    for run_dir in run_dirs:
        print(f"  analysing {run_dir.name}")
        result = analyse_exp1_run(run_dir)
        results.append(result)
        if result["valid"]:
            generate_exp1_figures(result, run_dir / "figures")
        else:
            print(f"    skipped figures: {result.get('failure_reason')}")

    valid = [r for r in results if r["valid"]]
    print(f"\n{len(valid)} of {len(results)} run(s) analysable")

    do_capture_report()

    excel_path = EXP1_DIR / "EXP1_Master_Analysis.xlsx"
    print(f"Generating Excel: {excel_path}")
    generate_exp1_workbook(results, excel_path)

    fig_dir = EXP1_DIR / "figures"
    print(f"Generating comparison figures in {fig_dir}")
    generate_exp1_comparison_figures(results, fig_dir)

    report_path = EXP1_DIR / "EXP1_Report.md"
    print(f"Generating Report: {report_path}")
    generate_exp1_report(results, report_path)

    do_verify()

    print("\nAnalysis complete.")
    return 0


def do_capture_report() -> int:
    """The capture-evidence report: coverage, observed path, and the figures.

    Separate from ``do_analyse_all``'s behaviour analysis because it answers a
    different question. The behaviour analysis asks what the packet did; this
    asks what the run actually observed, and whether every planned capture point
    produced readable evidence. A run whose behaviour analysis is unusable still
    has a capture record worth reading, so this runs over every run rather than
    over the analysable ones.
    """
    from srv6obs.experiments.exp1.capture_figures import generate_capture_figures
    from srv6obs.experiments.exp1.capture_report import generate_capture_report

    print("\nBuilding the capture-evidence report...")
    figures = 0
    for run_yaml in sorted(EXP1_DIR.rglob("run.yaml")):
        run_dir = run_yaml.parent
        try:
            written = generate_capture_figures(run_dir)
        except Exception as error:  # noqa: BLE001 - reported, never fatal
            print(f"  {run_dir.name}: no capture figures ({error})")
            continue
        figures += len(written)
        if written:
            print(f"  {run_dir.name}: {len(written)} capture figure(s)")

    result = generate_capture_report(EXP1_DIR)
    print(f"  workbook:  {result['workbook']}")
    print(f"  json:      {result['report_json']}")
    print(f"  runs:      {result['runs']}")
    print(f"  figures:   {figures}")
    for name, count in result["sheets"].items():
        print(f"    {name:28s} {count} row(s)")
    return 0


def do_packet_report(journey_packets: int) -> int:
    """The packet-observation report: fingerprints, journeys, coverage, figures.

    A third view, beside the behaviour analysis and the capture-evidence report,
    answering the question neither of those asks: is the frame seen at node X the
    same experimental packet that left the source? It runs over every run that
    carries observations, because a run whose behaviour analysis is unusable
    still has a correlation record worth reading.
    """
    from srv6obs.experiments.exp1.packet_report import (
        generate_packet_report, sheet_packet_journey, collect_runs)
    from srv6obs.experiments.exp1.packet_figures import generate_packet_figures

    print("\nBuilding the packet-observation report...")
    report = generate_packet_report(EXP1_DIR, REPO_ROOT, journey_packets=journey_packets)
    figures = generate_packet_figures(
        report,
        sheet_packet_journey(collect_runs(EXP1_DIR), packets=1),
        EXP1_DIR / "packet_observation" / "figures",
    )
    print(f"  workbook: {report['workbook']}")
    print(f"  json:     {report['report_json']}")
    print(f"  runs:     {report['runs']}")
    for name, count in report["sheets"].items():
        print(f"    {name:22s} {count} row(s)")
    for name, path in report["csv"].items():
        print(f"    csv {name:24s} {path}")
    for path in figures:
        print(f"    figure {path}")
    print("\n  per-condition coverage (§22):")
    for row in report["policy_summary"]:
        print(f"    {row['Policy']} [{row['Representation']:7s}] "
              f"generated={row['Generated']:5d} observed={row['Observed']:5d} "
              f"fully={row['Fully_Correlated']:5d} partial={row['Partially_Correlated']:4d} "
              f"missing={row['Not_Observed']:4d} duplicate={row['Duplicate_Fingerprints']:3d}"
              + (f"   {row['Note']}" if row.get("Note") else ""))
    return 0


def do_packet_view(packet: str) -> int:
    """§19's single-packet inspection view, printed."""
    from srv6obs.experiments.exp1.packet_report import collect_runs, render_packet_view

    print(render_packet_view(collect_runs(EXP1_DIR), packet))
    return 0


def do_verify() -> int:
    """Compare the expected execution against the observed one, every condition.

    Runs after the per-run analysis because it reads the same authoritative
    artefacts: the expected trace the planner wrote before the run, and the
    execution events reconstructed from the captures. It re-parses no pcap and
    re-derives no expected value.
    """
    from srv6obs.experiments.exp1.verification import run_verification

    print("\nVerifying expected vs observed execution...")
    result = run_verification(EXP1_DIR, REPO_ROOT)
    if not result["conditions_verified"]:
        print("error: no condition under results/EXP1 carries both an expected trace "
              "and reconstructed execution events", file=sys.stderr)
        return 1
    for policy_id, representation in result["conditions_verified"]:
        record = next(r for r in result["records"]
                      if (r["policy_id"], r["representation"]) == (policy_id, representation))
        coverage = record["summary"]["trace_coverage"]
        totals = record["summary"]["field_comparison_totals"]
        print(f"  {policy_id} [{representation}]  C_trace="
              f"{coverage['C_trace']:.3f} ({coverage['N_observed']}/{coverage['N_expected']})"
              f"  match={totals['MATCH']} mismatch={totals['MISMATCH']} "
              f"not-established={totals['NOT_ESTABLISHED']} "
              f"missing={totals['MISSING_EVIDENCE']}")
    for policy_id, representation in result["conditions_declared_without_evidence"]:
        print(f"  {policy_id} [{representation}]  NO RUN — declared in policies/ but no "
              f"run under {EXP1_DIR} carries evidence")
    print(f"  workbook: {result['workbook']}")
    print(f"  dataset:  {result['csv_all']}")
    print(f"  figures:  {result['figures_dir']}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    
    subparsers.add_parser("validate", help="Validate lab and configuration readiness")
    
    run_parser = subparsers.add_parser("run", help="Run the experiment")
    run_parser.add_argument("--policy", default="P01", help="Policy ID (default: P01)")
    run_parser.add_argument("--representation", default="classic", help="Representation (classic/usid)")
    run_parser.add_argument("--runs", type=int, default=1, help="Number of runs")
    run_parser.add_argument("--count", type=int, default=None,
                            help="Override the declared probe count (default: what the "
                                 "policy declares, 100). Use 20-30 for a smoke test")
    run_parser.add_argument("--dry-run", action="store_true", help="Print plan without running")
    
    analyse_parser = subparsers.add_parser("analyse", help="Analyse an existing run")
    analyse_parser.add_argument("--run", dest="run_id", required=True, help="Run ID to analyse")

    subparsers.add_parser("analyse-all",
                          help="Analyse every run with evidence, into one workbook "
                               "and the cross-condition figure set, then verify")

    subparsers.add_parser("capture-report",
                          help="Build the capture-evidence workbook, datasets and "
                               "coverage/flow figures for every run with evidence")

    packet_parser = subparsers.add_parser(
        "packet-report",
        help="Build the packet-observation workbook, datasets and figures: which "
             "generated PacketID was observed where, and how well correlated")
    packet_parser.add_argument("--journey-packets", type=int, default=5,
                               help="PacketIDs per run written into the workbook's journey "
                                    "sheet (the CSV always holds every one)")

    view_parser = subparsers.add_parser(
        "packet-view", help="Print one packet's observed journey, by PacketID")
    view_parser.add_argument("--packet", required=True,
                             help="a PacketID (EXP1:P03:CLASSIC:R001:0042) or a "
                                  "LogicalProbeID (…:REQ)")

    subparsers.add_parser("verify",
                          help="Compare expected against observed execution for every "
                               "condition, and write the verification dataset, workbook "
                               "and figures")
    
    subparsers.add_parser("all", help="Run all behaviours/policies (P01, P02, P03) and analyse")
    
    args = parser.parse_args()
    runlog.start(log_path=None, verbose=False)
    
    if args.command == "validate":
        return do_validate()
    elif args.command == "run":
        if args.dry_run:
            return do_dry_run(args.policy, args.representation)
        summaries = run_condition(args.policy, args.representation, args.runs, args.count)
        if len(summaries) < args.runs:
            print(f"error: {args.runs - len(summaries)} of {args.runs} run(s) failed",
                  file=sys.stderr)
            return 1
        return 0
    elif args.command == "analyse":
        return do_analyse(args.run_id)
    elif args.command == "analyse-all":
        return do_analyse_all()
    elif args.command == "capture-report":
        return do_capture_report()
    elif args.command == "packet-report":
        return do_packet_report(args.journey_packets)
    elif args.command == "packet-view":
        return do_packet_view(args.packet)
    elif args.command == "verify":
        return do_verify()
    elif args.command == "all":
        # First Milestone: make one behavior work properly, so 'all' just runs everything one time.
        from srv6obs.experiments.exp1.verification import declared_conditions
        conditions = declared_conditions(REPO_ROOT)
        all_summaries = []
        for policy_id, representation in conditions:
            all_summaries.extend(run_condition(policy_id, representation, 1))

        print(f"Completed {len(all_summaries)} of {len(conditions)} runs.")
        if len(all_summaries) != len(conditions):
            return 1
        return do_analyse_all()

    return 1

if __name__ == "__main__":
    sys.exit(main())
