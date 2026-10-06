#!/usr/bin/env python3
"""Experiment 3 — Classic SRv6 vs uSID Representation Comparison Workbench.

This orchestrator manages the execution and analysis for Experiment 3.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(REPO_ROOT / "src"))

from srv6obs import runlog, pipeline
from srv6obs.pipeline import format_dry_run
from srv6obs.experiments.exp3.equivalence import validate_experiment_config

EXP3_DIR = REPO_ROOT / "results" / "EXP3"
EXP3_CONFIG_DIR = REPO_ROOT / "experiments" / "EXP3"

_original_run_directory = pipeline.run_directory
_current_representation = "classic"

def exp3_run_directory(policy_id: str, run_number: int, repo_root: Path) -> Path:
    run_id = f"{policy_id}-{_current_representation}-run_{run_number:03d}"
    return EXP3_DIR / policy_id / _current_representation / run_id

pipeline.run_directory = exp3_run_directory


def do_validate() -> int:
    """Validate lab readiness and logical equivalence."""
    print("Validating experiment requirements...")
    res = validate_experiment_config(EXP3_CONFIG_DIR)
    if res["status"] == "EQUIVALENT":
        print(f"READY: {res['status']}")
        for r in res["reasons"]:
            print(f"  - {r}")
        return 0
    else:
        print(f"NOT READY: {res['status']}")
        for r in res["reasons"]:
            print(f"  - {r}")
        return 1


def do_dry_run(policy_id: str, representation: str) -> int:
    """Dry-run the specified policy."""
    global _current_representation
    _current_representation = representation
    plan = pipeline.plan_run(policy_id, representation, REPO_ROOT)
    # This previously printed "LOGICAL EQUIVALENCE: PASS" without running any
    # equivalence check. The real check is do_validate(); its result is what is
    # reported here.
    equivalence = validate_experiment_config(EXP3_CONFIG_DIR)
    print(f"LOGICAL EQUIVALENCE: {equivalence['status']}")
    for reason in equivalence["reasons"]:
        print(f"  - {reason}")
    print(format_dry_run(plan))
    return 0 if equivalence["status"] == "EQUIVALENT" else 1


def run_condition(policy_id: str, representation: str, runs: int) -> list[dict]:
    """Execute runs for one condition."""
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
            summary = execute_run(policy_id, representation, REPO_ROOT, repetition=i)
            print(f"  ✓ {summary['run_id']} complete")
            summaries.append(summary)
        except Exception as error:
            print(f"  ✗ {run_label} FAILED: {error}")
    return summaries


def do_analyse() -> int:
    """Run E3 specific analysis on all runs in the results directory."""
    from srv6obs.experiments.exp3.analysis import analyse_exp3_data
    from srv6obs.experiments.exp3.excel import generate_exp3_workbook
    from srv6obs.experiments.exp3.figures import generate_exp3_figures
    from srv6obs.experiments.exp3.report import generate_exp3_report
    
    print(f"\nAnalysing all runs in {EXP3_DIR}")
    
    classic_runs = list((EXP3_DIR / "P01" / "classic").glob("*-run_*"))
    usid_runs = list((EXP3_DIR / "P01" / "usid").glob("*-run_*"))
    
    if not classic_runs and not usid_runs:
        print("No runs found to analyse.")
        return 1
        
    analysis_data = analyse_exp3_data(classic_runs, usid_runs)
    # The report may only state an equivalence result that was actually
    # computed. It previously asserted EQUIVALENT as fixed text.
    analysis_data["equivalence"] = validate_experiment_config(EXP3_CONFIG_DIR)
    print(f"Logical equivalence: {analysis_data['equivalence']['status']}")
    
    excel_path = EXP3_DIR / "EXP3_Master_Analysis.xlsx"
    print(f"Generating Excel: {excel_path}")
    generate_exp3_workbook(analysis_data, excel_path)
    
    fig_dir = EXP3_DIR / "figure_data"
    print(f"Generating Figures data in {fig_dir}")
    generate_exp3_figures(analysis_data, fig_dir)
    
    report_path = EXP3_DIR / "reports" / "EXP3_Report.md"
    report_path.parent.mkdir(parents=True, exist_ok=True)
    print(f"Generating Report: {report_path}")
    generate_exp3_report(analysis_data, report_path)
    
    print("\nAnalysis complete.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    
    subparsers.add_parser("validate", help="Validate lab and config logical equivalence")
    
    run_parser = subparsers.add_parser("run", help="Run the experiment")
    run_parser.add_argument("--policy", default="P01", help="Policy ID (default: P01)")
    run_parser.add_argument("--representation", default="classic", choices=["classic", "usid"], help="Representation (classic/usid)")
    run_parser.add_argument("--runs", type=int, default=1, help="Number of runs")
    
    dry_parser = subparsers.add_parser("dry-run", help="Dry run an experiment")
    dry_parser.add_argument("--policy", default="P01", help="Policy ID (default: P01)")
    dry_parser.add_argument("--representation", default="classic", choices=["classic", "usid"], help="Representation (classic/usid)")
    
    subparsers.add_parser("analyse", help="Analyse existing runs and generate all artifacts")
    subparsers.add_parser("report", help="Alias for analyse")
    
    subparsers.add_parser("all", help="Validate, Run both representations, and Analyse")
    
    args = parser.parse_args()
    runlog.start(log_path=None, verbose=False)
    
    if args.command == "validate":
        return do_validate()
    elif args.command == "dry-run":
        return do_dry_run(args.policy, args.representation)
    elif args.command == "run":
        summaries = run_condition(args.policy, args.representation, args.runs)
        if not summaries:
            print(f"error: every run of {args.policy} [{args.representation}] failed; "
                  "no results were produced", file=sys.stderr)
            return 1
        if len(summaries) < args.runs:
            print(f"warning: {args.runs - len(summaries)} of {args.runs} run(s) failed",
                  file=sys.stderr)
            return 1
        return 0
    elif args.command in ["analyse", "report"]:
        return do_analyse()
    elif args.command == "all":
        if do_validate() != 0:
            return 1
        print("\n--- Running Classic Representation ---")
        run_condition("P01", "classic", 5)
        print("\n--- Running uSID Representation ---")
        run_condition("P01", "usid", 5)
        return do_analyse()

    return 1

if __name__ == "__main__":
    sys.exit(main())
