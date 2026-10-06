#!/usr/bin/env python3
"""Experiment 5 — Repeatability of SRv6 Network-Program Observation.

    python run_experiment5.py                  # full execution + analysis
    python run_experiment5.py --dry-run        # validate all conditions
    python run_experiment5.py --analyse-only   # analyse existing results

Executes 5 repeated runs for each policy × representation condition,
then runs the full repeatability analysis pipeline.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

# This module sits at src/srv6obs/experiments/exp5/runner.py, so the repository
# root is four levels up. `.parent` pointed at the module's own directory, so
# find_run_dirs() looked for results/ inside the source tree, found nothing,
# and --analyse-only exited 0 having analysed nothing.
REPO_ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(REPO_ROOT / "src"))

from srv6obs import runlog
from srv6obs.pipeline import PipelineError, format_dry_run, plan_run
from srv6obs.policy import load_policy

POLICIES = ["P01", "P02", "P03"]
REPRESENTATIONS = ["classic", "usid"]
RUNS_PER_CONDITION = 5
E5_DIR = REPO_ROOT / "results" / "E5"


def run_condition(policy_id: str, representation: str) -> list[dict]:
    """Execute 5 runs for one condition."""
    from srv6obs.run import execute_run
    summaries = []
    for i in range(1, RUNS_PER_CONDITION + 1):
        run_label = f"{policy_id} [{representation}] run {i}/{RUNS_PER_CONDITION}"
        print(f"\n{'='*60}")
        print(f"  {run_label}")
        print(f"{'='*60}")
        try:
            summary = execute_run(policy_id, representation, REPO_ROOT, repetition=i)
            print(f"  ✓ {summary['run_id']} complete")
            summaries.append(summary)
        except Exception as error:
            print(f"  ✗ {run_label} FAILED: {error}")
            summaries.append({
                "run_id": f"{policy_id}-{representation}-run_{i:03d}",
                "status": "failed", "error": str(error),
            })
    return summaries


def find_run_dirs(policy_id: str) -> list[Path]:
    """Find all run directories for a policy under results/."""
    policy_dir = REPO_ROOT / "results" / policy_id
    if not policy_dir.exists():
        return []
    return sorted(d for d in policy_dir.iterdir() if d.is_dir() and d.name.startswith("run_"))


def analyse_all() -> int:
    """Run the full repeatability analysis across all completed runs."""
    from srv6obs.experiments.exp5.analysis import analyse_condition, load_run_data
    from srv6obs.experiments.exp5.excel import generate_e5_workbook
    from srv6obs.experiments.exp5.figures import generate_all_figures
    from srv6obs.experiments.exp5.report import generate_report

    print("\n" + "="*60)
    print("  REPEATABILITY ANALYSIS")
    print("="*60)

    conditions = {}
    # Group run directories by policy+representation
    for policy_id in POLICIES:
        run_dirs = find_run_dirs(policy_id)
        if not run_dirs:
            print(f"  No runs found for {policy_id}")
            continue

        # Load runs and group by representation
        by_rep: dict[str, list[Path]] = {}
        for rd in run_dirs:
            summary_path = rd / "run_summary.json"
            if summary_path.exists():
                summary = json.loads(summary_path.read_text())
                rep = summary.get("events", {}).get("representation", "")
                if not rep:
                    # Try run.yaml
                    import yaml
                    run_yaml = rd / "run.yaml"
                    if run_yaml.exists():
                        run_doc = yaml.safe_load(run_yaml.read_text())
                        rep = run_doc.get("representation", "unknown")
                by_rep.setdefault(rep, []).append(rd)

        for rep, dirs in by_rep.items():
            cond_name = f"{policy_id}_{rep}"
            print(f"  Analysing {cond_name}: {len(dirs)} run(s)")
            result = analyse_condition(dirs)
            result["policy_id"] = policy_id
            result["representation"] = rep
            # Store loaded runs for Excel/figures that need raw event data
            runs = [load_run_data(d) for d in sorted(dirs)]
            result["_runs"] = runs
            conditions[cond_name] = result

    if not conditions:
        print("  ERROR: No conditions to analyse.", file=sys.stderr)
        return 1

    # Generate outputs
    E5_DIR.mkdir(parents=True, exist_ok=True)

    # Excel
    excel_path = E5_DIR / "E5_Repeatability_Master.xlsx"
    print(f"\n  Generating Excel: {excel_path}")
    generate_e5_workbook(conditions, excel_path)

    # Figures
    fig_dir = E5_DIR / "figures"
    print(f"  Generating figures: {fig_dir}/")
    figures = generate_all_figures(conditions, fig_dir)
    for f in figures:
        print(f"    → {Path(f).name}")

    # Report
    report_path = E5_DIR / "E5_Repeatability_Report.md"
    print(f"  Generating report: {report_path}")
    generate_report(conditions, report_path)

    # Self-check beside the result.
    from srv6obs.core.validation import check, in_unit_interval, write_validation_report
    checks = []
    for name, cond in sorted(conditions.items()):
        execution = cond.get("execution", {})
        checks.append(check(f"{name}: run count matches the runs analysed",
                            cond.get("runs_loaded") == cond.get("valid_runs")
                            + cond.get("invalid_runs", 0),
                            f"loaded={cond.get('runs_loaded')} valid={cond.get('valid_runs')} "
                            f"invalid={cond.get('invalid_runs')}"))
        checks.append(in_unit_interval(f"{name}: signature agreement within [0,1]",
                                       execution.get("signature_agreement")))
        stc = (cond.get("stc") or {}).get("overall") or {}
        checks.append(check(f"{name}: STC stddev is undefined or non-negative",
                            stc.get("stddev") is None or stc.get("stddev") >= 0,
                            f"stddev={stc.get('stddev')}"))
        checks.append(check(f"{name}: no statistic reports 0 for an undefined value",
                            not (stc.get("N", 0) < 2 and stc.get("stddev") == 0),
                            f"N={stc.get('N')} stddev={stc.get('stddev')}"))
    report = write_validation_report(
        E5_DIR / "validation_report.json", experiment="E5",
        subject=f"{len(conditions)} condition(s)", checks=checks,
        context={"conditions": sorted(conditions)})
    print(f"  Validation: {report['overall']} "
          f"({report['passed']}/{report['checks_run']} checks passed)")

    # Summary JSON
    summary_path = E5_DIR / "E5_analysis_summary.json"
    # Remove non-serialisable _runs
    clean = {}
    for k, v in conditions.items():
        c = {kk: vv for kk, vv in v.items() if kk != "_runs"}
        clean[k] = c
    summary_path.write_text(json.dumps(clean, indent=2, default=str) + "\n")

    # Print master summary
    print("\n" + "="*60)
    print("  MASTER SUMMARY")
    print("="*60)
    print(f"  {'Condition':<20} {'Trace':>8} {'Trans':>8} {'Path':>8} {'Verif':>8}")
    print(f"  {'-'*20} {'-'*8} {'-'*8} {'-'*8} {'-'*8}")
    for cname, cond in sorted(conditions.items()):
        ex = cond.get("execution", {})
        ver = cond.get("verification", {})
        print(f"  {cname:<20} "
              f"{ex.get('signature_agreement') or 0:>7.0%} "
              f"{ex.get('within_run_modal_share', {}).get('mean') or 0:>7.0%} "
              f"{ex.get('signature_agreement') or 0:>7.0%} "
              f"{ver.get('status_agreement') or 0:>7.0%}")

    print(f"\n  Excel: {excel_path}")
    print(f"  Report: {report_path}")
    print(f"  Figures: {fig_dir}/")
    print(f"  Summary: {summary_path}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--dry-run", action="store_true",
                        help="validate all conditions without executing")
    parser.add_argument("--analyse-only", action="store_true",
                        help="skip execution, analyse existing results")
    args = parser.parse_args()

    runlog.start(log_path=None, verbose=False)

    if args.dry_run:
        for policy_id in POLICIES:
            for rep in REPRESENTATIONS:
                try:
                    plan = plan_run(policy_id, rep, REPO_ROOT)
                    print(format_dry_run(plan))
                except Exception as e:
                    print(f"ERROR: {policy_id} [{rep}]: {e}")
        return 0

    if not args.analyse_only:
        # Execute all 60 runs
        start = time.time()
        for policy_id in POLICIES:
            for rep in REPRESENTATIONS:
                print(f"\n{'#'*60}")
                print(f"  CONDITION: {policy_id} [{rep}] — 5 runs")
                print(f"{'#'*60}")
                run_condition(policy_id, rep)
        elapsed = time.time() - start
        print(f"\n  All runs completed in {elapsed:.0f}s")

    # Analyse. Exiting 0 having analysed nothing is a silent failure, and this
    # is exactly what --analyse-only did while REPO_ROOT pointed at the wrong
    # directory.
    return analyse_all()


if __name__ == "__main__":
    raise SystemExit(main())
