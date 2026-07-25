#!/usr/bin/env python3
"""run.py — Phase 4 Controller: INTERPRETATION.

Phase 4 reads the raw evidence Phase 3 collected and turns it into results.
It never touches the lab and never re-measures — every value traces back to
Phase 3's stored artifacts.

    results/observations/{knowledge,observations}.json + raw/
        → validate → analyze ×4 → aggregate → report

Inputs (produced by scripts/phase3/run.py):
    results/observations/knowledge.json      the expected-model snapshot
    results/observations/observations.json   reconstructed facts
    results/raw/<journey>/collection_manifest.json  ping/iperf measurements

Outputs (overwritten in place each run):
    results/observations/validation.json     expected vs observed
    results/analysis/ + metrics.json         the four dimensions (merged)
    results/summary.json                      the two composite indicators
    results/<dimension>/{json,tables,graphs}/ per-metric artifacts
    results/report/report.md · results/README.md

Usage:
    python3 run.py                    # interpret the latest Phase 3 collection
    python3 run.py --output-dir DIR   # a specific results directory
"""

import argparse
import shutil
import sys
from pathlib import Path

PHASE4_DIR = Path(__file__).resolve().parent
PHASE3_DIR = PHASE4_DIR.parent / "phase3"
# Phase 4 modules first, then Phase 3 for the shared plumbing (common,
# usid_math) — one implementation of each utility across both phases.
sys.path.insert(0, str(PHASE3_DIR))
sys.path.insert(0, str(PHASE4_DIR))

from common import RESULTS_ROOT, log, read_json, setup_logging

import analysis
import validate as validate_mod
from aggregate import aggregate
from reporting import write_results
from reporting.catalog import DIMENSION_DIRS


def reset_results(run_dir: Path):
    """Clear only Phase 4's interpretation artifacts so results/ shows the
    latest run. Phase 3's evidence (knowledge.json, observations.json, raw/)
    is left untouched."""
    for name in list(DIMENSION_DIRS.values()) + ["analysis", "report"]:
        shutil.rmtree(run_dir / name, ignore_errors=True)
    for name in ("metrics.json", "summary.json", "README.md", "phase4.log"):
        (run_dir / name).unlink(missing_ok=True)
    (run_dir / "observations" / "validation.json").unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--output-dir", default=None,
                        help="results directory (default: results/)")
    args = parser.parse_args()

    run_dir = Path(args.output_dir) if args.output_dir else RESULTS_ROOT
    obs_dir = run_dir / "observations"
    knowledge_path = obs_dir / "knowledge.json"
    observations_path = obs_dir / "observations.json"
    if not observations_path.exists():
        raise SystemExit(
            f"no evidence at {observations_path} — run scripts/phase3/run.py "
            "first to collect observations")

    reset_results(run_dir)
    setup_logging(run_dir / "phase4.log")

    # Phase 3's stored evidence is the only input: the expected-model
    # snapshot (expected side of every comparison) and the observed facts.
    state = read_json(knowledge_path)["expected_state"]
    observations = read_json(observations_path)
    raw_dir = run_dir / "raw"

    # 1. validate — the single expected-vs-observed comparison
    validation = validate_mod.validate(
        state, observations, obs_dir / "validation.json")

    # 2. analyze — four dimensions + merged metrics.json
    metrics = analysis.run_all(state, observations, validation, raw_dir,
                               run_dir / "analysis")
    shutil.copy(run_dir / "analysis" / "metrics.json",
                run_dir / "metrics.json")

    # 3. aggregate — the two composite indicators
    summary = aggregate(read_json(run_dir / "metrics.json"),
                        run_dir / "summary.json")

    # 4. report — per-metric JSON/CSV/figures per dimension, report.md,
    #    README.md catalog (all overwritten in place)
    report_path, cat = write_results(state, metrics, validation, summary,
                                     observations, run_dir)

    n_tables = sum(len(e["tables"]) for e in cat.values())
    n_graphs = sum(len(e["graphs"]) for e in cat.values())
    print(f"\ninterpretation complete: {run_dir} (latest results — previous "
          "outputs replaced)")
    print(f"report: {report_path}")
    print(f"catalog: {run_dir / 'README.md'}  "
          f"({len(cat)} metrics, {n_tables} tables, {n_graphs} figures)")
    for jid, rec in summary["journeys"].items():
        print(f"  {jid}: execution cost "
              f"{rec['execution_cost']['value']:.3f}, network performance "
              f"{rec['overall_network_performance']['value']:.3f}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
