#!/usr/bin/env python3
"""run.py — Phase 3 Experiment Controller.

Pure orchestration of the observation pipeline (no analysis logic here):

    phase1/collected/ ─ knowledge → collect → observe → validate
                        → analyze ×4 → aggregate → report

results/ always represents the LATEST execution: every run wipes and
regenerates all JSON artifacts, CSV tables, figures, and the report in
place (no run001/, no rtt(1).png — back the directory up manually to
preserve an experiment). Every stage boundary is still a file under
results/, so any stage can be re-run offline from the previous stage's
artifact.

Usage:
    python3 run.py                        # observe + analyze all journeys
    python3 run.py --journey edge1-BASIC  # one journey only
    python3 run.py --count 50 --iperf     # more probes, add throughput
    python3 run.py --offline              # re-analyze existing results/raw
"""

import argparse
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from common import (PHASE1_COLLECTED_DIR, RESULTS_ROOT, log, provenance,
                    read_json, setup_logging, sha256_file, write_json)

import analysis
import collect as collect_mod
import knowledge
import observe as observe_mod
import validate as validate_mod
from aggregate import aggregate
from reporting import write_results
from reporting.catalog import DIMENSION_DIRS


def reset_results(run_dir: Path, keep_raw: bool):
    """Overwrite-in-place policy: clear every generated artifact so the
    directory only ever shows the latest execution."""
    generated_dirs = list(DIMENSION_DIRS.values()) + [
        "observations", "analysis", "report"]
    if not keep_raw:
        generated_dirs.append("raw")
    for name in generated_dirs:
        shutil.rmtree(run_dir / name, ignore_errors=True)
    for name in ("metrics.json", "summary.json", "README.md", "phase3.log"):
        (run_dir / name).unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--state", default=None,
                        help="path to the Phase 1 collected/ directory "
                             "(default: scripts/phase1/collected)")
    parser.add_argument("--journey", action="append", default=None,
                        help="journey id to observe (repeatable; default: "
                             "all expected journeys)")
    parser.add_argument("--count", type=int, default=30,
                        help="ICMPv6 probes per journey (default: 30)")
    parser.add_argument("--interval", type=float, default=0.2,
                        help="probe interval seconds (default: 0.2)")
    parser.add_argument("--iperf", action="store_true",
                        help="also run a 5 s iperf3 throughput test")
    parser.add_argument("--offline", action="store_true",
                        help="skip collection; re-analyze results/raw")
    parser.add_argument("--output-dir", default=None,
                        help="results directory (default: results/)")
    args = parser.parse_args()

    run_dir = Path(args.output_dir) if args.output_dir else RESULTS_ROOT
    reset_results(run_dir, keep_raw=args.offline)
    run_dir.mkdir(parents=True, exist_ok=True)
    setup_logging(run_dir / "phase3.log")

    # 1. knowledge — the only knowledge source, snapshotted for provenance
    state_path = Path(args.state) if args.state else PHASE1_COLLECTED_DIR
    state = knowledge.load(state_path)
    journey_ids = args.journey or list(state["expected_journeys"])
    unknown = set(journey_ids) - set(state["expected_journeys"])
    if unknown:
        raise SystemExit(f"unknown journey(s): {sorted(unknown)}")
    # policies.json is the driving input: its digest pins which deployed
    # policy this run's synthesized journeys were derived from.
    policies_path = state_path / "policies.json"
    write_json(run_dir / "observations" / "knowledge.json",
               {"provenance": provenance("run.py"),
                "source": str(state_path),
                "sha256": sha256_file(policies_path),
                "expected_state": state})

    # 2. collect — live lab traffic + captures (skipped offline)
    raw_dir = run_dir / "raw"
    if args.offline:
        missing = [j for j in journey_ids
                   if not (raw_dir / j / "collection_manifest.json").exists()]
        if missing:
            raise SystemExit(f"--offline: no raw data for {missing} "
                             f"under {raw_dir}")
        log.info("offline: reusing %s", raw_dir)
    else:
        collect_mod.collect(state, raw_dir, journey_ids,
                            count=args.count, interval=args.interval,
                            iperf=args.iperf)

    # 3. observe — facts; 4. validate — expected vs observed
    observations = observe_mod.observe(
        state, raw_dir, journey_ids,
        run_dir / "observations" / "observations.json")
    validation = validate_mod.validate(
        state, observations, run_dir / "observations" / "validation.json")

    # 5. analyze — four dimensions + merged metrics.json
    metrics = analysis.run_all(state, observations, validation, raw_dir,
                               run_dir / "analysis")
    shutil.copy(run_dir / "analysis" / "metrics.json",
                run_dir / "metrics.json")

    # 6. aggregate — the two composite indicators
    summary = aggregate(read_json(run_dir / "metrics.json"),
                        run_dir / "summary.json")

    # 7. report — per-metric JSON/CSV/figures per dimension, report.md,
    #    README.md catalog (all overwritten in place)
    report_path, cat = write_results(state, metrics, validation, summary,
                                     observations, run_dir)

    n_tables = sum(len(e["tables"]) for e in cat.values())
    n_graphs = sum(len(e["graphs"]) for e in cat.values())
    print(f"\nrun complete: {run_dir} (latest results — previous outputs "
          "replaced)")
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
