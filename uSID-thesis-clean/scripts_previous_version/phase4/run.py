#!/usr/bin/env python3
"""run.py — Phase 4 Controller: INTERPRETATION.

Phase 4 reads the raw evidence Phase 3 collected and turns it into results.
It never touches the lab and never re-measures — every value traces back to
Phase 3's stored artifacts.

    phase3/results/observations/{knowledge,observations}.json + raw/
        → validate → analyze ×4 → aggregate → report → phase4/results/

Inputs, under scripts/phase3/results/ (produced by scripts/phase3/run.py,
never written to here):
    observations/knowledge.json      the expected-model snapshot
    observations/observations.json   reconstructed facts
    raw/<journey>/collection_manifest.json  ping/iperf measurements

Outputs, under scripts/phase4/results/ (overwritten in place each run):
    observations/validation.json     expected vs observed (+ CSV tables)
    analysis/ + metrics.json         the four dimensions (merged)
    summary.json                     the two composite indicators
    <dimension>/{json,tables,graphs}/ per-metric artifacts
    evidence/{evidence,evidence_summary}.json  per-event records
    report/report.md · README.md

Usage:
    python3 run.py                      # interpret the latest Phase 3 collection
    python3 run.py --output-dir DIR     # write results elsewhere
    python3 run.py --evidence-dir DIR   # read an alternate Phase 3 collection
"""

import argparse
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from paths import EVIDENCE_ROOT, RESULTS_ROOT   # also wires Phase 3 onto sys.path

# pyrefly: ignore [missing-import]
from common import log, read_json, setup_logging, write_json

import analysis
import extract as extract_mod
import summarize as summarize_mod
import validate as validate_mod
from aggregate import aggregate
from reporting import write_results
from reporting.catalog import DIMENSION_DIRS


def reset_results(run_dir: Path):
    """Clear Phase 4's interpretation artifacts so results/ shows the latest
    run. The named list is kept rather than emptying run_dir wholesale, so a
    --output-dir aimed at a populated directory cannot destroy anything
    Phase 4 did not write."""
    for name in list(DIMENSION_DIRS.values()) + ["analysis", "report",
                                                 "evidence", "observations"]:
        shutil.rmtree(run_dir / name, ignore_errors=True)
    for name in ("metrics.json", "summary.json", "README.md", "phase4.log"):
        (run_dir / name).unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--output-dir", default=None,
                        help="where Phase 4 writes (default: phase4/results/)")
    parser.add_argument("--evidence-dir", default=None,
                        help="Phase 3 collection to interpret "
                             "(default: phase3/results/)")
    args = parser.parse_args()

    run_dir = Path(args.output_dir) if args.output_dir else RESULTS_ROOT
    evidence_dir = (Path(args.evidence_dir) if args.evidence_dir
                    else EVIDENCE_ROOT)
    knowledge_path = evidence_dir / "observations" / "knowledge.json"
    observations_path = evidence_dir / "observations" / "observations.json"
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
    raw_dir = evidence_dir / "raw"

    # 1. validate — the single expected-vs-observed comparison. Written into
    #    Phase 4's own observations/ (it is an interpretation, not evidence).
    validation = validate_mod.validate(
        state, observations, run_dir / "observations" / "validation.json")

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

    # 5. extract — the per-event evidence records and their derived
    #    summary. Additive: run last so the legacy artifacts above are
    #    already written, and a failure here cannot cost a completed run.
    evidence = extract_mod.build_evidence(observations, observations_path)
    write_json(run_dir / "evidence" / "evidence.json", evidence)
    evidence_summary = summarize_mod.summarize(evidence)
    write_json(run_dir / "evidence" / "evidence_summary.json",
               evidence_summary)

    n_tables = sum(len(e["tables"]) for e in cat.values())
    n_graphs = sum(len(e["graphs"]) for e in cat.values())
    print(f"\ninterpretation complete: {run_dir} (latest results — previous "
          "outputs replaced)")
    print(f"evidence read from: {evidence_dir} (unmodified)")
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
