#!/usr/bin/env python3

import argparse
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from common import (PHASE1_COLLECTED_DIR, RESULTS_ROOT, log, provenance,
                    setup_logging, sha256_file, write_json)

import collect as collect_mod
import knowledge
import observe as observe_mod


def reset_evidence(run_dir: Path, keep_raw: bool):
    """Clear only Phase 3's own outputs so results/ shows the latest
    collection. Phase 4's interpretation artifacts are left to Phase 4."""
    shutil.rmtree(run_dir / "observations", ignore_errors=True)
    if not keep_raw:
        shutil.rmtree(run_dir / "raw", ignore_errors=True)
    (run_dir / "phase3.log").unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--state", default=None,
                        help="path to the Phase 1 collected/ directory "
                             "(default: scripts/phase1/collected)")
    parser.add_argument("--journey", action="append", default=None,
                        help="journey id to collect (repeatable; default: "
                             "all expected journeys)")
    parser.add_argument("--count", type=int, default=30,
                        help="ICMPv6 probes per journey (default: 30)")
    parser.add_argument("--interval", type=float, default=0.2,
                        help="probe interval seconds (default: 0.2)")
    parser.add_argument("--iperf", action="store_true",
                        help="also run a 5 s iperf3 throughput test")
    parser.add_argument("--offline", action="store_true",
                        help="skip live capture; re-observe existing results/raw")
    parser.add_argument("--output-dir", default=None,
                        help="results directory (default: results/)")
    args = parser.parse_args()

    run_dir = Path(args.output_dir) if args.output_dir else RESULTS_ROOT
    reset_evidence(run_dir, keep_raw=args.offline)
    run_dir.mkdir(parents=True, exist_ok=True)
    setup_logging(run_dir / "phase3.log")

    # 1. knowledge — the expected model, snapshotted for Phase 4 + provenance
    state_path = Path(args.state) if args.state else PHASE1_COLLECTED_DIR
    state = knowledge.load(state_path)
    journey_ids = args.journey or list(state["expected_journeys"])
    unknown = set(journey_ids) - set(state["expected_journeys"])
    if unknown:
        raise SystemExit(f"unknown journey(s): {sorted(unknown)}")
    # policies.json is the driving input: its digest pins which deployed
    # policy this collection's synthesized journeys were derived from.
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

    # 3. observe — reconstruct facts from the captures (the only source of
    #    truth for what happened); store the handoff artifact
    observations = observe_mod.observe(
        state, raw_dir, journey_ids,
        run_dir / "observations" / "observations.json")

    n_probes = sum(len(j["probes"]) for j in observations["journeys"].values())
    print(f"\nevidence collected: {run_dir} (observations + raw — latest "
          "collection)")
    print(f"  journeys: {', '.join(observations['journeys'])}")
    print(f"  probes reconstructed: {n_probes}")
    print("  next: run scripts/phase4/run.py to validate, analyze, and report")
    return 0


if __name__ == "__main__":
    sys.exit(main())
