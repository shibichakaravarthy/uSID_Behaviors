#!/usr/bin/env python3
"""run.py — Phase 5 Controller: Execution Verification.

    Did the executed SRv6 network program behave as expected according to the
    extracted evidence?

    Phase 2 program definition ┐
    Phase 1 topology           ├─► expectation ─┐
                               ┘                ├─► verification.json
    Phase 4 evidence.json ──────────────────────┘

Phase 5 verifies execution correctness, not network quality, and applies no
acceptance criterion: every property is reported as verified probes, total
probes and a ratio. Deciding whether a ratio is acceptable is an assessment
question for a later phase.

It touches no lab and re-measures nothing. The expectation is built from the
program definition and the topology; the observation side comes entirely from
Phase 4's canonical evidence.

Usage:
    python3 run.py
    python3 run.py --program edge1-BASIC
"""

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

PHASE5_DIR = Path(__file__).resolve().parent
SCRIPTS_DIR = PHASE5_DIR.parent
sys.path.insert(0, str(SCRIPTS_DIR / "phase3"))
sys.path.insert(0, str(PHASE5_DIR))

import expectation as expectation_mod
import verify as verify_mod

PHASE = "Phase 5 — Execution Verification"
QUESTION = ("Did the executed SRv6 network program behave as expected "
            "according to the extracted evidence?")

DEFAULT_PROGRAMS = SCRIPTS_DIR / "phase2" / "results" / "execution"
DEFAULT_TOPOLOGY = SCRIPTS_DIR / "phase1" / "collected" / "topology.json"
DEFAULT_EVIDENCE = SCRIPTS_DIR / "phase4" / "results" / "evidence" / "evidence.json"
DEFAULT_OUTPUT = PHASE5_DIR / "results"


def read_json(path: Path):
    return json.loads(Path(path).read_text())


def load_programs(programs_dir: Path) -> dict:
    """Every Phase 2 program definition, keyed by program id."""
    programs = {}
    for path in sorted(Path(programs_dir).glob("*.json")):
        if path.name == "summary.json":
            continue
        record = read_json(path)
        program = record.get("program")
        if program and program.get("program_id"):
            programs[program["program_id"]] = program
    return programs


def main():
    parser = argparse.ArgumentParser(
        description="Phase 5 — Execution Verification: compare the expected "
                    "network program against Phase 4's extracted evidence.")
    parser.add_argument("--programs-dir", default=str(DEFAULT_PROGRAMS),
                        help="Phase 2 execution records directory")
    parser.add_argument("--topology", default=str(DEFAULT_TOPOLOGY),
                        help="Phase 1 collected topology.json")
    parser.add_argument("--evidence", default=str(DEFAULT_EVIDENCE),
                        help="Phase 4 evidence.json")
    parser.add_argument("--output-dir", default=str(DEFAULT_OUTPUT),
                        help="where verification.json is written")
    parser.add_argument("--program", action="append", metavar="ID",
                        help="verify only this program (repeatable)")
    args = parser.parse_args()

    for label, path in (("Phase 2 program definitions", args.programs_dir),
                        ("Phase 1 topology", args.topology),
                        ("Phase 4 evidence", args.evidence)):
        if not Path(path).exists():
            raise SystemExit(f"missing {label}: {path}")

    programs = load_programs(Path(args.programs_dir))
    topology = read_json(args.topology)
    evidence = read_json(args.evidence)

    events_by_program: dict[str, list] = {}
    for event in evidence["events"]:
        events_by_program.setdefault(event["program_id"], []).append(event)

    wanted = set(args.program) if args.program else set(events_by_program)
    unknown = wanted - set(events_by_program)
    if unknown:
        raise SystemExit(f"no evidence for program(s): {sorted(unknown)}\n"
                         f"available: {sorted(events_by_program)}")

    results = {}
    for program_id in sorted(wanted):
        program = programs.get(program_id)
        if program is None:
            raise SystemExit(
                f"evidence names program {program_id!r} but no Phase 2 "
                f"definition was found in {args.programs_dir} — "
                "verification needs the expected program")
        expected = expectation_mod.build(program, topology)
        results[program_id] = verify_mod.verify_program(
            events_by_program[program_id], expected)

    verification = {
        "phase": PHASE,
        "question": QUESTION,
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "note": ("verification ratios are factual outcomes; no acceptance "
                 "criterion is applied in this phase"),
        "inputs": {"programs": str(args.programs_dir),
                   "topology": str(args.topology),
                   "evidence": str(args.evidence)},
        "programs": results,
    }

    outdir = Path(args.output_dir)
    outdir.mkdir(parents=True, exist_ok=True)
    out = outdir / "verification.json"
    out.write_text(json.dumps(verification, indent=2) + "\n")

    print("=" * 72)
    print(PHASE.upper())
    print("=" * 72)
    for program_id, record in results.items():
        print(f"\n  {program_id}  ({record['total_probes']} probes)")
        print(f"    {'property':<24}{'verified':>10}{'total':>8}{'ratio':>9}")
        for prop in record["properties"]:
            print(f"    {prop['property']:<24}"
                  f"{prop['verified_probes']:>10}"
                  f"{prop['total_probes']:>8}"
                  f"{prop['verification_ratio']:>9.4f}")
        print(f"    {'overall (derived mean)':<24}"
              f"{'':>18}{record['overall_verification_ratio']:>9.4f}")
        if record.get("traffic_note"):
            print(f"    note: {record['traffic_note']}")
    print("\n" + "=" * 72)
    print(f"Verification written to {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
