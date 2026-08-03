#!/usr/bin/env python3
"""run.py — Phase 6 Controller: Behaviour Interpretation.

    Why did the verified behaviour occur, and what operational behaviour does
    it reveal about the executed SRv6 network program?

    Phase 2 program intent   ┐
    Phase 5 verification     ├─► behaviour narratives ─► interpretation.json
    Phase 4 evidence summary ┘

Phase 6 explains verified behaviour. It introduces no measurement, applies no
threshold and reaches no conclusion about whether an outcome is desirable —
that is Phase 7's question. Every interpretation it generates is checked
against an evaluative lexicon before being written.

Usage:
    python3 run.py
    python3 run.py --program edge1-BASIC
    python3 run.py --narrative        # print the narratives as prose
"""

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

PHASE6_DIR = Path(__file__).resolve().parent
SCRIPTS_DIR = PHASE6_DIR.parent
sys.path.insert(0, str(PHASE6_DIR))

import narratives as narratives_mod

PHASE = "Phase 6 — Behaviour Interpretation"
QUESTION = ("Why did the verified behaviour occur, and what operational "
            "behaviour does it reveal about the executed SRv6 network "
            "program?")

DEFAULT_PROGRAMS = SCRIPTS_DIR / "phase2" / "results" / "execution"
DEFAULT_VERIFICATION = SCRIPTS_DIR / "phase5" / "results" / "verification.json"
DEFAULT_EVIDENCE = (SCRIPTS_DIR / "phase4" / "results" / "evidence"
                    / "evidence_summary.json")
DEFAULT_OUTPUT = PHASE6_DIR / "results"


def read_json(path):
    return json.loads(Path(path).read_text())


def load_programs(programs_dir: Path) -> dict:
    programs = {}
    for path in sorted(Path(programs_dir).glob("*.json")):
        if path.name == "summary.json":
            continue
        program = read_json(path).get("program") or {}
        if program.get("program_id"):
            programs[program["program_id"]] = program
    return programs


def print_narratives(interpretation: dict):
    for record in interpretation["programs"].values():
        print("\n" + "=" * 74)
        print(f"{record['program_id']}   ({record['total_probes']} probes)")
        print("=" * 74)
        objective = record["objective"]
        print(f"\nObjective ({objective['source']}): {objective['statement']}")
        if objective.get("note"):
            print(f"  note: {objective['note']}")
        for narrative in record["narratives"]:
            ratio = narrative["verified_behaviour"]["verification_ratio"]
            print(f"\n— {narrative['title']}  "
                  f"(verified {ratio:.4f})" if ratio is not None
                  else f"\n— {narrative['title']}  (not verified)")
            print(f"  {narrative['interpretation']}")
    print()


def main():
    parser = argparse.ArgumentParser(
        description="Phase 6 — Behaviour Interpretation: explain verified "
                    "behaviour by connecting program intent to operational "
                    "effect.")
    parser.add_argument("--programs-dir", default=str(DEFAULT_PROGRAMS))
    parser.add_argument("--verification", default=str(DEFAULT_VERIFICATION))
    parser.add_argument("--evidence-summary", default=str(DEFAULT_EVIDENCE))
    parser.add_argument("--output-dir", default=str(DEFAULT_OUTPUT))
    parser.add_argument("--program", action="append", metavar="ID",
                        help="interpret only this program (repeatable)")
    parser.add_argument("--narrative", action="store_true",
                        help="print the interpretations as prose")
    args = parser.parse_args()

    for label, path in (("Phase 2 program definitions", args.programs_dir),
                        ("Phase 5 verification", args.verification),
                        ("Phase 4 evidence summary", args.evidence_summary)):
        if not Path(path).exists():
            raise SystemExit(f"missing {label}: {path}")

    programs = load_programs(Path(args.programs_dir))
    verification = read_json(args.verification)["programs"]
    evidence = read_json(args.evidence_summary)["programs"]

    wanted = set(args.program) if args.program else set(verification)
    unknown = wanted - set(verification)
    if unknown:
        raise SystemExit(f"no verification for program(s): {sorted(unknown)}\n"
                         f"available: {sorted(verification)}")

    results = {}
    for program_id in sorted(wanted):
        if program_id not in evidence:
            raise SystemExit(f"no evidence summary for {program_id}")
        results[program_id] = narratives_mod.interpret(
            programs.get(program_id, {}), verification[program_id],
            evidence[program_id])

    interpretation = {
        "phase": PHASE,
        "question": QUESTION,
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "note": ("interpretations explain verified behaviour; they contain no "
                 "evaluative judgement, which belongs to Phase 7"),
        "inputs": {"programs": str(args.programs_dir),
                   "verification": str(args.verification),
                   "evidence_summary": str(args.evidence_summary)},
        "programs": results,
    }

    outdir = Path(args.output_dir)
    outdir.mkdir(parents=True, exist_ok=True)
    out = outdir / "interpretation.json"
    out.write_text(json.dumps(interpretation, indent=2) + "\n")

    if args.narrative:
        print_narratives(interpretation)
    else:
        print("=" * 74)
        print(PHASE.upper())
        print("=" * 74)
        for program_id, record in results.items():
            print(f"  {program_id}: {len(record['narratives'])} narratives "
                  f"(objective: {record['objective']['source']})")
            for narrative in record["narratives"]:
                print(f"      {narrative['title']}")
        print("=" * 74)
    print(f"Interpretation written to {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
