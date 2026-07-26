#!/usr/bin/env python3
"""run.py — Phase 7 Controller: Impact Assessment.

    What impact did the verified and interpreted SRv6 network program have on
    network operation relative to its declared design objective?

    Phase 2 declared objective    ┐
    Phase 6 interpretation        ├─► impact assessment ─► assessment.json
    Phase 4 evidence summary      │
    Phase 3 performance measures  ┘

Phase 7 is a synthesis phase, and the first one permitted to judge. It is also
the first that legitimately reads from every earlier phase at once: an
assessment is by definition a statement about a measurement in the light of an
intent, so it needs both ends of the methodology.

The performance measurements it consumes — RTT, jitter, loss, the packet-size
sweep, throughput — are the channel the Phase 3 review identified as belonging
here. They are read from Phase 3's collection manifests, which remain their
producer; this phase is their destination.

Usage:
    python3 run.py
    python3 run.py --assessment      # print the assessment as prose
    python3 run.py --program edge1-BASIC
"""

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

PHASE7_DIR = Path(__file__).resolve().parent
SCRIPTS_DIR = PHASE7_DIR.parent
sys.path.insert(0, str(PHASE7_DIR))

import assess as assess_mod

PHASE = "Phase 7 — Impact Assessment"
QUESTION = ("What impact did the verified and interpreted SRv6 network "
            "program have on network operation relative to its declared "
            "design objective?")
ADMISSION_RULE = ("If a conclusion cannot relate a measured network effect to "
                  "the declared design objective, it is not an impact "
                  "assessment.")

DEFAULT_PROGRAMS = SCRIPTS_DIR / "phase2" / "results" / "execution"
DEFAULT_INTERPRETATION = (SCRIPTS_DIR / "phase6" / "results"
                          / "interpretation.json")
DEFAULT_EVIDENCE = (SCRIPTS_DIR / "phase4" / "results" / "evidence"
                    / "evidence_summary.json")
# raw/ stays Phase 3's — it is collected evidence, not interpretation.
DEFAULT_RAW = SCRIPTS_DIR / "phase3" / "results" / "raw"
DEFAULT_OUTPUT = PHASE7_DIR / "results"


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


def load_performance(raw_dir: Path, program_id: str) -> dict | None:
    """Ping, baseline and throughput measurements for one program.

    Optional: a collection taken without them still supports the routing,
    protocol and service categories, and the performance category then
    reports itself indeterminate rather than the run failing.
    """
    manifest_path = Path(raw_dir) / program_id / "collection_manifest.json"
    if not manifest_path.exists():
        return None
    manifest = read_json(manifest_path)

    throughput = None
    iperf_path = Path(raw_dir) / program_id / "iperf.json"
    if iperf_path.exists():
        try:
            iperf = read_json(iperf_path)
            throughput = {"bits_per_second":
                          iperf["end"]["sum_received"]["bits_per_second"]}
        except (ValueError, KeyError):
            throughput = {"error": "unparseable iperf3 output"}

    return {"ping": manifest.get("ping"),
            "baseline": manifest.get("baseline"),
            "packet_size_sweep": manifest.get("ping_tests"),
            "throughput": throughput}


def print_assessment(assessment: dict):
    for record in assessment["programs"].values():
        print("\n" + "=" * 76)
        print(f"{record['program_id']}")
        print("=" * 76)
        objective = record["declared_objective"]
        print(f"\nDeclared objective ({record['objective_source']}): "
              f"{objective or 'none declared'}")
        for entry in record["assessments"]:
            print(f"\n— {entry['title']}  [{entry['relation']}]")
            if entry["admissible"]:
                print(f"  matched objective terms: "
                      f"{', '.join(entry['objective_terms_matched'])}")
                print(f"  {entry['conclusion']}")
            else:
                print(f"  NOT ADMISSIBLE — {entry['reason']}")
                print(f"  measured effects are reported in assessment.json")
    print()


def main():
    parser = argparse.ArgumentParser(
        description="Phase 7 — Impact Assessment: relate measured network "
                    "effects to the declared design objective.")
    parser.add_argument("--programs-dir", default=str(DEFAULT_PROGRAMS))
    parser.add_argument("--interpretation", default=str(DEFAULT_INTERPRETATION))
    parser.add_argument("--evidence-summary", default=str(DEFAULT_EVIDENCE))
    parser.add_argument("--raw-dir", default=str(DEFAULT_RAW),
                        help="Phase 3 collection manifests (performance)")
    parser.add_argument("--output-dir", default=str(DEFAULT_OUTPUT))
    parser.add_argument("--program", action="append", metavar="ID")
    parser.add_argument("--assessment", action="store_true",
                        help="print the assessment as prose")
    args = parser.parse_args()

    for label, path in (("Phase 2 program definitions", args.programs_dir),
                        ("Phase 6 interpretation", args.interpretation),
                        ("Phase 4 evidence summary", args.evidence_summary)):
        if not Path(path).exists():
            raise SystemExit(f"missing {label}: {path}")

    programs = load_programs(Path(args.programs_dir))
    interpretations = read_json(args.interpretation)["programs"]
    evidence = read_json(args.evidence_summary)["programs"]

    wanted = set(args.program) if args.program else set(interpretations)
    unknown = wanted - set(interpretations)
    if unknown:
        raise SystemExit(f"no interpretation for program(s): {sorted(unknown)}")

    results = {}
    for program_id in sorted(wanted):
        results[program_id] = assess_mod.assess(
            programs.get(program_id, {}),
            interpretations[program_id],
            evidence.get(program_id, {}),
            load_performance(Path(args.raw_dir), program_id))

    assessment = {
        "phase": PHASE,
        "question": QUESTION,
        "admission_rule": ADMISSION_RULE,
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "inputs": {"programs": str(args.programs_dir),
                   "interpretation": str(args.interpretation),
                   "evidence_summary": str(args.evidence_summary),
                   "performance": str(args.raw_dir)},
        "programs": results,
    }

    outdir = Path(args.output_dir)
    outdir.mkdir(parents=True, exist_ok=True)
    out = outdir / "assessment.json"
    out.write_text(json.dumps(assessment, indent=2) + "\n")

    if args.assessment:
        print_assessment(assessment)
    else:
        print("=" * 76)
        print(PHASE.upper())
        print("=" * 76)
        for program_id, record in results.items():
            print(f"\n  {program_id}")
            print(f"    objective  : {record['declared_objective'] or 'none'} "
                  f"({record['objective_source']})")
            for entry in record["assessments"]:
                mark = "admitted " if entry["admissible"] else "withheld "
                print(f"    {mark} {entry['category']:<12} "
                      f"{entry['relation']}")
        print("\n" + "=" * 76)
    print(f"Assessment written to {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
