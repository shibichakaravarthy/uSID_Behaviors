#!/usr/bin/env python3
"""
Outputs (one record per program, plus an index):
    results/execution/<program_id>.json
    results/execution/summary.json

Usage:
    python3 run.py                       # every discovered program
    python3 run.py --list                # Program Definition only, no lab
    python3 run.py --program edge1-BASIC # one program
    python3 run.py --skip-execution      # definition + configuration only
    python3 run.py --count 50
"""

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import configure as configure_mod
import execute as execute_mod
import programs as programs_mod
from lab import (PHASE1_COLLECTED_DIR, PHASE2_RESULTS_DIR, LabError,
                 container_prefix, load_collected)

PHASE = "Phase 2 — Network Program Execution"
QUESTION = "Was the intended network program successfully executed?"


def build_record(program: dict, configuration: dict, execution: dict) -> dict:
    """One program's execution record.

    Carries the definition that was executed alongside the outcome, so the
    record is self-contained: a reader knows what was run without having to
    reassemble it from Phase 1.
    """
    return {
        "phase": PHASE,
        "question": QUESTION,
        "program": program,
        "policy_configuration": configuration,
        "execution": execution,
        "recorded_utc": datetime.now(timezone.utc).isoformat(),
    }


def run_program(prefix, program, count, skip_execution):
    """Configure and execute one program; returns its record."""
    if not program["executable"]:
        configuration = {"configured": False, "checks": [], "route": None}
        return build_record(program, configuration,
                            execute_mod.not_executed(
                                program, program["definition_problem"]))

    configuration = configure_mod.configure(prefix, program)

    if skip_execution:
        execution = execute_mod.not_executed(
            program, "execution skipped (--skip-execution)")
    elif not configuration["configured"]:
        # Executing an unconfigured program would send traffic that the
        # headend routes normally, and a reply would then be recorded as a
        # successful program execution.
        failed = [c["check"] for c in configuration["checks"] if not c["ok"]]
        execution = execute_mod.not_executed(
            program, f"policy not configured on {program['headend']}: "
                     f"{', '.join(failed)}")
    else:
        execution = execute_mod.execute(prefix, program, count=count)

    return build_record(program, configuration, execution)


def write_outputs(records, collected, outdir: Path) -> dict:
    """Per-program records plus the index over them."""
    outdir.mkdir(parents=True, exist_ok=True)

    entries = []
    for record in records:
        program = record["program"]
        filename = f"{program['program_id']}.json"
        (outdir / filename).write_text(json.dumps(record, indent=2) + "\n")
        entries.append({
            "program_id": program["program_id"],
            "headend": program["headend"],
            "egress_node": program["egress_node"],
            "configured": record["policy_configuration"]["configured"],
            "status": record["execution"]["status"],
            "record": filename,
        })

    totals = {}
    for entry in entries:
        totals[entry["status"]] = totals.get(entry["status"], 0) + 1

    summary = {
        "phase": PHASE,
        "question": QUESTION,
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "environment": {
            "topology": collected["topology"]["name"],
            "locator_block": collected["experiment"].get("locator_block"),
            "programs_discovered": len(entries),
        },
        "totals": totals,
        "all_executed": all(e["status"] == "EXECUTED" for e in entries)
                        and bool(entries),
        "programs": entries,
    }
    (outdir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    return summary


def print_definitions(programs):
    print(f"{len(programs)} network program(s) discovered\n")
    for program in programs:
        traffic = program["traffic"] or {}
        print(f"  {program['program_id']}")
        print(f"    headend    : {program['headend']}  "
              f"-> egress: {program['egress_node'] or 'unresolved'}")
        print(f"    steers     : {program['steered_destination']}")
        print(f"    segments   : {', '.join(program['segment_list']) or 'none'}")
        print(f"    uSID path  : "
              f"{' -> '.join(f'{h['node'] or '?'}({h['behavior'] or '?'})' for h in program['usid_path']) or 'none'}")
        if traffic:
            print(f"    traffic    : {traffic['source']} "
                  f"({traffic['source_address']}) -> {traffic['destination']} "
                  f"({traffic['destination_address']})")
        else:
            print(f"    traffic    : unresolvable — {program['definition_problem']}")
        print()


def print_summary(summary, outdir):
    print("=" * 68)
    print(f"{PHASE.upper()}")
    print("=" * 68)
    print(f"  topology            : {summary['environment']['topology']}")
    print(f"  programs discovered : {summary['environment']['programs_discovered']}")
    print(f"  outcome             : "
          + ", ".join(f"{count} {status}"
                      for status, count in sorted(summary["totals"].items())))
    print()
    for entry in summary["programs"]:
        flag = "ok " if entry["status"] == "EXECUTED" else "-> "
        print(f"  {flag}{entry['program_id']:<28} "
              f"configured={str(entry['configured']):<5} {entry['status']}")
    print("=" * 68)
    print(f"Execution records written to {outdir}")


def main():
    parser = argparse.ArgumentParser(
        description="Phase 2 — Network Program Execution: discover every "
                    "SRv6 network program declared in the environment, "
                    "confirm its steering policy, execute it, and record "
                    "the outcome.")
    parser.add_argument("--collected-dir", default=str(PHASE1_COLLECTED_DIR),
                        help="Phase 1 environment description directory")
    parser.add_argument("--output-dir",
                        default=str(PHASE2_RESULTS_DIR / "execution"),
                        help="where execution records are written")
    parser.add_argument("--program", action="append", metavar="ID",
                        help="run only this program (repeatable)")
    parser.add_argument("--count", type=int, default=20,
                        help="probe packets per program (default: 20)")
    parser.add_argument("--list", action="store_true",
                        help="show discovered programs and exit; needs no lab")
    parser.add_argument("--skip-execution", action="store_true",
                        help="Program Definition and Policy Configuration only")
    args = parser.parse_args()

    try:
        collected = load_collected(args.collected_dir)
    except LabError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    discovered = programs_mod.discover(collected)
    if not discovered:
        print("no network programs are declared in this environment "
              "(collected/policies.json is empty)", file=sys.stderr)
        return 1

    if args.program:
        wanted = set(args.program)
        known = {p["program_id"] for p in discovered}
        unknown = wanted - known
        if unknown:
            print(f"error: no such program: {', '.join(sorted(unknown))}\n"
                  f"discovered: {', '.join(sorted(known))}", file=sys.stderr)
            return 2
        discovered = [p for p in discovered if p["program_id"] in wanted]

    if args.list:
        print_definitions(discovered)
        return 0

    prefix = container_prefix(collected)
    records = [run_program(prefix, program, args.count, args.skip_execution)
               for program in discovered]

    outdir = Path(args.output_dir)
    summary = write_outputs(records, collected, outdir)
    print_summary(summary, outdir)
    return 0 if summary["all_executed"] else 1


if __name__ == "__main__":
    sys.exit(main())
