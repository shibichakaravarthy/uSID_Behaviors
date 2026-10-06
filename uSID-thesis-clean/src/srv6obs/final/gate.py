"""Corpus completion and freeze gate — the barrier between acquisition and analysis.

    python -m srv6obs.final.gate            # check, and freeze if clean
    python -m srv6obs.final.gate --check    # check only, never write

``srv6obs.final.build`` must not start merely because an acquisition process
exited. A process can exit while a capture is still being copied out, while a
run directory is still being written, or while a PCAP trailer is still
unflushed; a package built across that boundary reads a partially written run
as a complete one. This module makes the dependency explicit:

    acquisition -> completion gate -> build

Two things are produced, and only these:

    runtime/ACQUISITION_COMPLETE   a marker, written only when every check passes
    runtime/corpus_frozen.json     the exact admitted-candidate run-ID SET

The frozen manifest exists because a count is not an identity. Two corpora of
the same size are not the same corpus, and "same count, different corpus" is
exactly how a stale audit came to certify a package it had never examined. The
build and the scientific audit each re-derive their run set and compare it to
this file as SETS of run_id, so a divergence is detected rather than averaged
away.

NOTHING HERE MODIFIES SCIENTIFIC EVIDENCE. The gate only reads run directories
and writes its two files under ``runtime/``.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[3]
RESULTS = ROOT / "results"
RUNTIME = ROOT / "runtime"
POLICIES = ("P01", "P02", "P03")

MARKER = RUNTIME / "ACQUISITION_COMPLETE"
FROZEN = RUNTIME / "corpus_frozen.json"

#: Command fragments that mean an acquisition is still in flight.
ACQUISITION_PATTERNS = ("run_experiment.py", "srv6obs.run", "acquire_exp1.sh",
                        "topup_exp1.sh", "srv6obs.probe")


class GateError(RuntimeError):
    """The corpus is not safe to freeze."""


def _field(text: str, name: str) -> str | None:
    match = re.search(rf"^{re.escape(name)}:\s*(\S+)", text, re.M)
    return match.group(1) if match else None


def _processes() -> list[str]:
    """Command lines of anything that looks like a live acquisition.

    The gate's own command line is excluded: a check that matches itself never
    passes, which is a failure mode this project has already hit once.
    """
    try:
        out = subprocess.run(["ps", "-eo", "pid,args"], capture_output=True,
                             text=True, timeout=30).stdout
    except Exception:
        return []
    mine = str(Path(__file__).name)
    live = []
    for line in out.splitlines()[1:]:
        if mine in line or "final.gate" in line or "grep" in line:
            continue
        if any(pattern in line for pattern in ACQUISITION_PATTERNS):
            live.append(line.strip()[:160])
    return live


def _capture_processes() -> list[str]:
    """tcpdump still running inside any laboratory container."""
    try:
        names = subprocess.run(["docker", "ps", "--format", "{{.Names}}"],
                               capture_output=True, text=True, timeout=60).stdout.split()
    except Exception:
        return []
    live = []
    for name in names:
        if not name.startswith("clab-"):
            continue
        try:
            out = subprocess.run(["docker", "exec", name, "sh", "-c",
                                  "ps -eo args 2>/dev/null | grep -c '[t]cpdump'"],
                                 capture_output=True, text=True, timeout=30).stdout.strip()
            if out.isdigit() and int(out) > 0:
                live.append(f"{name}: {out} tcpdump process(es)")
        except Exception:
            continue
    return live


def _run_directories() -> list[Path]:
    return sorted(d for policy in POLICIES
                  for d in (RESULTS / policy).glob("run_*") if d.is_dir())


def _stability_sample(directories: list[Path]) -> dict[str, tuple[int, float]]:
    """(size, mtime) of every file, so a second sample can prove nothing moved."""
    state: dict[str, tuple[int, float]] = {}
    for directory in directories:
        for item in directory.rglob("*"):
            if item.is_file():
                try:
                    stat = item.stat()
                except OSError:
                    continue
                state[str(item)] = (stat.st_size, stat.st_mtime)
    return state


def _pcaps_readable(directory: Path) -> list[str]:
    """Every capture opens and its final record parses.

    A truncated PCAP is the signature of a capture that was still being written
    when the analysis started, and it is invisible to a size check.
    """
    from scapy.all import RawPcapReader

    broken = []
    for pcap in sorted((directory / "raw" / "pcaps").glob("*.pcap")):
        try:
            reader = RawPcapReader(str(pcap))
            for _ in reader:
                pass
            reader.close()
        except Exception as error:
            broken.append(f"{pcap.relative_to(ROOT)}: {type(error).__name__}: {error}")
    return broken


def inspect(settle_seconds: float = 20.0, verify_pcaps: bool = True) -> dict[str, Any]:
    """Every completion check. Read-only; returns a report, raises nothing."""
    report: dict[str, Any] = {"checked_at": datetime.now(timezone.utc).isoformat(),
                              "failures": [], "warnings": []}

    live = _processes()
    report["acquisition_processes"] = live
    if live:
        report["failures"].append(f"{len(live)} acquisition process(es) still running")

    captures = _capture_processes()
    report["capture_processes"] = captures
    if captures:
        report["failures"].append(f"tcpdump still running in {len(captures)} container(s)")

    directories = _run_directories()
    report["run_directories"] = len(directories)

    # Stability: nothing may change across the settle window.
    first = _stability_sample(directories)
    time.sleep(settle_seconds)
    second = _stability_sample(directories)
    changed = [path for path, value in second.items() if first.get(path) != value]
    appeared = [path for path in second if path not in first]
    report["settle_seconds"] = settle_seconds
    report["files_changed_during_settle"] = len(changed)
    report["files_appeared_during_settle"] = len(appeared)
    if changed or appeared:
        report["failures"].append(
            f"{len(changed)} file(s) changed and {len(appeared)} appeared during the "
            f"{settle_seconds:.0f}s settle window; acquisition is still writing")
        report["unstable_examples"] = [str(Path(p).relative_to(ROOT)) for p in (changed + appeared)[:5]]

    # Per-run closure.
    runs, open_runs, tombstones = [], [], []
    for directory in directories:
        run_yaml = directory / "run.yaml"
        if not run_yaml.is_file():
            tombstones.append(str(directory.relative_to(ROOT)))
            continue
        text = run_yaml.read_text()
        status = _field(text, "status")
        entry = {
            "run_directory": str(directory.relative_to(ROOT)),
            "run_id": _field(text, "run_id"),
            "policy_id": _field(text, "policy_id"),
            "representation": _field(text, "representation"),
            "experiment": _field(text, "experiment"),
            "status": status,
            "run_yaml_sha256": hashlib.sha256(run_yaml.read_bytes()).hexdigest(),
        }
        if status is None:
            open_runs.append(entry["run_directory"])
        runs.append(entry)
    report["tombstones"] = tombstones
    if open_runs:
        report["failures"].append(f"{len(open_runs)} run(s) have no status field: {open_runs[:3]}")

    # Manifests and captures of every COMPLETE run must be readable.
    complete = [r for r in runs if r["status"] == "complete"]
    unreadable, broken_pcaps = [], []
    for entry in complete:
        directory = ROOT / entry["run_directory"]
        for required in ("run_summary.json", "raw/pcaps/capture_manifest.json",
                         "raw/traffic/traffic_manifest.json"):
            path = directory / required
            if not path.is_file():
                unreadable.append(f"{entry['run_directory']}: missing {required}")
                continue
            try:
                json.loads(path.read_text())
            except Exception as error:
                unreadable.append(f"{entry['run_directory']}: {required} unreadable ({error})")
        if verify_pcaps:
            broken_pcaps.extend(_pcaps_readable(directory))
    if unreadable:
        report["failures"].append(f"{len(unreadable)} manifest problem(s)")
        report["manifest_problems"] = unreadable[:10]
    if broken_pcaps:
        report["failures"].append(f"{len(broken_pcaps)} unreadable/truncated capture(s)")
        report["broken_pcaps"] = broken_pcaps[:10]

    # Duplicate active run identity.
    seen: dict[str, list[str]] = {}
    for entry in runs:
        seen.setdefault(entry["run_id"] or "", []).append(entry["run_directory"])
    duplicates = {k: v for k, v in seen.items() if len(v) > 1}
    if duplicates:
        report["failures"].append(f"duplicate active run_id: {list(duplicates)[:3]}")
        report["duplicate_run_ids"] = duplicates

    report["runs"] = runs
    report["attempted"] = len(runs)
    report["completed"] = len(complete)
    report["not_complete"] = [
        {"run_directory": r["run_directory"], "run_id": r["run_id"],
         "status": r["status"], "experiment": r["experiment"]}
        for r in runs if r["status"] != "complete"
    ]
    report["passed"] = not report["failures"]
    return report


def freeze(report: dict[str, Any], experiment: str = "E1") -> dict[str, Any]:
    """Write the frozen corpus manifest: the exact admitted-candidate run-ID set.

    The set is taken from :mod:`srv6obs.final.campaign`, not from the results
    tree. The tree holds every run the laboratory ever produced — historical
    pilots, failed attempts, tombstones — and a filesystem count is not the
    experiment. The campaign declares which runs are the experiment, the
    accounting there must reconcile before anything is frozen, and what is
    written here is that reconciled set together with the slot each run
    occupies in the declared design.
    """
    from srv6obs.final import campaign as _campaign

    # Refuses if the campaign does not reconcile: a corpus that cannot account
    # for itself must not be frozen, because everything downstream then proves
    # its agreement with a number nobody can derive twice.
    accounted = _campaign.require_reconciled()
    accounts = accounted["accounting"]
    members = {row["run_id"]: row for row in accounted["runs"]
               if row["population"] == "CAMPAIGN"}
    slots = {row["run_id"]: row for row in accounted["design_matrix"]
             if row["slot_state"] == "OCCUPIED"}

    # The gate's own inspection is the freshness authority (nothing moved, every
    # capture opens); the campaign is the membership authority. A run must
    # satisfy both, and a disagreement between them is a failure, not a merge.
    inspected = {r["run_id"]: r for r in report["runs"]}
    missing = sorted(set(members) - set(inspected))
    if missing:
        raise GateError(
            f"{len(missing)} campaign run(s) were not seen by the completion "
            f"inspection: {missing[:5]}")

    candidates = []
    for run_id in sorted(members):
        member, inspection, slot = members[run_id], inspected[run_id], slots[run_id]
        if inspection["run_yaml_sha256"] != member["run_yaml_sha256"]:
            raise GateError(
                f"{run_id}: run.yaml changed between the campaign survey and the "
                "completion inspection; acquisition is still writing")
        candidates.append({
            "campaign_id": accounts["campaign_id"],
            "run_id": run_id,
            "policy": member["policy_id"],
            "representation": member["representation"],
            "repetition": slot["slot"],
            "run_yaml_repetition": member["declared_repetition"],
            "slot_id": slot["slot_id"],
            "path": member["run_directory"],
            "status": member["status"],
            "started": member["started"],
            "run_yaml_sha256": member["run_yaml_sha256"],
            # Eligible means: the campaign admits it AND it carries the
            # reconstructed events every downstream stage reads.
            "admission_eligible": bool(member["has_events"]),
            "admission_basis": member["population_reason"],
        })

    eligible = [row for row in candidates if row["admission_eligible"]]
    frozen = {
        "schema": "frozen-corpus-v2",
        "frozen_at": datetime.now(timezone.utc).isoformat(),
        "experiment": experiment,
        "campaign_id": accounts["campaign_id"],
        "campaign_epoch": accounts["epoch"],
        "campaign_declaration": str(_campaign.DECLARATION.relative_to(ROOT)),
        "acquisition_design": {"policies": list(POLICIES),
                               "representations": ["classic", "usid"],
                               "repetitions_declared": 10,
                               "target_runs": 60},
        # Five counts, named apart, because they are five different numbers and
        # inferring the corpus from any one of them is the defect this file
        # exists to close.
        "accounting": {key: accounts[key] for key in (
            "N_filesystem_dirs", "N_tombstones", "N_historical_attempts",
            "N_other_experiment", "N_planned", "N_attempted", "N_completed",
            "N_admitted", "N_excluded", "N_slots_declared", "N_slots_occupied",
            "N_slots_empty")},
        "attempted": accounts["N_attempted"],
        "completed": accounts["N_completed"],
        "admitted_candidates": len(eligible),
        # The SET the build and the audit must each independently reproduce.
        "run_ids": sorted(row["run_id"] for row in eligible),
        "runs": candidates,
        "design_matrix": accounted["design_matrix"],
        "campaign_checks": accounted["checks"],
        "excluded": [
            {"run_directory": row["run_directory"], "run_id": row["run_id"],
             "status": row["status"], "experiment": row["experiment"],
             "population": row["population"], "reason": row["population_reason"]}
            for row in accounted["runs"] if row["population"] != "CAMPAIGN"],
        "tombstones": report["tombstones"],
        "acquisition_order": "sequential P01 -> P02 -> P03; recorded as a limitation",
        "limitations": accounted["declaration"]["limitations"],
    }
    frozen["run_id_set_sha256"] = hashlib.sha256(
        "\n".join(frozen["run_ids"]).encode()).hexdigest()
    RUNTIME.mkdir(parents=True, exist_ok=True)
    FROZEN.write_text(json.dumps(frozen, indent=2) + "\n")
    MARKER.write_text(
        f"{frozen['frozen_at']}\n"
        f"campaign={frozen['campaign_id']}\n"
        f"attempted={frozen['attempted']} completed={frozen['completed']} "
        f"admitted_candidates={frozen['admitted_candidates']}\n"
        f"run_id_set_sha256={frozen['run_id_set_sha256']}\n")
    return frozen


def require_frozen(run_ids: list[str], stage: str) -> dict[str, Any]:
    """Assert *stage* operated on exactly the frozen run-ID set.

    Compares SETS, never counts: two corpora of equal size are not the same
    corpus. Raises rather than warning, because a stage that silently analysed
    a different corpus than the one that was frozen is the defect this whole
    gate exists to prevent.
    """
    if not FROZEN.is_file():
        raise GateError(
            f"{stage}: no frozen corpus manifest at {FROZEN.relative_to(ROOT)}; "
            "run `python -m srv6obs.final.gate` after acquisition completes")
    frozen = json.loads(FROZEN.read_text())
    expected, actual = set(frozen["run_ids"]), set(run_ids)
    if expected != actual:
        missing, extra = sorted(expected - actual), sorted(actual - expected)
        raise GateError(
            f"{stage}: run-ID set differs from the frozen corpus "
            f"(frozen {len(expected)}, {stage} {len(actual)}); "
            f"missing={missing[:5]} unexpected={extra[:5]}")
    return frozen


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true",
                        help="run every check and report, but never write the marker")
    parser.add_argument("--experiment", default="E1")
    parser.add_argument("--settle", type=float, default=20.0,
                        help="seconds the run tree must be observed unchanging")
    parser.add_argument("--skip-pcap-scan", action="store_true",
                        help="skip the full capture readability scan (faster, weaker)")
    arguments = parser.parse_args(argv)

    report = inspect(settle_seconds=arguments.settle,
                     verify_pcaps=not arguments.skip_pcap_scan)
    print(f"run directories   {report['run_directories']}")
    print(f"tombstones        {len(report['tombstones'])}")
    print(f"attempted         {report['attempted']}")
    print(f"completed         {report['completed']}")
    print(f"settle window     {report['settle_seconds']:.0f}s  "
          f"changed={report['files_changed_during_settle']} "
          f"appeared={report['files_appeared_during_settle']}")
    if report["acquisition_processes"]:
        print("acquisition still running:")
        for line in report["acquisition_processes"][:5]:
            print(f"  {line}")
    for failure in report["failures"]:
        print(f"FAIL  {failure}")
    if not report["passed"]:
        print("\nGATE: NOT COMPLETE — build must not start")
        return 1
    print("\nGATE: COMPLETE")
    if arguments.check:
        print("(--check: marker and frozen manifest not written)")
        return 0
    frozen = freeze(report, arguments.experiment)
    print(f"\ncampaign          {frozen['campaign_id']}")
    for key, value in frozen["accounting"].items():
        print(f"  {key:<24} {value}")
    print(f"frozen corpus     {frozen['admitted_candidates']} candidate run(s) "
          f"declaring {arguments.experiment}")
    print(f"run_id set sha256 {frozen['run_id_set_sha256']}")
    print(f"wrote             {FROZEN.relative_to(ROOT)}")
    print(f"wrote             {MARKER.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
