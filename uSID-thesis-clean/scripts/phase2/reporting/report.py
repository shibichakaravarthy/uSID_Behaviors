"""reporting/report.py — manifest, evidence index, per-run report,
and the Verified Behavior Library.

report.md renders comparison.json (structured verdict) and embeds
behavior_trace.md (the readable execution reconstruction). The library
(results/library.json + library.md) is the Phase 2 deliverable: one row
per (behavior, installation_method), always pointing at the most recent
run's evidence.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from common import (RESULTS_ROOT, git_revision, read_json, sha256_file,
                    utc_now, write_json)

CHECKMARK = {"PASS": "✓", "FAIL": "✗", "SKIP": "–"}


def write_manifest(run_dir: Path, behavior_id: str, method: str,
                   system_data: dict | None, topology_data: dict | None,
                   experiment_path: Path) -> Path:
    """Record the execution context of this run."""
    manifest = {
        "behavior": behavior_id,
        "installation": method,
        "experiment_file": str(experiment_path),
        "git_revision": git_revision(),
        "kernel": (system_data or {}).get("kernel", "unknown"),
        "frr": (system_data or {}).get("frr_version", ["", "unknown"])[1]
        if isinstance((system_data or {}).get("frr_version"), (list, tuple))
        else (system_data or {}).get("frr_version", "unknown"),
        "image": (system_data or {}).get("image", "unknown"),
        "containerlab": (topology_data or {}).get(
            "containerlab_version", "unknown"),
        "timestamp": utc_now(),
    }
    return write_json(run_dir / "manifest.json", manifest)


def write_evidence_index(run_dir: Path) -> Path:
    """Index every artifact in the run directory (except the index
    itself) with checksum + size."""
    run_dir = Path(run_dir)
    entries = {}
    for f in sorted(run_dir.rglob("*")):
        if f.is_file() and f.name != "evidence.json":
            entries[str(f.relative_to(run_dir))] = {
                "sha256": sha256_file(f),
                "bytes": f.stat().st_size,
            }
    return write_json(run_dir / "evidence.json",
                      {"indexed_at": utc_now(), "artifacts": entries})


def write_report(run_dir: Path) -> Path:
    run_dir = Path(run_dir)
    cmp_ = read_json(run_dir / "comparison.json")
    manifest = read_json(run_dir / "manifest.json") \
        if (run_dir / "manifest.json").exists() else {}

    L = [f"# BVE Run Report — {cmp_['meta']['behavior_id']}", ""]
    L += [f"**Verdict: {cmp_['verdict']}**  "
          f"(confidence {cmp_['confidence']}, installation via "
          f"{cmp_['meta']['installation_method']})", ""]
    if manifest:
        L += ["## Manifest", ""]
        for k, v in manifest.items():
            L.append(f"- {k}: `{v}`")
        L.append("")

    L += ["## Installation gate", "",
          "| check | expected | observed | result |",
          "|---|---|---|---|"]
    for c in cmp_["installation"]["checks"]:
        L.append(f"| {c['check']} | {c['expected']} | {c['observed']} "
                 f"| {CHECKMARK.get(c['result'], c['result'])} "
                 f"{c['result']} |")
    L.append("")

    for vec, rows in cmp_["execution"]["vectors"].items():
        L += [f"## Execution — vector `{vec}`", "",
              "| invariant | expected | observed | result |",
              "|---|---|---|---|"]
        for c in rows:
            L.append(f"| {c['invariant']} | {c['expected']} "
                     f"| {c['observed']} "
                     f"| {CHECKMARK.get(c['result'], c['result'])} "
                     f"{c['result']} |")
        L.append("")

    t = cmp_["execution"]["totals"]
    L += [f"Totals: {t['pass']} pass, {t['fail']} fail, "
          f"{t['skip']} skipped of {t['checks']} checks.", "",
          f"Evidence classes present: "
          f"{', '.join(cmp_['evidence_classes_present'])}", ""]

    trace = run_dir / "behavior_trace.md"
    if trace.exists():
        L += ["---", "", trace.read_text()]

    out = run_dir / "report.md"
    out.write_text("\n".join(L))
    return out


def update_library(run_dir: Path, results_root: Path = RESULTS_ROOT):
    """Upsert this run's row into the Verified Behavior Library."""
    run_dir = Path(run_dir)
    cmp_ = read_json(run_dir / "comparison.json")
    lib_path = results_root / "library.json"
    lib = read_json(lib_path) if lib_path.exists() else \
        {"title": "Verified Behavior Library", "entries": {}}

    key = f"{cmp_['meta']['behavior_id']}:" \
          f"{cmp_['meta']['installation_method']}"
    t = cmp_["execution"]["totals"]
    lib["entries"][key] = {
        "behavior_id": cmp_["meta"]["behavior_id"],
        "installation_method": cmp_["meta"]["installation_method"],
        "installed": cmp_["installation"]["gate_passed"],
        "executed": t["checks"] > 0 and t["fail"] == 0 and t["pass"] > 0,
        "verdict": cmp_["verdict"],
        "confidence": cmp_["confidence"],
        "checks": f"{t['pass']}/{t['checks']} pass",
        "run": run_dir.name,
        "updated": utc_now(),
    }
    lib["updated"] = utc_now()
    write_json(lib_path, lib)

    # human-readable matrix
    L = ["# Verified Behavior Library", "",
         f"Updated {lib['updated']}", "",
         "| Behavior | Install method | Installed | Executed | Verdict "
         "| Confidence | Checks | Run |",
         "|---|---|---|---|---|---|---|---|"]
    for key in sorted(lib["entries"]):
        e = lib["entries"][key]
        L.append(
            f"| {e['behavior_id']} | {e['installation_method']} "
            f"| {'✓' if e['installed'] else '✗'} "
            f"| {'✓' if e['executed'] else '✗'} "
            f"| {e['verdict']} | {e['confidence']} | {e['checks']} "
            f"| {e['run']} |")
    (results_root / "library.md").write_text("\n".join(L) + "\n")
    return lib_path
