"""Re-derive the analysed layers of existing runs from their raw evidence.

    python -m srv6obs.rederive results/P01 results/P02 results/P03

Raw evidence is never touched. This re-runs only the stages that read raw
captures and archived node state and write into ``derived/``:

    raw/pcaps + raw/node_state  ->  correlate  ->  events

``derived/frames.jsonl`` is left alone unless ``--extract`` is given, because
frame extraction is a pure function of the capture bytes and re-running it over
1.5 GB is slow with nothing to gain.

Re-derivation is a re-analysis of the same experiment, NOT a new experiment.
Where an interpretation changes, the schema version in the written records
changes with it, so a stored artefact always says which interpretation produced
it. Nothing here re-runs the laboratory.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from srv6obs.correlate import correlate_run
from srv6obs.evidence import write_manifest
from srv6obs.events import reconstruct_events
from srv6obs.extract import extract_run
from srv6obs.journey import build_journey


def find_runs(roots: list[Path]) -> list[Path]:
    runs: list[Path] = []
    for root in roots:
        if (root / "run.yaml").is_file():
            runs.append(root)
            continue
        runs.extend(sorted(p.parent for p in root.rglob("run.yaml")))
    return runs


def runs_from_frozen_manifest(path: Path) -> list[Path]:
    """Return only the explicitly admitted paths in a frozen corpus manifest.

    A results directory is a history, not an admission rule.  This option keeps
    a thesis-wide re-derivation from silently including pilots or superseded
    acquisitions merely because they still have a ``run.yaml``.
    """
    document = json.loads(path.read_text())
    base = path.resolve().parents[1] if path.parent.name == "runtime" else Path.cwd()
    runs = []
    for entry in document.get("runs") or []:
        if entry.get("admission_eligible") is False:
            continue
        run_dir = Path(entry["path"])
        if not run_dir.is_absolute():
            run_dir = base / run_dir
        if not (run_dir / "run.yaml").is_file():
            raise ValueError(f"frozen admitted run is missing: {run_dir}")
        runs.append(run_dir)
    return runs


def rederive(run_dir: Path, with_extract: bool = False) -> dict:
    record: dict = {"run": str(run_dir), "status": "ok"}
    if with_extract:
        record["extract"] = extract_run(run_dir)
    if not (run_dir / "derived" / "frames.jsonl").is_file():
        record["status"] = "skipped"
        record["reason"] = "no derived/frames.jsonl; run srv6obs.extract first"
        return record
    record["correlation"] = correlate_run(run_dir)
    record["events"] = reconstruct_events(run_dir)
    # The completeness record and the observed journey are derived, so they are
    # rebuilt here alongside the rest. Nothing under raw/ is touched.
    record["journey"] = build_journey(run_dir)
    record["run_summary"] = refresh_run_summary(run_dir, record)
    record["manifest"] = refresh_manifest(run_dir)
    return record


def refresh_manifest(run_dir: Path) -> dict:
    """Re-hash the run after re-derivation, keeping the superseded manifest.

    ``manifest.sha256`` is the run's own integrity record. Re-deriving rewrites
    files under ``derived/``, so leaving the manifest alone leaves every future
    ``sha256sum -c`` reporting FAILED on exactly the files this pass rewrote --
    which makes a real tamper check indistinguishable from a re-analysis. The
    old manifest is kept beside the new one under a timestamped name, so the
    hashes of the superseded derivation remain checkable and the raw evidence
    can be shown to be byte-identical across both.
    """
    manifest_path = run_dir / "manifest.sha256"
    kept = None
    if manifest_path.is_file():
        stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        kept = manifest_path.with_suffix(f".sha256.superseded-{stamp}")
        if not kept.exists():
            kept.write_text(manifest_path.read_text())
    write_manifest(run_dir)
    return {"rewritten": str(manifest_path.relative_to(run_dir)),
            "superseded_kept_as": str(kept.relative_to(run_dir)) if kept else None}


def refresh_run_summary(run_dir: Path, record: dict) -> dict:
    """Bring ``run_summary.json``'s derived blocks back in step with ``derived/``.

    The summary a run wrote at collection time embeds the counts the analysis
    stages produced then. Re-deriving rewrites those stages but not the summary,
    which leaves the run stating one event count while its own
    ``derived/execution_events.jsonl`` holds another -- and every reader that
    trusts the summary (the E5 loader, the master workbook) then reports the
    superseded number. So the derived blocks are rewritten from what was just
    produced, the raw and collection-time fields are left exactly as they were,
    and the re-derivation is recorded on the summary so a reader can see that
    the numbers came from a later pass over the same evidence.
    """
    summary_path = run_dir / "run_summary.json"
    if not summary_path.is_file():
        return {"updated": False, "reason": "no run_summary.json"}
    summary = json.loads(summary_path.read_text())
    before = {
        "execution_events": (summary.get("events") or {}).get("execution_events"),
        "correlation": summary.get("correlation"),
        "observed_path": summary.get("observed_path"),
    }
    events = dict(record["events"])
    correlation = record["correlation"]["correlation_counts"]
    journey = record["journey"]
    summary["events"] = events
    summary["correlation"] = correlation
    summary["capture_completeness"] = {
        "interfaces_selected": journey["interfaces_selected"],
        "capture_files_produced": journey["capture_files_produced"],
        "captures_missing": journey["captures_missing"],
        "interfaces_zero_packets": journey["interfaces_zero_packets"],
        "interfaces_with_probe_observations": journey["interfaces_with_probe_observations"],
    }
    summary["observed_path"] = journey["observed_path_modal"]
    summary["observation_findings"] = journey["findings"]
    summary["rederived"] = {
        "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "note": ("the derived blocks above were rebuilt from raw/ by srv6obs.rederive; "
                 "raw evidence and the collection-time record are unchanged"),
        "superseded": before,
    }
    summary_path.write_text(json.dumps(summary, indent=2) + "\n")
    return {"updated": True, "superseded": before}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("roots", nargs="*", type=Path,
                        help="run directories, or directories containing them")
    parser.add_argument("--frozen-manifest", type=Path,
                        help="re-derive only admission-eligible paths listed in this "
                             "frozen corpus manifest")
    parser.add_argument("--extract", action="store_true",
                        help="also re-parse the captures into derived/frames.jsonl")
    arguments = parser.parse_args(argv)

    if arguments.frozen_manifest:
        runs = runs_from_frozen_manifest(arguments.frozen_manifest)
    else:
        runs = find_runs(arguments.roots)
    if not runs:
        print("error: no run directories found", file=sys.stderr)
        return 1

    started = time.monotonic()
    ok = skipped = failed = 0
    for index, run_dir in enumerate(runs, start=1):
        try:
            record = rederive(run_dir, arguments.extract)
        except Exception as error:                      # recorded, never swallowed
            failed += 1
            print(f"  [{index}/{len(runs)}] FAILED {run_dir}: "
                  f"{type(error).__name__}: {error}", file=sys.stderr)
            continue
        if record["status"] == "skipped":
            skipped += 1
            print(f"  [{index}/{len(runs)}] skipped {run_dir}: {record['reason']}")
            continue
        ok += 1
        events = record["events"]
        print(f"  [{index}/{len(runs)}] {events['run_id']}: "
              f"{events['execution_events']} events, "
              f"{events['events_by_evidence_status']}")

    print(f"\nre-derived {ok}, skipped {skipped}, failed {failed} "
          f"in {time.monotonic() - started:.0f}s")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
