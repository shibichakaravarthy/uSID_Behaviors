"""Phase 6: raw-data integrity, run identity, schema and provenance."""

from __future__ import annotations

import collections
import hashlib
import json
from pathlib import Path
from typing import Any

from research_validation.context import Context, RunRecord
from research_validation.registry import REPO_ROOT
from research_validation.result import Finding

RAW_PREFIX = "raw/"
DERIVED_PREFIX = "derived/"


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_manifest(run: RunRecord) -> dict[str, Any]:
    """Re-hash every file the run's manifest lists.

    Raw and derived files are reported separately: a derived-file mismatch is a
    stale manifest, a RAW file mismatch would mean the evidence itself moved
    under the analysis, which the registry forbids outright (G01).
    """
    manifest_path = run.path / "manifest.sha256"
    outcome: dict[str, Any] = {
        "run": run.relative, "manifest_present": manifest_path.is_file(),
        "listed": 0, "raw_mismatch": [], "derived_mismatch": [],
        "other_mismatch": [], "listed_but_absent": [], "present_but_unlisted": [],
    }
    if not manifest_path.is_file():
        return outcome

    listed: dict[str, str] = {}
    for line in manifest_path.read_text().splitlines():
        if not line.strip():
            continue
        digest, _, relative = line.partition("  ")
        listed[relative] = digest
    outcome["listed"] = len(listed)

    for relative, digest in listed.items():
        target = run.path / relative
        if not target.is_file():
            outcome["listed_but_absent"].append(relative)
            continue
        if _sha256(target) != digest:
            if relative.startswith(RAW_PREFIX):
                outcome["raw_mismatch"].append(relative)
            elif relative.startswith(DERIVED_PREFIX):
                outcome["derived_mismatch"].append(relative)
            else:
                outcome["other_mismatch"].append(relative)

    present = {
        str(p.relative_to(run.path))
        for p in run.path.rglob("*")
        if p.is_file() and p.name != "manifest.sha256"
    }
    outcome["present_but_unlisted"] = sorted(present - set(listed))
    return outcome


def _schema_of_events(run: RunRecord) -> dict[str, Any]:
    events = run.read_jsonl("derived/execution_events.jsonl")
    rows = run.read_jsonl("derived/execution_event_rows.jsonl")
    summary = run.read_json("derived/execution_event_summary.json") or {}
    event_ids = [e.get("event_id") for e in events]
    return {
        "events": len(events),
        "rows": len(rows),
        "summary_claim": summary.get("execution_events"),
        "distinct_event_ids": len(set(event_ids)),
        "duplicate_event_ids": len(event_ids) - len(set(event_ids)),
    }


def run(context: Context) -> tuple[list[Finding], dict[str, Any]]:
    findings: list[Finding] = []
    manifests = [verify_manifest(record) for record in context.runs]

    raw_bad = [m for m in manifests if m["raw_mismatch"]]
    findings.append(Finding(
        rule_id="G01", area="data-integrity",
        rule="Raw evidence is never modified after collection.",
        expected="every raw/ file matches its recorded sha256",
        observed=f"{len(raw_bad)} run(s) with a raw-file hash mismatch "
                 f"out of {len(manifests)} checked",
        status="PASS" if not raw_bad else "FAIL",
        evidence=[m["run"] for m in raw_bad],
        detail={"runs_checked": len(manifests),
                "raw_files_verified": sum(m["listed"] for m in manifests)},
    ))

    derived_bad = [m for m in manifests if m["derived_mismatch"]]
    other_bad = [m for m in manifests if m["other_mismatch"]]
    unlisted = [m for m in manifests if m["present_but_unlisted"]]
    findings.append(Finding(
        rule_id="I02", area="data-integrity",
        rule="The manifest covers every artefact the run produced.",
        expected="no file present but unlisted, no listed file changed",
        observed=f"{len(unlisted)} run(s) contain files written after the manifest; "
                 f"{len(other_bad)} run(s) have a changed non-raw listed file",
        status="PASS" if not (unlisted or other_bad or derived_bad) else "WARNING",
        evidence=[f"{m['run']}: unlisted={m['present_but_unlisted'][:3]} "
                  f"changed={m['other_mismatch'][:3]}"
                  for m in (unlisted + other_bad)][:20],
        detail={"note": "the manifest is written before run_summary.json is finalised "
                        "and before reports are generated, so those artefacts are "
                        "outside the integrity envelope"},
    ))

    no_manifest = [m for m in manifests if not m["manifest_present"]]
    findings.append(Finding(
        rule_id="I03", area="data-integrity",
        rule="Every run carries a manifest.",
        expected=f"{len(context.runs)} manifests",
        observed=f"{len(context.runs) - len(no_manifest)} present, {len(no_manifest)} missing",
        status="PASS" if not no_manifest else "FAIL",
        evidence=[m["run"] for m in no_manifest],
    ))

    # No code in the pipeline ever verifies a manifest, so provenance is
    # recorded but never enforced.
    verifier_present = any(
        "manifest" in path.read_text(errors="replace")
        and any(token in path.read_text(errors="replace")
                for token in ("verify_manifest", "check_manifest"))
        for path in context.source_files
    )
    findings.append(Finding(
        rule_id="I04", area="data-integrity",
        rule="Recorded provenance is enforced, not just written.",
        expected="the pipeline verifies manifests before analysing a run",
        observed="no manifest verifier exists in the pipeline"
                 if not verifier_present else "a verifier exists",
        status="PASS" if verifier_present else "WARNING",
        evidence=["src/srv6obs/evidence.py:write_manifest (writes only)"],
    ))

    # Run identity
    by_id: dict[str, list[str]] = collections.defaultdict(list)
    for record in context.runs:
        by_id[str(record.run_id)].append(record.relative)
    duplicates = {k: v for k, v in by_id.items() if len(v) > 1}
    findings.append(Finding(
        rule_id="G10", area="data-integrity",
        rule="Run identifiers are unique.",
        expected=f"{len(context.runs)} distinct run_ids",
        observed=f"{len(by_id)} distinct ids; {len(duplicates)} id(s) reused",
        status="PASS" if not duplicates else "FAIL",
        evidence=[f"{k} -> {v}" for k, v in duplicates.items()],
        detail={"duplicates": duplicates},
    ))

    # Zero-byte / truncated evidence
    zero_byte = [
        str(p.relative_to(REPO_ROOT))
        for p in context.results_root.rglob("*")
        if p.is_file() and p.stat().st_size == 0
    ]
    findings.append(Finding(
        rule_id="I06", area="data-integrity",
        rule="No zero-byte evidence file is presented as data.",
        expected="0 zero-byte files under results/",
        observed=f"{len(zero_byte)} zero-byte file(s)",
        status="PASS" if not zero_byte else "FAIL",
        evidence=zero_byte[:20],
    ))

    # Empty captures: a pcap with no frames is not the same as a missing pcap.
    empty_pcaps = [
        str(p.relative_to(REPO_ROOT))
        for p in context.results_root.rglob("*.pcap")
        if p.stat().st_size <= 24            # a bare libpcap global header
    ]
    findings.append(Finding(
        rule_id="I07", area="data-integrity",
        rule="A capture presented as evidence contains frames.",
        expected="no header-only pcap",
        observed=f"{len(empty_pcaps)} header-only capture(s)",
        status="PASS" if not empty_pcaps else "WARNING",
        evidence=empty_pcaps[:20],
    ))

    # Derived-dataset self-consistency (cross-check X02, X12)
    schema_issues = []
    for record in context.runs:
        if record.status != "complete":
            continue
        schema = _schema_of_events(record)
        if schema["summary_claim"] is not None and schema["summary_claim"] != schema["events"]:
            schema_issues.append(
                f"{record.relative}: summary claims {schema['summary_claim']} events, "
                f"file holds {schema['events']}"
            )
        if schema["duplicate_event_ids"]:
            schema_issues.append(
                f"{record.relative}: {schema['duplicate_event_ids']} duplicate event_id(s)"
            )
        if schema["rows"] != schema["events"]:
            schema_issues.append(
                f"{record.relative}: {schema['events']} events but "
                f"{schema['rows']} normalized rows"
            )
    findings.append(Finding(
        rule_id="X02", area="data-integrity",
        rule="The event summary, the event file and the normalized dataset agree.",
        expected="summary count == events == rows, no duplicate event_id",
        observed=f"{len(schema_issues)} disagreement(s)",
        status="PASS" if not schema_issues else "FAIL",
        evidence=schema_issues[:20],
    ))

    # Failed runs must be visible, not silently absent
    failed = [r for r in context.runs if r.status != "complete"]
    findings.append(Finding(
        rule_id="I09", area="data-integrity",
        rule="Failed runs are retained on disk with their error.",
        expected="each failed run keeps run_summary.json with an error field",
        observed=f"{len(failed)} failed run(s) of {len(context.runs)}",
        status="PASS" if all(r.error for r in failed) else "WARNING",
        evidence=[f"{r.relative}: {r.error}" for r in failed],
        detail={"failed_runs": [{"run": r.relative, "run_id": r.run_id,
                                 "error": r.error} for r in failed]},
    ))

    return findings, {"manifests": manifests,
                      "duplicate_run_ids": duplicates,
                      "failed_runs": [r.relative for r in failed]}
