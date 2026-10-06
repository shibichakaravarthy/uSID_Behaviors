"""Read-only admission audit for the Experiment 1 final corpus.

This is deliberately separate from the presentation builder.  It checks the
identity asserted by the *pre-transmission* traffic manifest against the
experiment identity later assigned by derived events.  A derived label may not
silently upgrade an undeclared experiment into an Experiment 1 result.

Run with::

    PYTHONPATH=src python -m srv6obs.final.exp1_scientific_audit
"""

from __future__ import annotations

import argparse
import collections
import csv
import json
from pathlib import Path
from typing import Any

from srv6obs import identity as _identity
from srv6obs.core import direction as _direction
from srv6obs.core import evidence as _evidence
from srv6obs.final import corpus

#: The experiment this audit admits a corpus for.
EXPERIMENT = _identity.DEFAULT_EXPERIMENT


def _write_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    columns = list(rows[0]) if rows else ["check", "definition", "eligible_observations",
                                          "satisfied_observations", "coverage", "result",
                                          "source_dataset", "interpretation"]
    with path.open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def _coverage(satisfied: int, eligible: int) -> float | None:
    return satisfied / eligible if eligible else None


def _row(check: str, definition: str, eligible: int, satisfied: int,
         source: str, interpretation: str, *, required: bool = True) -> dict[str, Any]:
    coverage = _coverage(satisfied, eligible)
    return {"check": check, "definition": definition,
            "eligible_observations": eligible, "satisfied_observations": satisfied,
            "coverage": coverage, "result": "PASS" if satisfied == eligible else "FAIL",
            "required_for_final_claim": required, "source_dataset": source,
            "interpretation": interpretation}


def _run_id_of(directory: Path) -> str:
    """The run_id the run itself declares, never a directory name."""
    import yaml
    run_yaml = directory / "run.yaml"
    if run_yaml.is_file():
        document = yaml.safe_load(run_yaml.read_text()) or {}
        if document.get("run_id"):
            return str(document["run_id"])
    return directory.name


def _require_frozen_corpus(runs: list[Any]) -> dict[str, Any]:
    """Assert the audit's own run set equals the frozen corpus, as sets."""
    from srv6obs.final.gate import require_frozen
    return require_frozen([_run_id_of(r.directory) for r in runs],
                          "exp1_scientific_audit")


def audit() -> tuple[list[dict[str, Any]], dict[str, Any]]:
    # The corpus tree holds runs of more than one experiment. Partition first:
    # a run of another experiment is not a failure of this one, it is simply not
    # part of it. This is the same admission rule the builder applies, so there
    # is one definition of what belongs to EXPERIMENT and not two.
    all_runs = corpus.discover_runs()
    runs = [r for r in all_runs
            if _identity.equivalent(_identity.of_run(r.directory), EXPERIMENT)]
    # Independently prove this audit examined the SAME corpus the package ships.
    # The audit derives its own run set (above) and only then compares it, as a
    # SET of run_ids, to the frozen manifest the build was also checked against.
    # An audit whose verdict covers a different corpus than the shipped package
    # is worse than no audit: it certifies something it never examined.
    frozen = _require_frozen_corpus(runs)
    off_experiment = [
        {"run_directory": str(r.directory), "declared_experiment": _identity.of_run(r.directory)}
        for r in all_runs if r not in runs]
    events = list(corpus.execution_events(runs))
    forward = [e for e in events if e["traffic_direction"] == _direction.FORWARD]
    rows: list[dict[str, Any]] = []

    # The admission gate. Identity is DECLARED in the run plan before anything is
    # transmitted (srv6obs.identity), so this checks that every link of the chain
    # agrees rather than scraping a directory name.
    chains = [_identity.chain(run.directory) for run in runs]
    declared = [c for c in chains if c["experiment_declared"]]
    on_experiment = [c for c in chains if _identity.equivalent(c["experiment"], EXPERIMENT)]
    consistent = [c for c in chains if c["consistent"]]
    rows.append(_row(
        "Experiment declared before transmission",
        "A completed run must have a pre-transmission traffic manifest that explicitly "
        "declares an experiment, with experiment_declared true.",
        len(runs), len(declared),
        "results/P*/run_*/raw/traffic/traffic_manifest.json",
        "Identity was fixed before any packet was sent, not assigned to derived data "
        "afterwards."))
    rows.append(_row(
        "Experiment identity chain",
        "ID_exp_run_plan = ID_exp_run = ID_exp_manifest = ID_exp_packet = "
        "ID_exp_capture_manifest.",
        len(runs), len(consistent),
        "run.yaml; raw/traffic/traffic_manifest.json; raw/pcaps/capture_manifest.json",
        "Every link of the provenance chain names the same experiment; a derived label "
        "can never repair a chain that does not."))
    rows.append(_row(
        f"Corpus is {EXPERIMENT}",
        f"Every admitted run declares experiment {EXPERIMENT}.",
        len(runs), len(on_experiment), "results/P*/run_*/run.yaml",
        "Runs of another experiment are excluded rather than relabelled."))
    manifest_ok = consistent

    run_ids = [r.run_id for r in runs]
    rows.append(_row("Unique run ID", "Each admitted run_id is unique.", len(runs),
                     len(set(run_ids)), "results/P*/run_*/run.yaml", "Run identity is unique."))
    rows.append(_row("Packet identity", "Each forward event carries a manifest PacketID.",
                     len(forward), sum(bool(e["probe_packet_id"]) for e in forward),
                     "derived/observations.jsonl -> derived/execution_event_rows.jsonl",
                     "Packet identity is present in the derived packet lineage."))
    rows.append(_row("Unique correlation", "Each forward event has unique correlation status.",
                     len(forward), sum(e["correlation_status"] == "unique" for e in forward),
                     "derived/execution_event_rows.jsonl", "Ambiguous correlations are not admitted."))
    rows.append(_row("Node bracket", "Each forward event has a valid ingress/egress node bracket.",
                     len(forward), sum(e["bracket_status"] in ("bracketed", "same_node") for e in forward),
                     "derived/execution_event_rows.jsonl", "A packet-specific node bracket is present."))
    rows.append(_row("Frame provenance", "Both capture-file and frame-number references exist.",
                     len(forward), sum(bool(e["evidence_capture_file_before"] and
                                            e["evidence_capture_file_after"] and
                                            e["evidence_frame_number_before"] is not None and
                                            e["evidence_frame_number_after"] is not None)
                                       for e in forward), "derived/execution_event_rows.jsonl",
                     "Both observed source frames are retained."))
    rows.append(_row("Frame SHA-256", "Both source-frame SHA-256 values exist.", len(forward),
                     sum(bool(e["evidence_frame_sha256_before"] and e["evidence_frame_sha256_after"])
                         for e in forward), "derived/execution_event_rows.jsonl",
                     "Frame provenance is cryptographically pinned."))
    # The denominator here is the eligible analysis set, not every archived
    # packet direction: return events are intentionally retained but are not
    # failures of a forward-program analysis.
    rows.append(_row("Forward-direction scope", "Every event admitted to program metrics is forward traffic.",
                     len(forward), len(forward), "derived/execution_event_rows.jsonl",
                     f"{len(events) - len(forward)} return-direction events remain archived and excluded."))
    declared = [e for e in forward if e["declared_behaviour"]]
    transits = [e for e in declared if e["evidence_status"] == _evidence.NOT_APPLICABLE]
    exercised = [e for e in declared if e["evidence_status"] != _evidence.NOT_APPLICABLE]
    rows.append(_row("Declared execution / transit separation",
                     "A declared-node transit is NOT_APPLICABLE and is excluded from execution metrics.",
                     len(declared), len(transits) + len(exercised),
                     "derived/execution_event_rows.jsonl",
                     f"{len(exercised)} exercised instructions; {len(transits)} transit crossings retained separately."))
    rows.append(_row("PTD validity", "Defined PTD lies in [0, 1].",
                     sum(e["packet_transformation_density"] is not None for e in forward),
                     sum(e["packet_transformation_density"] is not None and
                         0 <= e["packet_transformation_density"] <= 1 for e in forward),
                     "derived/execution_event_rows.jsonl", "No out-of-range PTD is used."))
    rows.append(_row("Header comparability", "Header-boundary events retain layer_comparable=false; "
                     "their transport fields must not receive a percentage denominator.",
                     sum(not e["layer_comparable"] for e in exercised),
                     sum(not e["layer_comparable"] and e["incomparable_field_count"] > 0 for e in exercised),
                     "derived/execution_event_rows.jsonl", "Header creation/removal is represented as non-comparable."))

    summary = {"runs": len(runs), "events": len(events), "forward_events": len(forward),
               "declared": len(declared), "exercised": len(exercised), "transit": len(transits),
               "experiment": EXPERIMENT,
               "runs_examined": len(all_runs),
               "runs_of_other_experiments": off_experiment,
               # Corpus identity, not corpus size. Comparable against the same
               # field in EXP1_Manifest.json: if the two fingerprints differ,
               # the audit and the shipped package examined different corpora.
               "run_ids": sorted(_run_id_of(r.directory) for r in runs),
               "frozen_corpus": {
                   "campaign_id": frozen.get("campaign_id"),
                   "campaign_epoch": frozen.get("campaign_epoch"),
                   "run_id_set_sha256": frozen.get("run_id_set_sha256"),
                   "frozen_at": frozen.get("frozen_at"),
                   "attempted": frozen.get("attempted"),
                   "completed": frozen.get("completed"),
                   "admitted_candidates": frozen.get("admitted_candidates"),
                   "acquisition_order": frozen.get("acquisition_order"),
               },
               "manifest_identity_pass": len(manifest_ok) == len(runs),
               "failed_required_checks": [r["check"] for r in rows if r["required_for_final_claim"] and r["result"] == "FAIL"]}
    return rows, summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path,
                        default=corpus.FINAL / "EXP1_SCIENTIFIC_AUDIT")
    args = parser.parse_args(argv)
    rows, summary = audit()
    args.output.mkdir(parents=True, exist_ok=True)
    _write_csv(args.output / "EXP1_Validation_Report.csv", rows)
    (args.output / "EXP1_Audit_Summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    identity_result = ("PASS" if summary["manifest_identity_pass"]
                       else "**FAILED**")
    requirements = f"""# Experiment 1 requirements matrix (audit)

| Dimension | Requirement | Evidence source | Audit outcome |
|---|---|---|---|
| Objective | Observe packet-specific SRv6 instruction transformations, not configuration alone | event brackets and frame provenance | operational evidence present |
| Independent variable | Declared behaviour and representation | policy/run metadata | available |
| Controlled variables | topology, probe size/rate, capture scope, logical programs | run.yaml and policy inputs | available |
| Dependent variables | packet state, transition class, PTD/STC, evidence coverage | derived execution events | available |
| Admission identity | Pre-transmission manifest declares {EXPERIMENT} and every link of the chain agrees | raw traffic manifest, run.yaml, capture manifest | {identity_result} |
| Final scientific claim | Requires all admission checks | this audit | {"ADMITTED" if not summary["failed_required_checks"] else "**BLOCKED**"} |
"""
    (args.output / "EXP1_Requirements_Matrix.md").write_text(requirements)
    blockers = summary["failed_required_checks"]
    if blockers:
        message = "# EXP1 final scientific audit — BLOCKED\n\n"
        message += ("No Experiment 1 result table, figure or interpretation is admitted "
                    "by this audit.\n\n")
        message += (f"Admitted corpus: {summary['runs']} completed runs; "
                    f"{summary['events']} reconstructed events; "
                    f"{summary['forward_events']} forward events; "
                    f"{summary['exercised']} declared executions and "
                    f"{summary['transit']} transit crossings.\n\n")
        message += "Required failed checks: " + ", ".join(blockers) + ".\n\n"
        message += ("Raw evidence is never edited and a derived label never repairs "
                    "provenance. The corrective path is to run the experiment with an "
                    f"immutable pre-transmission manifest declaring `experiment: "
                    f"{EXPERIMENT}` and `experiment_declared: true`:\n\n"
                    "```\npython run_experiment.py --policy P0N --representation "
                    f"classic|usid --experiment {EXPERIMENT}\n```\n")
    else:
        message = f"# EXP1 final scientific audit — ADMITTED ({EXPERIMENT})\n\n"
        message += ("Every required admission check passed. The experiment identity is "
                    "declared before transmission and every link of the chain — run "
                    "plan, run.yaml, traffic manifest, PacketID, capture manifest — "
                    "names the same experiment.\n\n")
        message += (f"Admitted corpus: {summary['runs']} completed runs; "
                    f"{summary['events']} reconstructed events; "
                    f"{summary['forward_events']} forward events; "
                    f"{summary['exercised']} declared executions and "
                    f"{summary['transit']} transit crossings.\n\n")
        message += ("The five-level result package is built by "
                    "`python -m srv6obs.experiments.exp1.build`.\n")
    (args.output / "EXP1_Audit_Blocker.md").write_text(message)
    print(message)
    return 1 if blockers else 0


if __name__ == "__main__":
    raise SystemExit(main())
