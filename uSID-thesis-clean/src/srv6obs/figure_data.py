"""Thesis-ready figure datasets, with lineage.

    python -m srv6obs.figure_data

Writes one CSV per experiment under ``results/figure_data/``, plus a
``figure_lineage.csv`` recording, for every dataset: the experiment, the source
files it was built from, the filter applied, the aggregation performed, and the
x/y variables with their units.

The project does not need a figure generator. It needs datasets a thesis author
can plot, each of which can be traced back to the run directories it came from.
Nothing here interprets a result or writes prose.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path
from typing import Any, Iterable

import yaml

from srv6obs.core import direction as _direction
from srv6obs.core import statistics as _statistics
from srv6obs.core.signature import cross_run_consistency, execution_signature

REPO_ROOT = Path(__file__).resolve().parents[2]

#: The filter every behaviour claim rests on: a policy programs one direction.
FORWARD_ONLY = "traffic_direction == 'forward'"

LINEAGE_COLUMNS = ["dataset", "experiment", "source", "filter", "aggregation",
                   "x_variable", "y_variable", "unit", "rows"]


#: Subtrees of ``results/`` that hold runs which are NOT experiment evidence.
#: ``validation/`` holds instrument checks -- five-packet bursts whose purpose is
#: to prove the probe format works end to end, not to measure anything. Pooling
#: one of those with a 100-probe experiment run inflates the spread of every
#: per-condition statistic and reports an instrument check as measurement noise.
NON_EXPERIMENT_SUBTREES = ("validation",)

#: Why a run is admitted. Stated as data so the lineage file can carry it and a
#: reader can check that no dataset silently widened its own N.
RUN_ADMISSION_RULE = (
    "a run directory under results/ whose run.yaml status is 'complete', which "
    "carries derived/execution_events.jsonl, and which does not sit under "
    "results/validation/ (instrument checks, not experiment evidence). An "
    "incomplete run's derived files exist but describe a run that did not finish, "
    "and pooling them with completed runs reports a collection failure as variance."
)


def _source_tree(run_dir: Path, results_root: Path) -> str:
    """The top-level ``results/`` subtree a run belongs to.

    ``P01``/``P02``/``P03`` are the repetition series; ``EXP1``/``EXP3``/``EXP4``
    are separate experiments that happen to reuse the same policies and the same
    run-numbering, so ``P01-classic-run_001`` names a DIFFERENT run in each of
    them. Carrying the subtree keeps two unrelated runs from being read as
    repetitions of one another.
    """
    try:
        relative = run_dir.resolve().relative_to(results_root.resolve())
    except ValueError:
        return "unknown"
    return relative.parts[0] if relative.parts else "unknown"


def _runs(results_root: Path) -> list[tuple[Path, dict[str, Any]]]:
    """Every run that is admissible experiment evidence (RUN_ADMISSION_RULE)."""
    found = []
    for run_yaml in sorted(results_root.rglob("run.yaml")):
        run_dir = run_yaml.parent
        if not (run_dir / "derived" / "execution_events.jsonl").is_file():
            continue
        if _source_tree(run_dir, results_root) in NON_EXPERIMENT_SUBTREES:
            continue
        document = yaml.safe_load(run_yaml.read_text()) or {}
        if document.get("status") != "complete":
            continue
        document = dict(document, _source_tree=_source_tree(run_dir, results_root),
                        _run_directory=str(run_dir.relative_to(results_root.parent)))
        found.append((run_dir, document))
    return found


def _events(run_dir: Path, forward_only: bool = True) -> list[dict[str, Any]]:
    path = run_dir / "derived" / "execution_events.jsonl"
    events = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
    if forward_only:
        events = [e for e in events if e.get("traffic_direction") == _direction.FORWARD]
    return events


def _write(path: Path, columns: list[str], rows: Iterable[dict[str, Any]]) -> int:
    path.parent.mkdir(parents=True, exist_ok=True)
    written = 0
    with path.open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow(row)
            written += 1
    return written


def e1_execution_transitions(results_root: Path, out_dir: Path) -> dict[str, Any]:
    """One row per execution event: what the behaviour did to the packet."""
    columns = ["source_tree", "run_directory",
               "policy_id", "representation", "run_id", "node", "declared_behaviour",
               "observed_transition", "evidence_status", "bracket_basis",
               "encapsulation_depth_before", "encapsulation_depth_after",
               "layer_comparable", "delta_segments_left", "delta_transport_hop_limit",
               "delta_payload_hop_limit", "delta_transport_packet_length",
               "srh_size_before", "srh_size_after", "packet_transformation_density",
               "changed_field_count"]
    rows = []
    for run_dir, document in _runs(results_root):
        for event in _events(run_dir):
            before, after = event.get("state_before") or {}, event.get("state_after") or {}
            comparable = before.get("encapsulation_depth") == after.get("encapsulation_depth")

            def gap(section: str, field: str, only_same_layer: bool = True):
                left = (before.get(section) or {}).get(field)
                right = (after.get(section) or {}).get(field)
                if left is None or right is None:
                    return None
                if only_same_layer and not comparable:
                    return None          # different headers; not a delta
                return right - left

            rows.append({
                "source_tree": document.get("_source_tree"),
                "run_directory": document.get("_run_directory"),
                "policy_id": event.get("policy_id"),
                "representation": event.get("representation"),
                "run_id": event.get("run_id"), "node": event.get("node"),
                "declared_behaviour": event.get("declared_behaviour"),
                "observed_transition": event.get("observed_transition"),
                "evidence_status": event.get("evidence_status"),
                "bracket_basis": event.get("bracket_basis"),
                "encapsulation_depth_before": before.get("encapsulation_depth"),
                "encapsulation_depth_after": after.get("encapsulation_depth"),
                "layer_comparable": comparable,
                "delta_segments_left": gap("srh", "segments_left"),
                "delta_transport_hop_limit": gap("transport", "hop_limit"),
                "delta_payload_hop_limit": gap("payload", "hop_limit", only_same_layer=False),
                "delta_transport_packet_length": gap("transport", "packet_length"),
                "srh_size_before": (before.get("srh") or {}).get("size_bytes"),
                "srh_size_after": (after.get("srh") or {}).get("size_bytes"),
                "packet_transformation_density": event.get("packet_transformation_density"),
                "changed_field_count": len(event.get("changed_fields") or []),
            })
    count = _write(out_dir / "E1_execution_transitions.csv", columns, rows)
    return {"dataset": "E1_execution_transitions.csv", "experiment": "E1",
            "source": "results/**/derived/execution_events.jsonl",
            "filter": f"{FORWARD_ONLY}; runs: {RUN_ADMISSION_RULE}",
            "aggregation": "none (one row per execution event)",
            "x_variable": "declared_behaviour", "y_variable": "delta_* / PTD",
            "unit": "segments, hops, bytes, ratio", "rows": count}


def e2_program_structure(results_root: Path, out_dir: Path) -> dict[str, Any]:
    """One row per run: declared program size against observed signature."""
    columns = ["source_tree", "run_directory",
               "policy_id", "representation", "run_id", "declared_instructions",
               "observed_signature_length", "distinct_packet_signatures",
               "within_run_modal_share", "forward_events", "stc",
               "instructions_evidenced", "instruction_coverage_ratio"]
    rows = []
    for run_dir, document in _runs(results_root):
        events = _events(run_dir)
        if not events:
            continue
        signature = execution_signature(events)
        frozen = sorted((run_dir / "inputs" / "policies").glob("*.yaml"))
        declared = 0
        if frozen:
            policy = yaml.safe_load(frozen[0].read_text()) or {}
            declared = len(policy.get("behaviours", [])) + (1 if policy.get("headend") else 0)
        evidenced = {(e["node"], e["declared_behaviour"]) for e in events
                     if e.get("declared_behaviour")
                     and e.get("evidence_status") in ("CONFIRMED", "SUPPORTED")}
        rows.append({
            "source_tree": document.get("_source_tree"),
            "run_directory": document.get("_run_directory"),
            "policy_id": document.get("policy_id"),
            "representation": document.get("representation"),
            "run_id": document.get("run_id"),
            "declared_instructions": declared,
            "observed_signature_length": signature["length"],
            "distinct_packet_signatures": signature["distinct_signatures"],
            "within_run_modal_share": signature["modal_share"],
            "forward_events": len(events),
            "stc": sum(len(e.get("changed_fields") or []) for e in events),
            "instructions_evidenced": len(evidenced),
            "instruction_coverage_ratio": (len(evidenced) / declared) if declared else None,
        })
    count = _write(out_dir / "E2_program_structure.csv", columns, rows)
    return {"dataset": "E2_program_structure.csv", "experiment": "E2",
            "source": "results/**/derived/execution_events.jsonl + inputs/policies/*.yaml",
            "filter": f"{FORWARD_ONLY}; runs: {RUN_ADMISSION_RULE}",
            "aggregation": "per run",
            "x_variable": "declared_instructions",
            "y_variable": "observed_signature_length / instruction_coverage_ratio",
            "unit": "count, ratio", "rows": count}


def e3_representation_comparison(results_root: Path, out_dir: Path) -> dict[str, Any]:
    """One row per encapsulated observation: the overhead the representation costs."""
    columns = ["source_tree", "run_directory",
               "policy_id", "representation", "run_id", "node", "observation_side",
               "encapsulation_overhead_bytes", "srh_size_bytes",
               "transport_packet_length_bytes", "payload_packet_length_bytes",
               "segments_left", "carrier_groups_remaining"]
    rows = []
    for run_dir, document in _runs(results_root):
        for event in _events(run_dir):
            for side, state in (("before", event.get("state_before")),
                                ("after", event.get("state_after"))):
                if not state or state.get("encapsulation_depth", 0) < 1:
                    continue
                rows.append({
                    "source_tree": document.get("_source_tree"),
                    "run_directory": document.get("_run_directory"),
                    "policy_id": event.get("policy_id"),
                    "representation": event.get("representation"),
                    "run_id": event.get("run_id"), "node": event.get("node"),
                    "observation_side": side,
                    "encapsulation_overhead_bytes": state.get("encapsulation_overhead_bytes"),
                    "srh_size_bytes": (state.get("srh") or {}).get("size_bytes"),
                    "transport_packet_length_bytes": (state.get("transport") or {}).get("packet_length"),
                    "payload_packet_length_bytes": (state.get("payload") or {}).get("packet_length"),
                    "segments_left": (state.get("srh") or {}).get("segments_left"),
                    # The number of 16-bit GROUPS still carried, NOT the number of
                    # micro-instructions left. How many groups one instruction
                    # occupies is per-behaviour, not a constant of the deployment:
                    # an End/uN (function 0000, installed nflen 16) occupies ONE
                    # group, an End.X/uA (non-zero function, installed nflen 32)
                    # occupies TWO, and P03 carries both in one carrier. So this
                    # column cannot be converted to an instruction count by any
                    # single divisor -- doing so under-counts P02 or double-counts
                    # P01. Use the per-node installed nflen if a count is needed.
                    "carrier_groups_remaining": (state.get("usid") or {}).get("remaining_microsids"),
                })
    count = _write(out_dir / "E3_representation_comparison.csv", columns, rows)
    return {"dataset": "E3_representation_comparison.csv", "experiment": "E3",
            "source": "results/**/derived/execution_events.jsonl",
            "filter": f"{FORWARD_ONLY} and encapsulation_depth >= 1; runs: {RUN_ADMISSION_RULE}",
            "aggregation": "none (one row per encapsulated observation)",
            "x_variable": "representation",
            "y_variable": "encapsulation_overhead_bytes / srh_size_bytes",
            "unit": "bytes", "rows": count}


def e4_failure_timeline(results_root: Path, out_dir: Path) -> dict[str, Any]:
    """One row per failure-experiment phase, from observed probe timings."""
    columns = ["run_id", "run_status", "phase", "t_failure", "t_restore",
               "failure_window_seconds", "restoration_to_first_delivery_seconds",
               "observed_sent", "observed_received", "observed_lost",
               "packet_loss_ratio", "packet_delivery_ratio", "rtt_mean_ms",
               "rtt_stddev_ms", "stc", "path"]
    rows = []
    for analysis_path in sorted(results_root.rglob("metrics/exp4_analysis.json")):
        analysis = json.loads(analysis_path.read_text())
        if analysis.get("schema") != "exp4-analysis-v2":
            continue
        run_id = (analysis.get("summary") or {}).get("run_id")
        for phase in ("NORMAL", "FAILURE", "RECOVERY"):
            entry = analysis["delivery"][phase]
            rows.append({
                "run_id": run_id,
                # Carried because a run can produce a complete analysis and still
                # have failed: the collection or the reporting stage can fail after
                # the captures are in. A reader must be able to see that.
                "run_status": (analysis.get("summary") or {}).get("status"),
                "phase": phase,
                "t_failure": analysis.get("t_failure"),
                "t_restore": analysis.get("t_restore"),
                # The operator-controlled window, and the measured time to first
                # delivery after restoration. Never the same quantity.
                "failure_window_seconds": analysis.get(
                    "failure_window_seconds", analysis.get("recovery_time_seconds")),
                "restoration_to_first_delivery_seconds": analysis.get(
                    "restoration_to_first_delivery_seconds"),
                "observed_sent": entry["observed_sent"],
                "observed_received": entry["observed_received"],
                "observed_lost": entry["observed_lost"],
                "packet_loss_ratio": entry["packet_loss_ratio"],
                "packet_delivery_ratio": entry["packet_delivery_ratio"],
                "rtt_mean_ms": entry["rtt_ms"]["mean"],
                "rtt_stddev_ms": entry["rtt_ms"]["stddev"],
                "stc": analysis["stc"][phase],
                "path": " -> ".join(analysis["paths"][phase]),
            })
    count = _write(out_dir / "E4_failure_timeline.csv", columns, rows)
    return {"dataset": "E4_failure_timeline.csv", "experiment": "E4",
            "source": "results/**/metrics/exp4_analysis.json",
            "filter": FORWARD_ONLY,
            "aggregation": "per failure phase (NORMAL / FAILURE / RECOVERY)",
            "x_variable": "phase",
            "y_variable": ("packet_loss_ratio / rtt_mean_ms / "
                           "restoration_to_first_delivery_seconds"),
            "unit": "ratio, ms, s", "rows": count}


def e5_repeatability(results_root: Path, out_dir: Path) -> dict[str, Any]:
    """One row per condition: how far its runs agree, with N stated."""
    columns = ["source_tree", "policy_id", "representation", "runs", "runs_with_signature",
               "distinct_signatures", "signature_agreement", "within_run_modal_share_mean",
               "forward_events_mean", "forward_events_stddev", "forward_events_cv",
               "stc_mean", "stc_stddev", "stc_cv", "ptd_mean", "ptd_stddev", "ptd_cv"]
    # Keyed by the results subtree as well as the condition: EXP1's single run
    # per condition, EXP3's, and the P0x repetition series are different
    # experiments that reuse one policy and one run-numbering scheme. Pooling
    # them reports the difference between two experiments as the spread of one.
    conditions: dict[tuple[str, str, str], list[Path]] = {}
    for run_dir, document in _runs(results_root):
        key = (document.get("_source_tree"), document.get("policy_id"),
               document.get("representation"))
        conditions.setdefault(key, []).append(run_dir)

    rows = []
    for (source_tree, policy, representation), run_dirs in sorted(
            conditions.items(),
            key=lambda kv: (str(kv[0][0]), str(kv[0][1]), str(kv[0][2]))):
        signatures, counts, stcs, densities = [], [], [], []
        for run_dir in run_dirs:
            events = _events(run_dir)
            signatures.append(execution_signature(events))
            counts.append(float(len(events)))
            stcs.append(float(sum(len(e.get("changed_fields") or []) for e in events)))
            densities.extend([e["packet_transformation_density"] for e in events
                              if e.get("packet_transformation_density") is not None])
        across = cross_run_consistency(signatures)
        event_stats = _statistics.describe(counts)
        stc_stats = _statistics.describe(stcs)
        ptd_stats = _statistics.describe(densities)
        rows.append({
            "source_tree": source_tree,
            "policy_id": policy, "representation": representation,
            "runs": len(run_dirs),
            "runs_with_signature": across["runs_with_signature"],
            "distinct_signatures": across["distinct_signatures"],
            "signature_agreement": across["agreement"],
            "within_run_modal_share_mean": _statistics.mean(
                [s["modal_share"] for s in signatures if s["modal_share"] is not None]),
            "forward_events_mean": event_stats["mean"],
            "forward_events_stddev": event_stats["stddev"],
            "forward_events_cv": event_stats["CV"],
            "stc_mean": stc_stats["mean"], "stc_stddev": stc_stats["stddev"],
            "stc_cv": stc_stats["CV"],
            "ptd_mean": ptd_stats["mean"], "ptd_stddev": ptd_stats["stddev"],
            "ptd_cv": ptd_stats["CV"],
        })
    count = _write(out_dir / "E5_repeatability.csv", columns, rows)
    return {"dataset": "E5_repeatability.csv", "experiment": "E5",
            "source": "results/**/derived/execution_events.jsonl",
            "filter": f"{FORWARD_ONLY}; runs: {RUN_ADMISSION_RULE}",
            "aggregation": "per condition (results subtree x policy x representation)",
            "x_variable": "source_tree x policy_id x representation",
            "y_variable": "signature_agreement / CV of STC and PTD",
            "unit": "ratio, count", "rows": count}


def build(results_root: Path, out_dir: Path) -> list[dict[str, Any]]:
    lineage = [
        e1_execution_transitions(results_root, out_dir),
        e2_program_structure(results_root, out_dir),
        e3_representation_comparison(results_root, out_dir),
        e4_failure_timeline(results_root, out_dir),
        e5_repeatability(results_root, out_dir),
    ]
    _write(out_dir / "figure_lineage.csv", LINEAGE_COLUMNS, lineage)
    return lineage


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--results", type=Path, default=REPO_ROOT / "results")
    parser.add_argument("--out", type=Path, default=None)
    arguments = parser.parse_args(argv)
    out_dir = arguments.out or (arguments.results / "figure_data")

    lineage = build(arguments.results, out_dir)
    empty = [entry for entry in lineage if entry["rows"] == 0]
    for entry in lineage:
        print(f"  {entry['dataset']:38} {entry['rows']:7} rows   [{entry['experiment']}]")
    print(f"\nlineage: {out_dir / 'figure_lineage.csv'}")
    if empty:
        print(f"warning: {len(empty)} dataset(s) are empty: "
              f"{', '.join(e['dataset'] for e in empty)}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
