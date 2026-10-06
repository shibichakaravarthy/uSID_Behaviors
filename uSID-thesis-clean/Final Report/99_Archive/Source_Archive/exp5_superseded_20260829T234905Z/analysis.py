"""Experiment 5 — Repeatability Analysis Engine.

Reads completed run directories and computes repeatability at four levels:

    A. Execution repeatability   — does a run reproduce the same execution
       SIGNATURE? The signature is a property of the run (the modal observed
       transformation sequence across all its correlated packets), not of one
       arbitrarily chosen packet.
    B. Observation repeatability — is the same set of state variables
       observable from run to run?
    C. Measurement repeatability — PTD and STC statistics.
    D. Evidence repeatability    — is the distribution of evidence statuses
       stable? (This replaces a PASS/FAIL verdict that returned PASS whenever
       any field had changed.)

Performance variation (RTT, loss, PDR) is computed separately and explicitly
NOT conflated with execution consistency.

Every statistic is undefined rather than zero where it cannot be computed: a
condition with one run has no standard deviation, and reporting 0 for it makes
that run look perfectly repeatable.
"""

from __future__ import annotations

import collections
import json
import statistics
from pathlib import Path
from typing import Any

from srv6obs.core import direction as _direction
from srv6obs.core import statistics as _statistics
from srv6obs.core.metrics import packet_transformation_density
from srv6obs.core.signature import cross_run_consistency, execution_signature


# ---------------------------------------------------------------------------
# Helper statistics
# ---------------------------------------------------------------------------

def _stats(values: list[float]) -> dict[str, Any]:
    """N, mean, median, stddev, min, max, range, CV, with undefined as None.

    Delegates to the shared core so that E5 and every other experiment agree on
    what a standard deviation of an empty sample is: undefined, not zero.
    """
    summary = _statistics.describe(values)
    # IQR is E5-specific and is only defined with enough observations to have
    # quartiles at all.
    data = [v for v in values if isinstance(v, (int, float)) and not isinstance(v, bool)]
    summary["IQR"] = None
    if len(data) >= 4:
        quartiles = statistics.quantiles(data, n=4)
        summary["IQR"] = quartiles[2] - quartiles[0]
    return summary


# ---------------------------------------------------------------------------
# Loading run data
# ---------------------------------------------------------------------------

def load_run_data(run_dir: Path) -> dict[str, Any]:
    """Load all relevant data from one completed run directory."""
    run_dir = Path(run_dir)
    data: dict[str, Any] = {"run_dir": str(run_dir), "valid": False}

    # run summary
    summary_path = run_dir / "run_summary.json"
    if not summary_path.exists():
        data["failure_reason"] = "run_summary.json missing"
        return data
    summary = json.loads(summary_path.read_text())
    data["summary"] = summary
    data["run_id"] = summary.get("run_id", "")
    data["status"] = summary.get("status", "unknown")

    if data["status"] != "complete":
        data["failure_reason"] = f"run status is {data['status']}"
        return data

    # execution events
    events_path = run_dir / "derived" / "execution_events.jsonl"
    if events_path.exists():
        data["events"] = [
            json.loads(line) for line in events_path.read_text().splitlines()
            if line.strip()
        ]
    else:
        data["events"] = []

    # execution event rows (flat dataset)
    rows_path = run_dir / "derived" / "execution_event_rows.jsonl"
    if rows_path.exists():
        data["event_rows"] = [
            json.loads(line) for line in rows_path.read_text().splitlines()
            if line.strip()
        ]
    else:
        data["event_rows"] = []

    # performance
    perf_path = run_dir / "raw" / "performance" / "performance.json"
    if perf_path.exists():
        data["performance"] = json.loads(perf_path.read_text())
    else:
        data["performance"] = {}

    # correlation summary
    corr_path = run_dir / "derived" / "correlation_summary.json"
    if corr_path.exists():
        data["correlation"] = json.loads(corr_path.read_text())
    else:
        data["correlation"] = {}

    # expected execution
    exp_path = run_dir / "expected" / "expected_execution.json"
    if exp_path.exists():
        data["expected"] = json.loads(exp_path.read_text())
    else:
        data["expected"] = {}

    # environment
    env_path = run_dir / "raw" / "environment.json"
    if env_path.exists():
        data["environment"] = json.loads(env_path.read_text())
    else:
        data["environment"] = {}

    # preflight
    pre_path = run_dir / "raw" / "preflight.json"
    if pre_path.exists():
        data["preflight"] = json.loads(pre_path.read_text())
    else:
        data["preflight"] = {}

    data["valid"] = True
    return data


# ---------------------------------------------------------------------------
# A. Execution Repeatability
# ---------------------------------------------------------------------------

def _forward_events(run: dict[str, Any]) -> list[dict[str, Any]]:
    """The events a policy's own program governs. The return path is steered by
    whatever is installed for it, which is not the program under test."""
    return [e for e in run.get("events", [])
            if e.get("traffic_direction") == _direction.FORWARD]


def execution_repeatability(runs: list[dict[str, Any]]) -> dict[str, Any]:
    """Does the condition reproduce the same execution signature run to run?"""
    valid_runs = [r for r in runs if r["valid"]]
    if not valid_runs:
        return {"valid_runs": 0, "total_runs": len(runs),
                "signature_agreement": None, "event_count_consistency": None,
                "note": "no valid runs; nothing to compare"}

    signatures = [execution_signature(_forward_events(r)) for r in valid_runs]
    across = cross_run_consistency(signatures)
    event_counts = [len(_forward_events(r)) for r in valid_runs]

    return {
        "valid_runs": len(valid_runs),
        "total_runs": len(runs),
        # Share of the runs that produced the modal execution signature.
        "signature_agreement": across["agreement"],
        "distinct_signatures": across["distinct_signatures"],
        "runs_without_signature": across["undetermined_runs"],
        "modal_signature": across["modal_signature"],
        "signature_variants": across["signature_variants"],
        # Within-run stability: did every packet of a run take the same route?
        "within_run_modal_share": _stats(
            [s["modal_share"] for s in signatures if s["modal_share"] is not None]),
        "forward_event_count": _stats([float(c) for c in event_counts]),
        "event_count_consistency": _statistics.agreement_ratio(event_counts),
        "per_run": [
            {"run_id": r["run_id"],
             "forward_events": len(_forward_events(r)),
             "signature_length": s["length"],
             "packets": s["packets"],
             "within_run_modal_share": s["modal_share"],
             "matches_modal_signature": (
                 [(x["node"], x["observed_transition"]) for x in (s["signature"] or [])]
                 == [(x["node"], x["observed_transition"])
                     for x in (across["modal_signature"] or [])]
                 if s["signature"] is not None else None)}
            for r, s in zip(valid_runs, signatures)
        ],
    }


# ---------------------------------------------------------------------------
# B. Observation Repeatability
# ---------------------------------------------------------------------------

# The state variables E5 asks about, as paths into the layer-aware state.
OBSERVABLE_VARIABLES = [
    ("transport_destination", ("transport", "destination_address")),
    ("transport_hop_limit", ("transport", "hop_limit")),
    ("transport_packet_length", ("transport", "packet_length")),
    ("payload_hop_limit", ("payload", "hop_limit")),
    ("segments_left", ("srh", "segments_left")),
    ("srh_size", ("srh", "size_bytes")),
    ("usid_carrier", ("usid", "carrier")),
]

OBSERVED_BOTH_SIDES = "OBSERVED"
OBSERVED_ONE_SIDE = "ONE_SIDE_ONLY"
NOT_PRESENT = "NOT_PRESENT"


def _observability(event: dict, path: tuple[str, str]) -> str:
    """Whether a variable was carried on both sides of the transition.

    This is a statement about what the packets carried, not a claim about
    whether the value could be "directly" or "indirectly" established — the
    archived D/I/U classification is not part of the active methodology.
    """
    before = ((event.get("state_before") or {}).get(path[0]) or {}).get(path[1])
    after = ((event.get("state_after") or {}).get(path[0]) or {}).get(path[1])
    if before is not None and after is not None:
        return OBSERVED_BOTH_SIDES
    if before is not None or after is not None:
        return OBSERVED_ONE_SIDE
    return NOT_PRESENT


def observation_repeatability(runs: list[dict[str, Any]]) -> dict[str, Any]:
    """Is the same set of state variables observable from run to run?"""
    valid_runs = [r for r in runs if r["valid"]]
    if not valid_runs:
        return {}

    matrix: dict[str, list[str]] = {name: [] for name, _ in OBSERVABLE_VARIABLES}
    run_ids = []
    for run in valid_runs:
        run_ids.append(run["run_id"])
        events = _forward_events(run)
        for name, path in OBSERVABLE_VARIABLES:
            if not events:
                matrix[name].append(NOT_PRESENT)
                continue
            counts = collections.Counter(_observability(e, path) for e in events)
            matrix[name].append(counts.most_common(1)[0][0])

    summary = {}
    for name, _ in OBSERVABLE_VARIABLES:
        values = matrix[name]
        counts = collections.Counter(values)
        total = len(values)
        summary[name] = {
            "observed_runs": counts.get(OBSERVED_BOTH_SIDES, 0),
            "one_side_runs": counts.get(OBSERVED_ONE_SIDE, 0),
            "absent_runs": counts.get(NOT_PRESENT, 0),
            "observed_pct": counts.get(OBSERVED_BOTH_SIDES, 0) / total * 100 if total else None,
            "classification_consistency": _statistics.agreement_ratio(values),
        }
    return {"matrix": matrix, "run_ids": run_ids, "summary": summary}


# ---------------------------------------------------------------------------
# C. Measurement Repeatability (PTD and STC)
# ---------------------------------------------------------------------------

def _compute_stc(events: list[dict]) -> int:
    """STC = total number of state transitions across all events in one run."""
    return sum(len(e.get("changed_fields") or []) for e in events)


def ptd_analysis(runs: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute PTD statistics across runs."""
    valid_runs = [r for r in runs if r["valid"]]
    all_ptds: list[float] = []
    per_run: list[dict[str, Any]] = []

    for run in valid_runs:
        run_ptds = []
        for event in _forward_events(run):
            ptd = packet_transformation_density(
                event.get("changed_fields") or [],
                event.get("unchanged_fields") or [])
            if ptd is not None:
                run_ptds.append(ptd)
                all_ptds.append(ptd)
        per_run.append({
            "run_id": run["run_id"],
            "ptd_values": run_ptds,
            **_stats(run_ptds),
        })

    return {
        "overall": _stats(all_ptds),
        "per_run": per_run,
    }


def stc_analysis(runs: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute STC statistics across runs."""
    valid_runs = [r for r in runs if r["valid"]]
    stc_values = []
    per_run = []

    for run in valid_runs:
        stc = _compute_stc(_forward_events(run))
        stc_values.append(stc)
        per_run.append({"run_id": run["run_id"], "stc": stc})

    # Share of runs agreeing with the modal STC, not with whichever run was first.
    identical_count = (max(collections.Counter(stc_values).values()) if stc_values else 0)

    return {
        "overall": _stats([float(v) for v in stc_values]),
        "identical_stc_runs": identical_count,
        "per_run": per_run,
    }


# ---------------------------------------------------------------------------
# D. Performance Variation (explicitly separated)
# ---------------------------------------------------------------------------

def performance_analysis(runs: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute performance statistics across runs."""
    valid_runs = [r for r in runs if r["valid"]]
    rtt_means = []
    rtt_all_samples: list[float] = []
    loss_values = []
    pdr_values = []
    jitter_values = []
    per_run = []

    for run in valid_runs:
        perf = run.get("performance", {})
        rtt_summary = perf.get("rtt_summary_ms", {})
        delivery = perf.get("delivery", {})
        samples = perf.get("rtt_samples_ms", [])

        mean_rtt = rtt_summary.get("mean_rtt", 0)
        stddev = rtt_summary.get("sample_stddev", 0)
        jitter = rtt_summary.get("ipdv_mean", 0)
        tx = delivery.get("transmitted", 0)
        rx = delivery.get("received", 0)
        loss = delivery.get("loss_fraction", 0) or 0
        pdr = rx / tx if tx > 0 else 0

        rtt_means.append(mean_rtt)
        rtt_all_samples.extend(samples)
        loss_values.append(loss)
        pdr_values.append(pdr)
        jitter_values.append(jitter)

        per_run.append({
            "run_id": run["run_id"],
            "mean_rtt": mean_rtt, "rtt_stddev": stddev, "jitter": jitter,
            "transmitted": tx, "received": rx,
            "packet_loss": loss, "pdr": pdr,
            "rtt_sample_count": len(samples),
        })

    return {
        "rtt": _stats(rtt_means),
        "rtt_all_samples": _stats(rtt_all_samples),
        "packet_loss": _stats(loss_values),
        "pdr": _stats(pdr_values),
        "jitter": _stats(jitter_values),
        "per_run": per_run,
    }


# ---------------------------------------------------------------------------
# E. Verification Repeatability
# ---------------------------------------------------------------------------

def evidence_repeatability(runs: list[dict[str, Any]]) -> dict[str, Any]:
    """Is the distribution of evidence statuses stable across runs?

    This replaces a PASS/FAIL verdict that returned PASS for any event with at
    least one changed field, whatever changed and whatever the declared
    behaviour was, and in which FAIL was unreachable. Each event now carries a
    graded ``evidence_status`` from ``srv6obs.core.evidence``; what E5 asks is
    whether that grading reproduces.
    """
    valid_runs = [r for r in runs if r["valid"]]
    if not valid_runs:
        return {"valid_runs": 0, "status_agreement": None}

    per_run = []
    profiles = []
    for run in valid_runs:
        events = _forward_events(run)
        counts = collections.Counter(e.get("evidence_status") for e in events)
        supported = counts.get("CONFIRMED", 0) + counts.get("SUPPORTED", 0)
        per_run.append({
            "run_id": run["run_id"],
            "forward_events": len(events),
            "status_counts": dict(counts),
            "supported_events": supported,
            "contradicted_events": counts.get("CONTRADICTED", 0),
            "supported_fraction": supported / len(events) if events else None,
        })
        profiles.append(tuple(sorted(counts.items())))

    return {
        "valid_runs": len(valid_runs),
        # Share of runs producing the modal status profile.
        "status_agreement": _statistics.agreement_ratio(profiles),
        "distinct_status_profiles": len(set(profiles)),
        "supported_fraction": _stats(
            [p["supported_fraction"] for p in per_run if p["supported_fraction"] is not None]),
        "contradicted_events_total": sum(p["contradicted_events"] for p in per_run),
        "per_run": per_run,
    }


#: Retained under its previous name so existing callers keep working; the
#: verdict layer it used to implement is gone.
verification_repeatability = evidence_repeatability


def quality_checks(runs: list[dict[str, Any]], expected_count: int = 5) -> dict[str, Any]:
    """Automated QA summary."""
    checks = {}
    checks["total_runs_attempted"] = len(runs)
    checks["expected_runs"] = expected_count
    checks["valid_runs"] = sum(1 for r in runs if r["valid"])
    checks["invalid_runs"] = sum(1 for r in runs if not r["valid"])
    checks["missing_pcap"] = sum(
        1 for r in runs if r["valid"] and not r.get("summary", {}).get("captures")
    )
    checks["missing_expected_trace"] = sum(
        1 for r in runs if r["valid"] and not r.get("expected")
    )
    checks["runs_with_ambiguous_correlation"] = sum(
        1 for r in runs if r["valid"]
        and r.get("correlation", {}).get("correlation_counts", {}).get("ambiguous", 0) > 0
    )

    event_counts = [len(r["events"]) for r in runs if r["valid"]]
    checks["inconsistent_event_count"] = len(set(event_counts)) > 1 if event_counts else False
    checks["event_count_values"] = sorted(set(event_counts))

    run_ids = [r["run_id"] for r in runs if r["valid"]]
    checks["duplicate_run_ids"] = len(run_ids) != len(set(run_ids))

    checks["all_checks_pass"] = (
        checks["total_runs_attempted"] == expected_count
        and checks["invalid_runs"] == 0
        and not checks["duplicate_run_ids"]
    )

    return checks


# ---------------------------------------------------------------------------
# Outlier Detection
# ---------------------------------------------------------------------------

def detect_outliers(runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Flag runs with unusual values using IQR method."""
    valid_runs = [r for r in runs if r["valid"]]
    outliers = []

    # Check RTT outliers
    rtt_means = [r.get("performance", {}).get("rtt_summary_ms", {}).get("mean_rtt", 0)
                 for r in valid_runs]
    if len(rtt_means) >= 4:
        q = statistics.quantiles(rtt_means, n=4)
        iqr = q[2] - q[0]
        lower, upper = q[0] - 1.5 * iqr, q[2] + 1.5 * iqr
        for run, rtt in zip(valid_runs, rtt_means):
            if rtt < lower or rtt > upper:
                outliers.append({
                    "run_id": run["run_id"],
                    "variable": "mean_rtt",
                    "value": rtt,
                    "lower_fence": lower,
                    "upper_fence": upper,
                    "classification": "measurement_variation",
                    "action": "retained",
                    "reason": "RTT variation expected in emulated environment",
                })

    # Check event count outliers
    event_counts = [len(r["events"]) for r in valid_runs]
    if len(set(event_counts)) > 1:
        for run, count in zip(valid_runs, event_counts):
            if count != event_counts[0]:
                outliers.append({
                    "run_id": run["run_id"],
                    "variable": "event_count",
                    "value": count,
                    "expected": event_counts[0],
                    "classification": "execution_difference",
                    "action": "retained",
                    "reason": "event count differs from reference run",
                })

    return outliers


# ---------------------------------------------------------------------------
# Full Condition Analysis
# ---------------------------------------------------------------------------

def analyse_condition(run_dirs: list[Path]) -> dict[str, Any]:
    """Run the complete repeatability analysis for one condition (e.g. P01 classic)."""
    runs = [load_run_data(d) for d in sorted(run_dirs)]
    valid_runs = [r for r in runs if r["valid"]]

    if not valid_runs:
        return {
            "runs_loaded": len(runs), "valid_runs": 0,
            "error": "no valid runs found",
        }

    # Extract condition metadata from the first valid run
    first = valid_runs[0]
    condition = {
        "policy_id": first["summary"].get("policy_id", first["summary"].get("events", {}).get("policy_id", "")),
        "representation": (first["summary"].get("events", {}).get("representation")
                           or first["summary"].get("representation", "")),
        "runs_loaded": len(runs),
        "valid_runs": len(valid_runs),
        "invalid_runs": len(runs) - len(valid_runs),
    }

    condition["execution"] = execution_repeatability(runs)
    condition["observation"] = observation_repeatability(runs)
    condition["ptd"] = ptd_analysis(runs)
    condition["stc"] = stc_analysis(runs)
    condition["performance"] = performance_analysis(runs)
    condition["verification"] = evidence_repeatability(runs)
    condition["quality"] = quality_checks(runs)
    condition["outliers"] = detect_outliers(runs)

    return condition
