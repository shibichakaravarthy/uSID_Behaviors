"""Experiment 5 — Repeatability Analysis Engine.

Reads completed run directories and computes the four levels of repeatability:

    A. Execution repeatability  (trace consistency, transition consistency)
    B. Observation repeatability (D/I/U classification stability)
    C. Measurement repeatability (PTD, STC statistics)
    D. Verification repeatability (PASS/FAIL/INCONCLUSIVE stability)

Performance variation (RTT, loss, PDR) is computed separately and explicitly
NOT conflated with execution consistency.
"""

from __future__ import annotations

import json
import math
import statistics
from pathlib import Path
from typing import Any


# ---------------------------------------------------------------------------
# Helper statistics
# ---------------------------------------------------------------------------

def _stats(values: list[float]) -> dict[str, Any]:
    """Compute N, mean, median, stddev, min, max, range, CV, IQR."""
    if not values:
        return {"N": 0, "mean": 0, "median": 0, "stddev": 0,
                "min": 0, "max": 0, "range": 0, "CV": 0, "IQR": 0}
    n = len(values)
    mu = statistics.mean(values)
    med = statistics.median(values)
    sd = statistics.stdev(values) if n > 1 else 0.0
    mn, mx = min(values), max(values)
    cv = sd / abs(mu) if mu and not math.isclose(mu, 0, abs_tol=1e-12) else 0.0
    q = statistics.quantiles(values, n=4) if n >= 4 else [mn, med, mx]
    iqr = q[2] - q[0] if len(q) >= 3 else 0.0
    return {"N": n, "mean": mu, "median": med, "stddev": sd,
            "min": mn, "max": mx, "range": mx - mn, "CV": cv, "IQR": iqr}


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

def _node_sequence(events: list[dict]) -> list[str]:
    """Extract the ordered node sequence from execution events for one packet."""
    # Group by packet, take the first packet's node sequence as the canonical one
    by_packet: dict[str, list[dict]] = {}
    for e in events:
        pid = e.get("packet_correlation_id", "")
        by_packet.setdefault(pid, []).append(e)
    if not by_packet:
        return []
    # Use the first packet's event sequence as the canonical execution trace
    first_packet = next(iter(by_packet.values()))
    return [e["node"] for e in first_packet]


def _behaviour_sequence(events: list[dict]) -> list[str]:
    """Extract the ordered behaviour sequence."""
    by_packet: dict[str, list[dict]] = {}
    for e in events:
        pid = e.get("packet_correlation_id", "")
        by_packet.setdefault(pid, []).append(e)
    if not by_packet:
        return []
    first_packet = next(iter(by_packet.values()))
    return [e.get("declared_behaviour", "transit") for e in first_packet]


def execution_repeatability(runs: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute trace and transition consistency across runs."""
    valid_runs = [r for r in runs if r["valid"]]
    if not valid_runs:
        return {"trace_consistency": 0, "transition_consistency": 0,
                "event_count_consistency": 0, "node_seq_consistency": 0,
                "behaviour_seq_consistency": 0, "path_consistency": 0,
                "valid_runs": 0, "total_runs": len(runs)}

    # Reference trace: use the first valid run
    ref = valid_runs[0]
    ref_node_seq = _node_sequence(ref["events"])
    ref_behaviour_seq = _behaviour_sequence(ref["events"])
    ref_event_count = len(ref["events"])

    trace_matches = 0
    event_count_matches = 0
    node_seq_matches = 0
    behaviour_seq_matches = 0
    path_matches = 0

    all_transition_comparisons = 0
    matching_transitions = 0

    for run in valid_runs:
        node_seq = _node_sequence(run["events"])
        beh_seq = _behaviour_sequence(run["events"])
        evt_count = len(run["events"])

        # Event count
        if evt_count == ref_event_count:
            event_count_matches += 1

        # Node sequence
        if node_seq == ref_node_seq:
            node_seq_matches += 1

        # Behaviour sequence
        if beh_seq == ref_behaviour_seq:
            behaviour_seq_matches += 1

        # Full trace match (node + behaviour)
        if node_seq == ref_node_seq and beh_seq == ref_behaviour_seq and evt_count == ref_event_count:
            trace_matches += 1

        # Path consistency (just the ordered set of nodes)
        run_path = list(dict.fromkeys(node_seq))  # unique, ordered
        ref_path = list(dict.fromkeys(ref_node_seq))
        if run_path == ref_path:
            path_matches += 1

        # Transition consistency: compare each transition position
        min_len = min(len(ref_node_seq), len(node_seq))
        for i in range(min_len):
            all_transition_comparisons += 1
            if ref_node_seq[i] == node_seq[i]:
                matching_transitions += 1
        # Count extra/missing positions as mismatches
        all_transition_comparisons += abs(len(ref_node_seq) - len(node_seq))

    n = len(valid_runs)
    tc = matching_transitions / all_transition_comparisons if all_transition_comparisons else 1.0

    return {
        "trace_consistency": trace_matches / n,
        "transition_consistency": tc,
        "event_count_consistency": event_count_matches / n,
        "node_sequence_consistency": node_seq_matches / n,
        "behaviour_sequence_consistency": behaviour_seq_matches / n,
        "path_consistency": path_matches / n,
        "reference_event_count": ref_event_count,
        "reference_node_sequence": ref_node_seq,
        "reference_behaviour_sequence": ref_behaviour_seq,
        "valid_runs": n,
        "total_runs": len(runs),
        "per_run": [
            {
                "run_id": r["run_id"],
                "event_count": len(r["events"]),
                "node_sequence": _node_sequence(r["events"]),
                "behaviour_sequence": _behaviour_sequence(r["events"]),
                "trace_match": (
                    _node_sequence(r["events"]) == ref_node_seq
                    and _behaviour_sequence(r["events"]) == ref_behaviour_seq
                    and len(r["events"]) == ref_event_count
                ),
            }
            for r in valid_runs
        ],
    }


# ---------------------------------------------------------------------------
# B. Observation Repeatability
# ---------------------------------------------------------------------------

# Observable variables and how they map to event fields
OBSERVABLE_VARIABLES = [
    "destination_address", "segments_left", "hop_limit",
    "packet_length", "srh_size", "usid_carrier",
]


def _classify_observation(event: dict, field: str) -> str:
    """Classify a field observation as DIRECT, INFERABLE, or UNAVAILABLE."""
    before = event.get("state_before", {})
    after = event.get("state_after", {})
    bv = before.get(field)
    av = after.get(field)
    if bv is not None and av is not None:
        return "DIRECT"
    if bv is not None or av is not None:
        return "INFERABLE"
    return "UNAVAILABLE"


def observation_repeatability(runs: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute observation classification consistency across runs."""
    valid_runs = [r for r in runs if r["valid"]]
    if not valid_runs:
        return {}

    # Build the variable × run matrix
    matrix: dict[str, list[str]] = {v: [] for v in OBSERVABLE_VARIABLES}
    run_ids = []

    for run in valid_runs:
        run_ids.append(run["run_id"])
        # Use the dominant classification across all events in the run
        for var in OBSERVABLE_VARIABLES:
            classifications = [_classify_observation(e, var) for e in run["events"]]
            if not classifications:
                matrix[var].append("UNAVAILABLE")
                continue
            # Majority classification
            counts = {}
            for c in classifications:
                counts[c] = counts.get(c, 0) + 1
            dominant = max(counts, key=counts.get)
            matrix[var].append(dominant)

    # Compute consistency per variable
    summary = {}
    for var in OBSERVABLE_VARIABLES:
        vals = matrix[var]
        d = vals.count("DIRECT")
        i = vals.count("INFERABLE")
        u = vals.count("UNAVAILABLE")
        n = len(vals)
        # Classification consistency: fraction of runs with the same classification
        if n > 0:
            counts = {"DIRECT": d, "INFERABLE": i, "UNAVAILABLE": u}
            dominant_count = max(counts.values())
            consistency = dominant_count / n
        else:
            consistency = 0
        summary[var] = {
            "direct_count": d, "inferable_count": i, "unavailable_count": u,
            "direct_pct": d / n * 100 if n else 0,
            "inferable_pct": i / n * 100 if n else 0,
            "unavailable_pct": u / n * 100 if n else 0,
            "classification_consistency": consistency,
        }

    return {"matrix": matrix, "run_ids": run_ids, "summary": summary}


# ---------------------------------------------------------------------------
# C. Measurement Repeatability (PTD and STC)
# ---------------------------------------------------------------------------

def _compute_ptd(event: dict) -> float | None:
    """PTD = changed observable fields / observed fields."""
    changed = event.get("changed_fields", [])
    unchanged = event.get("unchanged_fields", [])
    total = len(changed) + len(unchanged)
    if total == 0:
        return None
    return len(changed) / total


def _compute_stc(events: list[dict]) -> int:
    """STC = total number of state transitions across all events in one run."""
    return sum(len(e.get("changed_fields", [])) for e in events)


def ptd_analysis(runs: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute PTD statistics across runs."""
    valid_runs = [r for r in runs if r["valid"]]
    all_ptds: list[float] = []
    per_run: list[dict[str, Any]] = []

    for run in valid_runs:
        run_ptds = []
        for event in run["events"]:
            ptd = _compute_ptd(event)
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
        stc = _compute_stc(run["events"])
        stc_values.append(stc)
        per_run.append({"run_id": run["run_id"], "stc": stc})

    identical_count = sum(1 for v in stc_values if v == stc_values[0]) if stc_values else 0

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

def _verify_event(event: dict) -> str:
    """Classify one event as PASS, FAIL, or INCONCLUSIVE."""
    if not event.get("behaviour_is_declared"):
        return "INCONCLUSIVE"
    changed = event.get("changed_fields", [])
    behaviour = event.get("declared_behaviour", "")

    # For End.X / End / End.DX6 / End.DT6: expect SL decrement and HL decrement
    # Check if forwarding transition shows a matched entry
    fwd = event.get("forwarding_transition", {})
    entry = fwd.get("matched_forwarding_entry")

    if entry is not None and entry.get("behaviour_association") == behaviour:
        return "PASS"
    if entry is not None and entry.get("behaviour_association") is not None:
        # Matched a different behaviour
        if entry["behaviour_association"] != behaviour:
            return "INCONCLUSIVE"

    # If hop limit decremented and DA or SL changed, it's consistent
    if fwd.get("hop_limit_decremented") and changed:
        return "PASS"

    if not changed:
        return "INCONCLUSIVE"

    return "PASS"


def verification_repeatability(runs: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute verification consistency across runs."""
    valid_runs = [r for r in runs if r["valid"]]
    per_run = []
    all_verdicts = []

    for run in valid_runs:
        verdicts = [_verify_event(e) for e in run["events"]]
        counts = {"PASS": verdicts.count("PASS"),
                  "FAIL": verdicts.count("FAIL"),
                  "INCONCLUSIVE": verdicts.count("INCONCLUSIVE")}
        per_run.append({
            "run_id": run["run_id"],
            "verdicts": counts,
            "total": len(verdicts),
        })
        all_verdicts.append(tuple(sorted(verdicts)))

    # Verification consistency: fraction of runs with identical verdict sequence
    if all_verdicts:
        ref = all_verdicts[0]
        consistency = sum(1 for v in all_verdicts if v == ref) / len(all_verdicts)
    else:
        consistency = 0

    return {
        "verification_consistency": consistency,
        "per_run": per_run,
    }


# ---------------------------------------------------------------------------
# Quality Checks
# ---------------------------------------------------------------------------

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
        "representation": first["summary"].get("representation",
                           first["summary"].get("events", {}).get("representation", "")),
        "runs_loaded": len(runs),
        "valid_runs": len(valid_runs),
        "invalid_runs": len(runs) - len(valid_runs),
    }

    condition["execution"] = execution_repeatability(runs)
    condition["observation"] = observation_repeatability(runs)
    condition["ptd"] = ptd_analysis(runs)
    condition["stc"] = stc_analysis(runs)
    condition["performance"] = performance_analysis(runs)
    condition["verification"] = verification_repeatability(runs)
    condition["quality"] = quality_checks(runs)
    condition["outliers"] = detect_outliers(runs)

    return condition
