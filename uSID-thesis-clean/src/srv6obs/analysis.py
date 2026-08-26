"""Analysis views for E1-E5 based on the canonical execution dataset."""

from __future__ import annotations

import collections
import statistics
from typing import Any, Dict, List

from srv6obs.metrics import packet_transformation_density, state_transition_count


def load_events(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Return filtered/validated execution events."""
    return [e for e in events if e.get("correlation_status") == "unique"]


def view_e1_transformation(events: List[Dict[str, Any]]) -> Dict[str, Any]:
    """E1 — Behaviour-to-Packet Transformation.
    
    Groups execution events by expected behaviour and representation to measure
    how the packet changes when that behaviour is executed.
    """
    valid_events = load_events(events)
    results: Dict[str, Dict[str, Any]] = collections.defaultdict(list)

    for event in valid_events:
        behaviour = event.get("expected_behavior", "transit")
        rep = event.get("representation", "unknown")
        key = f"{behaviour}_{rep}"

        before = {k.replace("before_", ""): v for k, v in event.items() if k.startswith("before_")}
        after = {k.replace("after_", ""): v for k, v in event.items() if k.startswith("after_")}

        density = packet_transformation_density(before, after)
        transitions = state_transition_count(before, after)

        results[key].append({
            "node": event.get("node"),
            "density": density,
            "transitions": transitions,
            "delta_sl": event.get("delta_sl"),
            "delta_hop_limit": event.get("delta_hop_limit"),
            "delta_packet_length": event.get("delta_packet_length"),
            "delta_srh_size_bytes": event.get("delta_srh_size_bytes"),
            "da_changed": event.get("da_changed"),
            "sa_changed": event.get("sa_changed"),
        })

    summary = {}
    for key, data in results.items():
        summary[key] = {
            "count": len(data),
            "avg_density": sum(d["density"] for d in data) / len(data) if data else 0,
            "avg_transitions": sum(d["transitions"] for d in data) / len(data) if data else 0,
        }
    return {"raw_events": valid_events, "summary": summary}


def view_e2_execution_signature(events: List[Dict[str, Any]], program_size: int) -> Dict[str, Any]:
    """E2 — Program Structure to Execution Signature."""
    valid_events = load_events(events)
    events_by_node = collections.defaultdict(int)
    for event in valid_events:
        events_by_node[event.get("node", "unknown")] += 1
    
    return {
        "event_count": len(valid_events),
        "program_size": program_size,
        "nodes_involved": len(events_by_node),
        "events_by_node": dict(events_by_node),
    }


def view_e3_classic_vs_usid(classic_events: List[Dict[str, Any]], usid_events: List[Dict[str, Any]]) -> Dict[str, Any]:
    """E3 — Classic SRv6 vs uSID/NEXT-CSID comparison."""
    def summarize(events_list: List[Dict[str, Any]]) -> Dict[str, Any]:
        valid = load_events(events_list)
        if not valid:
            return {}
        return {
            "avg_packet_length": sum(e.get("after_packet_length") or 0 for e in valid) / len(valid),
            "avg_srh_size": sum(e.get("after_srh_size") or 0 for e in valid) / len(valid),
            "total_events": len(valid),
        }
    
    return {
        "classic": summarize(classic_events),
        "usid": summarize(usid_events),
    }


def view_e4_failure_execution(before_failure_events: List[Dict[str, Any]], during_failure_events: List[Dict[str, Any]]) -> Dict[str, Any]:
    """E4 — Failure-Induced Execution Behaviour."""
    return {
        "events_before_failure": len(load_events(before_failure_events)),
        "events_during_failure": len(load_events(during_failure_events)),
    }


def view_e5_repeatability(run_metrics: List[Dict[str, float]]) -> Dict[str, Any]:
    """E5 — Repeatability across multiple independent runs."""
    if not run_metrics:
        return {}
    
    def cv(values: List[float]) -> float:
        if len(values) < 2 or sum(values) == 0:
            return 0.0
        mean = statistics.mean(values)
        if mean == 0:
            return 0.0
        return statistics.stdev(values) / mean

    keys = run_metrics[0].keys()
    result = {}
    for key in keys:
        values = [run.get(key, 0.0) for run in run_metrics]
        result[key] = {
            "mean": statistics.mean(values) if values else 0,
            "stdev": statistics.stdev(values) if len(values) > 1 else 0,
            "cv": cv(values),
        }
    return result
