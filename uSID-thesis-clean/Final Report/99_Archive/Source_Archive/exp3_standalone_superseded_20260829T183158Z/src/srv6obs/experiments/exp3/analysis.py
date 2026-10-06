"""Experiment 3 — Classic SRv6 vs uSID representation.

The independent variable is the representation; the logical program is held
constant. What the comparison needs is therefore a quantity that is a property
of the REPRESENTATION and not of which nodes happened to be observed:

``encapsulation_overhead_bytes``
    at one observation point, the length of the packet on the wire minus the
    length of the original packet it carries. Directly measured from the two
    IPv6 headers present in the same frame, so it needs no baseline run and no
    cross-run subtraction.

``srh_size``
    the SRH as it stands on the wire, in bytes.

``carrier_slots_used``
    for uSID, how much of the 16-bit micro-SID carrier the program occupies.

Comparing mean packet length across two arms whose event populations differ
measures the event mix, not the representation. The overhead figures above are
per-observation and are reported with their N, so a reader can see what they
rest on. Forward-direction events only: the return path is not this program.
"""

from __future__ import annotations

import collections
import json
from pathlib import Path
from typing import Any

import yaml

from srv6obs.core import direction as _direction
from srv6obs.core import statistics as _statistics
from srv6obs.core.metrics import packet_transformation_density
from srv6obs.core.validation import check, write_validation_report


def read_representation(run_dir: Path, summary: dict[str, Any]) -> str:
    """The representation this run declared, from the run's own metadata."""
    nested = (summary.get("events") or {}).get("representation")
    if nested:
        return nested
    run_yaml = run_dir / "run.yaml"
    if run_yaml.is_file():
        document = yaml.safe_load(run_yaml.read_text()) or {}
        if document.get("representation"):
            return document["representation"]
    return "unknown"


def process_run(run_dir: Path) -> dict[str, Any]:
    run_dir = Path(run_dir)
    data: dict[str, Any] = {"run_dir": str(run_dir), "valid": False}

    meta_path = run_dir / "run_summary.json"
    if not meta_path.exists():
        data["failure_reason"] = "run_summary.json missing"
        return data
    summary = json.loads(meta_path.read_text())
    data["summary"] = summary
    data["run_id"] = summary.get("run_id", "")
    data["policy_id"] = (summary.get("events") or {}).get("policy_id")
    data["representation"] = read_representation(run_dir, summary)

    events_path = run_dir / "derived" / "execution_events.jsonl"
    events = ([json.loads(line) for line in events_path.read_text().splitlines() if line.strip()]
              if events_path.exists() else [])
    forward = [e for e in events if e.get("traffic_direction") == _direction.FORWARD]
    data["events"] = events
    data["events_forward"] = len(forward)
    if not forward:
        data["failure_reason"] = "no forward-direction execution events were reconstructed"
        return data

    overheads: list[float] = []
    srh_sizes: list[float] = []
    carrier_slots: list[float] = []
    transport_lengths: list[float] = []
    densities: list[float] = []

    for event in forward:
        for state in (event.get("state_before"), event.get("state_after")):
            if not state or state.get("encapsulation_depth", 0) < 1:
                continue
            # One measurement per encapsulated observation.
            if state.get("encapsulation_overhead_bytes") is not None:
                overheads.append(state["encapsulation_overhead_bytes"])
            srh = state.get("srh") or {}
            if srh.get("present") and srh.get("size_bytes") is not None:
                srh_sizes.append(srh["size_bytes"])
            transport = state.get("transport") or {}
            if transport.get("packet_length") is not None:
                transport_lengths.append(transport["packet_length"])
            usid = state.get("usid") or {}
            remaining = usid.get("remaining_microsids")
            if remaining is not None:
                carrier_slots.append(remaining)
        density = packet_transformation_density(event.get("changed_fields") or [],
                                                event.get("unchanged_fields") or [])
        if density is not None:
            densities.append(density)

    data["encapsulation_overhead_bytes"] = _statistics.describe(overheads)
    data["srh_size_bytes"] = _statistics.describe(srh_sizes)
    data["transport_packet_length"] = _statistics.describe(transport_lengths)
    data["carrier_slots_active"] = _statistics.describe(carrier_slots)
    data["ptd"] = _statistics.describe(densities)
    data["stc"] = sum(len(e.get("changed_fields") or []) for e in forward)
    data["evidence_status_counts"] = dict(
        collections.Counter(e["evidence_status"] for e in forward))
    data["valid"] = True
    return data


def _pool(runs: list[dict[str, Any]], key: str) -> dict[str, Any]:
    """Pool a per-run statistic across the runs of one arm, preserving N."""
    means = [r[key]["mean"] for r in runs if r.get(key) and r[key]["mean"] is not None]
    observations = sum(r[key]["N"] for r in runs if r.get(key))
    summary = _statistics.describe(means)
    summary["runs_contributing"] = len(means)
    summary["observations"] = observations
    return summary


def analyse_exp3_data(classic_runs: list[Path], usid_runs: list[Path]) -> dict[str, Any]:
    classic = [d for d in (process_run(r) for r in classic_runs) if d["valid"]]
    usid = [d for d in (process_run(r) for r in usid_runs) if d["valid"]]

    # Guard the controlled comparison: the two arms must be the same policy, and
    # each run must actually be the representation its directory claimed.
    policies = {d["policy_id"] for d in classic + usid if d.get("policy_id")}
    misfiled = ([d["run_id"] for d in classic if d["representation"] != "classic"]
                + [d["run_id"] for d in usid if d["representation"] != "usid"])

    metrics: dict[str, Any] = {}
    for name, runs in (("classic", classic), ("usid", usid)):
        metrics[name] = {
            "runs": len(runs),
            "forward_events": sum(r["events_forward"] for r in runs),
            "encapsulation_overhead_bytes": _pool(runs, "encapsulation_overhead_bytes"),
            "srh_size_bytes": _pool(runs, "srh_size_bytes"),
            "transport_packet_length": _pool(runs, "transport_packet_length"),
            "ptd": _pool(runs, "ptd"),
        }

    def difference(field: str) -> dict[str, Any]:
        left = metrics["classic"][field]["mean"]
        right = metrics["usid"][field]["mean"]
        if left is None or right is None:
            return {"classic": left, "usid": right, "difference": None,
                    "difference_pct": None,
                    "note": "not comparable: one arm has no measurement"}
        return {
            "classic": left, "usid": right,
            "difference": left - right,
            "difference_pct": ((left - right) / left * 100) if left else None,
        }

    comparison = {
        "encapsulation_overhead_bytes": difference("encapsulation_overhead_bytes"),
        "srh_size_bytes": difference("srh_size_bytes"),
        "transport_packet_length": difference("transport_packet_length"),
    }

    controlled = (len(policies) == 1 and not misfiled and bool(classic) and bool(usid))
    checks = [
        check("both arms have at least one valid run", bool(classic) and bool(usid),
              f"classic={len(classic)} usid={len(usid)}"),
        check("exactly one policy is pooled", len(policies) == 1, f"policies={sorted(policies)}"),
        check("no run is filed under the wrong representation", not misfiled,
              f"misfiled={misfiled}"),
        check("overhead was measured, not defaulted",
              metrics["classic"]["encapsulation_overhead_bytes"]["mean"] is not None
              and metrics["usid"]["encapsulation_overhead_bytes"]["mean"] is not None),
        check("SRH size was observed in both arms",
              (metrics["classic"]["srh_size_bytes"]["observations"] or 0) > 0
              and (metrics["usid"]["srh_size_bytes"]["observations"] or 0) > 0),
    ]

    return {
        "classic": classic, "usid": usid, "metrics": metrics,
        "comparison": comparison,
        "validation": {"checks": checks,
                       "overall": "FAIL" if any(c["status"] == "FAIL" for c in checks)
                       else "PASS"},
        "controlled_comparison": {
            "policies_pooled": sorted(policies),
            "single_policy": len(policies) == 1,
            "misfiled_runs": misfiled,
            "valid": len(policies) == 1 and not misfiled and bool(classic) and bool(usid),
        },
    }
