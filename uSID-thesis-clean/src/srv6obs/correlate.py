"""Stage 8: frame-to-observation correlation (Thesis §4.7, Eq. 4.9).

Turns each canonical frame record (`derived/frames.jsonl`) into an
observation record ``oi = (RunID, PacketID, Ni, ti, Xi', ei)``, linking
frames captured at different points to the same logical packet using the
run identifier, the source/destination addresses, the ICMPv6 identifier and
sequence number, the payload content, and the capture timestamp — exactly
the correlation keys §4.7 names. ``Ni`` here is the node *where the
observation was captured* (the observation point declared in
`inputs/observation_plan.yaml`) — never an executing node. That attribution
belongs to `reconstruct.py`, and even there only when the evidence permits
it (§4.7's four-step procedure).

If a packet cannot be uniquely correlated — the same key observed twice at
one observation point, or two frames sharing a key carrying different
payload content — every frame in that group is retained and marked
``ambiguous`` rather than merged by assumption: "If correlation cannot be
established with certainty, the transition is recorded as neither observed
nor failed" (§4.7).

This module does NOT build T_obs, does not attribute an executing node, and
does not decide PASS/FAIL or D/I/U.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

import yaml


def _endpoint_layer(frame: dict[str, Any]) -> dict[str, Any]:
    """The IPv6 header that actually carries the ICMPv6 message: the
    innermost encapsulated layer if H.Encaps wraps the original packet,
    otherwise the outer header."""
    encapsulation = frame.get("encapsulation") or {"present": False, "layers": []}
    if encapsulation.get("present") and encapsulation.get("layers"):
        return encapsulation["layers"][-1]
    return frame.get("ipv6") or {}


def packet_id(frame: dict[str, Any]) -> str | None:
    """Eq. 4.9's correlation key, folded into one string identifying one
    logical packet instance (one direction, one probe). ``None`` when the
    frame carries no ICMPv6 echo identity to correlate on."""
    if not frame.get("icmpv6_present"):
        return None
    icmp = frame.get("icmpv6") or {}
    if icmp.get("identifier") is None or icmp.get("sequence") is None:
        return None
    endpoint = _endpoint_layer(frame)
    return "|".join(str(x) for x in (
        icmp.get("type_name"), icmp.get("identifier"), icmp.get("sequence"),
        endpoint.get("source"), endpoint.get("destination"),
    ))


def _group_status(members: list[dict[str, Any]]) -> tuple[str, str | None]:
    payloads = {m["icmpv6"].get("payload_sha256") for m in members if m.get("icmpv6")}
    payloads.discard(None)
    if len(payloads) > 1:
        return "ambiguous", "payload content differs across frames sharing this correlation key"
    by_point: dict[tuple[str, str], int] = {}
    for m in members:
        point = (m["observation_point"]["node"], m["observation_point"]["interface"])
        by_point[point] = by_point.get(point, 0) + 1
    if any(count > 1 for count in by_point.values()):
        return "ambiguous", "the same correlation key was observed more than once at one observation point"
    return "unique", None


def correlate_run(run_dir: Path) -> dict[str, Any]:
    """Read `derived/frames.jsonl`, write `derived/observations.jsonl`."""
    run_dir = run_dir.resolve()
    derived_dir = run_dir / "derived"
    frames = [
        json.loads(line)
        for line in (derived_dir / "frames.jsonl").read_text().splitlines()
        if line.strip()
    ]
    observation_plan = yaml.safe_load((run_dir / "inputs" / "observation_plan.yaml").read_text())
    declared_points = {(p["node"], p["interface"]) for p in observation_plan["points"]}

    pids = [packet_id(frame) for frame in frames]
    groups: dict[str, list[dict[str, Any]]] = {}
    for frame, pid in zip(frames, pids):
        if pid is not None:
            groups.setdefault(pid, []).append(frame)
    group_status = {pid: _group_status(members) for pid, members in groups.items()}

    records: list[dict[str, Any]] = []
    for frame, pid in zip(frames, pids):
        observation_point = frame["observation_point"]
        point_key = (observation_point.get("node"), observation_point.get("interface"))
        if pid is None:
            correlation, reason = "no_key", (
                "frame carries no ICMPv6 echo identifier/sequence to correlate on "
                "(not part of the declared probe traffic, e.g. control-plane)"
            )
        else:
            correlation, reason = group_status[pid]

        records.append({
            "schema": "observation-record-v1",
            "run_id": frame["run_id"],
            "packet_id": pid,
            "observation_point": observation_point,
            "observation_point_declared": point_key in declared_points,
            "capture_timestamp": frame["frame_timestamp"],
            "capture_timestamp_epoch": frame["frame_timestamp_epoch"],
            "state": {
                "ipv6": frame.get("ipv6"),
                "srh_present": frame.get("srh_present"),
                "srh": frame.get("srh"),
                "encapsulation": frame.get("encapsulation"),
                "usid_carrier_state": frame.get("usid_carrier_state"),
                "frame_length_captured": frame.get("frame_length_captured"),
                "frame_length_on_wire": frame.get("frame_length_on_wire"),
            },
            "correlation": correlation,
            "correlation_reason": reason,
            "evidence_ref": {
                "capture_file": observation_point["capture_file"],
                "frame_number": frame["frame_number"],
                "frame_sha256": frame["frame_sha256"],
            },
        })

    observations_path = derived_dir / "observations.jsonl"
    with observations_path.open("w") as handle:
        for record in records:
            handle.write(json.dumps(record, sort_keys=False) + "\n")

    counts = {"unique": 0, "ambiguous": 0, "no_key": 0}
    for record in records:
        counts[record["correlation"]] += 1
    summary = {
        "schema": "correlation-summary-v1",
        "run_id": frames[0]["run_id"] if frames else None,
        "total_frames": len(records),
        "distinct_packet_ids": len(groups),
        "correlation_counts": counts,
    }
    (derived_dir / "correlation_summary.json").write_text(json.dumps(summary, indent=2) + "\n")

    return {
        "observations_path": str(observations_path),
        "summary_path": str(derived_dir / "correlation_summary.json"),
        **summary,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_dir", type=Path, help="a run directory with derived/frames.jsonl already written")
    args = parser.parse_args()
    summary = correlate_run(args.run_dir)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
