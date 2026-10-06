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

A packet observed more than once at one observation point is NOT by itself
ambiguous. A capture on an interface sees both directions of that wire, and a
node whose next hop is reachable over the interface the packet arrived on will
hairpin it — one packet, two observations, both real. The two are told apart by
the Ethernet addresses: a frame whose destination MAC is the capturing
interface's own is entering that node, one whose source MAC is its own is
leaving it, and the interface's MAC is read from the run's archived
``ip_link_show.txt``. Both halves are raw evidence.

A group is marked ``ambiguous`` only where correlation genuinely cannot be
established: two frames sharing a key carry different payload content, or two
observations at one point cannot be distinguished from each other at all. Those
are retained and marked, never merged by assumption: "If correlation cannot be
established with certainty, the transition is recorded as neither observed nor
failed" (§4.7).

Each observation also records the direction the packet is travelling —
``forward`` along the path the policy programs, ``return``, or ``unknown`` —
read from the endpoint addresses the packet itself carries against the source
and destination the policy declares. It is never inferred from which node saw
the frame.

This module does NOT build T_obs, does not attribute an executing node, and
does not decide PASS/FAIL or D/I/U.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

import yaml

from srv6obs import identity
from srv6obs import probe as _probe
from srv6obs.core import direction as _direction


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


#: The exact fields Eq. 4.9's correlation key is built from. Named here rather
#: than described in prose, so a record can state on what basis it was matched
#: and a reader can check that no timestamp or expected-path fact entered it.
CORRELATION_KEYS = (
    "icmpv6.type_name",
    "icmpv6.identifier",
    "icmpv6.sequence",
    "innermost_ipv6.source",
    "innermost_ipv6.destination",
)

#: The strongest identity a probe frame can carry: the PacketID the generator
#: wrote into the payload before transmission. It is READ, never rebuilt --
#: ``srv6obs.probe`` decodes it, and the generator's manifest is the only place
#: a PacketID is ever created. Where it is present the LogicalProbeID below is
#: what a packet is called throughout the analysis; where it is absent (a run
#: archived before the fingerprint existed, or a frame that is not one of ours)
#: the Eq. 4.9 key above still stands on its own and is used unchanged.
FINGERPRINT_KEY = "icmpv6.payload -> probe.packet_id + ICMPv6 type (REQ/REP)"

#: What a group can be called, and what each name commits to.
UNIQUE = "unique"
AMBIGUOUS = "ambiguous"
DUPLICATE_ID = "duplicate_id"
NO_KEY = "no_key"

#: What additionally had to hold for a group to be called uniquely correlated.
CORRELATION_CONFIRMATIONS = (
    "icmpv6.payload_sha256 agreed across every frame sharing the key",
    "observations repeated at one point were distinguishable by observation "
    "direction and outer header state",
)


def active_segment(frame: dict[str, Any]) -> dict[str, Any]:
    """The packet's active SRv6 state, read mechanically from its own bytes.

    Nothing here consults the policy, the expected trace or a SID allocation.
    Two established rules are applied and named:

    - RFC 8754 §4.1: with an SRH present, the active segment is
      ``Segment List[Segments Left]``. The index is into the wire array as
      transmitted, which is the reverse of the traversal order.
    - With no SRH, there is no segment list to index and the active SID is the
      destination address itself. Under NEXT-CSID that address IS the carrier,
      and its leading non-zero 16-bit group is the micro-SID currently being
      acted on; ``extract.py`` has already split it under the declared locator
      geometry.

    The complete destination address is always recorded, never reduced to an
    index into an expected list (§16). Where a value is not determinable from
    the packet it is ``None`` with a stated reason, never guessed.
    """
    ipv6 = frame.get("ipv6") or {}
    srh = frame.get("srh") or {}
    destination = ipv6.get("destination")
    carrier = ((frame.get("usid_carrier_state") or {}).get("destination")) or {}
    groups = carrier.get("active_groups")

    active_sid = None
    active_index = None
    basis = None
    if frame.get("srh_present"):
        segments = srh.get("segment_list") or []
        segments_left = srh.get("segments_left")
        active_index = segments_left
        if isinstance(segments_left, int) and 0 <= segments_left < len(segments):
            active_sid = segments[segments_left]
            basis = "SRH Segment List[Segments Left] (RFC 8754 s4.1)"
        else:
            basis = (
                f"an SRH is present but Segments Left ({segments_left}) does not index "
                f"its {len(segments)}-entry segment list, so no active segment is determinable"
            )
    elif destination is not None:
        active_sid = destination
        basis = (
            "no SRH is present, so there is no segment list to index and the active "
            "SID is the IPv6 destination address itself"
        )

    return {
        # Always the complete address, as transmitted.
        "destination_address": destination,
        "active_sid": active_sid,
        "active_sid_index": active_index,
        "active_sid_basis": basis,
        "segments_left": srh.get("segments_left") if frame.get("srh_present") else None,
        # NEXT-CSID / uSID carrier state, where the destination falls under the
        # declared locator block. ``None`` where it does not - which is itself
        # the honest answer for a Classic SRv6 destination.
        "usid_carrier": destination if groups else None,
        "usid_active": groups[0] if groups else None,
        "usid_trailing_groups": groups[1:] if groups else None,
        "usid_carrier_slots_used": carrier.get("carrier_slots_used"),
        "usid_locator_block": carrier.get("locator_block"),
        "usid_argument": None,
        "usid_argument_note": (
            "NOT_DETERMINABLE from the packet: which trailing group of a carrier is a "
            "function argument rather than the next micro-SID follows from that "
            "function's definition, not from the address"
        ),
    }


def probe_view(frame: dict[str, Any]) -> dict[str, Any]:
    """This frame's controlled-probe identity, as the parser read it.

    ``extract.py`` writes the block; it is re-read from the ICMPv6 payload here
    only for a run parsed before that field existed, so an archived tree stays
    interpretable without being re-extracted.
    """
    existing = frame.get("probe")
    if isinstance(existing, dict) and existing:
        return existing
    return _probe.read_frame(frame.get("icmpv6"))


def _duplicate_fingerprints(frames: list[dict[str, Any]],
                            pids: list[str | None]) -> dict[str, list[str]]:
    """LogicalProbeIDs carried by more than one Eq. 4.9 correlation key.

    The generator guarantees one PacketID per packet within a run (§6), so a
    LogicalProbeID that turns up under two different ICMPv6 identifier/sequence
    pairs is an identity that is not unique -- a fault in generation or in the
    format, not a fact about the network. Every group involved is marked
    ``duplicate_id`` and kept. None is chosen over the others (§11).

    Two observations of the SAME frame at different capture points are not this:
    they share both the fingerprint and the correlation key, so they fall in one
    group and are told apart by observation point and direction as before.
    """
    keys_per_probe: dict[str, set[str]] = {}
    for frame, pid in zip(frames, pids):
        if pid is None:
            continue
        logical = probe_view(frame).get("logical_probe_id")
        if logical:
            keys_per_probe.setdefault(logical, set()).add(pid)
    return {logical: sorted(keys) for logical, keys in keys_per_probe.items()
            if len(keys) > 1}


def _declared_endpoints(run_dir: Path) -> tuple[str | None, str | None]:
    """The source and destination the run's own frozen policy declares."""
    frozen = sorted((run_dir / "inputs" / "policies").glob("*.yaml"))
    if not frozen:
        return None, None
    document = yaml.safe_load(frozen[0].read_text()) or {}
    return document.get("source_address"), document.get("destination_address")


def _observation_signature(frame: dict[str, Any], observation_direction: str) -> tuple:
    """What distinguishes two observations of one packet at one point.

    The direction of travel across the wire, plus the outermost header state,
    which a forwarding node necessarily alters as it processes the packet.
    """
    ipv6 = frame.get("ipv6") or {}
    srh = frame.get("srh") or {}
    return (
        observation_direction,
        ipv6.get("destination"), ipv6.get("hop_limit"),
        bool(frame.get("srh_present")), srh.get("segments_left"),
    )


def _group_status(members: list[dict[str, Any]],
                  directions: dict[int, str]) -> tuple[str, str | None]:
    """``unique`` or ``ambiguous`` for one correlation key.

    ``directions`` maps ``id(frame)`` to the link-layer direction established
    for that frame at its own observation point.
    """
    payloads = {m["icmpv6"].get("payload_sha256") for m in members if m.get("icmpv6")}
    payloads.discard(None)
    if len(payloads) > 1:
        return "ambiguous", "payload content differs across frames sharing this correlation key"

    by_point: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for m in members:
        point = (m["observation_point"]["node"], m["observation_point"]["interface"])
        by_point.setdefault(point, []).append(m)

    for point, frames in by_point.items():
        if len(frames) == 1:
            continue
        signatures = {_observation_signature(f, directions.get(id(f), _direction.INDETERMINATE))
                      for f in frames}
        if len(signatures) != len(frames):
            return "ambiguous", (
                f"the same correlation key was observed {len(frames)} times at "
                f"{point[0]}:{point[1]} and the observations cannot be told apart"
            )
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
    run_document = yaml.safe_load((run_dir / "run.yaml").read_text())
    policy_id = run_document.get("policy_id")
    representation = run_document.get("representation")
    # The experiment the run itself declared, before transmission. Read from
    # the run's own frozen run.yaml -- never scraped from the output path,
    # which is policy-centric and names no experiment.
    experiment = identity.of_run(run_dir)

    # Established knowledge, read from the run's own frozen artefacts: the MAC
    # of every interface, and the endpoints the policy declares.
    interface_macs = _direction.interface_macs(run_dir)
    policy_source, policy_destination = _declared_endpoints(run_dir)

    observation_directions: dict[int, str] = {}
    for frame in frames:
        point = frame["observation_point"]
        observation_directions[id(frame)] = _direction.observation_direction(
            frame.get("link_layer"), point.get("node"), point.get("interface"), interface_macs
        )

    pids = [packet_id(frame) for frame in frames]
    groups: dict[str, list[dict[str, Any]]] = {}
    for frame, pid in zip(frames, pids):
        if pid is not None:
            groups.setdefault(pid, []).append(frame)
    group_status = {pid: _group_status(members, observation_directions)
                    for pid, members in groups.items()}

    # §11: a fingerprint that is not unique is marked, never resolved. The
    # correlation keys carrying each duplicated LogicalProbeID are listed on
    # every record involved, so the fault is inspectable from the dataset.
    duplicates = _duplicate_fingerprints(frames, pids)
    duplicated_keys = {key for keys in duplicates.values() for key in keys}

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
            if pid in duplicated_keys:
                logical = probe_view(frame).get("logical_probe_id")
                correlation = DUPLICATE_ID
                reason = (
                    f"the fingerprint {logical} was carried by "
                    f"{len(duplicates.get(logical, []))} different ICMPv6 echo keys in "
                    "this run, so the PacketID does not identify one packet. Every group "
                    "involved is retained and marked; none is chosen"
                )
        # How far the deterministic procedure got, in its own terms. It grades
        # the correlation, never the packet's behaviour: a frame that cannot be
        # correlated is not a frame that failed, and an ambiguous group is
        # retained and marked rather than resolved by picking one member.
        confidence = {
            UNIQUE: "deterministic",
            AMBIGUOUS: "ambiguous",
            DUPLICATE_ID: "not_unique",
            NO_KEY: "not_correlatable",
        }[correlation]

        icmpv6 = frame.get("icmpv6") or {}
        fingerprint = probe_view(frame)
        records.append({
            "schema": "observation-record-v4",
            "run_id": frame["run_id"],
            # Carried on every record so the interface-level dataset is
            # self-describing once runs are concatenated across conditions.
            "policy_id": policy_id,
            "representation": representation,
            "experiment": experiment,
            "packet_id": pid,
            "observation_point": observation_point,
            # The laboratory's role for this interface, from the capture
            # manifest. Never the per-policy relation, which lives in the plan.
            "interface_role": observation_point.get("interface_role"),
            "observation_point_declared": point_key in declared_points,
            # Which way the packet was crossing this wire, from the frame's own
            # Ethernet addresses against this interface's archived MAC.
            "observation_direction": observation_directions[id(frame)],
            # Which way the packet is travelling end to end, from the endpoint
            # addresses it carries against the endpoints the policy declares.
            "traffic_direction": _direction.traffic_direction(
                pid, policy_source, policy_destination),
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
                "link_layer": frame.get("link_layer"),
            },
            # The active SRv6 state, read from this frame's own bytes.
            "active_segment": active_segment(frame),
            # The probe identity fields, flattened out of the correlation key so
            # the dataset is filterable without re-parsing it.
            "icmpv6_type": icmpv6.get("type"),
            "icmpv6_type_name": icmpv6.get("type_name"),
            "icmpv6_code": icmpv6.get("code"),
            "icmpv6_identifier": icmpv6.get("identifier"),
            "icmpv6_sequence": icmpv6.get("sequence"),
            "icmpv6_payload_sha256": icmpv6.get("payload_sha256"),
            # The controlled-probe identity this frame carries in its own
            # payload. Correlation only: no field below is read as evidence
            # that any behaviour executed.
            "probe": {
                "fingerprint_status": fingerprint.get("fingerprint_status"),
                "fingerprint_format": fingerprint.get("fingerprint_format"),
                "fingerprint_version": fingerprint.get("version"),
                "packet_id": fingerprint.get("packet_id"),
                "logical_probe_id": fingerprint.get("logical_probe_id"),
                "probe_direction": fingerprint.get("probe_direction"),
                "experiment": fingerprint.get("experiment"),
                "policy_id": fingerprint.get("policy_id"),
                "representation": fingerprint.get("representation"),
                "run_number": fingerprint.get("run_number"),
                "packet_sequence": fingerprint.get("packet_sequence"),
                # §12: did the payload survive the SRv6 path unchanged? Recorded
                # exactly as observed; a difference is never repaired.
                "payload_intact": fingerprint.get("payload_intact"),
                "payload_first_difference_offset": fingerprint.get(
                    "payload_first_difference_offset"),
                "payload_length_observed": fingerprint.get("payload_length_observed"),
                "icmpv6_sequence_matches_fingerprint": fingerprint.get(
                    "icmpv6_sequence_matches_fingerprint"),
                "reason": fingerprint.get("reason"),
            },
            # Which tier of the hierarchy actually named this packet.
            "packet_identity_basis": (
                "embedded probe fingerprint (generator-authoritative)"
                if fingerprint.get("packet_id")
                else "ICMPv6 echo correlation key (no fingerprint in this frame)"
            ),
            "correlation": correlation,
            "correlation_reason": reason,
            "correlation_confidence": confidence,
            "correlation_keys": list(CORRELATION_KEYS),
            "fingerprint_key": FINGERPRINT_KEY,
            "correlation_hierarchy": list(_probe.CORRELATION_HIERARCHY),
            "duplicate_fingerprint_keys": duplicates.get(
                fingerprint.get("logical_probe_id") or "", []),
            "correlation_confirmations": (
                list(CORRELATION_CONFIRMATIONS) if correlation == UNIQUE else []
            ),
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

    counts = {UNIQUE: 0, AMBIGUOUS: 0, DUPLICATE_ID: 0, NO_KEY: 0}
    traffic_counts: dict[str, int] = {}
    observation_counts: dict[str, int] = {}
    for record in records:
        counts[record["correlation"]] += 1
        key = record["traffic_direction"]
        traffic_counts[key] = traffic_counts.get(key, 0) + 1
        observation_counts[record["observation_direction"]] = (
            observation_counts.get(record["observation_direction"], 0) + 1)

    # How the fingerprint fared across every frame the run captured. Counted
    # over all frames, including the ones that are not probes at all, because
    # "absent" is the expected answer for those and the ratio is meaningless
    # without them.
    fingerprint_counts: dict[str, int] = {}
    payload_altered: list[dict[str, Any]] = []
    sequence_mismatch: list[dict[str, Any]] = []
    fingerprinted_probes: set[str] = set()
    for record in records:
        block = record["probe"]
        status = block["fingerprint_status"]
        fingerprint_counts[status] = fingerprint_counts.get(status, 0) + 1
        if block["logical_probe_id"]:
            fingerprinted_probes.add(block["logical_probe_id"])
        if block["payload_intact"] is False:
            payload_altered.append({
                "logical_probe_id": block["logical_probe_id"],
                "observation_point": record["observation_point"],
                "first_difference_offset": block["payload_first_difference_offset"],
                "evidence_ref": record["evidence_ref"],
            })
        if block["icmpv6_sequence_matches_fingerprint"] is False:
            sequence_mismatch.append({
                "logical_probe_id": block["logical_probe_id"],
                "icmpv6_sequence": record["icmpv6_sequence"],
                "evidence_ref": record["evidence_ref"],
            })

    correlated_by_direction: dict[str, int] = {}
    for pid, members in groups.items():
        if group_status[pid][0] != UNIQUE or pid in duplicated_keys:
            continue
        key = _direction.traffic_direction(pid, policy_source, policy_destination)
        correlated_by_direction[key] = correlated_by_direction.get(key, 0) + 1

    summary = {
        "schema": "correlation-summary-v4",
        "policy_id": policy_id,
        "representation": representation,
        "correlation_keys": list(CORRELATION_KEYS),
        "run_id": frames[0]["run_id"] if frames else None,
        "total_frames": len(records),
        "distinct_packet_ids": len(groups),
        "correlation_counts": counts,
        "policy_endpoints": {"source": policy_source, "destination": policy_destination},
        "frames_by_traffic_direction": traffic_counts,
        "frames_by_observation_direction": observation_counts,
        # The number a reader needs in order to know whether the programmed
        # direction actually reached the analysis.
        "uniquely_correlated_packets_by_direction": correlated_by_direction,
        "interface_macs_resolved": len(interface_macs),
        # The fingerprint tier of the hierarchy, reported separately from the
        # Eq. 4.9 key so a reader can see which one carried the run.
        "fingerprint_key": FINGERPRINT_KEY,
        "correlation_hierarchy": list(_probe.CORRELATION_HIERARCHY),
        "frames_by_fingerprint_status": fingerprint_counts,
        "distinct_logical_probe_ids": len(fingerprinted_probes),
        "duplicate_fingerprints": [
            {"logical_probe_id": logical, "correlation_keys": keys}
            for logical, keys in sorted(duplicates.items())
        ],
        "duplicate_fingerprint_count": len(duplicates),
        # §12. An altered payload is reported, never repaired, and never used to
        # adjust any other value.
        "payload_altered_observations": payload_altered,
        "payload_altered_count": len(payload_altered),
        "icmpv6_sequence_disagreements": sequence_mismatch,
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
