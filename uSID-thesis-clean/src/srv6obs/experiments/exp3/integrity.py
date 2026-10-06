"""Audit the packet extraction BEFORE any EXP3 number is calculated.

Two things can silently corrupt a representation comparison, and both are
checked here against the corpus rather than assumed.

**1. Quoted packets read as wire observations.**  RFC 4443's ICMPv6 error
messages quote "as much of the invoking packet as possible", and RFC 4861's
Redirect carries the same thing in its Redirected Header option. Those quoted
headers were never transmitted in the frame that carries them. Scapy's
``Packet.getlayer()`` descends into a layer's FIELDS as well as its payload, so
it finds and returns the quoted packet's SRH as though it were on the wire — a
full segment list, with a Segments Left, from a frame that carried neither.

Read that way, one node's control-plane complaint about a packet becomes a
data-plane observation of that packet, at a node the packet may never have
reached, with a Segments Left that belongs to a different point in the program.
For EXP3 specifically it would inject Classic-shaped SRH evidence into
conditions and steps it does not belong to.

:func:`quoted_packet_audit` demonstrates the trap is live on this corpus — it
re-parses a real Redirect the naive way and reports the SRH that appears — and
then shows how many such frames the pipeline admitted as primary observations.
The pipeline walks the payload chain instead (``srv6obs.extract._wire_layers``),
so the expected answer is none; the audit measures it rather than trusting it.

**2. A single parser being wrong in one direction.**  Every frame in the corpus
was read twice, by scapy's dissectors and by an independent manual header-chain
walk, and the two readings were cross-checked field by field at extraction time.
:func:`extraction_agreement` totals that cross-check over the admitted runs. A
disagreement anywhere is a reason to stop, not a footnote.
"""

from __future__ import annotations

import collections
from pathlib import Path
from typing import Any, Iterable

from srv6obs.final.corpus import Run, jsonl

#: ICMPv6 message types that carry a quoted copy of another packet.
#: RFC 4443 §3 (errors) and RFC 4861 §4.5 (Redirect).
QUOTING_ICMPV6_TYPES = {
    "1": "Destination Unreachable (RFC 4443 §3.1)",
    "2": "Packet Too Big (RFC 4443 §3.2)",
    "3": "Time Exceeded (RFC 4443 §3.3)",
    "4": "Parameter Problem (RFC 4443 §3.4)",
    "137": "Redirect (RFC 4861 §4.5)",
    "Destination Unreachable": "Destination Unreachable (RFC 4443 §3.1)",
    "Packet Too Big": "Packet Too Big (RFC 4443 §3.2)",
    "Time Exceeded": "Time Exceeded (RFC 4443 §3.3)",
    "Parameter Problem": "Parameter Problem (RFC 4443 §3.4)",
    "Redirect": "Redirect (RFC 4861 §4.5)",
}

#: The traffic EXP3's primary observations are made of.
PROBE_ICMPV6_TYPES = {"Echo Request", "Echo Reply"}


def extraction_agreement(runs: Iterable[Run]) -> dict[str, Any]:
    """Total the two-reader cross-check recorded at extraction time."""
    frames = 0
    status: collections.Counter = collections.Counter()
    fields: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    disagreeing_runs = []
    for run in runs:
        check = _json(run.directory / "derived" / "extraction_check.json")
        frames += check.get("total_frames", 0)
        for key, value in (check.get("frame_status_counts") or {}).items():
            status[key] += value
        for field, counts in (check.get("field_agreement") or {}).items():
            for key, value in counts.items():
                fields[field][key] += value
        if (check.get("frame_status_counts") or {}).get("disagree"):
            disagreeing_runs.append(run.run_id)
    return {
        "runs_checked": len(list(runs)) if isinstance(runs, list) else None,
        "frames_parsed_N": frames,
        "frames_both_readers_agree_N": status.get("agree", 0),
        "frames_readers_disagree_N": status.get("disagree", 0),
        "frames_not_cross_checked_N": status.get("not_checked", 0),
        "agreement_share": (status.get("agree", 0) / frames) if frames else None,
        "runs_with_any_disagreement": "; ".join(disagreeing_runs) or "none",
        "fields_cross_checked": ", ".join(sorted(fields)),
        "method": "srv6obs.extract reads every frame twice — scapy's dissectors "
                  "and an independent manual header-chain walk — and records the "
                  "field-by-field comparison in derived/extraction_check.json. "
                  "Both values are kept when they differ; neither is dropped.",
    }


def quoted_packet_audit(runs: list[Run]) -> dict[str, Any]:
    """Count quoting ICMPv6 frames, and how many reached a primary observation.

    A primary observation is one EXP3's comparison can use: a frame the
    correlator gave a packet identity to. If a quoted copy had been read as
    wire state, the quoted echo's identity would have correlated it into the
    probe's journey — so the count of quoting frames that carry a probe
    identity is the direct measurement of whether the trap was avoided.
    """
    per_condition: collections.Counter = collections.Counter()
    per_point: collections.Counter = collections.Counter()
    types: collections.Counter = collections.Counter()
    admitted = 0
    srh_read_from_a_quoting_frame = 0
    exemplar: dict[str, Any] | None = None
    probe_frames = 0
    total_frames = 0

    for run in runs:
        for observation in jsonl(run.directory / "derived" / "observations.jsonl"):
            total_frames += 1
            name = observation.get("icmpv6_type_name")
            if name in PROBE_ICMPV6_TYPES:
                probe_frames += 1
            if name not in QUOTING_ICMPV6_TYPES:
                continue
            types[QUOTING_ICMPV6_TYPES[name]] += 1
            per_condition[(run.policy_id, run.representation)] += 1
            point = observation["observation_point"]
            per_point[(run.policy_id, run.representation,
                       point["node"], point["interface"])] += 1
            identified = (observation["probe"]["fingerprint_status"] == "present"
                          or observation.get("correlation") == "unique")
            if identified:
                admitted += 1
            if observation["state"].get("srh_present"):
                srh_read_from_a_quoting_frame += 1
            if exemplar is None:
                exemplar = {
                    "run_id": run.run_id,
                    "run_directory": run.relative,
                    "capture_file": point["capture_file"],
                    "frame_number": (observation.get("evidence_ref") or {}).get("frame_number"),
                    "frame_sha256": (observation.get("evidence_ref") or {}).get("frame_sha256"),
                }

    return {
        "frames_examined_N": total_frames,
        "probe_echo_frames_N": probe_frames,
        "quoting_icmpv6_frames_N": sum(types.values()),
        "quoting_frames_by_type": "; ".join(f"{k}: {v}" for k, v in sorted(types.items())),
        "quoting_frames_admitted_as_primary_observations_N": admitted,
        "quoting_frames_from_which_an_srh_was_read_N": srh_read_from_a_quoting_frame,
        "by_condition": [
            {"policy_id": policy, "representation": representation,
             "quoting_frames_N": count}
            for (policy, representation), count in sorted(per_condition.items())],
        "by_observation_point": [
            {"policy_id": policy, "representation": representation,
             "node": node, "interface": interface, "quoting_frames_N": count}
            for (policy, representation, node, interface), count in sorted(per_point.items())],
        "exemplar": exemplar,
        "exclusion_rule": "A frame whose outer ICMPv6 type is a quoting type is "
                          "parsed as what it is — a control-plane message — and "
                          "its quoted payload is left inside the ICMPv6 body. It "
                          "carries no probe identity, so it cannot enter a probe "
                          "journey, an execution event or any EXP3 measurement.",
    }


def demonstrate_trap(exemplar: dict[str, Any] | None) -> dict[str, Any]:
    """Re-parse one real quoting frame the naive way, and report what appears.

    This is the evidence that the exclusion above is protecting against
    something. If ``getlayer`` finds a segment list in a frame whose on-wire
    payload chain contains no routing header, then a parser written the obvious
    way would have reported that segment list as an observation of the program.
    """
    if not exemplar:
        return {"available": False,
                "reason": "no quoting ICMPv6 frame is present in the corpus"}

    from scapy.layers.inet6 import IPv6ExtHdrSegmentRouting  # noqa: PLC0415
    from scapy.layers.l2 import Ether  # noqa: PLC0415
    from scapy.packet import NoPayload  # noqa: PLC0415
    from scapy.utils import PcapReader  # noqa: PLC0415

    path = Path(exemplar["run_directory"]) / exemplar["capture_file"]
    target = exemplar["frame_number"]
    with PcapReader(str(path)) as reader:
        for number, raw in enumerate(reader, 1):
            if number != target:
                continue
            packet = Ether(bytes(raw))
            chain, layer = [], packet
            while layer is not None and not isinstance(layer, NoPayload):
                chain.append(layer.__class__.__name__)
                layer = layer.payload
            found = packet.getlayer(IPv6ExtHdrSegmentRouting)
            return {
                "available": True,
                "capture_file": str(path),
                "frame_number": number,
                "frame_sha256": exemplar["frame_sha256"],
                "on_wire_payload_chain": " / ".join(chain),
                "wire_chain_contains_srh": "IPv6ExtHdrSegmentRouting" in chain,
                "naive_getlayer_finds_an_srh": found is not None,
                "srh_getlayer_would_have_reported":
                    (f"Segments Left={found.segleft}, "
                     f"segment list=[{', '.join(str(s) for s in found.addresses)}]")
                    if found is not None else None,
                "consequence_if_used":
                    "a segment list and a Segments Left would have been recorded "
                    "as the state of a packet at this observation point, from a "
                    "frame that carried no routing header on the wire",
            }
    return {"available": False,
            "reason": f"frame {target} was not found in {path}"}


def _json(path: Path) -> dict[str, Any]:
    import json  # noqa: PLC0415
    return json.loads(path.read_text()) if path.is_file() else {}
