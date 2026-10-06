"""The EXP3 master dataset, and the structural quantities derived from it.

One row per EXERCISED execution of a declared logical instruction, carrying the
identifiers that let any derived number be traced back to a frame in a capture
file. Nothing in this module re-derives a metric EXP1 already computed: the
execution events come from :func:`srv6obs.final.corpus.execution_events`, and
what is added here is the pairing of the two representation arms and the
length accounting.

Exercised, not traversed
------------------------
A node can be crossed more than once by one program — on the way to some other
segment, and again when its own segment becomes active. Only the second
traversal executes the instruction. EXP1 already tells the two apart (a
traversal whose arriving Destination Address matched a plain route rather than
a local SID with an action is ``NOT_APPLICABLE``), so EXP3 takes that verdict
rather than re-deciding it: an exercised execution is one whose evidence status
is CONFIRMED or SUPPORTED. Transit traversals are counted and reported, never
silently dropped and never mixed into the per-instruction comparison.

The four lengths, which are four different things
-------------------------------------------------
========================  ====================================================
``frame_length_bytes``    the captured frame, link layer included
``ipv6_packet_bytes``     the OUTER IPv6 packet: 40 + its Payload Length
``inner_packet_bytes``    the encapsulated packet the outer one carries, which
                          is the packet that would have been on the wire with
                          no SRv6 at all — the baseline
``srh_bytes``             the Segment Routing Header alone, 0 when absent
========================  ====================================================

From those, two derived quantities, both defined here and nowhere else:

``encapsulation_overhead_bytes``
    ``ipv6_packet_bytes - inner_packet_bytes``. Measured WITHIN one frame, so
    it needs no baseline run and no cross-run subtraction: the baseline and the
    measurement are the same packet, and the payload is therefore controlled by
    construction rather than by assumption. This is the ``O_k`` of the overhead
    comparison. It is the same definition EXP1's final package uses, and the
    two agree by construction rather than by coincidence.

``sr_program_bytes``
    ``16 + srh_bytes``. The bytes on the wire that carry the SRv6 program
    itself: the 16-byte outer Destination Address, which holds the active
    segment under Classic and the whole micro-SID carrier under NEXT-CSID, plus
    the SRH. The other 24 bytes of the outer IPv6 header (version, traffic
    class, flow label, payload length, next header, hop limit and the 16-byte
    source address) are generic tunnel overhead, identical under both
    representations; they are reported separately as
    ``generic_encapsulation_bytes`` and never folded into the program bytes.

These are kept apart deliberately. Frame length, IPv6 packet length, SRH length
and program-representation bytes answer different questions, and a figure that
mixes them on one axis is not a measurement of anything.
"""

from __future__ import annotations

import collections
import ipaddress
import json
from typing import Any, Iterable

from srv6obs.core import direction as _direction
from srv6obs.core import statistics as _statistics
from srv6obs.final import corpus
from srv6obs.final.corpus import Run

POLICIES = ("P01", "P02", "P03")
REPRESENTATIONS = ("classic", "usid")

#: An execution EXP1 accepted as evidence that the declared instruction ran.
EXERCISED = ("CONFIRMED", "SUPPORTED")

#: RFC 8200 §3. The fixed IPv6 header, of which 16 bytes are the Destination
#: Address that carries the active segment or the uSID carrier.
IPV6_HEADER_BYTES = 40
IPV6_DESTINATION_ADDRESS_BYTES = 16
GENERIC_ENCAPSULATION_BYTES = IPV6_HEADER_BYTES - IPV6_DESTINATION_ADDRESS_BYTES

#: RFC 8754 §4.1: an SRH is 8 bytes of fixed header plus 16 per segment.
SRH_FIXED_BYTES = 8
SRH_SEGMENT_BYTES = 16

#: RFC 8754 §4.1 reduced encapsulation omits the first segment from the SRH.
#: One segment, so 16 bytes. Used only to ATTRIBUTE part of a measured
#: difference; never to replace a measurement.
REDUCED_ENCAPSULATION_SAVING_BYTES = SRH_SEGMENT_BYTES


# ---------------------------------------------------------------------------
# The program each condition encoded, read from what the run froze
# ---------------------------------------------------------------------------

def representation_elements(run: Run) -> list[dict[str, Any]]:
    """The program elements the run's frozen representation encodes, in order.

    For Classic that is one 128-bit SID per instruction. For uSID it is the
    (node, function) micro-SID pair per instruction and the carrier it sits in.
    These are the strings and slot values the observability predicates search
    the wire for, so they come from the run's own immutable
    ``expected/representation.json`` rather than from the policy file.
    """
    frozen = json.loads((run.directory / "expected" / "representation.json").read_text())
    elements: list[dict[str, Any]] = []
    if frozen["representation"] == "classic":
        for index, sid in enumerate(frozen["segment_list"]):
            elements.append({
                "instruction_index": index + 1,
                "element": _canonical(sid),
                "element_kind": "128-bit SID",
                "carrier_index": None,
                "slots": [],
            })
        return elements

    index = 0
    for carrier_index, carrier in enumerate(frozen["carriers"]):
        for slot in carrier["slots"]:
            index += 1
            slots = [slot["node"].lower()]
            if slot["behaviour"].lower() != "0000":
                slots.append(slot["behaviour"].lower())
            elements.append({
                "instruction_index": index,
                "element": ":".join(slots),
                "element_kind": "NEXT-CSID micro-SID",
                "carrier_index": carrier_index,
                "carrier_address": _canonical(carrier["destination_address"]),
                "slots": slots,
            })
    return elements


def _canonical(address: str) -> str:
    return str(ipaddress.IPv6Address(address))


# ---------------------------------------------------------------------------
# The master dataset
# ---------------------------------------------------------------------------

MASTER_COLUMNS = [
    # identity and provenance
    "policy_id", "representation", "run_id", "packet_id", "logical_probe_id",
    "packet_sequence", "logical_step", "behaviour", "node",
    "observation_point", "capture_file_before", "frame_number_before",
    "frame_sha256_before", "capture_file_after", "frame_number_after",
    "frame_sha256_after", "run_directory",
    # execution signature
    "da_before", "da_after", "da_transformation",
    "sl_before", "sl_after", "delta_sl",
    "srh_present_before", "srh_present_after",
    "srh_bytes_before", "srh_bytes_after",
    "last_entry_before", "last_entry_after",
    "segment_count_before", "segment_count_after",
    "segment_list_before", "segment_list_after",
    "active_sid", "active_sid_basis", "active_carrier_group_16bit",
    "active_logical_instruction", "active_logical_instruction_index",
    "carrier_before", "carrier_after",
    "carrier_storage_group_index_before", "carrier_storage_group_index_after",
    "carrier_groups_16bit_remaining_before", "carrier_groups_16bit_remaining_after",
    "logical_program_instructions_remaining_before",
    "logical_program_instructions_remaining_after",
    "hop_limit_before", "hop_limit_after", "delta_hop_limit",
    "ingress_interface", "egress_interface",
    # structure and length, measured on the encapsulated side of the event
    "measured_on", "frame_length_bytes", "ipv6_packet_bytes",
    "ipv6_payload_length_bytes", "inner_packet_bytes", "srh_bytes",
    "segment_list_entries", "sr_program_bytes", "generic_encapsulation_bytes",
    "baseline_bytes", "overhead_bytes",
    # semantics
    "rfc_expected_transformation", "observed_transformation",
    "transformation_matches_rfc", "evidence_status",
    "packet_transformation_density", "state_transition_count", "changed_fields",
    # Filled in after the observability matrix is measured; see
    # `attach_observability`.
    "packet_local_observable", "distributed_observable", "state_questions_applicable",
    "evidence_source", "notes",
]


def master_rows(runs: list[Run]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """One row per exercised instruction execution, plus the exclusion account.

    The exclusion account is part of the result, not a side effect: a reader has
    to be able to see how the 92 000 reconstructed events of the corpus became
    the rows this dataset reports on.
    """
    rows: list[dict[str, Any]] = []
    census: collections.Counter = collections.Counter()
    transit: collections.Counter = collections.Counter()

    for run in runs:
        probes = corpus.probe_index(run)
        sequence_of = {value.get("probe_packet_id"): value.get("probe_sequence")
                       for value in probes.values()}
        for event in with_extra_state([run]):
            census["events_reconstructed"] += 1
            if event["traffic_direction"] != _direction.FORWARD:
                census["excluded_return_direction"] += 1
                continue
            census["forward_events"] += 1
            if event["evidence_status"] not in EXERCISED:
                census["excluded_not_an_exercised_instruction"] += 1
                transit[(event["policy_id"], event["representation"],
                         event["node"], event["observed_transition"])] += 1
                continue
            if event["declared_order"] is None:
                census["excluded_no_declared_instruction"] += 1
                continue
            census["exercised_instruction_executions"] += 1
            rows.append(_master_row(event, run, sequence_of))

    account = {
        "events_reconstructed_N": census["events_reconstructed"],
        "forward_direction_events_N": census["forward_events"],
        "excluded_return_direction_N": census["excluded_return_direction"],
        "excluded_transit_traversal_N": census["excluded_not_an_exercised_instruction"],
        "excluded_no_declared_instruction_N": census["excluded_no_declared_instruction"],
        "exercised_instruction_executions_N": census["exercised_instruction_executions"],
        "transit_traversals": [
            {"policy_id": p, "representation": r, "node": n,
             "observed_transition": t, "traversals_N": c}
            for (p, r, n, t), c in sorted(transit.items())],
        "exclusion_rule":
            "Return-direction packets are excluded because none of the three "
            "policies programs the return path — the reply is routed, not "
            "steered, so it is not evidence about the representation. A "
            "traversal of a declared node that EXP1 marked NOT_APPLICABLE is "
            "excluded because the packet crossed that node on the way to some "
            "other segment: it matched a plain route rather than a local SID "
            "with an action, so the instruction did not execute there.",
    }
    return rows, account


def _master_row(event: dict[str, Any], run: Run,
                sequence_of: dict[str, Any]) -> dict[str, Any]:
    # The representation is measurable on whichever side of the event the packet
    # is encapsulated. H.Encaps creates the encapsulation, so only its "after"
    # state carries it; the terminal decapsulation removes it, so only its
    # "before" state does. Every other instruction carries it on both sides and
    # the two agree, which the consistency check verifies.
    if (event["after_encapsulation_depth"] or 0) >= 1:
        side, measured_on = "after", "leaving the node"
    elif (event["before_encapsulation_depth"] or 0) >= 1:
        side, measured_on = "before", "entering the node"
    else:
        side, measured_on = None, "not encapsulated at either observation"

    ipv6_bytes = event[f"{side}_transport_packet_length"] if side else None
    overhead = event[f"{side}_encapsulation_overhead_bytes"] if side else None
    srh_bytes = event[f"{side}_srh_size_bytes"] if side else None
    inner = (ipv6_bytes - overhead) if (ipv6_bytes is not None
                                        and overhead is not None) else None
    srh_for_program = srh_bytes if srh_bytes is not None else (0 if side else None)
    sr_program = (IPV6_DESTINATION_ADDRESS_BYTES + srh_for_program
                  if srh_for_program is not None else None)

    da_before, da_after = event["before_transport_da"], event["after_transport_da"]
    return {
        "policy_id": event["policy_id"],
        "representation": event["representation"],
        "run_id": event["run_id"],
        "packet_id": event["probe_packet_id"],
        "logical_probe_id": event["logical_probe_id"],
        "packet_sequence": sequence_of.get(event["probe_packet_id"]),
        "logical_step": event["declared_order"],
        "behaviour": event["declared_behaviour"],
        "node": event["node"],
        "observation_point": f"{event['node']} "
                             f"{event['ingress_interface'] or '?'} -> "
                             f"{event['egress_interface'] or '?'}",
        "capture_file_before": event["evidence_capture_file_before"],
        "frame_number_before": event["evidence_frame_number_before"],
        "frame_sha256_before": event["evidence_frame_sha256_before"],
        "capture_file_after": event["evidence_capture_file_after"],
        "frame_number_after": event["evidence_frame_number_after"],
        "frame_sha256_after": event["evidence_frame_sha256_after"],
        "run_directory": event["run_directory"],

        "da_before": da_before,
        "da_after": da_after,
        "da_transformation": ("unchanged" if da_before == da_after
                              else "rewritten" if da_before and da_after else None),
        "sl_before": event["before_segments_left"],
        "sl_after": event["after_segments_left"],
        "delta_sl": event["delta_segments_left"],
        "srh_present_before": event["before_srh_present"],
        "srh_present_after": event["after_srh_present"],
        "srh_bytes_before": event["before_srh_size_bytes"],
        "srh_bytes_after": event["after_srh_size_bytes"],
        "last_entry_before": event.get("before_last_entry"),
        "last_entry_after": event.get("after_last_entry"),
        "segment_count_before": event["before_segment_list_length"],
        "segment_count_after": event["after_segment_list_length"],
        "segment_list_before": _list_text(event.get("before_segment_list")),
        "segment_list_after": _list_text(event.get("after_segment_list")),
        # RFC 8754 §4.1: the active segment IS the IPv6 Destination Address of
        # the SR packet. For every instruction the node acts on, that is the
        # address the packet ARRIVED with. H.Encaps is the exception: there is
        # no SR packet before it runs, so the active segment of the packet it
        # creates is the address it leaves with.
        "active_sid": (da_after if event["observed_transition"] == "ENCAPSULATION"
                       else da_before),
        "active_sid_basis": ("outer DA of the SR packet created here"
                             if event["observed_transition"] == "ENCAPSULATION"
                             else "outer DA the packet arrived with (RFC 8754 §4.1)"),
        "active_carrier_group_16bit": (
            event.get("after_active_carrier_group_16bit")
            if event["observed_transition"] == "ENCAPSULATION"
            else event.get("before_active_carrier_group_16bit")),
        "active_logical_instruction": (
            event.get("after_logical_instruction")
            if event["observed_transition"] == "ENCAPSULATION"
            else event.get("before_logical_instruction")),
        "active_logical_instruction_index": (
            event.get("after_logical_instruction_index")
            if event["observed_transition"] == "ENCAPSULATION"
            else event.get("before_logical_instruction_index")),
        # Internal compatibility alias used by the observability predicates;
        # the exported column above states that this is one storage group.
        "active_usid": (event.get("after_active_carrier_group_16bit")
                        if event["observed_transition"] == "ENCAPSULATION"
                        else event.get("before_active_carrier_group_16bit")),
        "carrier_before": _carrier_text(event["before_usid_carrier"]),
        "carrier_after": _carrier_text(event["after_usid_carrier"]),
        "carrier_storage_group_index_before":
            event["before_usid_microsid_position"],
        "carrier_storage_group_index_after":
            event["after_usid_microsid_position"],
        "carrier_groups_16bit_remaining_before":
            event.get("before_carrier_groups_16bit_remaining",
                      event.get("before_remaining_microsids")),
        "carrier_groups_16bit_remaining_after":
            event.get("after_carrier_groups_16bit_remaining",
                      event.get("after_remaining_microsids")),
        "logical_program_instructions_remaining_before":
            event.get("before_logical_program_instructions_remaining"),
        "logical_program_instructions_remaining_after":
            event.get("after_logical_program_instructions_remaining"),
        # Compatibility aliases for the estimator-search implementation; both
        # are explicitly storage-group quantities, not logical instructions.
        "microsid_position_before": event["before_usid_microsid_position"],
        "microsid_position_after": event["after_usid_microsid_position"],
        "remaining_microsids_before": event["before_remaining_microsids"],
        "remaining_microsids_after": event["after_remaining_microsids"],
        "hop_limit_before": event["before_transport_hop_limit"],
        "hop_limit_after": event["after_transport_hop_limit"],
        "delta_hop_limit": event["delta_hop_limit"],
        "ingress_interface": event["ingress_interface"],
        "egress_interface": event["egress_interface"],

        "measured_on": measured_on,
        "frame_length_bytes": event.get(f"{side}_frame_length") if side else None,
        "ipv6_packet_bytes": ipv6_bytes,
        # RFC 8200 §3: the Payload Length field counts everything after the
        # 40-byte fixed header, extension headers included. Reported separately
        # from the packet length so a reader is never left to subtract.
        "ipv6_payload_length_bytes": (ipv6_bytes - IPV6_HEADER_BYTES
                                      if ipv6_bytes is not None else None),
        "inner_packet_bytes": inner,
        "srh_bytes": srh_for_program,
        "segment_list_entries": event[f"{side}_segment_list_length"] if side else None,
        "sr_program_bytes": sr_program,
        "generic_encapsulation_bytes": GENERIC_ENCAPSULATION_BYTES if side else None,
        "baseline_bytes": inner,
        "overhead_bytes": overhead,

        "rfc_expected_transformation": event["expected_transition_rfc"],
        "observed_transformation": event["observed_transition"],
        "transformation_matches_rfc": event["transition_matches_rfc"],
        "evidence_status": event["evidence_status"],
        "packet_transformation_density": event["packet_transformation_density"],
        "state_transition_count": event["state_transition_count"],
        "changed_fields": event["changed_fields"],
        "packet_local_observable": None,
        "distributed_observable": None,
        "state_questions_applicable": None,
        "evidence_source":
            f"{event['run_directory']}/{event['evidence_capture_file_before']}"
            f"#frame={event['evidence_frame_number_before']} -> "
            f"{event['evidence_capture_file_after']}"
            f"#frame={event['evidence_frame_number_after']}",
        "notes": None,
    }


def attach_observability(rows: list[dict[str, Any]],
                         matrix: list[dict[str, Any]]) -> None:
    """Carry the per-step observability counts onto every master row.

    The V matrix is measured per (policy, representation, instruction, question,
    scope); every execution of one instruction shares those values, so the count
    is joined onto the rows rather than recomputed. This is what lets a reader
    of the master dataset see, on the same row as the packet's frame numbers,
    how many program-state questions that instruction's frame answered.
    """
    counts: dict[tuple, dict[str, int]] = {}
    for entry in matrix:
        if not entry["applicable"]:
            counts.setdefault((entry["policy_id"], entry["representation"],
                               entry["logical_step"]),
                              {"packet_local": 0, "distributed": 0, "applicable": 0})
            continue
        key = (entry["policy_id"], entry["representation"], entry["logical_step"])
        cell = counts.setdefault(key, {"packet_local": 0, "distributed": 0,
                                       "applicable": 0})
        if entry["evidence_scope"] == "packet_local":
            cell["applicable"] += 1
            cell["packet_local"] += 1 if entry["V"] == 1 else 0
        else:
            cell["distributed"] += 1 if entry["V"] == 1 else 0

    for row in rows:
        cell = counts.get((row["policy_id"], row["representation"],
                           row["logical_step"]))
        if cell is None:
            continue
        row["packet_local_observable"] = cell["packet_local"]
        row["distributed_observable"] = cell["distributed"]
        row["state_questions_applicable"] = cell["applicable"]


def _list_text(values: Any) -> str | None:
    """A segment list as one cell: entries separated by ``' | '``.

    The separator is chosen so a reader can split it back and an IPv6 address
    can never contain it. Callers that need the entries — the observability
    predicates — split on it rather than re-reading the capture.
    """
    if not values:
        return None
    return " | ".join(str(value) for value in values)


def _carrier_text(carrier: Any) -> str | None:
    if carrier is None:
        return None
    if isinstance(carrier, (list, tuple)):
        return ":".join(str(slot) for slot in carrier)
    return str(carrier)


# ---------------------------------------------------------------------------
# The event flattener needs two fields the shared one does not carry
# ---------------------------------------------------------------------------

def with_extra_state(runs: list[Run]) -> Iterable[dict[str, Any]]:
    """:func:`corpus.execution_events` plus Last Entry, active micro-SID and
    frame length, read from the same ``execution_event_rows.jsonl`` record.

    The shared flattener is EXP1's canonical column set and is not changed for
    EXP3's sake; these three fields are read from the same source record and
    merged in, so both experiments still read one file.
    """
    extra_keys = ("before_last_entry", "after_last_entry",
                  "before_active_microsid", "after_active_microsid",
                  "before_frame_length", "after_frame_length",
                  "before_segment_list", "after_segment_list")
    for run in runs:
        extras = {row["event_id"]: {key: row.get(key) for key in extra_keys}
                  for row in corpus.jsonl(run.directory / "derived" /
                                          "execution_event_rows.jsonl")}
        for event in corpus.execution_events([run]):
            yield {**event, **extras.get(event["event_id"], {})}


# ---------------------------------------------------------------------------
# Structural / overhead comparison
# ---------------------------------------------------------------------------

def condition_structure(rows: list[dict[str, Any]],
                        elements: dict[tuple[str, str], list[dict[str, Any]]]
                        ) -> list[dict[str, Any]]:
    """One row per (policy, representation): what the representation costs.

    Every length in the corpus is deterministic per condition, so the value and
    its spread are BOTH reported: a mean with a zero standard deviation over
    N observations is a stronger statement than a mean alone, and a non-zero one
    would be a finding.
    """
    grouped: dict[tuple[str, str], list[dict[str, Any]]] = collections.defaultdict(list)
    for row in rows:
        if row["overhead_bytes"] is None:
            continue
        grouped[(row["policy_id"], row["representation"])].append(row)

    out = []
    for policy in POLICIES:
        for representation in REPRESENTATIONS:
            group = grouped.get((policy, representation), [])
            if not group:
                continue
            program = elements[(policy, representation)]
            srh = _statistics.describe([r["srh_bytes"] for r in group])
            overhead = _statistics.describe([r["overhead_bytes"] for r in group])
            frame = _statistics.describe([r["frame_length_bytes"] for r in group
                                          if r["frame_length_bytes"] is not None])
            ipv6 = _statistics.describe([r["ipv6_packet_bytes"] for r in group])
            inner = _statistics.describe([r["inner_packet_bytes"] for r in group])
            program_bytes = _statistics.describe([r["sr_program_bytes"] for r in group])
            segments = sorted({r["segment_list_entries"] for r in group})
            carriers = sorted({e.get("carrier_index") for e in program
                               if e.get("carrier_index") is not None})
            out.append({
                "policy_id": policy,
                "representation": representation,
                "logical_instructions_N": len(program),
                "observations_N": len(group),
                "srh_present": any(r["srh_present_before"] or r["srh_present_after"]
                                   for r in group),
                "srh_bytes": srh["mean"],
                "srh_bytes_min": srh["min"],
                "srh_bytes_max": srh["max"],
                "srh_bytes_stddev": srh["stddev"],
                "srh_segment_list_entries": segments[0] if len(segments) == 1 else
                                            "; ".join(str(s) for s in segments),
                "segment_or_carrier_count": (len(program) if representation == "classic"
                                             else len(carriers)),
                "segment_or_carrier_unit": ("128-bit SIDs in the SRH"
                                            if representation == "classic"
                                            else "NEXT-CSID carriers"),
                "sr_program_bytes": program_bytes["mean"],
                "generic_encapsulation_bytes": GENERIC_ENCAPSULATION_BYTES,
                "ipv6_packet_bytes": ipv6["mean"],
                "inner_packet_bytes": inner["mean"],
                "baseline_bytes": inner["mean"],
                "frame_length_bytes": frame["mean"],
                "overhead_bytes": overhead["mean"],
                "overhead_bytes_min": overhead["min"],
                "overhead_bytes_max": overhead["max"],
                "overhead_bytes_stddev": overhead["stddev"],
                "all_observations_identical":
                    overhead["min"] == overhead["max"] and srh["min"] == srh["max"],
            })
    return out


def theoretical_check(structure: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Measured SRH length against RFC 8754's ``8 + 16n``, as a CHECK.

    The theoretical value never replaces the measured one. It is computed from
    the number of segment-list entries the frame itself reports, so a difference
    would mean the packet is not the shape the encoding claims — which is the
    only thing this column is for.

    Where the actual representation legitimately carries no SRH, ``n`` is
    undefined and the row says so rather than reporting ``8 + 0``.
    """
    out = []
    for row in structure:
        entries = row["srh_segment_list_entries"]
        if not row["srh_present"]:
            out.append({
                "policy_id": row["policy_id"],
                "representation": row["representation"],
                "measured_srh_bytes": row["srh_bytes"],
                "segment_list_entries_n": None,
                "theoretical_srh_bytes_8_plus_16n": None,
                "difference_bytes": None,
                "agrees": None,
                "basis": "no SRH is present on the wire. RFC 8754 §4.1 reduced "
                         "encapsulation puts the single carrier in the "
                         "Destination Address and emits no routing header, so "
                         "there is no n and 8+16n does not apply. The measured "
                         "0 bytes is the packet's actual structure.",
            })
            continue
        n = entries if isinstance(entries, int) else None
        theoretical = (SRH_FIXED_BYTES + SRH_SEGMENT_BYTES * n) if n is not None else None
        out.append({
            "policy_id": row["policy_id"],
            "representation": row["representation"],
            "measured_srh_bytes": row["srh_bytes"],
            "segment_list_entries_n": n,
            "theoretical_srh_bytes_8_plus_16n": theoretical,
            "difference_bytes": (row["srh_bytes"] - theoretical
                                 if theoretical is not None else None),
            "agrees": (row["srh_bytes"] == theoretical
                       if theoretical is not None else None),
            "basis": "RFC 8754 §4.1: 8 bytes of fixed header plus 16 per "
                     "segment-list entry, with n read from the frame's own "
                     "Last Entry, not from the policy",
        })
    return out


def overhead_comparison(structure: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Paired Classic/uSID overhead per policy, with the mode confound separated.

    ``overhead_reduction_percent`` is ``(O_C - O_U) / O_C x 100``. The
    denominator is a measured quantity with an identical baseline in both arms —
    the inner packet of the very frame it is measured on — so the percentage is
    defined. It is reported once, against one clearly named denominator, and not
    repeated against frame length or IPv6 packet length, which are different
    quantities.

    The two arms also differ in headend encapsulation mode: ``mode encap``
    against ``mode encap.red``, verified in the installed node state of every
    admitted run. Reduced encapsulation omits exactly one 128-bit segment from
    the SRH, so 16 bytes of every measured difference is attributable to the
    mode rather than to NEXT-CSID compression. That attribution is arithmetic on
    the RFC's definition, not a measurement, and the columns say so.
    """
    by_key = {(row["policy_id"], row["representation"]): row for row in structure}
    out = []
    for policy in POLICIES:
        classic, usid = by_key.get((policy, "classic")), by_key.get((policy, "usid"))
        if not (classic and usid):
            continue
        delta = classic["overhead_bytes"] - usid["overhead_bytes"]
        out.append({
            "policy_id": policy,
            "logical_instructions_N": classic["logical_instructions_N"],
            "classic_observations_N": classic["observations_N"],
            "usid_observations_N": usid["observations_N"],

            "classic_overhead_bytes": classic["overhead_bytes"],
            "usid_overhead_bytes": usid["overhead_bytes"],
            "overhead_difference_bytes": delta,
            "overhead_reduction_percent": delta / classic["overhead_bytes"] * 100.0,

            "classic_srh_bytes": classic["srh_bytes"],
            "usid_srh_bytes": usid["srh_bytes"],
            "srh_difference_bytes": classic["srh_bytes"] - usid["srh_bytes"],

            "classic_sr_program_bytes": classic["sr_program_bytes"],
            "usid_sr_program_bytes": usid["sr_program_bytes"],
            "sr_program_difference_bytes": (classic["sr_program_bytes"]
                                            - usid["sr_program_bytes"]),
            "sr_program_reduction_percent":
                (classic["sr_program_bytes"] - usid["sr_program_bytes"])
                / classic["sr_program_bytes"] * 100.0,

            "classic_ipv6_packet_bytes": classic["ipv6_packet_bytes"],
            "usid_ipv6_packet_bytes": usid["ipv6_packet_bytes"],
            "classic_frame_length_bytes": classic["frame_length_bytes"],
            "usid_frame_length_bytes": usid["frame_length_bytes"],
            "baseline_bytes_both_arms": classic["baseline_bytes"],
            "baseline_is_identical_in_both_arms":
                classic["baseline_bytes"] == usid["baseline_bytes"],

            "attributable_to_reduced_encapsulation_bytes":
                REDUCED_ENCAPSULATION_SAVING_BYTES,
            "attributable_to_next_csid_compression_bytes":
                delta - REDUCED_ENCAPSULATION_SAVING_BYTES,
            "attribution_basis":
                "DEFINITIONAL, not measured. Classic is installed with `encap "
                "seg6 mode encap` and uSID with `encap seg6 mode encap.red` "
                "(read from raw/node_state in every admitted run). RFC 8754 "
                "§4.1 reduced encapsulation omits exactly one 128-bit segment, "
                "so 16 B of the measured difference follows from the mode. The "
                "remainder is what the NEXT-CSID encoding itself saved.",
        })
    return out


def consistency(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Is each quantity really the same value at every repetition?

    §20: where a quantity is deterministic by representation, report the exact
    repeated value and verify the repetition rather than hiding it inside a
    mean. Where it genuinely varies, the distinct values are listed.
    """
    fields = ("overhead_bytes", "srh_bytes", "sr_program_bytes",
              "ipv6_packet_bytes", "frame_length_bytes", "inner_packet_bytes",
              "delta_sl", "delta_hop_limit", "observed_transformation")
    grouped: dict[tuple, list[dict[str, Any]]] = collections.defaultdict(list)
    for row in rows:
        grouped[(row["policy_id"], row["representation"],
                 row["logical_step"], row["behaviour"], row["node"])].append(row)

    out = []
    for key in sorted(grouped, key=lambda k: (k[0], k[1], k[2])):
        policy, representation, step, behaviour, node = key
        group = grouped[key]
        runs = {row["run_id"] for row in group}
        for field in fields:
            values = collections.Counter(row[field] for row in group)
            distinct = [value for value in values if value is not None]
            out.append({
                "policy_id": policy,
                "representation": representation,
                "logical_step": step,
                "behaviour": behaviour,
                "node": node,
                "quantity": field,
                "observations_N": len(group),
                "runs_N": len(runs),
                "distinct_values_N": len(distinct),
                "value": distinct[0] if len(distinct) == 1 else None,
                "values_observed": "; ".join(f"{v} x{values[v]}"
                                             for v in sorted(values, key=str)),
                "deterministic": len(distinct) == 1,
                # Three states, not two. A quantity that is undefined at every
                # execution — the Segments Left delta across an encapsulation
                # boundary, where before and after are not the same header — is
                # not a quantity that VARIES, and calling it non-deterministic
                # would read as instability that the data does not show.
                "state": ("DETERMINISTIC" if len(distinct) == 1 else
                          "UNDEFINED_AT_EVERY_EXECUTION" if not distinct else
                          "VARIES"),
                "undefined_N": values.get(None, 0),
            })
    return out


def execution_signature(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The paired Classic/uSID signature of each logical instruction.

    One row per (policy, logical step). What is compared is what an external
    observer SEES the same logical instruction do — the fields that changed and
    how — not whether the two arms did the same thing internally.
    """
    grouped: dict[tuple, list[dict[str, Any]]] = collections.defaultdict(list)
    for row in rows:
        grouped[(row["policy_id"], row["representation"], row["logical_step"])].append(row)

    out = []
    steps = sorted({(row["policy_id"], row["logical_step"]) for row in rows})
    for policy, step in steps:
        arms = {}
        for representation in REPRESENTATIONS:
            group = grouped.get((policy, representation, step), [])
            if group:
                arms[representation] = _arm(group)
        if len(arms) != 2:
            continue
        classic, usid = arms["classic"], arms["usid"]
        out.append({
            "policy_id": policy,
            "logical_step": step,
            "behaviour": classic["behaviour"],
            "node": classic["node"],
            "classic_N": classic["N"],
            "usid_N": usid["N"],
            "classic_observed_transformation": classic["transition"],
            "usid_observed_transformation": usid["transition"],
            "transformations_identical": classic["transition"] == usid["transition"],
            "classic_signature": classic["signature"],
            "usid_signature": usid["signature"],
            "classic_da_before": classic["da_before"],
            "classic_da_after": classic["da_after"],
            "usid_da_before": usid["da_before"],
            "usid_da_after": usid["da_after"],
            "classic_sl_before": classic["sl_before"],
            "classic_sl_after": classic["sl_after"],
            "classic_delta_sl": classic["delta_sl"],
            "usid_sl_before": usid["sl_before"],
            "usid_sl_after": usid["sl_after"],
            "usid_delta_sl": usid["delta_sl"],
            "classic_hop_limit_delta": classic["delta_hop_limit"],
            "usid_hop_limit_delta": usid["delta_hop_limit"],
            "usid_carrier_before": usid["carrier_before"],
            "usid_carrier_after": usid["carrier_after"],
            "usid_active_carrier_group_16bit":
                usid["active_carrier_group_16bit"],
            "usid_active_logical_instruction":
                usid["active_logical_instruction"],
            "usid_active_logical_instruction_index":
                usid["active_logical_instruction_index"],
            "classic_srh_bytes": classic["srh_bytes"],
            "usid_srh_bytes": usid["srh_bytes"],
            "classic_changed_fields": classic["changed_fields"],
            "usid_changed_fields": usid["changed_fields"],
            "key_representation_difference": _difference_text(classic, usid),
            "evidence_classic": classic["evidence"],
            "evidence_usid": usid["evidence"],
        })
    return out


def _arm(group: list[dict[str, Any]]) -> dict[str, Any]:
    exemplar = group[0]
    transition, _, _ = corpus._modal([row["observed_transformation"] for row in group])
    changed, _, _ = corpus._modal([row["changed_fields"] for row in group])
    return {
        "N": len(group),
        "behaviour": exemplar["behaviour"],
        "node": exemplar["node"],
        "transition": transition,
        "signature": _signature(exemplar),
        "da_before": exemplar["da_before"],
        "da_after": exemplar["da_after"],
        "sl_before": exemplar["sl_before"],
        "sl_after": exemplar["sl_after"],
        "delta_sl": exemplar["delta_sl"],
        "delta_hop_limit": exemplar["delta_hop_limit"],
        "carrier_before": exemplar["carrier_before"],
        "carrier_after": exemplar["carrier_after"],
        "active_carrier_group_16bit": exemplar["active_carrier_group_16bit"],
        "active_logical_instruction": exemplar["active_logical_instruction"],
        "active_logical_instruction_index":
            exemplar["active_logical_instruction_index"],
        "srh_bytes": exemplar["srh_bytes"],
        "changed_fields": changed,
        "evidence": f"{exemplar['run_directory']}/{exemplar['capture_file_before']}"
                    f"#frame={exemplar['frame_number_before']} -> "
                    f"{exemplar['capture_file_after']}"
                    f"#frame={exemplar['frame_number_after']} "
                    f"(packet {exemplar['packet_id']}); {len(group)} executions",
    }


def _signature(row: dict[str, Any]) -> str:
    parts = []
    if row["da_before"] != row["da_after"]:
        parts.append("DA rewritten")
    else:
        parts.append("DA unchanged")
    if row["delta_sl"] is not None:
        delta = int(row["delta_sl"])
        parts.append("ΔSL=0" if delta == 0 else f"ΔSL={delta:+d}")
    elif row["sl_before"] is None and row["sl_after"] is None:
        parts.append("no Segments Left in the packet")
    else:
        parts.append("SL not comparable across the header boundary")
    if row["carrier_before"] != row["carrier_after"]:
        if row["carrier_before"] and row["carrier_after"]:
            parts.append("carrier shifted")
    if row["delta_hop_limit"] is not None:
        parts.append(f"ΔHL={int(row['delta_hop_limit']):+d}")
    if row["srh_present_before"] != row["srh_present_after"]:
        parts.append(f"SRH {row['srh_present_before']}->{row['srh_present_after']}")
    return "; ".join(parts)


def _difference_text(classic: dict[str, Any], usid: dict[str, Any]) -> str:
    if classic["transition"] == usid["transition"]:
        if classic["transition"] == "ENCAPSULATION":
            return ("Both create an outer header; the difference is what that "
                    "header contains, not what the transformation is")
        if classic["transition"] == "DECAPSULATION":
            return ("Both remove the outer header and forward the inner packet; "
                    "the transformation is identical under both representations")
        if classic["transition"] == "SEGMENT_ADVANCE":
            return ("Both advance by decrementing Segments Left — under uSID this "
                    "is a CARRIER BOUNDARY, where the exhausted carrier is "
                    "replaced from the SRH, not an ordinary intra-carrier step")
        return "the same observed transformation under both representations"
    return ("Classic advances the program by consuming a segment-list entry "
            "(Segments Left decrements, the segment list itself is untouched); "
            "uSID advances it inside the Destination Address by shifting by the "
            "active SID's configured LNFL, with no Segments Left change at this step. "
            "Different fields carry the same logical progression.")
