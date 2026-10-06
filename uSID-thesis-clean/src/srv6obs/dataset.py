"""Normalized execution-event dataset — one flat row per event.

This is the table every downstream metric, workbook and figure reads, so the
column names are the contract. Two rules hold throughout:

- **A value that could not be measured is ``None``, never 0.** An absent SRH
  has no Segments Left; a delta across an encapsulation boundary does not
  exist. Writing 0 for either asserts a measurement that was not made.
- **Outer and inner headers are separate columns.** ``transport_*`` is the
  header the SRv6 domain forwards on; ``payload_*`` is the original packet,
  which is the same logical header at every observation point. Deltas are only
  emitted where the two sides refer to the same header.
"""

from __future__ import annotations

from typing import Any, Sequence

from srv6obs.probe import EXPERIMENT_UNSET
from srv6obs.core.metrics import delta, packet_transformation_density
from srv6obs.core.packet_state import get_field, implausible_fields, layer_comparable


def _flatten(state: dict[str, Any], prefix: str) -> dict[str, Any]:
    transport = state.get("transport") or {}
    payload = state.get("payload") or {}
    srh = state.get("srh") or {}
    usid = state.get("usid") or {}
    return {
        f"{prefix}_encapsulation_depth": state.get("encapsulation_depth"),
        f"{prefix}_transport_da": transport.get("destination_address"),
        f"{prefix}_transport_sa": transport.get("source_address"),
        f"{prefix}_transport_hop_limit": transport.get("hop_limit"),
        f"{prefix}_transport_payload_length": transport.get("payload_length"),
        f"{prefix}_transport_packet_length": transport.get("packet_length"),
        f"{prefix}_transport_next_header": transport.get("next_header"),
        f"{prefix}_payload_da": payload.get("destination_address"),
        f"{prefix}_payload_sa": payload.get("source_address"),
        f"{prefix}_payload_hop_limit": payload.get("hop_limit"),
        f"{prefix}_payload_packet_length": payload.get("packet_length"),
        f"{prefix}_srh_present": srh.get("present"),
        f"{prefix}_srh_size": srh.get("size_bytes"),
        f"{prefix}_routing_type": srh.get("routing_type"),
        f"{prefix}_segments_left": srh.get("segments_left"),
        f"{prefix}_last_entry": srh.get("last_entry"),
        f"{prefix}_segment_list": srh.get("segment_list"),
        f"{prefix}_srh_tag": srh.get("tag"),
        f"{prefix}_usid_carrier": usid.get("carrier"),
        f"{prefix}_usid_block": usid.get("block"),
        f"{prefix}_active_carrier_group_16bit": usid.get("active_carrier_group_16bit"),
        f"{prefix}_carrier_groups_16bit_remaining": usid.get(
            "carrier_groups_16bit_remaining"),
        f"{prefix}_logical_instruction": usid.get("logical_instruction"),
        f"{prefix}_logical_instruction_index": usid.get("logical_instruction_index"),
        f"{prefix}_logical_instructions_remaining": usid.get(
            "logical_instructions_remaining"),
        f"{prefix}_logical_program_instructions_remaining": usid.get(
            "logical_program_instructions_remaining"),
        f"{prefix}_active_da_carrier_bits_used": usid.get(
            "active_da_carrier_bits_used"),
        f"{prefix}_active_da_carrier_bits_remaining": usid.get(
            "active_da_carrier_bits_remaining"),
        f"{prefix}_carrier_index": usid.get("carrier_index"),
        # Deprecated storage-group aliases retained for old consumers.
        f"{prefix}_active_microsid": usid.get("active_microsid"),
        f"{prefix}_remaining_microsids": usid.get("remaining_microsids"),
        f"{prefix}_microsid_position": usid.get("microsid_position"),
        f"{prefix}_encapsulation_overhead_bytes": state.get("encapsulation_overhead_bytes"),
        f"{prefix}_frame_length": state.get("frame_length"),
    }


def build_execution_event_rows(
    *,
    policy_id: str,
    experiment: str = EXPERIMENT_UNSET,
    representation: str,
    run_id: str,
    node: str,
    packet_correlation_id: str,
    expected_behavior: str | None,
    before: dict[str, Any],
    after: dict[str, Any],
    event_id: str | None = None,
    container: str | None = None,
    node_role: str | None = None,
    sr_capable: bool | None = None,
    execution_order: int | None = None,
    ingress_interface: str | None = None,
    egress_interface: str | None = None,
    bracket_status: str = "bracketed",
    correlation_status: str = "unique",
    traffic_direction: str | None = None,
    observed_transition: str | None = None,
    evidence_status: str | None = None,
    changed_fields: Sequence[str] = (),
    unchanged_fields: Sequence[str] = (),
    incomparable_fields: Sequence[str] = (),
    attribution_note: str | None = None,
) -> list[dict[str, Any]]:
    """One execution event as one flat, thesis-ready row."""
    same_layer = layer_comparable(before, after)

    row: dict[str, Any] = {
        # ID_exp_event on the flat, thesis-ready row. Required so a projection
        # cannot invent an experiment label the run never declared.
        "experiment": experiment,
        "policy_id": policy_id,
        "representation": representation,
        "run_id": run_id,
        "event_id": event_id or f"{run_id}-{node}-{packet_correlation_id}",
        "packet_correlation_id": packet_correlation_id,
        "traffic_direction": traffic_direction,
        "node": node,
        "container": container or node,
        "node_role": node_role or "unknown",
        "sr_capable": bool(sr_capable) if sr_capable is not None else None,
        "execution_order": execution_order,
        "declared_behaviour": expected_behavior,
        "observed_transition": observed_transition,
        "evidence_status": evidence_status,
        "ingress_interface": ingress_interface,
        "egress_interface": egress_interface,
        "bracket_status": bracket_status,
        "correlation_status": correlation_status,
        "layer_comparable": same_layer,
    }
    row.update(_flatten(before, "before"))
    row.update(_flatten(after, "after"))

    # Transport-layer deltas exist only within one encapsulation.
    row["delta_transport_hop_limit"] = delta(
        get_field(before, "transport.hop_limit"),
        get_field(after, "transport.hop_limit"), same_layer)
    row["delta_transport_packet_length"] = delta(
        get_field(before, "transport.packet_length"),
        get_field(after, "transport.packet_length"), same_layer)
    row["delta_sl"] = delta(
        get_field(before, "srh.segments_left"),
        get_field(after, "srh.segments_left"), same_layer)
    row["delta_srh_size_bytes"] = delta(
        get_field(before, "srh.size_bytes"),
        get_field(after, "srh.size_bytes"), same_layer)
    row["delta_microsid_position"] = delta(
        get_field(before, "usid.microsid_position"),
        get_field(after, "usid.microsid_position"), same_layer)

    # The innermost header is the same logical header at every observation
    # point, so its deltas are defined even across an encapsulation boundary.
    row["delta_payload_hop_limit"] = delta(
        get_field(before, "payload.hop_limit"),
        get_field(after, "payload.hop_limit"))
    row["delta_payload_packet_length"] = delta(
        get_field(before, "payload.packet_length"),
        get_field(after, "payload.packet_length"))

    row["changed_field_count"] = len(changed_fields)
    row["unchanged_field_count"] = len(unchanged_fields)
    row["incomparable_field_count"] = len(incomparable_fields)
    row["packet_transformation_density"] = packet_transformation_density(
        changed_fields, unchanged_fields)
    row["changed_fields"] = list(changed_fields)
    row["attribution_note"] = attribution_note

    # Self-detection: a physically impossible value means the frame was
    # mis-parsed, and every metric derived from it is worthless. The row says so
    # rather than presenting the derived numbers as measurements.
    problems = implausible_fields(before) + implausible_fields(after)
    row["state_plausible"] = not problems
    row["implausible_fields"] = problems
    return [row]
