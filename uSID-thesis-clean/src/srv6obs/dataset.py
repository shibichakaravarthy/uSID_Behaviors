"""Normalized data model for execution events and derived evidence."""

from __future__ import annotations

from typing import Any


def _normalize_scalar(value: Any) -> Any:
    return value


def _lookup_state_value(mapping: dict[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in mapping:
            return mapping[key]
        lower_key = key.lower()
        for candidate, value in mapping.items():
            if str(candidate).lower() == lower_key:
                return value
    return None


def _safe_delta(before: Any, after: Any) -> Any:
    if isinstance(before, (int, float)) and isinstance(after, (int, float)):
        return after - before
    return None


def build_execution_event_rows(
    *,
    policy_id: str,
    representation: str,
    run_id: str,
    node: str,
    packet_correlation_id: str,
    expected_behavior: str,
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
    attribution_note: str | None = None,
) -> list[dict[str, Any]]:
    """Create one execution-event row in the normalized dataset.

    This is intentionally small and readable: a single event has one row and a
    handful of derived fields, which makes it easy for downstream metrics and
    Excel reporting to consume.
    """
    row: dict[str, Any] = {
        "policy_id": policy_id,
        "representation": representation,
        "run_id": run_id,
        "event_id": event_id or f"{run_id}-{node}-{packet_correlation_id}",
        "packet_correlation_id": packet_correlation_id,
        "node": node,
        "container": container or node,
        "node_role": node_role or "unknown",
        "sr_capable": bool(sr_capable) if sr_capable is not None else True,
        "execution_order": execution_order if execution_order is not None else 1,
        "expected_behavior": expected_behavior,
        "ingress_interface": ingress_interface,
        "egress_interface": egress_interface,
        "before_da": _lookup_state_value(before, "DA", "Destination Address", "destination_address"),
        "before_sa": _lookup_state_value(before, "SA", "Source Address", "source_address"),
        "before_hop_limit": _lookup_state_value(before, "Hop Limit", "hop_limit", "HL"),
        "before_traffic_class": _lookup_state_value(before, "Traffic Class", "traffic_class", "TC"),
        "before_flow_label": _lookup_state_value(before, "Flow Label", "flow_label", "FL"),
        "before_payload_length": _lookup_state_value(before, "Payload Length", "payload_length"),
        "before_next_header": _lookup_state_value(before, "Next Header", "next_header"),
        "before_packet_length": _lookup_state_value(before, "Packet Length", "packet_length"),
        "before_srh_presence": _lookup_state_value(before, "SRH presence", "srh_present"),
        "before_srh_size": _lookup_state_value(before, "SRH size", "srh_size"),
        "before_routing_type": _lookup_state_value(before, "Routing Type", "routing_type"),
        "before_segments_left": _lookup_state_value(before, "Segments Left", "SL", "segments_left"),
        "before_last_entry": _lookup_state_value(before, "Last Entry", "last_entry"),
        "before_segment_list": _lookup_state_value(before, "Segment List", "segment_list"),
        "before_srh_tlvs": _lookup_state_value(before, "SRH TLVs", "srh_tlvs"),
        "before_usid_carrier": _lookup_state_value(before, "uSID carrier", "usid_carrier"),
        "before_usid_block": _lookup_state_value(before, "uSID block", "usid_block"),
        "before_active_microsid": _lookup_state_value(before, "active micro-SID", "active_microsid"),
        "before_remaining_microsids": _lookup_state_value(before, "remaining micro-SIDs", "remaining_microsids"),
        "before_microsid_position": _lookup_state_value(before, "micro-SID position", "microsid_position", "micro_sid_position"),
        "after_da": _lookup_state_value(after, "DA", "Destination Address", "destination_address"),
        "after_sa": _lookup_state_value(after, "SA", "Source Address", "source_address"),
        "after_hop_limit": _lookup_state_value(after, "Hop Limit", "hop_limit", "HL"),
        "after_traffic_class": _lookup_state_value(after, "Traffic Class", "traffic_class", "TC"),
        "after_flow_label": _lookup_state_value(after, "Flow Label", "flow_label", "FL"),
        "after_payload_length": _lookup_state_value(after, "Payload Length", "payload_length"),
        "after_next_header": _lookup_state_value(after, "Next Header", "next_header"),
        "after_packet_length": _lookup_state_value(after, "Packet Length", "packet_length"),
        "after_srh_presence": _lookup_state_value(after, "SRH presence", "srh_present"),
        "after_srh_size": _lookup_state_value(after, "SRH size", "srh_size"),
        "after_routing_type": _lookup_state_value(after, "Routing Type", "routing_type"),
        "after_segments_left": _lookup_state_value(after, "Segments Left", "SL", "segments_left"),
        "after_last_entry": _lookup_state_value(after, "Last Entry", "last_entry"),
        "after_segment_list": _lookup_state_value(after, "Segment List", "segment_list"),
        "after_srh_tlvs": _lookup_state_value(after, "SRH TLVs", "srh_tlvs"),
        "after_usid_carrier": _lookup_state_value(after, "uSID carrier", "usid_carrier"),
        "after_usid_block": _lookup_state_value(after, "uSID block", "usid_block"),
        "after_active_microsid": _lookup_state_value(after, "active micro-SID", "active_microsid"),
        "after_remaining_microsids": _lookup_state_value(after, "remaining micro-SIDs", "remaining_microsids"),
        "after_microsid_position": _lookup_state_value(after, "micro-SID position", "microsid_position", "micro_sid_position"),
        "delta_sl": _safe_delta(_lookup_state_value(before, "Segments Left", "SL", "segments_left"), _lookup_state_value(after, "Segments Left", "SL", "segments_left")),
        "delta_hop_limit": _safe_delta(_lookup_state_value(before, "Hop Limit", "hop_limit", "HL"), _lookup_state_value(after, "Hop Limit", "hop_limit", "HL")),
        "delta_packet_length": _safe_delta(_lookup_state_value(before, "Packet Length", "packet_length"), _lookup_state_value(after, "Packet Length", "packet_length")),
        "delta_srh_size_bytes": _safe_delta(_lookup_state_value(before, "SRH size", "srh_size"), _lookup_state_value(after, "SRH size", "srh_size")),
        "delta_payload_length": _safe_delta(_lookup_state_value(before, "Payload Length", "payload_length"), _lookup_state_value(after, "Payload Length", "payload_length")),
        "delta_microsid_position": _safe_delta(_lookup_state_value(before, "micro-SID position", "microsid_position", "micro_sid_position"), _lookup_state_value(after, "micro-SID position", "microsid_position", "micro_sid_position")),
        "da_changed": _lookup_state_value(before, "DA", "Destination Address", "destination_address") != _lookup_state_value(after, "DA", "Destination Address", "destination_address"),
        "sa_changed": _lookup_state_value(before, "SA", "Source Address", "source_address") != _lookup_state_value(after, "SA", "Source Address", "source_address"),
        "segment_list_changed": _lookup_state_value(before, "Segment List", "segment_list") != _lookup_state_value(after, "Segment List", "segment_list"),
        "srh_presence_changed": _lookup_state_value(before, "SRH presence", "srh_present") != _lookup_state_value(after, "SRH presence", "srh_present"),
        "bracket_status": bracket_status,
        "correlation_status": correlation_status,
        "attribution_note": attribution_note,
    }
    return [row]
