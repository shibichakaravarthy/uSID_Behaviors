"""Layer-aware packet state.

An SRv6 packet inside an encapsulating domain carries two IPv6 headers, and a
capture at one point sees whichever ones are on the wire there. Comparing "the
IPv6 hop limit" before and after a node is only meaningful if both readings
come from the SAME logical header. They do not at a node that encapsulates or
decapsulates, and the difference computed there is not a delta — it is the gap
between two different headers. Observed at edge1 on the return path, the outer
hop limit appears to RISE from 57 to 62; nothing rose, the inner header was
simply exposed.

Two views are therefore recorded separately:

``transport``
    the outermost IPv6 header — what the SRv6 domain forwards on. Comparable
    only between two observations at the same encapsulation depth.

``payload``
    the innermost IPv6 header — the original packet. This is the same logical
    header at every observation point on the journey, so it is comparable
    everywhere. At depth 0 the two views are the same header.

``encapsulation_depth`` is what makes the distinction checkable rather than
assumed, and ``encapsulation_overhead_bytes`` is the difference between the two
views at one point — a directly measured quantity, and the one a Classic-vs-uSID
representation comparison actually needs.
"""

from __future__ import annotations

from typing import Any

#: Fields of the innermost header. Comparable between ANY two observations of
#: the same packet, whatever encapsulation is in force at either point.
PAYLOAD_FIELDS = (
    "payload.destination_address",
    "payload.source_address",
    "payload.hop_limit",
    "payload.payload_length",
    "payload.packet_length",
    "payload.next_header",
)

#: Fields of the outermost header and of the SRv6 machinery riding on it.
#: Comparable only where the encapsulation depth is unchanged across the node.
TRANSPORT_FIELDS = (
    "transport.destination_address",
    "transport.source_address",
    "transport.hop_limit",
    "transport.payload_length",
    "transport.packet_length",
    "transport.next_header",
    "srh.present",
    "srh.size_bytes",
    "srh.routing_type",
    "srh.segments_left",
    "srh.last_entry",
    "srh.segment_list",
    "usid.carrier",
    "usid.active_carrier_group_16bit",
    "usid.carrier_groups_16bit_remaining",
    "usid.logical_instruction",
    "usid.logical_instruction_index",
    "usid.logical_instructions_remaining",
    "usid.logical_program_instructions_remaining",
    "usid.active_da_carrier_bits_used",
    "usid.active_da_carrier_bits_remaining",
    "usid.carrier_index",
    # Legacy compatibility fields.  They are storage-group aliases and MUST
    # NOT be used as logical-instruction metrics in new analysis.
    "usid.active_microsid",
    "usid.remaining_microsids",
    "usid.microsid_position",
)

ALL_FIELDS = PAYLOAD_FIELDS + TRANSPORT_FIELDS


def _header_view(header: dict[str, Any] | None) -> dict[str, Any]:
    header = header or {}
    payload_length = header.get("payload_length")
    return {
        "destination_address": header.get("destination"),
        "source_address": header.get("source"),
        "hop_limit": header.get("hop_limit"),
        "payload_length": payload_length,
        # L_pkt is the IPv6 packet: the 40-byte fixed header plus the payload
        # length the header itself declares. Not the captured frame length,
        # which also counts Ethernet framing and any link-layer padding.
        "packet_length": (40 + int(payload_length)) if payload_length is not None else None,
        "next_header": header.get("next_header"),
    }


def packet_state(observation: dict[str, Any]) -> dict[str, Any]:
    """Flatten one observation record into a layer-aware state ``X``.

    Every value is read from the frame as captured. A field the frame does not
    carry is ``None``, which is distinct from a field carrying zero: an absent
    SRH has ``segments_left = None``, not 0.
    """
    state = observation.get("state") or observation
    outer = state.get("ipv6") or {}
    encapsulation = state.get("encapsulation") or {"present": False, "layers": []}
    layers = encapsulation.get("layers") or []
    depth = len(layers)
    innermost = layers[-1] if layers else outer

    srh = state.get("srh") or {}
    srh_present = bool(state.get("srh_present"))
    carrier = ((state.get("usid_carrier_state") or {}).get("destination")) or {}
    active_groups = carrier.get("active_groups")

    transport = _header_view(outer)
    payload = _header_view(innermost)
    overhead = (
        transport["packet_length"] - payload["packet_length"]
        if depth >= 1 and transport["packet_length"] is not None
        and payload["packet_length"] is not None else None
    )

    return {
        "encapsulation_depth": depth,
        "transport": transport,
        "payload": payload,
        "srh": {
            "present": srh_present,
            "size_bytes": srh.get("size_bytes") if srh_present else 0,
            "routing_type": srh.get("routing_type"),
            "segments_left": srh.get("segments_left"),
            "last_entry": srh.get("last_entry"),
            "segment_list": srh.get("segment_list"),
            "tag": srh.get("tag"),
        },
        "usid": {
            "carrier": carrier.get("raw_groups"),
            "block": carrier.get("locator_block"),
            "active_carrier_group_16bit": active_groups[0] if active_groups else None,
            "carrier_groups_16bit_remaining": (
                len(active_groups) if active_groups is not None else None),
            # Deprecated aliases retained so archived experiment modules remain
            # readable.  These values count 16-bit groups, not logical CSIDs.
            "active_microsid": active_groups[0] if active_groups else None,
            "remaining_microsids": len(active_groups) if active_groups is not None else None,
            "microsid_position": (
                len(carrier["raw_groups"]) - len(active_groups)
                if carrier.get("raw_groups") is not None and active_groups is not None
                else None
            ),
        },
        "encapsulation_overhead_bytes": overhead,
        "frame_length": state.get("frame_length_on_wire") or state.get("frame_length_captured"),
    }


def get_field(state: dict[str, Any], dotted: str) -> Any:
    node: Any = state
    for part in dotted.split("."):
        if not isinstance(node, dict):
            return None
        node = node.get(part)
    return node


def layer_comparable(before: dict[str, Any], after: dict[str, Any]) -> bool:
    """True when the two observations are at the same encapsulation depth.

    When they are not, the node between them encapsulated or decapsulated, and
    the outermost headers on either side are different headers.
    """
    return before.get("encapsulation_depth") == after.get("encapsulation_depth")


def compare(before: dict[str, Any], after: dict[str, Any]) -> dict[str, list[str]]:
    """Which observed fields changed, which did not, and which could not be compared.

    An incomparable field is excluded from BOTH the changed list and the
    unchanged list, so it contributes to neither the numerator nor the
    denominator of PTD, and is reported in its own right instead.
    """
    changed: list[str] = []
    unchanged: list[str] = []
    incomparable: list[str] = []
    same_layer = layer_comparable(before, after)

    for field in ALL_FIELDS:
        if field in TRANSPORT_FIELDS and not same_layer:
            incomparable.append(field)
            continue
        left, right = get_field(before, field), get_field(after, field)
        if left is None and right is None:
            # Neither observation carries this field at all (for example the
            # SRH fields on two native packets). Not a change, and not evidence
            # of one either.
            incomparable.append(field)
            continue
        (changed if left != right else unchanged).append(field)

    return {"changed": changed, "unchanged": unchanged, "incomparable": incomparable}


def transition_note(before: dict[str, Any], after: dict[str, Any]) -> str | None:
    """A one-line statement of the layer transition, when there is one."""
    depth_before = before.get("encapsulation_depth")
    depth_after = after.get("encapsulation_depth")
    if depth_before == depth_after:
        return None
    if depth_after > depth_before:
        return (f"encapsulation observed: depth {depth_before} -> {depth_after}; outer-header "
                "fields either side are different headers and are not compared")
    return (f"decapsulation observed: depth {depth_before} -> {depth_after}; outer-header "
            "fields either side are different headers and are not compared")


#: Physical bounds an IPv6/SRv6 observation must satisfy. A value outside these
#: means the frame was mis-parsed, not that the network did something unusual,
#: and a metric derived from it is worthless. Checked so the pipeline can detect
#: its own errors rather than publishing a plausible-looking number.
def implausible_fields(state: dict[str, Any], mtu: int = 9500) -> list[str]:
    """Which observed values are physically impossible. Empty when the state is sound."""
    problems: list[str] = []
    for view in ("transport", "payload"):
        header = state.get(view) or {}
        hop_limit = header.get("hop_limit")
        if hop_limit is not None and not 0 <= hop_limit <= 255:
            problems.append(f"{view}.hop_limit={hop_limit} outside 0..255")
        length = header.get("packet_length")
        if length is not None and not 40 <= length <= mtu:
            problems.append(f"{view}.packet_length={length} outside 40..{mtu}")
    srh = state.get("srh") or {}
    segments_left = srh.get("segments_left")
    last_entry = srh.get("last_entry")
    if segments_left is not None and segments_left < 0:
        problems.append(f"srh.segments_left={segments_left} is negative")
    if (segments_left is not None and last_entry is not None
            and segments_left > last_entry + 1):
        problems.append(f"srh.segments_left={segments_left} exceeds last_entry+1={last_entry + 1}")
    size = srh.get("size_bytes")
    if size is not None and size < 0:
        problems.append(f"srh.size_bytes={size} is negative")
    depth = state.get("encapsulation_depth")
    if depth is not None and depth < 0:
        problems.append(f"encapsulation_depth={depth} is negative")
    return problems
