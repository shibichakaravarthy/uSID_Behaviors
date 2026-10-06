"""Policy-aware NEXT-CSID carrier semantics.

The packet extractor can directly recover 16-bit groups from an IPv6 DA, but
those groups are storage units, not necessarily logical CSIDs.  This module is
the semantic boundary: it combines the observed DA with the frozen policy and
SID-allocation metadata to identify logical instruction boundaries.
"""

from __future__ import annotations

import ipaddress
from typing import Any

from srv6obs.policy import LogicalProgram
from srv6obs.represent import instruction_micro_sids, represent


def geometry_for(behaviour: str, representation: str,
                 allocation: dict[str, Any]) -> dict[str, int]:
    """Return and validate the configured structure for one logical SID."""
    try:
        value = dict(allocation["sid_geometry"][representation][behaviour])
    except KeyError as exc:
        raise ValueError(
            f"no SID geometry for {representation}/{behaviour}; logical "
            "instruction widths must never be inferred from non-zero hextets"
        ) from exc
    value["lnfl"] = value["locator_node_len"] + value["function_len"]
    if representation == "usid" and value["encoded_width"] != value["lnfl"]:
        raise ValueError(
            f"{representation}/{behaviour}: encoded_width must equal LNFL"
        )
    return value


def _normal(address: str) -> str:
    return str(ipaddress.IPv6Address(address))


def policy_model(program: LogicalProgram,
                 allocation: dict[str, Any]) -> dict[str, Any]:
    """Build the canonical per-instruction and per-carrier uSID model."""
    encoded = represent(program, "usid", allocation)
    block = allocation["representations"]["usid"]["locator_block"]
    lbl = int(block.split("/", 1)[1])
    capacity = 128 - lbl

    instructions: list[dict[str, Any]] = []
    cursor = 0
    for carrier_index, carrier in enumerate(encoded["carriers"], start=1):
        carrier_instruction_count = len(carrier["slots"])
        members = program.instructions[cursor:cursor + carrier_instruction_count]
        widths = [geometry_for(item.behaviour, "usid", allocation)["encoded_width"]
                  for item in members]
        for local_index, instruction in enumerate(members):
            geometry = geometry_for(instruction.behaviour, "usid", allocation)
            suffix = members[local_index:]
            groups = [group for item in suffix
                      for group in instruction_micro_sids(item, "usid", allocation)]
            locator = block.split("::", 1)[0]
            body = ":".join([locator, *groups])
            expected_da = body if lbl // 16 + len(groups) == 8 else body + "::"
            ipaddress.IPv6Address(expected_da)
            bits_used = sum(widths[local_index:])
            instructions.append({
                "logical_instruction_index": cursor + local_index + 1,
                "node": instruction.node,
                "behaviour": instruction.behaviour,
                "carrier": carrier_index,
                "carrier_instruction_index": local_index + 1,
                "expected_da": _normal(expected_da),
                "logical_instructions_remaining": len(suffix),
                "logical_program_instructions_remaining": (
                    len(program.instructions) - (cursor + local_index)),
                "carrier_groups_16bit_remaining": bits_used // 16,
                "active_da_carrier_bits_used": bits_used,
                "active_da_carrier_bits_remaining": capacity - bits_used,
                "configured_lnfl_consumed": geometry["lnfl"],
                "terminal": cursor + local_index == len(program.instructions) - 1,
            })
        cursor += carrier_instruction_count

    for index, item in enumerate(instructions):
        following = instructions[index + 1] if index + 1 < len(instructions) else None
        item["logical_carrier_transition_after"] = bool(
            following and following["carrier"] != item["carrier"])
        item["expected_da_after"] = following["expected_da"] if following else None

    mode = allocation["representations"]["usid"].get(
        "headend_encapsulation", "unspecified")
    reduced = mode.endswith("-red")
    carrier_count = len(encoded["carriers"])
    return {
        "policy": program.identifier,
        "locator_block": block,
        "lbl": lbl,
        "available_bits_per_da_carrier": capacity,
        "headend_mode": "encap.red" if reduced else "encap",
        "carrier_count": carrier_count,
        "srh_at_ingress": not (reduced and carrier_count == 1),
        "segments_left_at_ingress": (carrier_count - 1 if carrier_count > 1 else None),
        "encoded": encoded,
        "instructions": instructions,
    }


def parse_active_da(address: str | None, model: dict[str, Any]) -> dict[str, Any] | None:
    """Resolve an observed DA against canonical policy instruction boundaries."""
    if not address:
        return None
    try:
        observed = _normal(address)
    except ValueError:
        return None
    match = next((item for item in model["instructions"]
                  if item["expected_da"] == observed), None)
    if match is None:
        return None
    return {
        key: match[key] for key in (
            "logical_instruction_index", "node", "behaviour", "carrier",
            "logical_instructions_remaining", "carrier_groups_16bit_remaining",
            "logical_program_instructions_remaining",
            "active_da_carrier_bits_used", "active_da_carrier_bits_remaining",
            "configured_lnfl_consumed", "terminal",
        )
    }


def annotate_packet_state(state: dict[str, Any],
                          model: dict[str, Any]) -> dict[str, Any]:
    """Attach derived logical semantics without relabelling wire measurements."""
    parsed = parse_active_da(
        (state.get("transport") or {}).get("destination_address"), model)
    usid = state.setdefault("usid", {})
    usid["logical_instruction"] = (
        f"{parsed['node']} {parsed['behaviour']}" if parsed else None)
    usid["logical_instruction_index"] = (
        parsed["logical_instruction_index"] if parsed else None)
    usid["logical_instructions_remaining"] = (
        parsed["logical_instructions_remaining"] if parsed else None)
    usid["logical_program_instructions_remaining"] = (
        parsed["logical_program_instructions_remaining"] if parsed else None)
    usid["active_da_carrier_bits_used"] = (
        parsed["active_da_carrier_bits_used"] if parsed else None)
    usid["active_da_carrier_bits_remaining"] = (
        parsed["active_da_carrier_bits_remaining"] if parsed else None)
    usid["carrier_index"] = parsed["carrier"] if parsed else None
    usid["semantic_derivation"] = (
        "DERIVED from WIRE-MEASURED IPv6 DA plus declared policy and authoritative SID geometry"
        if parsed else None)
    return state
