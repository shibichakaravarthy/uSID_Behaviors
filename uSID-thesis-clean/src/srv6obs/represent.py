"""Stage 2 generic classic and NEXT-CSID representations of a logical program."""

import ipaddress
from pathlib import Path
from typing import Any

import yaml

from srv6obs.policy import Instruction, LogicalProgram


def load_allocation(path: Path) -> dict[str, Any]:
    """Load the data that defines SID geometry and behaviour aliases."""
    allocation = yaml.safe_load(path.read_text())
    if allocation.get("schema") != "sid-allocation-v1":
        raise ValueError(f"{path}: expected schema sid-allocation-v1")
    return allocation


def represent(program: LogicalProgram, representation: str,
              allocation: dict[str, Any]) -> dict[str, Any]:
    """Encode *program* without changing its logical instruction sequence."""
    encoding = allocation["representations"][representation]
    slots = [_slot(instruction, representation, allocation) for instruction in program.instructions]
    result = {
        "schema": "program-representation-v1",
        "representation": representation,
        "program": _program_metadata(program),
        "instruction_arguments": [instruction.arguments for instruction in program.instructions],
    }
    if encoding["encoding"] == "uncompressed":
        result["segment_list"] = [_classic_sid(slot, encoding) for slot in slots]
    elif encoding["encoding"] == "NEXT-CSID":
        result["carriers"] = _carriers(slots, encoding, allocation)
    else:
        raise ValueError(f"unsupported encoding {encoding['encoding']!r}")
    return result


def decode(encoded: dict[str, Any], allocation: dict[str, Any]) -> LogicalProgram:
    """Decode a declared packet representation back to its logical program."""
    representation = encoded["representation"]
    encoding = allocation["representations"][representation]
    if encoding["encoding"] == "uncompressed":
        slots = [_decode_classic_sid(sid, encoding, allocation) for sid in encoded["segment_list"]]
    elif encoding["encoding"] == "NEXT-CSID":
        slots = [slot for carrier in encoded["carriers"] for slot in carrier["slots"]]
    else:
        raise ValueError(f"unsupported encoding {encoding['encoding']!r}")

    arguments = encoded["instruction_arguments"]
    instructions = tuple(
        Instruction(
            node=_node_for(slot["node"], allocation),
            behaviour=_logical_behaviour(slot["behaviour"], representation, allocation),
            arguments=dict(arguments[index]),
        )
        for index, slot in enumerate(slots)
    )
    metadata = encoded["program"]
    return LogicalProgram(
        identifier=metadata["identifier"],
        endpoints=dict(metadata["endpoints"]),
        headend=metadata["headend"],
        instructions=instructions,
        traffic=dict(metadata["traffic"]),
    )


def _program_metadata(program: LogicalProgram) -> dict[str, Any]:
    return {
        "identifier": program.identifier,
        "endpoints": program.endpoints,
        "headend": program.headend,
        "traffic": program.traffic,
    }


def _slot(instruction: Instruction, representation: str,
          allocation: dict[str, Any]) -> dict[str, str]:
    aliases = allocation["behaviour_aliases"][representation]
    return {
        "node": allocation["nodes"][instruction.node],
        "behaviour": aliases[instruction.behaviour],
    }


def instruction_micro_sids(instruction: Instruction, representation: str,
                            allocation: dict[str, Any]) -> list[str]:
    """The one or two NEXT-CSID micro-SID fields *instruction* occupies.

    A transit instruction (function ``0000``) contributes only its node
    identifier; a bound-function instruction (e.g. ``End.DX6``) contributes
    node and function, costing two carrier slots. Used by ``expect.py`` to walk
    the same carrier shift ``_carriers`` computes.
    """
    slot = _slot(instruction, representation, allocation)
    geometry = allocation.get("sid_geometry", {}).get(representation, {}).get(
        instruction.behaviour)
    if geometry is None:
        raise ValueError(
            f"no explicit SID geometry for {representation}/{instruction.behaviour}"
        )
    fields = [slot["node"]]
    if int(geometry["function_len"]):
        fields.append(slot["behaviour"])
    encoded_width = int(geometry["encoded_width"])
    if representation == "usid" and len(fields) * 16 != encoded_width:
        raise ValueError(
            f"{representation}/{instruction.behaviour}: allocation encodes "
            f"{len(fields) * 16} bits but declares {encoded_width}"
        )
    return fields


def carrier_capacity(encoding: dict[str, Any]) -> int:
    """The number of 16-bit micro-SID slots one NEXT-CSID carrier holds."""
    return (128 - int(encoding["locator_block"].split("/", 1)[1])) // 16


def _classic_sid(slot: dict[str, str], encoding: dict[str, Any]) -> str:
    locator = encoding["locator_block"].split("::", 1)[0]
    return f"{locator}:{slot['node']}:{slot['behaviour']}:0:0:0:0"


def _carrier_address(locator: str, micro_sids: list[str], encoding: dict[str, Any]) -> str:
    """Assemble one 128-bit NEXT-CSID carrier from the block and its micro-SIDs.

    Micro-SIDs are written as the padded 16-bit hex groups the laboratory's own
    configuration uses, so a carrier can be read slot by slot. Unoccupied
    trailing slots are abbreviated with ``::`` — except when there are none:
    a carrier that fills every slot is already a complete address, and
    appending ``::`` to it produces a string no IPv6 parser accepts. That is
    exactly what a six-slot program does under the geometry of Eq. 4.2, which
    is the program length §4.4 needs in order to discriminate k_eff.
    """
    prefix_bits = int(encoding["locator_block"].split("/", 1)[1])
    occupied = prefix_bits // 16 + len(micro_sids)
    if occupied > 8:
        raise ValueError(
            f"carrier would need {occupied} 16-bit groups; an IPv6 address has 8"
        )
    body = ":".join([locator, *micro_sids])
    address = body if occupied == 8 else f"{body}::"
    ipaddress.IPv6Address(address)  # reject anything the kernel would reject
    return address


def _carriers(slots: list[dict[str, str]], encoding: dict[str, Any],
              allocation: dict[str, Any]) -> list[dict[str, Any]]:
    capacity = carrier_capacity(encoding)
    locator = encoding["locator_block"].split("::", 1)[0]
    carriers = []
    chunk = []
    micro_sids = []
    for slot in slots:
        # ``slots`` are already representation-specific, but width semantics
        # live in sid_geometry.  Match the logical behaviour through the alias
        # table rather than treating a zero-valued hextet as an absent field.
        logical = _logical_behaviour(slot["behaviour"], "usid", allocation)
        geometry = allocation["sid_geometry"]["usid"][logical]
        instruction_micro_sids = [slot["node"]]
        if int(geometry["function_len"]):
            instruction_micro_sids.append(slot["behaviour"])
        if chunk and len(micro_sids) + len(instruction_micro_sids) > capacity:
            carriers.append({
                "destination_address": _carrier_address(locator, micro_sids, encoding),
                "slots": chunk,
            })
            chunk = []
            micro_sids = []
        chunk.append(slot)
        micro_sids.extend(instruction_micro_sids)
    if chunk:
        carriers.append({
            "destination_address": _carrier_address(locator, micro_sids, encoding),
            "slots": chunk,
        })
    return carriers


def _decode_classic_sid(sid: str, encoding: dict[str, Any],
                        allocation: dict[str, Any]) -> dict[str, str]:
    fields = sid.split(":")
    expected_locator = encoding["locator_block"].split("::", 1)[0].split(":")
    if fields[:len(expected_locator)] != expected_locator:
        raise ValueError(f"SID {sid!r} does not use the expected locator")
    return {"node": fields[len(expected_locator)], "behaviour": fields[len(expected_locator) + 1]}


def _node_for(identifier: str, allocation: dict[str, Any]) -> str:
    for node, value in allocation["nodes"].items():
        if value == identifier:
            return node
    raise ValueError(f"unknown node identifier {identifier!r}")


def _logical_behaviour(behaviour: str, representation: str,
                       allocation: dict[str, Any]) -> str:
    aliases = allocation["behaviour_aliases"][representation]
    for logical, encoded in aliases.items():
        if encoded == behaviour:
            return logical
    raise ValueError(f"unknown {representation} behaviour function {behaviour!r}")
