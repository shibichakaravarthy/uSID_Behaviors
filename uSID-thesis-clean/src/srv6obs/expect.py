"""Stage 3: expected execution model (Thesis §4.5, Eq. 4.7-4.8).

Applies the field-level transition rules T_b from the behaviour catalogue to
the declared program, producing the expected trace
T_exp = (X_0, ..., X_n), X_i = (N_i, d_i, SL_i, SRH_i, c_i, HL_i, L_i, FW_i).

This module reads only ``inputs``-class data: the logical program, the SID
allocation and the behaviour catalogue. It never opens ``raw/`` or
``derived/`` evidence and it never branches on an observation (RULES 14-15,
ARCHITECTURE.md §1.3). The expected trace exists before any packet is
captured; nothing here may be adjusted to fit an observed trace.

Where a field's absolute value cannot be derived from the declaration alone
(the initial Hop Limit, the exact FIB entry a node will match), the state
records that explicitly as "unconstrained" rather than a fabricated number —
Eq. 4.7's own text: components that do not apply, or cannot be predicted, are
marked as such rather than given placeholder values.
"""

from __future__ import annotations

import argparse
import json
import math
from pathlib import Path
from typing import Any

import yaml

from srv6obs.policy import Instruction, LogicalProgram, load_policy
from srv6obs.represent import (
    carrier_capacity,
    instruction_micro_sids,
    load_allocation,
    represent,
)

NOT_APPLICABLE = "not_applicable"

# Eq. 4.7's execution state X_i = (N_i, d_i, SL_i, SRH_i, c_i, HL_i, L_i, FW_i).
# The components of one expected state are exactly the parameters required to
# establish the transition that produced it, which is what stage 10 classifies
# as D/I/U. `executing_node` is N_i; the rest are the field names T_obs uses.
STATE_COMPONENTS = (
    ("executing_node", "N_i, the node that executed the instruction"),
    ("ipv6_destination", "d_i, the IPv6 Destination Address"),
    ("segments_left", "SL_i, the SRH Segments Left value"),
    ("srh", "SRH_i, SRH presence and the segment list it carries"),
    ("carrier_state", "c_i, the uSID carrier state"),
    ("hop_limit", "HL_i, the Hop Limit"),
    ("packet_length", "L_i, the packet length"),
    ("forwarding_state", "FW_i, the matched local SID or FIB entry and egress"),
)


def _required_parameters(state: dict[str, Any]) -> list[dict[str, str]]:
    """Which Eq. 4.7 components this expected state actually requires.

    A component the model marks ``not_applicable`` is not required and is not
    counted in N_req (§4.5: "components that do not apply to a behaviour are
    marked as not applicable rather than given placeholder values"). Only the
    parameter *names* are published here; stage 10 reads this list and never
    the expected values beside it, so no parameter is ever classified using
    the answer it is meant to establish.
    """
    required = []
    for name, meaning in STATE_COMPONENTS:
        if name == "executing_node":
            applicable = state.get("node") is not None
        else:
            component = state.get(name)
            applicable = not (
                isinstance(component, dict) and component.get("status") == NOT_APPLICABLE
            )
        if applicable:
            required.append({"parameter": name, "meaning": meaning})
    return required


def load_catalogue(path: Path) -> dict[str, Any]:
    """Load the behaviour catalogue and return its ``catalogue:`` entries."""
    document = yaml.safe_load(path.read_text())
    return document["catalogue"]


def catalogue_entry_name(logical_behaviour: str, representation: str,
                          allocation: dict[str, Any]) -> str:
    """The catalogue entry that carries T_b for *logical_behaviour* under *representation*."""
    try:
        return allocation["catalogue_entry"][representation][logical_behaviour]
    except KeyError as exc:
        raise ValueError(
            f"no catalogue entry mapping for behaviour {logical_behaviour!r} "
            f"under representation {representation!r}"
        ) from exc


def _transition(catalogue: dict[str, Any], entry_name: str) -> tuple[dict[str, str], str | None]:
    entry = catalogue.get(entry_name)
    rules = (entry or {}).get("transition", {}).get("rules")
    if rules is None:
        raise ValueError(
            f"behaviour {entry_name!r} has no transition.rules in the catalogue; "
            "stage 3 predicts only the exercised set B plus End.T and H.Encaps "
            "(ARCHITECTURE.md §1)"
        )
    forwarding_basis = entry["transition"].get("forwarding_basis")
    return rules, forwarding_basis


def _declared(value: Any) -> dict[str, Any]:
    return {"status": "declared", "value": value}


def _predicted(rule: str, description: str | None = None) -> dict[str, Any]:
    result = {"status": "predicted", "rule": rule}
    if description:
        result["description"] = description
    return result


def _unconstrained(reason: str) -> dict[str, Any]:
    return {"status": "unconstrained", "reason": reason}


def _not_applicable() -> dict[str, Any]:
    return {"status": NOT_APPLICABLE}


def _initial_state(program: LogicalProgram) -> dict[str, Any]:
    """X_0: the inner packet before it is steered into the SR domain."""
    return {
        "step": 0,
        "instruction": None,
        "node": None,
        "ipv6_destination": _declared(program.endpoints["destination"]),
        "segments_left": _not_applicable(),
        "srh": {"status": "declared", "present": False},
        "carrier_state": _not_applicable(),
        "hop_limit": _unconstrained("initial Hop Limit is not part of the declared program"),
        "packet_length": _unconstrained(
            "exact byte length depends on header composition not modelled at this stage"
        ),
        "forwarding_state": _not_applicable(),
    }


def _classic_walk(program: LogicalProgram, catalogue: dict[str, Any],
                   allocation: dict[str, Any], segment_list: list[str]) -> list[dict[str, Any]]:
    n = len(segment_list)
    states = [_initial_state(program)]

    # RFC 8754 §4.1 stores the segment list in reverse order of traversal:
    # wire index 0 is the *last* segment, and Segments Left indexes into it.
    # `segment_list` arrives here in program order, so the packet-order copy is
    # published beside it; a comparison against a captured SRH must use the
    # packet-order list, not the program-order one.
    packet_order = list(reversed(segment_list))

    def srh_declared() -> dict[str, Any]:
        return {
            "status": "declared",
            "present": True,
            "segment_list_program_order": segment_list,
            "segment_list_packet_order": packet_order,
            "ordering_note": (
                "RFC 8754 §4.1: the SRH carries the segment list in reverse order of "
                "traversal; segment_list_packet_order is what a capture shows"
            ),
        }

    rules, basis = _transition(catalogue, "H.Encaps")
    states.append({
        "step": 1,
        "instruction": {"node": program.headend, "behaviour": "H.Encaps"},
        "node": program.headend,
        "ipv6_destination": _declared(segment_list[0]),
        "segments_left": _declared(n - 1),
        "srh": srh_declared(),
        "carrier_state": _not_applicable(),
        "hop_limit": _predicted(rules["hop_limit"], basis),
        "packet_length": _predicted(rules["packet_length"]),
        "forwarding_state": _predicted("H.Encaps", basis),
    })

    for i, instruction in enumerate(program.instructions):
        entry_name = catalogue_entry_name(instruction.behaviour, "classic", allocation)
        rules, basis = _transition(catalogue, entry_name)
        terminal = rules.get("segment_list") == "REMOVED"
        if terminal:
            destination = _unconstrained(
                "destination header removed or replaced by this behaviour; "
                "the exposed inner packet's destination is not part of P"
            )
            segments_left = _not_applicable()
            srh = {"status": "declared", "present": False}
        else:
            destination = _declared(segment_list[i + 1])
            segments_left = _declared(n - 2 - i)
            srh = srh_declared()
        states.append({
            "step": i + 2,
            "instruction": {"node": instruction.node, "behaviour": instruction.behaviour},
            "node": instruction.node,
            "ipv6_destination": destination,
            "segments_left": segments_left,
            "srh": srh,
            "carrier_state": _not_applicable(),
            "hop_limit": _predicted(rules["hop_limit"], basis),
            "packet_length": _predicted(rules.get("packet_length", "UNCHANGED")),
            "forwarding_state": _predicted(entry_name, basis),
        })
    return states


def _carrier_micro_sids(instructions: tuple[Instruction, ...], representation: str,
                         allocation: dict[str, Any], carrier: dict[str, Any]) -> list[str]:
    """Recompute one carrier's ordered micro-SID list from its declared slots."""
    micro_sids: list[str] = []
    consumed_instructions = len(carrier["slots"])
    for instruction in instructions[:consumed_instructions]:
        micro_sids.extend(instruction_micro_sids(instruction, representation, allocation))
    return micro_sids


def _usid_walk(program: LogicalProgram, catalogue: dict[str, Any],
                allocation: dict[str, Any], carriers: list[dict[str, Any]],
                encoding: dict[str, Any]) -> list[dict[str, Any]]:
    locator = encoding["locator_block"].split("::", 1)[0]
    m = len(carriers)
    states = [_initial_state(program)]

    def srh_field(carrier_index: int) -> dict[str, Any]:
        if m == 1:
            return {"status": "declared", "present": False}
        return {
            "status": "declared",
            "present": True,
            "carriers_beyond_active": [c["destination_address"] for c in carriers[carrier_index + 1:]],
        }

    def segments_left_field(carrier_index: int) -> dict[str, Any]:
        """Segments Left while *carrier_index* is the active carrier.

        Under the reduced encapsulation this representation installs, the SRH
        holds exactly the carriers beyond the active one — `srh_field` lists
        them as `carriers[carrier_index + 1:]`. Segments Left counts the
        segments still to be visited, which is the length of that same list:

            SL = m - 1 - carrier_index

        When `m == 1` there is no SRH, so Segments Left is *not applicable* —
        which is not the same as unobservable, and must not be reported as `U`.
        """
        if m == 1:
            return _not_applicable()
        pending_carriers = m - 1 - carrier_index
        if pending_carriers < 0:
            raise ValueError(
                f"carrier index {carrier_index} exceeds the {m} declared carriers; "
                "Segments Left cannot be negative"
            )
        return _declared(pending_carriers)

    def carrier_state_field(carrier_index: int,
                            active: Instruction | None = None) -> dict[str, Any]:
        """The NEXT-CSID geometry that applies to the CURRENTLY ACTIVE CSID.

        ``nflen`` is NOT a constant of this laboratory. RFC 9800 requires
        support for LBL=32/LNFL=16 but permits other widths, and this
        laboratory uses two: a transit ``End``/``uN`` runs at function ``0000``
        and occupies ONE 16-bit slot (nflen 16, a /48 local SID), whereas an
        ``End.X``/``uA`` carries a non-zero function and occupies TWO
        (nflen 32, a /64 local SID). Both appear in the same corpus, and P03
        mixes them inside a single carrier.

        The width is therefore derived from the same allocation that builds
        the carrier -- ``instruction_micro_sids`` returns the slots the
        instruction occupies -- which is the identical rule
        ``control.py`` uses when it INSTALLS the local SID
        (``nflen = 16 * len(own_micro_sids)``). Declaring a flat 16 here
        asserted a geometry the installed state contradicts at every End.X
        node; see reports/NEXT_CSID_BIT_STRUCTURE_AUDIT.md.
        """
        value: dict[str, Any] = {"active_carrier": carrier_index, "lblen": 32}
        if active is None:
            value["nflen"] = None
            value["nflen_basis"] = ("NOT_DETERMINABLE: no declared instruction owns "
                                    "the active CSID at this step")
            return _declared(value)
        value["active_node"] = active.node
        entry = catalogue_entry_name(active.behaviour, "usid", allocation)
        compression = (catalogue.get(entry) or {}).get("compression")
        if compression != "NEXT-CSID":
            # RFC 9800 §4.1 defines the NEXT-CSID flavor for End, End.X, End.T,
            # End.B6.Encaps(.Red) and End.BM only. A terminal End.DX6/End.DT6
            # ending a compressed program is an UNFLAVOURED RFC 8986 behaviour:
            # it has no Locator-Node-Function field, so it has no nflen. The
            # frozen node state agrees -- edge4's local SID is installed with no
            # `flavors next-csid`, hence no lblen/nflen at all.
            value["nflen"] = None
            value["nflen_basis"] = (
                f"NOT_APPLICABLE: {entry} is an unflavoured RFC 8986 behaviour "
                f"(catalogue compression={compression!r}), not a NEXT-CSID; "
                "no Locator-Node-Function field exists")
            return _declared(value)
        slots = instruction_micro_sids(active, "usid", allocation)
        value["nflen"] = 16 * len(slots)
        value["nflen_basis"] = (
            f"{len(slots)} x 16-bit micro-SID slot(s) allocated to "
            f"{active.node}/{active.behaviour} ({entry}); the same rule "
            "control.py installs the local SID with")
        return _declared(value)

    # The uSID headend is installed with `seg6 mode encap.red` in every
    # admitted run of the frozen corpus, so the applicable catalogue entry
    # is H.Encaps.Red (RFC 8986 5.2), not H.Encaps. Resolving H.Encaps here
    # described the uSID arm with the rules of an encapsulation mode it was
    # not installed with, and reported forwarding_state as "H.Encaps".
    rules, basis = _transition(catalogue, "H.Encaps.Red")
    states.append({
        "step": 1,
        # The logical instruction is the headend of the SAME logical program as
        # the Classic arm ("H.Encaps"); "H.Encaps.Red" names the REPRESENTATION
        # it is installed in. Keeping the logical name here and the installed
        # entry in forwarding_state is what lets EXP3 compare the two arms
        # step-for-step without the encapsulation mode renaming the instruction.
        "instruction": {"node": program.headend, "behaviour": "H.Encaps",
                        "installed_entry": "H.Encaps.Red"},
        "node": program.headend,
        "ipv6_destination": _declared(carriers[0]["destination_address"]),
        "segments_left": segments_left_field(0),
        "srh": srh_field(0),
        "carrier_state": carrier_state_field(
            0, program.instructions[0] if program.instructions else None),
        "hop_limit": _predicted(rules["hop_limit"], basis),
        "packet_length": _predicted(rules["packet_length"]),
        "forwarding_state": _predicted("H.Encaps.Red", basis),
    })

    # Walk the same carrier/micro-SID structure represent.py built, one
    # instruction (one T_b application) at a time.
    carrier_index = 0
    remaining_micro_sids = _carrier_micro_sids(program.instructions, "usid", allocation, carriers[0])

    def _next(index: int) -> Instruction | None:
        """The instruction whose micro-SID leads the carrier AFTER step *index*.

        Its allocation width is the NEXT-CSID geometry that applies to the
        resulting state -- see :func:`carrier_state_field`.
        """
        return (program.instructions[index + 1]
                if index + 1 < len(program.instructions) else None)

    for i, instruction in enumerate(program.instructions):
        entry_name = catalogue_entry_name(instruction.behaviour, "usid", allocation)
        rules, basis = _transition(catalogue, entry_name)
        terminal = rules.get("segment_list") == "REMOVED"
        consumed = instruction_micro_sids(instruction, "usid", allocation)
        remaining_micro_sids = remaining_micro_sids[len(consumed):]

        if terminal:
            destination = _unconstrained(
                "destination header removed or replaced by this behaviour; "
                "the exposed inner packet's destination is not part of P"
            )
            segments_left = _not_applicable()
            srh = {"status": "declared", "present": False}
            carrier_state = _not_applicable()
        elif remaining_micro_sids:
            destination = _declared(f"{locator}:{':'.join(remaining_micro_sids)}::")
            segments_left = segments_left_field(carrier_index)
            srh = srh_field(carrier_index)
            carrier_state = carrier_state_field(carrier_index, _next(i))
        elif carrier_index + 1 < m:
            carrier_index += 1
            destination = _declared(carriers[carrier_index]["destination_address"])
            segments_left = segments_left_field(carrier_index)
            srh = srh_field(carrier_index)
            carrier_state = carrier_state_field(carrier_index, _next(i))
            remaining_micro_sids = _carrier_micro_sids(
                program.instructions[i + 1:], "usid", allocation, carriers[carrier_index]
            )
        else:
            # Carrier queue exhausted without a terminal behaviour: not
            # derivable from the declaration alone.
            destination = _unconstrained("carrier queue exhausted with no further declared carrier")
            segments_left = _not_applicable()
            srh = {"status": "declared", "present": False}
            carrier_state = _not_applicable()

        states.append({
            "step": i + 2,
            "instruction": {"node": instruction.node, "behaviour": instruction.behaviour},
            "node": instruction.node,
            "ipv6_destination": destination,
            "segments_left": segments_left,
            "srh": srh,
            "carrier_state": carrier_state,
            "hop_limit": _predicted(rules["hop_limit"], basis),
            "packet_length": _predicted(rules.get("packet_length", "UNCHANGED")),
            "forwarding_state": _predicted(entry_name, basis),
        })
    return states


def _predicted_srh_size(program: LogicalProgram, allocation: dict[str, Any]) -> dict[str, Any]:
    """Eq. 4.5 (classic) and Eq. 4.6 (uSID, both k_eff candidates)."""
    classic = represent(program, "classic", allocation)
    n = len(classic["segment_list"])
    classic_bytes = 8 + 16 * n

    usid_encoding = allocation["representations"]["usid"]
    slots = sum(
        len(instruction_micro_sids(instruction, "usid", allocation))
        for instruction in program.instructions
    )
    predicted = {}
    for keff in (carrier_capacity(usid_encoding), 5):
        m = math.ceil(slots / keff) if slots else 1
        predicted[f"k_eff_{keff}"] = 0 if m == 1 else 8 + 16 * (m - 1)
    return {"classic": classic_bytes, "usid": predicted, "slots": slots}


def _encapsulation_assumptions(representation: str,
                               allocation: dict[str, Any]) -> dict[str, Any]:
    """Publish substrate assumptions separately from the thesis equations."""
    if representation != "usid":
        return {}
    encoding = allocation["representations"]["usid"]
    mode = encoding.get("headend_encapsulation", "unspecified")
    # Derived from the configured mode, never asserted. This flag was hard-coded
    # False while the laboratory installed `encap seg6 mode encap.red` and while
    # _predicted_srh_size already modelled a reduced SRH of (m-1) entries, so the
    # published substrate assumption contradicted both the installed state and
    # this module's own equation. Verified on the wire 2026-08-29: P01-uSID
    # (m=2 carriers) carries exactly one SRH entry, fcbb:3000:10:100::.
    return {
        "headend_encapsulation": mode,
        "reduced_srh": mode.endswith("-red"),
        "note": (
            "Eq. 4.6 remains the theoretical prediction; this field records the "
            "configured Linux headend mode so observed residual SRH entries are "
            "analysed as substrate evidence rather than used to alter the model"
        ),
    }


def expected_trace(program: LogicalProgram, representation: str,
                    allocation: dict[str, Any], catalogue: dict[str, Any]) -> dict[str, Any]:
    """Build T_exp = (X_0, ..., X_n) for *program* under *representation*."""
    encoded = represent(program, representation, allocation)
    if representation == "classic":
        states = _classic_walk(program, catalogue, allocation, encoded["segment_list"])
    elif representation == "usid":
        encoding = allocation["representations"]["usid"]
        states = _usid_walk(program, catalogue, allocation, encoded["carriers"], encoding)
    else:
        raise ValueError(f"unsupported representation {representation!r}")

    for state in states:
        state["required_parameters"] = _required_parameters(state)

    return {
        "schema": "expected-trace-v1",
        "program": program.identifier,
        "representation": representation,
        "generated_from": [
            "declared program instructions",
            "catalogue/behaviours.yaml transition.rules (T_b)",
            "catalogue/sid_allocation.yaml representation geometry",
        ],
        "encapsulation_assumptions": _encapsulation_assumptions(representation, allocation),
        "predicted_srh_size_bytes": _predicted_srh_size(program, allocation),
        "states": states,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("policy", type=Path, help="path to a policy-v1 YAML file")
    parser.add_argument("representation", choices=["classic", "usid"])
    parser.add_argument("--allocation", type=Path, default=Path("catalogue/sid_allocation.yaml"))
    parser.add_argument("--catalogue", type=Path, default=Path("catalogue/behaviours.yaml"))
    parser.add_argument("--out", type=Path, default=None, help="write Texp.json here instead of stdout")
    args = parser.parse_args()

    policy = load_policy(args.policy)
    program = policy.program()
    allocation = load_allocation(args.allocation)
    catalogue = load_catalogue(args.catalogue)
    texp = expected_trace(program, args.representation, allocation, catalogue)

    text = json.dumps(texp, indent=2)
    if args.out:
        args.out.write_text(text + "\n")
    else:
        print(text)


if __name__ == "__main__":
    main()
