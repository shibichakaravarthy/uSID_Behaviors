"""Stage 10: observability classification and coverage (Thesis §4.7, Eq. 4.11-4.13).

For every parameter required to establish every expected transition, this stage
assigns

    cls(x) = D  x is present in the collected evidence set S
             I  x is absent from S but follows *uniquely* from it
             U  otherwise

and computes trace coverage `C_trace = N_observed / N_expected` (Eq. 4.12) and
observability coverage `C_obs = (N_D + N_I) / N_req` (Eq. 4.13), reporting the
three component ratios separately as well as aggregated.

What this stage is allowed to read, and what it is not
------------------------------------------------------
It reads `derived/Tobs.json` (the observed trace), the *declared* program and
SID allocation from `inputs/` (configuration evidence — §4.7 names it as the
input that establishes the intended program), and from `expected/Texp.json`
**only the list of parameter names each transition requires**. It never reads
an expected *value*: a parameter classified using the answer it is meant to
establish would be no classification at all. `_required_parameters_only()`
enforces that by discarding every other key of every expected state before the
classification code can see it, and a unit test fails if a value leaks through.

The uniqueness requirement for I is strict (§4.7): "if more than one execution
history is consistent with the available evidence, the parameter is U and not
I. The rule is applied literally, including where a plausible reconstruction
exists." Every rule below therefore carries an explicit uniqueness test, and
every cell records the evidence items that were considered, so the matrix is
auditable rather than merely asserted.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
from pathlib import Path
from typing import Any

import yaml

from archive.legacy_loader import LogicalProgram, load_logical_program

class ClassifyError(RuntimeError):
    """Stage 10 cannot run against this run directory."""


# ---------------------------------------------------------------------------
# Reading the expected trace without reading it
# ---------------------------------------------------------------------------

def _required_parameters_only(texp: dict[str, Any]) -> list[dict[str, Any]]:
    """Strip `T_exp` down to what stage 10 may see: step indices and the names
    of the parameters each step requires. Every expected value is discarded
    here, at the boundary, rather than left in scope and trusted not to be used.
    """
    stripped = []
    for state in texp["states"]:
        if "required_parameters" not in state:
            raise ClassifyError(
                f"expected/Texp.json state {state.get('step')} carries no `required_parameters` "
                "list. Stage 10 classifies the parameters a transition requires and may read "
                "nothing else from the expected trace, so it cannot proceed without that list. "
                "This run's expected trace predates the field; re-analysing it would mean "
                "regenerating T_exp after the captures were taken, which is exactly the "
                "back-fitting §4.5 forbids. Run the experiment again instead."
            )
        stripped.append({
            "step": state["step"],
            "required_parameters": [
                item["parameter"] for item in state["required_parameters"]
            ],
        })
    return stripped


# ---------------------------------------------------------------------------
# Step identity, taken from the declared program rather than from T_exp
# ---------------------------------------------------------------------------

def step_nodes(program: LogicalProgram) -> dict[int, dict[str, str]]:
    """Which node and behaviour the *declared program* places at each step.

    `T_exp` numbers its states 0 (the packet before encapsulation), 1 (the
    headend's H.Encaps) and 2..n+1 (one per declared instruction). The same
    numbering is reproduced here from `inputs/`, so stage 10 never has to open
    the expected trace to learn which node a step belongs to.
    """
    mapping = {1: {"node": program.headend, "behaviour": "H.Encaps"}}
    for index, instruction in enumerate(program.instructions):
        mapping[index + 2] = {"node": instruction.node, "behaviour": instruction.behaviour}
    return mapping


# ---------------------------------------------------------------------------
# Which observed packets are observations *of the declared program*
# ---------------------------------------------------------------------------

def _packet_direction(packet: dict[str, Any]) -> str | None:
    """The end-to-end destination the packet's correlation key carries.

    `packet_id` is built by stage 8 from the ICMPv6 identity and the addresses
    of the IPv6 header that actually carries the ICMPv6 message — the inner
    header under encapsulation — so its last field is the endpoint destination
    and is constant along the whole path.
    """
    parts = (packet.get("packet_id") or "").split("|")
    return parts[-1] if len(parts) >= 5 else None


def select_program_packets(tobs: dict[str, Any], program: LogicalProgram) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """The uniquely correlated packets travelling in the declared direction.

    A program `P` describes one direction. In this laboratory the egress edge
    also carries a headend policy of its own for the return path, so the ICMPv6
    replies are SRv6-encapsulated under a program no file in `experiments/`
    declares, that stage 2 does not represent and stage 11 cannot verify. Those
    frames are real evidence and are not discarded — stages 7 to 9 keep every
    one of them — but they are evidence about a different program, so they take
    no part in classifying *this* one. Reading a reply's carrier as if it were a
    state of `P` would put an unrelated packet's history into this program's
    observability matrix.

    The exclusion is recorded with its basis and its count, never applied
    silently (§4.1; ARCHITECTURE.md §13 Q-F).
    """
    declared_destination = program.endpoints["destination"]
    selected, excluded, ambiguous = [], [], []
    for packet in tobs.get("packets", []):
        if packet.get("correlation") != "unique":
            ambiguous.append(packet.get("packet_id"))
            continue
        if _packet_direction(packet) == declared_destination:
            selected.append(packet)
        else:
            excluded.append(packet.get("packet_id"))
    scoping = {
        "declared_destination": declared_destination,
        "packets_in_declared_direction": len(selected),
        "packets_excluded_other_direction": len(excluded),
        "packets_excluded_ambiguous_correlation": len(ambiguous),
        "basis": (
            "a packet is an observation of P only if its endpoint destination is the destination P "
            "declares. Return-path traffic is retained in raw/ and in Tobs as evidence about an "
            "undeclared reverse program, and is excluded here on that stated basis, not dropped."
        ),
        "excluded_packet_ids": excluded[:8],
    }
    return selected, scoping


# ---------------------------------------------------------------------------
# Alignment: which observed state, if any, evidence places at a given step
# ---------------------------------------------------------------------------

def align_steps(packets: list[dict[str, Any]], nodes_by_step: dict[int, dict[str, str]]) -> dict[int, dict[str, Any]]:
    """Place observed states at expected steps, from evidence only.

    An observed state is placed at step i when it is the downstream endpoint of
    a *bracketed* transition — two captures either side of exactly one node
    (Table 4.2's "arrival and departure") — and the declared program names that
    node at exactly one step. Both halves are required:

    - without the bracket, no evidence says which node produced the state;
    - without uniqueness, a program that visits one node twice leaves two
      execution histories consistent with the same evidence, which §4.7 says
      is U and not I.

    A capture point on its own never places a state: knowing where a tap sat is
    a planning fact, not evidence that a particular instruction ran upstream of
    it.
    """
    step_of_node: dict[str, list[int]] = {}
    for step, identity in nodes_by_step.items():
        step_of_node.setdefault(identity["node"], []).append(step)

    alignment: dict[int, dict[str, Any]] = {}
    collisions: dict[int, int] = {}
    for packet in packets:
        states = packet.get("states", [])
        for position, transition in enumerate(packet.get("transitions", [])):
            if not transition.get("is_transition"):
                continue
            executing = transition.get("executing_node") or {}
            candidate = executing.get("candidate_node")
            if candidate is None or executing.get("basis") != "bracketed":
                continue
            steps = step_of_node.get(candidate, [])
            if len(steps) != 1:
                continue  # the declared program visits this node more than once
            step = steps[0]
            downstream = states[position + 1] if position + 1 < len(states) else None
            if downstream is None:
                continue
            collisions[step] = collisions.get(step, 0) + 1
            alignment.setdefault(step, {
                "packet_id": packet["packet_id"],
                "state": downstream,
                "transition": transition,
                "basis": "bracketed captures either side of the declared node for this step",
            })
    for step, count in collisions.items():
        alignment[step]["supporting_packet_count"] = count
    return alignment


# ---------------------------------------------------------------------------
# "Present in S": which instruction SIDs the captured packets actually carry
# ---------------------------------------------------------------------------

def observed_active_addresses(packets: list[dict[str, Any]], allocation: dict[str, Any],
                               representation: str) -> list[dict[str, Any]]:
    """Every SR address the captured packets carry, with its leading instruction.

    Each address is decomposed under the *declared* geometry — §4.6 requires
    that, since the uSID structure is not self-describing within an address —
    and the node its leading field names is recorded. Under classic SRv6 the
    leading field is the SID's node field; under NEXT-CSID it is the active
    micro-SID, the one the next node will consume.
    """
    encoding = allocation["representations"][representation]
    block = ipaddress.ip_network(encoding["locator_block"])
    id_to_node = {value: node for node, value in allocation["nodes"].items()}
    remainder_bits = 128 - block.prefixlen
    group_count = remainder_bits // 16

    seen: dict[str, dict[str, Any]] = {}

    def scan(address: str | None, where: str, provenance: Any) -> None:
        if not address:
            return
        try:
            addr = ipaddress.IPv6Address(address)
        except ValueError:
            return
        if addr not in block:
            return
        remainder = int(addr) & ((1 << remainder_bits) - 1)
        groups = [
            f"{(remainder >> ((group_count - 1 - i) * 16)) & 0xFFFF:04x}"
            for i in range(group_count)
        ]
        leading = groups[0] if groups else None
        key = str(addr)
        seen.setdefault(key, {
            "address": key,
            "groups": groups,
            "leading_identifier": leading,
            "leading_node": id_to_node.get(leading),
            "carried_in": where,
            "provenance": provenance,
            "geometry": {"locator_block": encoding["locator_block"],
                          "node_len": encoding["node_len"], "function_len": encoding["function_len"]},
        })

    for packet in packets:
        for state in packet.get("states", []):
            elements = state.get("elements", {})
            destination = elements.get("ipv6_destination", {})
            if destination.get("status") == "observed":
                scan(destination["value"], "ipv6_destination", destination.get("provenance"))
            srh = elements.get("srh", {})
            if srh.get("status") == "observed" and (srh.get("value") or {}).get("present"):
                for segment in srh["value"].get("segment_list", []) or []:
                    scan(segment, "srh.segment_list", srh.get("provenance"))
    return list(seen.values())


def destination_evidence(step: int, nodes_by_step: dict[int, dict[str, str]],
                          addresses: list[dict[str, Any]],
                          allocation: dict[str, Any]) -> dict[str, Any]:
    """Whether d_i — the Destination Address at step *i* — is present in S.

    `X_i` is the state *after* instruction `I_i` has executed (Eq. 4.8), so the
    destination at step *i* is the one addressed to the *next* instruction's
    node: the headend emits a packet leading with the first instruction's node,
    and each endpoint behaviour leaves it leading with the following one's.
    d_i is therefore present in the evidence exactly when some captured address
    leads with the node the declared program names at step *i+1*.

    This is a much narrower claim than "a SID naming that node appears
    somewhere in the packet". A node identifier sitting in a *trailing* slot is
    a pending instruction, not the destination at this step, and treating one
    as the other would report a value the packet does not contain. Where more
    than one distinct captured address leads with that node, more than one
    execution history is consistent with the evidence and the parameter is U,
    not I (§4.7's uniqueness rule applied literally).
    """
    identity = nodes_by_step.get(step + 1)
    if identity is None:
        return {
            "present": False, "candidates": [],
            "reason": (
                "this is the program's last step; the packet's destination after it is the exposed "
                "inner packet's, which no SR address in the evidence names"
            ),
        }
    node_identifier = allocation.get("nodes", {}).get(identity["node"])
    if node_identifier is None:
        return {"present": False, "reason": f"{identity['node']} has no SID allocation", "candidates": []}
    candidates = [a for a in addresses if a["leading_identifier"] == node_identifier]
    # `identity` is the *next* step's instruction: d_i is the address that step
    # i leaves the packet carrying, which is the one addressed to it.
    distinct = {a["address"] for a in candidates}
    if len(distinct) == 1:
        return {"present": True, "unique": True, "candidates": candidates}
    if len(distinct) > 1:
        return {
            "present": True, "unique": False, "candidates": candidates,
            "reason": (
                f"{len(distinct)} distinct captured addresses lead with {identity['node']}'s identifier; "
                "more than one execution history is consistent with the evidence"
            ),
        }
    return {
        "present": False, "candidates": [],
        "reason": (
            f"no captured address leads with {identity['node']}'s identifier {node_identifier}: the "
            "Destination Address the packet carried while this step executed is not present in the "
            "evidence, and nothing in the evidence determines it uniquely"
        ),
    }


# ---------------------------------------------------------------------------
# The classification itself
# ---------------------------------------------------------------------------

def _classify_parameter(parameter: str, step: int, identity: dict[str, str],
                         aligned: dict[str, Any] | None,
                         destination: dict[str, Any] | None) -> dict[str, Any]:
    """One cell of the observability matrix."""
    node = identity["node"]

    if aligned is not None:
        state = aligned["state"]
        elements = state.get("elements", {})
        if parameter == "executing_node":
            return {
                "class": "D",
                "basis": "bracketed_capture",
                "reason": (
                    f"captures either side of {node} bracket exactly this node, and the declared "
                    "program names it at exactly one step"
                ),
                "evidence": [aligned["transition"]["between"]],
            }
        if parameter == "forwarding_state":
            support = (aligned["transition"].get("executing_node") or {}).get("supporting_evidence")
            if support:
                return {
                    "class": "I",
                    "basis": "node_state_at_an_established_node",
                    "reason": (
                        "the forwarding entry a packet of this form matches at this node is readable "
                        "from node state, and the node is established by the bracket; that this "
                        "specific packet matched it is not shown by node state (Table 4.2)"
                    ),
                    "evidence": [support],
                }
            return {
                "class": "U",
                "basis": "no_node_state_match",
                "reason": "no node-state entry at the established node matched the observed packet state",
                "evidence": [],
            }
        element = elements.get(parameter, {})
        if element.get("status") == "observed":
            return {
                "class": "D",
                "basis": "captured_frame_at_an_established_step",
                "reason": "the value is present in a captured frame that the bracket places at this step",
                "evidence": [element.get("provenance")],
            }
        return {
            "class": "U",
            "basis": "element_not_established",
            "reason": element.get("reason", "the aligned observation does not carry this element"),
            "evidence": [],
        }

    # No observed state is placed at this step by evidence.
    if parameter == "ipv6_destination":
        if destination is None:
            return {"class": "U", "basis": "no_destination_evidence",
                     "reason": "no evidence bearing on the destination at this step", "evidence": []}
        if destination.get("present") and destination.get("unique"):
            return {
                "class": "D",
                "basis": "captured_address_leading_with_this_step_instruction",
                "reason": (
                    f"a captured address leads with {node}'s identifier, so the Destination Address "
                    "the packet carried while this step executed is physically present in the "
                    "evidence, even though no capture is placed at the step itself"
                ),
                "evidence": destination["candidates"][:4],
            }
        if destination.get("present"):
            return {
                "class": "U",
                "basis": "ambiguous_candidate_addresses",
                "reason": destination.get("reason", "more than one captured address is consistent"),
                "evidence": destination["candidates"][:4],
            }
        return {
            "class": "U",
            "basis": "destination_absent_from_every_captured_packet",
            "reason": destination.get("reason", "not present in the evidence"),
            "evidence": [],
        }

    if parameter == "executing_node":
        return {
            "class": "U",
            "basis": "no_bracket",
            "reason": (
                "no pair of captures brackets this node, so more than one execution history is "
                "consistent with the evidence; §4.7 requires U, not I, in that case"
            ),
            "evidence": [],
        }

    return {
        "class": "U",
        "basis": "no_observation_placed_at_this_step",
        "reason": (
            "this parameter is a property of the packet at this step, and no captured frame is "
            "placed at this step by evidence"
        ),
        "evidence": [],
    }


def classify_run(run_dir: Path) -> dict[str, Any]:
    """Write `derived/observability.json` and `derived/coverage.json`."""
    run_dir = run_dir.resolve()
    derived = run_dir / "derived"
    tobs_path = derived / "Tobs.json"
    if not tobs_path.is_file():
        raise ClassifyError(f"{tobs_path} does not exist; run stage 9 (reconstruct) first")
    tobs = json.loads(tobs_path.read_text())
    run_yaml = yaml.safe_load((run_dir / "run.yaml").read_text())
    texp = json.loads((run_dir / "expected" / "Texp.json").read_text())
    requirements = _required_parameters_only(texp)
    del texp  # nothing below may reach an expected value

    program_dir = run_dir / "inputs" / "experiments" / "programs"
    program_files = sorted(program_dir.glob("*.yaml")) if program_dir.is_dir() else []
    if not program_files:
        raise ClassifyError(f"no frozen logical program under {program_dir}")
    program = load_logical_program(program_files[0])
    allocation = yaml.safe_load(
        (run_dir / "inputs" / "catalogue" / "sid_allocation.yaml").read_text()
    )
    representation = run_yaml["representation"]

    nodes_by_step = step_nodes(program)
    packets, scoping = select_program_packets(tobs, program)
    alignment = align_steps(packets, nodes_by_step)
    addresses = observed_active_addresses(packets, allocation, representation)

    transitions = []
    counts = {"D": 0, "I": 0, "U": 0}
    for requirement in requirements:
        step = requirement["step"]
        if step == 0:
            continue  # X_0 is the packet before the program starts; it is not a transition
        identity = nodes_by_step.get(step)
        if identity is None:
            continue
        aligned = alignment.get(step)
        parameters = []
        for parameter in requirement["required_parameters"]:
            cell = _classify_parameter(
                parameter, step, identity, aligned,
                destination_evidence(step, nodes_by_step, addresses, allocation)
                if parameter == "ipv6_destination" else None,
            )
            counts[cell["class"]] += 1
            parameters.append({"parameter": parameter, **cell})
        transitions.append({
            "step": step,
            "node": identity["node"],
            "behaviour": identity["behaviour"],
            "observation_placed_at_this_step": aligned is not None,
            "alignment_basis": aligned["basis"] if aligned else
                "no bracketed capture places an observation at this step",
            "parameters": parameters,
        })

    observed_transitions = sum(1 for t in transitions if t["observation_placed_at_this_step"])
    expected_transitions = len(transitions)
    n_req = counts["D"] + counts["I"] + counts["U"]

    observability = {
        "schema": "observability-v1",
        "run_id": run_yaml["run_id"],
        "representation": representation,
        "observation_condition": run_yaml.get("observation_condition"),
        "generated_from": [
            "derived/Tobs.json",
            "inputs/experiments/programs/*.yaml (declared step -> node, no expected values)",
            "inputs/catalogue/sid_allocation.yaml (SID decoding)",
            "expected/Texp.json (required parameter NAMES only; every value discarded at load)",
        ],
        "evidence_scope": scoping,
        "observed_sr_addresses": addresses,
        "program_level": (
            "partially_observable"
            if counts["U"] and (counts["D"] or counts["I"]) else
            "fully_observable" if counts["U"] == 0 and n_req else
            "not_observable" if n_req else "no_required_parameters"
        ),
        "transitions": transitions,
        "notes": [
            "I requires strict uniqueness (§4.7). Where more than one execution history is "
            "consistent with the evidence the parameter is U, including where a plausible "
            "reconstruction exists.",
            "A capture point's declared rationale is never evidence. Only bracketed captures "
            "place an observation at a step.",
        ],
    }

    coverage = {
        "schema": "coverage-v1",
        "run_id": run_yaml["run_id"],
        "representation": representation,
        "observation_condition": run_yaml.get("observation_condition"),
        "trace_coverage": {
            "equation": "4.12",
            "N_observed": observed_transitions,
            "N_expected": expected_transitions,
            "C_trace": (observed_transitions / expected_transitions) if expected_transitions else None,
            "meaning": (
                "the proportion of expected transitions supported by evidence. C_trace < 1 is a "
                "statement about the evidence, not about the network (§4.8)."
            ),
        },
        "observability_coverage": {
            "equation": "4.13",
            "N_D": counts["D"],
            "N_I": counts["I"],
            "N_U": counts["U"],
            "N_req": n_req,
            "C_obs": ((counts["D"] + counts["I"]) / n_req) if n_req else None,
            "component_ratios": {
                "D_over_req": (counts["D"] / n_req) if n_req else None,
                "I_over_req": (counts["I"] / n_req) if n_req else None,
                "U_over_req": (counts["U"] / n_req) if n_req else None,
            },
        },
    }

    (derived / "observability.json").write_text(json.dumps(observability, indent=2) + "\n")
    (derived / "coverage.json").write_text(json.dumps(coverage, indent=2) + "\n")
    return {
        "observability_path": str(derived / "observability.json"),
        "coverage_path": str(derived / "coverage.json"),
        "counts": counts,
        "C_trace": coverage["trace_coverage"]["C_trace"],
        "C_obs": coverage["observability_coverage"]["C_obs"],
        "program_level": observability["program_level"],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_dir", type=Path, help="a run directory with derived/Tobs.json already written")
    args = parser.parse_args()
    print(json.dumps(classify_run(args.run_dir), indent=2))


if __name__ == "__main__":
    main()
