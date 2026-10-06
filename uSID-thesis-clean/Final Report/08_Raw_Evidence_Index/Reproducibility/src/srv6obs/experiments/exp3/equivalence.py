"""Is the comparison valid at all?

EXP3 compares two representations of one logical program. That comparison means
nothing unless both representations really do encode the same program, so this
module establishes

    Decode(R_C(P)) = Decode(R_U(P)) = P

before any byte or any transformation is compared. ``represent()`` and
``decode()`` are the pair the rest of the repository uses; the allocation table
that makes them a pair is ``catalogue/sid_allocation.yaml``. Checking the
encoder against itself would prove nothing, which is why the check runs
``decode`` over the encoding and compares the RESULT to the policy file, not to
the other encoding alone.

It is checked twice, from two independent starting points:

    declared   the policy file -> represent() -> decode()
    installed  the representation each admitted run FROZE at transmission time
               (``expected/representation.json``) -> decode()

The second is what matters for provenance. The first proves the encoder is
sound; the second proves the thing actually transmitted decodes back to the
same program, which is the claim EXP3 rests on.

A legitimate representation-specific difference is reported, never smoothed
over: RFC 9800 defines NEXT-CSID flavours for End and End.X but not for the
decapsulation behaviours, so the terminal instruction of a uSID program is an
unflavoured RFC 8986 End.DX6 / End.DT6. That is a difference in representation
mechanics, not in logical behaviour, and it is listed as such.
"""

from __future__ import annotations

import json
from typing import Any

from srv6obs import represent
from srv6obs.policy import LogicalProgram, load_policy
from srv6obs.final.corpus import ROOT, Run

ALLOCATION = ROOT / "catalogue" / "sid_allocation.yaml"

#: The two representations EXP3 pairs, in the order every output presents them.
REPRESENTATIONS = ("classic", "usid")


def _instructions(program: LogicalProgram) -> tuple[tuple[Any, ...], ...]:
    """The comparable form of a program: node, behaviour and arguments, ordered.

    Arguments are part of the logical program — End.DT6 into VRF 100 is not the
    same instruction as End.DT6 into VRF 200 — so they are compared, sorted so
    that dictionary order cannot create a spurious difference.
    """
    return tuple(
        (instruction.node, instruction.behaviour,
         tuple(sorted((str(key), str(value))
                      for key, value in instruction.arguments.items())))
        for instruction in program.instructions
    )


def _differences(left: tuple, right: tuple, left_name: str, right_name: str) -> list[str]:
    if len(left) != len(right):
        return [f"{left_name} has {len(left)} instruction(s), "
                f"{right_name} has {len(right)}"]
    out = []
    for index, (a, b) in enumerate(zip(left, right)):
        if a != b:
            out.append(f"instruction {index}: {left_name} {a} != {right_name} {b}")
    return out


def declared_equivalence(policy_id: str) -> dict[str, Any]:
    """Encode the policy both ways and decode both back to the logical program."""
    allocation = represent.load_allocation(ALLOCATION)
    program = load_policy(ROOT / "policies" / f"{policy_id}.yaml").program()
    reference = _instructions(program)

    row: dict[str, Any] = {
        "policy_id": policy_id,
        "source": "policies/%s.yaml -> srv6obs.represent" % policy_id,
        "logical_instructions_N": len(reference),
        "logical_program": " -> ".join(f"{node}:{behaviour}"
                                       for node, behaviour, _ in reference),
    }
    decoded = {}
    for representation in REPRESENTATIONS:
        encoded = represent.represent(program, representation, allocation)
        decoded[representation] = _instructions(represent.decode(encoded, allocation))
        row[f"{representation}_encoding"] = _encoding_text(encoded)
        row[f"decode_R_{representation}_equals_P"] = decoded[representation] == reference

    row["decode_R_C_equals_decode_R_U"] = decoded["classic"] == decoded["usid"]
    reasons = (_differences(decoded["classic"], reference, "Decode(R_C)", "P")
               + _differences(decoded["usid"], reference, "Decode(R_U)", "P"))
    row["equivalent"] = not reasons
    row["reasons"] = "; ".join(reasons) if reasons else (
        f"{len(reference)} instruction(s); node, behaviour and arguments agree at "
        "every position under both encodings")
    return row


def _encoding_text(encoded: dict[str, Any]) -> str:
    if "segment_list" in encoded:
        return " | ".join(encoded["segment_list"])
    return " | ".join(carrier["destination_address"] for carrier in encoded["carriers"])


def installed_equivalence(runs: list[Run]) -> list[dict[str, Any]]:
    """Decode the representation each admitted run froze before transmitting.

    ``expected/representation.json`` is written by the pipeline at plan time and
    is immutable for the life of the run, so decoding it says what the packets
    that were actually sent encoded — not what the policy file says today.
    """
    allocation = represent.load_allocation(ALLOCATION)
    rows = []
    for run in runs:
        program = load_policy(run.directory / "inputs" / "policies" /
                              f"{run.policy_id}.yaml").program()
        reference = _instructions(program)
        frozen = json.loads((run.directory / "expected" /
                             "representation.json").read_text())
        decoded = _instructions(represent.decode(frozen, allocation))
        reasons = _differences(decoded, reference, "Decode(frozen)", "P")
        rows.append({
            "run_id": run.run_id,
            "policy_id": run.policy_id,
            "representation": run.representation,
            "frozen_representation_declares": frozen["representation"],
            "representation_agrees_with_run": frozen["representation"] == run.representation,
            "encoding": _encoding_text(frozen),
            "logical_instructions_N": len(reference),
            "decodes_to_declared_program": not reasons,
            "reasons": "; ".join(reasons) if reasons else "decodes to the run's own "
                                                          "frozen policy at every position",
            "evidence_source": f"{run.relative}/expected/representation.json; "
                               f"{run.relative}/inputs/policies/{run.policy_id}.yaml",
        })
    return rows


#: Differences that are real, are expected, and are differences of
#: REPRESENTATION MECHANICS rather than of logical behaviour. Each names the
#: authority and the field it is observable in, so a reader can check it rather
#: than take it. Nothing here is derived from measurement; these are declared
#: properties of the encodings, and the workbook labels them as such.
REPRESENTATION_SPECIFIC_DIFFERENCES = [
    {
        "policy_id": "all",
        "difference": "The terminal instruction of a uSID program is an "
                      "unflavoured RFC 8986 behaviour, not a NEXT-CSID one",
        "why_it_is_not_a_logical_difference":
            "RFC 9800 §4.1 defines the NEXT-CSID flavour for End, End.X, End.T, "
            "End.B6.Encaps(.Red) and End.BM only; the decapsulation behaviours "
            "appear solely under REPLACE-CSID (§4.2.7). §4.1 paragraph 2 permits "
            "the last CSID of a sequence to be bound to any RFC 8986 behaviour. "
            "The logical instruction — decapsulate, then cross-connect (End.DX6) "
            "or look up in a VRF (End.DT6) — is identical in both arms.",
        "where_it_is_observable":
            "the final instruction's SID: fcbb:2000:10:0100:: (Classic) against "
            "fcbb:3000:0010:0100:: (uSID) for End.DX6, and the :0200 function for "
            "End.DT6",
        "authority": "RFC 9800 §4.1, §4.2.7; RFC 8986 §4.6, §4.8",
    },
    {
        "policy_id": "all",
        "difference": "The headend encapsulation mode differs: Classic is "
                      "installed with `encap seg6 mode encap`, uSID with "
                      "`encap seg6 mode encap.red`",
        "why_it_is_not_a_logical_difference":
            "Reduced encapsulation (RFC 8754 §4.1) omits the FIRST segment from "
            "the SRH because the Destination Address already carries it. The "
            "segment is still executed; only the redundant copy is dropped. The "
            "decoded instruction sequence is unchanged, which is what the "
            "equivalence check above measures.",
        "where_it_is_observable":
            "raw/node_state/pre/edge1/ip_route_show_table_all.txt in every "
            "admitted run — this is INSTALLED state, not a deployment script",
        "authority": "RFC 8754 §4.1 (reduced SRH); Linux seg6 `mode encap.red`",
    },
    {
        "policy_id": "P03",
        "difference": "Under uSID, P03 needs no SRH at all",
        "why_it_is_not_a_logical_difference":
            "P03's three instructions fit one NEXT-CSID carrier, and reduced "
            "encapsulation puts that single carrier in the Destination Address "
            "with nothing left for a segment list. The absence of an SRH is a "
            "consequence of the program fitting one carrier, not of the program "
            "being different.",
        "where_it_is_observable":
            "srh_present = False in every one of the 16 000 encapsulated "
            "P03-uSID observations",
        "authority": "RFC 9800 §4.1; RFC 8754 §4.1",
    },
]


def summary(policy_ids: list[str], runs: list[Run]) -> dict[str, Any]:
    """The gate EXP3's build refuses to pass without."""
    declared = [declared_equivalence(policy_id) for policy_id in policy_ids]
    installed = installed_equivalence(runs)
    return {
        "declared": declared,
        "installed": installed,
        "representation_specific_differences": REPRESENTATION_SPECIFIC_DIFFERENCES,
        "all_declared_equivalent": all(row["equivalent"] for row in declared),
        "all_installed_decode_to_declared_program":
            all(row["decodes_to_declared_program"] for row in installed),
        "runs_checked": len(installed),
    }
