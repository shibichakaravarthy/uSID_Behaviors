#!/usr/bin/env python3
"""narratives.py — Phase 6: behaviour narratives.

Phase 6 answers:

    Why did the verified behaviour occur, and what operational behaviour does
    it reveal about the executed SRv6 network program?

It explains; it does not judge. A narrative connects three things that already
exist — the program's objective, the behaviour Phase 5 verified, and the
operational effect visible in Phase 4's evidence — and states why the one
followed from the other. It introduces no new measurement.

The distinction this phase exists to preserve: two programs can produce an
identical measurement and warrant opposite explanations. A latency increase
under a lowest-latency objective contradicts the objective; the same increase
under an explicit-path objective is a consequence of it. Verification cannot
tell them apart, because verification does not know what the program was for.

    NO EVALUATIVE VOCABULARY IS PERMITTED IN THIS PHASE.

Whether an operational effect is good, bad, efficient or acceptable is a
research conclusion and belongs to Phase 7. The rule is enforced rather than
stated: every interpretation generated here is checked against a lexicon of
evaluative terms, and a violation raises rather than being emitted.

Only verified behaviour is interpreted. Where a property was verified in some
executions and not others, the narrative is qualified by the ratio rather than
being asserted or suppressed.
"""

# Evaluative vocabulary. Any of these in a generated interpretation means the
# phase boundary has been crossed: the sentence is assessing rather than
# explaining, which is Phase 7's responsibility.
EVALUATIVE_TERMS = {
    "better", "worse", "best", "worst", "good", "bad", "poor", "excellent",
    "efficient", "inefficient", "optimal", "suboptimal", "acceptable",
    "unacceptable", "improve", "improves", "improved", "degrade", "degrades",
    "degraded", "superior", "inferior", "advantage", "disadvantage",
    "benefit", "penalty", "should", "recommend", "recommended",
}


class JudgementError(ValueError):
    """Raised when a generated interpretation contains evaluative language."""


def assert_explanatory(text: str) -> str:
    """Reject an interpretation that assesses instead of explaining."""
    words = {word.strip(".,;:()").lower() for word in text.split()}
    offending = sorted(words & EVALUATIVE_TERMS)
    if offending:
        raise JudgementError(
            f"interpretation contains evaluative term(s) {offending} — "
            f"assessment belongs to Phase 7, not Phase 6: {text!r}")
    return text


def _ratio_of(verification: dict, *properties) -> float | None:
    """The lowest verification ratio among the named properties.

    The lowest, because a narrative resting on several properties is only as
    established as its weakest one.
    """
    ratios = [prop["verification_ratio"] for prop in verification["properties"]
              if prop["property"] in properties
              and prop["verification_ratio"] is not None]
    return min(ratios) if ratios else None


def _qualifier(ratio: float | None, total: int) -> str:
    """How far a narrative may be stated, given how consistently it verified."""
    if ratio is None:
        return "not verified"
    if ratio >= 1.0:
        return f"in all {total} observed executions"
    return f"in {round(ratio * total)} of {total} observed executions"


def objective_of(program: dict) -> dict:
    """The program's stated purpose, or a restatement of its construction.

    A declared objective is read, never inferred. Where none is declared the
    program is restated in its own terms and labelled as such, so that a
    reader can tell an intent the experimenter recorded from a description
    this phase assembled.
    """
    declared = (program.get("program") or {}).get("objective") \
        or program.get("objective")
    if declared:
        return {"source": "declared", "statement": declared}

    segments = ", ".join(program.get("segment_list") or []) or "no segments"
    return {
        "source": "structural",
        "statement": (f"steer traffic destined to "
                      f"{program.get('steered_destination')} from "
                      f"{program.get('headend')} through the segment list "
                      f"{segments}"),
        "note": ("no objective is declared for this program; the statement "
                 "restates the program definition and is not an inference "
                 "about intent"),
    }


# ── the narratives ───────────────────────────────────────────────────────

def path_steering(program, verification, evidence) -> dict:
    """Why the packet took the path it took, and what that path cost."""
    expectation = verification["expectation"]
    waypoints = [w["node"] for w in expectation["waypoints"]]
    observed = evidence["path_set"]["modal_path"]
    # The observed path includes the two traffic endpoints; they are neither
    # waypoints nor transit routers, so they are named separately.
    endpoints = {expectation.get("source_host"),
                 expectation.get("destination_host")} - {None}
    router_path = [node for node in observed if node not in endpoints]
    transit = [node for node in router_path if node not in waypoints]
    ratio = _ratio_of(verification, "Forwarding Path")
    total = verification["total_probes"]

    # Counterfactual: what the topology would have permitted without the
    # segment list. Published by Phase 5; not re-derived here.
    reference = expectation.get("unsteered_reference") or {}
    alternatives = reference.get("paths") or []
    unsteered_hops = reference.get("hops")
    observed_hops = len(router_path)
    delta = (observed_hops - unsteered_hops
             if unsteered_hops is not None else None)
    # Nodes the unsteered topology would have permitted but the program did
    # not use. A consequence of pinning one path, not a fault.
    available = {node for path in alternatives for node in path}
    not_traversed = sorted(available - set(router_path))

    if delta is None:
        cost = "no unsteered reference is available for comparison"
    elif delta > 0:
        cost = (f"the router hop count was {observed_hops} against "
                f"{unsteered_hops} for the shortest unsteered path, "
                f"{delta} hop(s) more")
    elif delta == 0:
        cost = (f"the router hop count was {observed_hops}, the same as the "
                f"shortest unsteered path — the program selected one of "
                f"{len(alternatives)} equal-cost paths rather than "
                f"lengthening the route")
    else:
        cost = (f"the router hop count was {observed_hops} against "
                f"{unsteered_hops} for the shortest unsteered path")

    return {
        "narrative_id": "path-steering",
        "title": "Explicit path steering",
        "verified_behaviour": {
            "properties": ["Forwarding Path"],
            "verification_ratio": ratio,
            "waypoint_chain": waypoints,
            "observed_router_path": router_path,
        },
        "operational_consequences": {
            "programmed_waypoints": waypoints,
            "transit_nodes": transit,
            "observed_router_hops": observed_hops,
            "unsteered_shortest_hops": unsteered_hops,
            "hop_count_delta": delta,
            "unsteered_equal_cost_alternatives": len(alternatives),
            "observed_distinct_paths": evidence["path_set"]["distinct_paths"],
            "nodes_not_traversed": not_traversed,
        },
        "interpretation": assert_explanatory(
            f"The packet traversed {', '.join(waypoints)} because the segment "
            f"list named those nodes as waypoints, so the path was determined "
            f"by the program rather than by destination-based forwarding; the "
            f"remaining nodes ({', '.join(transit) or 'none'}) were traversed "
            f"as transit between consecutive waypoints. As a consequence "
            f"{cost}, and "
            + (f"{', '.join(not_traversed)} "
               f"{'was' if len(not_traversed) == 1 else 'were'} not traversed "
               f"despite appearing in an equal-cost alternative"
               if not_traversed else
               "every node of the equal-cost alternatives was traversed")
            + f". What the program removed is the forwarding system's freedom "
              f"to choose among those alternatives: "
              f"{evidence['path_set']['distinct_paths']} distinct path(s) "
              f"were observed across {total} executions. This held "
              f"{_qualifier(ratio, total)}."),
    }


def usid_advancement(program, verification, evidence) -> dict:
    """Why the destination address changed as it did."""
    expectation = verification["expectation"]
    ratio = _ratio_of(verification, "SID Order", "SID Transition Count",
                      "Destination Evolution")
    total = verification["total_probes"]
    transitions = expectation["sid_transitions"]
    order = expectation["sid_order"]

    steps = [f"{hop['node']} ({hop['active_sid']})"
             for hop in evidence["header_evolution"]
             if hop.get("event") == "sid_transition"]

    return {
        "narrative_id": "usid-advancement",
        "title": "uSID advancement",
        "verified_behaviour": {
            "properties": ["SID Order", "SID Transition Count",
                           "Destination Evolution"],
            "verification_ratio": ratio,
            "expected_sid_order": order,
            "expected_transitions": transitions,
        },
        "operational_consequences": {
            "transitions_observed": steps,
            "destination_evolution": [
                {"node": hop["node"], "destination": hop["destination"],
                 "active_sid": hop["active_sid"]}
                for hop in evidence["header_evolution"]
                if hop.get("encapsulated")],
        },
        "interpretation": assert_explanatory(
            f"The outer destination address changed {transitions} times "
            f"because each uN function consumed the active micro-SID and "
            f"advanced the container by one position, producing the SID "
            f"sequence {' → '.join(order)}. The destination address therefore "
            f"carried the remaining program at every hop, and each router read "
            f"its own instruction from the address it received. This held "
            f"{_qualifier(ratio, total)}."),
    }


def srh_invariance(program, verification, evidence) -> dict:
    """Why Segments Left never moved."""
    encapsulated = [hop for hop in evidence["header_evolution"]
                    if hop.get("encapsulated")]
    values = sorted({hop.get("segments_left") for hop in encapsulated
                     if hop.get("segments_left") is not None})
    if not values:
        return None

    segments = verification["expectation"]["segment_list"]
    ratio = _ratio_of(verification, "Destination Evolution")
    total = verification["total_probes"]

    return {
        "narrative_id": "srh-invariance",
        "title": "Segment Routing Header invariance",
        "verified_behaviour": {
            "properties": ["Destination Evolution"],
            "verification_ratio": ratio,
            "segment_list_length": len(segments),
        },
        "operational_consequences": {
            "segments_left_values_observed": values,
            "encapsulated_hops": len(encapsulated),
        },
        "interpretation": assert_explanatory(
            f"Segments Left remained {values[0]} at every one of the "
            f"{len(encapsulated)} encapsulated hops because the program was "
            f"carried as a single segment rather than as a list of "
            f"{len(encapsulated)} of them: with one entry in the Segment "
            f"Routing Header there is nothing further for the pointer to "
            f"advance to. The program instead advanced in the destination "
            f"address, which is why the header stayed constant while the "
            f"destination changed. This held {_qualifier(ratio, total)}."
            if len(values) == 1 and len(segments) == 1 else
            f"Segments Left took the values {values} across "
            f"{len(encapsulated)} encapsulated hops with a segment list of "
            f"{len(segments)}, so the header pointer moved during "
            f"forwarding. This held {_qualifier(ratio, total)}."),
    }


def encapsulation_lifecycle(program, verification, evidence) -> dict:
    """Why the packet was encapsulated and then was not."""
    expectation = verification["expectation"]
    ratio = _ratio_of(verification, "Encapsulation", "Decapsulation",
                      "Final Delivery")
    total = verification["total_probes"]
    overhead = (evidence.get("measured_overhead") or {}).get(
        "modal_added_bytes")
    encapsulated = sum(1 for hop in evidence["header_evolution"]
                       if hop.get("encapsulated"))

    return {
        "narrative_id": "encapsulation-lifecycle",
        "title": "Encapsulation lifecycle",
        "verified_behaviour": {
            "properties": ["Encapsulation", "Decapsulation", "Final Delivery"],
            "verification_ratio": ratio,
            "headend": expectation["headend"],
            "egress": expectation["egress_node"],
            "terminal_behavior": expectation["terminal_behavior"],
        },
        "operational_consequences": {
            "bytes_added_at_headend": overhead,
            "hops_carrying_encapsulation": encapsulated,
            "delivered_to": expectation["destination_host"],
        },
        "interpretation": assert_explanatory(
            f"The original packet was carried inside an outer IPv6 header for "
            f"{encapsulated} hops, adding {overhead} bytes at "
            f"{expectation['headend']}, because the program is expressed in "
            f"the outer header and the inner packet is not modified while it "
            f"travels. At {expectation['egress_node']} the "
            f"{expectation['terminal_behavior']} behaviour removed that outer "
            f"header, so the packet delivered to "
            f"{expectation['destination_host']} was the original IPv6 packet "
            f"and the steering was not visible to the endpoint. This held "
            f"{_qualifier(ratio, total)}."),
    }


NARRATIVES = (path_steering, usid_advancement, srh_invariance,
              encapsulation_lifecycle)


def interpret(program: dict, verification: dict, evidence: dict) -> dict:
    """Every behaviour narrative for one verified program."""
    built = []
    for builder in NARRATIVES:
        narrative = builder(program, verification, evidence)
        if narrative is not None:
            built.append(narrative)

    return {
        "program_id": verification["expectation"]["program_id"],
        "objective": objective_of(program),
        "total_probes": verification["total_probes"],
        "narratives": built,
    }
