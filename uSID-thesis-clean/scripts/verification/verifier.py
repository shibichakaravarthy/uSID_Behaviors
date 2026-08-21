#!/usr/bin/env python3

import argparse
import logging
import sys
from pathlib import Path

_SCRIPTS_ROOT = Path(__file__).resolve().parents[1]
if str(_SCRIPTS_ROOT) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_ROOT))

import verification_exporter as exporter  # noqa: E402
from common.status import (  # noqa: E402
    FAIL,
    INCOMPLETE,
    PASS,
    VERIFICATION_SEVERITY as SEVERITY,
)
from common.status import worst as _worst_status  # noqa: E402
from evidence_loader import EvidenceError, EvidenceModel, ObservedJourney, load_evidence  # noqa: E402
from plan_loader import (  # noqa: E402
    END_OF_CARRIER,
    PlanError,
    PlanModel,
    PlannedExperiment,
    active_usid,
    in_block,
    load_plan,
    normalize,
    shift_carrier,
)


def _ends_carrier(hop, experiment):
    """Whether this hop is a CARRIER TRANSITION in a multi-carrier program.

    RFC 9800 Section 4.1.1: a NEXT-CSID endpoint normally advances the program
    inside the destination address and leaves the SRH alone. But when the shift
    would leave the reserved uSID 0 in the active position, the carrier is
    spent: the behaviour falls through to plain End, decrements Segments Left,
    and takes the destination from the next SRH entry.

    So Segments Left changing at this one hop is not a violation - it is the
    carrier transition, and it is the observable that a multi-carrier program
    exists at all. Checking "Segments Left never moves" everywhere would fail
    every program longer than six uSIDs, which is exactly what the C5 rung of
    Policy 5 is built to exercise.
    """
    if not getattr(hop, "da_in", None) or not getattr(hop, "da_out", None):
        return False

    # Exhausting a carrier is only a TRANSITION when another carrier follows.
    # On the LAST carrier of a program the shift is just the end of the walk:
    # the SRH is never re-indexed, Segments Left must still hold, and the
    # ordinary NEXT-CSID contract applies. The two are told apart by where the
    # next destination came from - at a real transition it is the next entry of
    # the declared segment list, which is what the SRH hands the endpoint.
    declared = set()
    for segment in getattr(experiment, "segment_list", ()) or ():
        declared.add(normalize(segment))
    if normalize(hop.da_out) not in declared:
        return False

    try:
        shifted = shift_carrier(hop.da_in, hop.block_len, hop.node_len)
        return int(active_usid(shifted, hop.block_len, hop.node_len), 16) == END_OF_CARRIER
    except (ValueError, TypeError):
        return False

RULE_ORDER = (
    "path",
    "destination_address",
    "srh_evolution",
    "behaviour_execution",
    "observation_coverage",
    "evidence_completeness",
)

# The routing header type that carries a segment list (RFC 8754 Section 2).
SRH_ROUTING_TYPE = 4


class RuleResult:
    """One verification rule, its verdict, and why it reached it."""

    def __init__(self, rule, status, reason, details=None):
        self.rule = rule
        self.status = status
        self.reason = reason
        # Default to an empty dict, created fresh per instance.
        if details is None:
            details = {}
        self.details = details


class ExperimentVerification:
    """Every rule run against one declared experiment."""

    def __init__(self, experiment, journey, results):
        self.experiment = experiment
        self.journey = journey
        self.results = results

    @property
    def status(self):
        statuses = []
        for result in self.results:
            statuses.append(result.status)
        return worst(statuses)


def worst(statuses):
    """The most severe status in a group; PASS only when everything passed."""
    return _worst_status(statuses, SEVERITY)


def _points(items):
    return sorted(items)


def _sequence(nodes):
    if nodes:
        return " -> ".join(nodes)
    return "none"


# -- Rule 1: path ------------------------------------------------------------

def verify_path(experiment, journey, evidence):
    """Did the packet execute the declared hops, in the declared order?

    A hop transition is confirmed when the address the carrier holds on that
    leg was captured both at the node that emits it and at the node that
    consumes it. Points on neither node that recorded the same address are
    reported as the underlay the leg crossed - IGP forwarding between two SRv6
    endpoints is not a deviation from the network program, and is recorded as
    evidence rather than judged.
    """
    hops = experiment.hops
    transitions = []
    statuses = []

    # Walk each consecutive pair of hops: (hop, following).
    for index in range(len(hops) - 1):
        hop = hops[index]
        following = hops[index + 1]

        carrier = hop.da_out
        from_points = _points(evidence.points_on(hop.node, carrier))
        to_points = _points(evidence.points_on(following.node, carrier))
        anywhere = set(evidence.points_with(carrier))

        # Points that saw this carrier but are on neither end node = underlay.
        underlay_set = anywhere - set(from_points) - set(to_points)
        underlay = _points(underlay_set)

        if from_points and to_points:
            status = PASS
            note = "captured leaving %s and arriving at %s" % (hop.node, following.node)
        elif not anywhere:
            status = INCOMPLETE
            note = "no capture point recorded this carrier"
        else:
            status = FAIL
            if not from_points:
                missing = hop.node
            else:
                missing = following.node
            note = f"carrier was captured, but not at {missing}"

        statuses.append(status)
        transitions.append({
            "leg": f"{hop.node} -> {following.node}",
            "carrier": carrier,
            "status": status,
            "note": note,
            "observed_at_source": from_points,
            "observed_at_destination": to_points,
            "underlay_points": underlay,
        })

    # Terminal delivery: the decapsulating hop hands the inner packet over.
    terminal = hops[-1]
    inner = journey.target_address
    delivered_at = _points(evidence.points_on(terminal.node, inner))
    declared_destination = inner in experiment.inner_destinations
    if delivered_at and declared_destination:
        terminal_status = PASS
    elif not declared_destination:
        terminal_status = FAIL
    else:
        terminal_status = INCOMPLETE
    statuses.append(terminal_status)

    # The nodes where we actually saw either the incoming or outgoing carrier.
    observed_nodes_list = []
    for hop in hops:
        saw_in = evidence.points_on(hop.node, hop.da_in)
        saw_out = evidence.points_on(hop.node, hop.da_out)
        if saw_in or saw_out:
            observed_nodes_list.append(hop.node)
    observed_nodes = tuple(observed_nodes_list)

    expected_nodes = experiment.node_sequence
    instrumented = journey.node_sequence
    instrumentation_agrees = tuple(instrumented) == expected_nodes
    if not instrumentation_agrees:
        statuses.append(FAIL)

    status = worst(statuses)

    # Count how many hop transitions were confirmed (PASS).
    confirmed = 0
    for entry in transitions:
        if entry["status"] == PASS:
            confirmed = confirmed + 1

    if not instrumentation_agrees:
        reason = (
            f"the evidence was collected against {_sequence(instrumented)}, which is not "
            f"the path the plan declares ({_sequence(expected_nodes)})"
        )
    elif status == PASS:
        reason = (
            f"the observed hop sequence matches the planned execution path "
            f"({_sequence(expected_nodes)}); all {confirmed} hop transitions were captured "
            f"at both the emitting and the consuming node, and {terminal.node} delivered the "
            f"inner packet to {inner}"
        )
    elif status == FAIL:
        reason = (
            f"{confirmed} of {len(transitions)} hop transitions were confirmed; the carrier "
            "was captured somewhere other than the node the plan declares for it"
        )
    else:
        reason = (
            f"{confirmed} of {len(transitions)} hop transitions were confirmed; the remainder "
            "produced no packet evidence at any capture point"
        )

    return RuleResult("path", status, reason, {
        "expected": _sequence(expected_nodes),
        "observed": _sequence(observed_nodes),
        "instrumented_by_stage2": _sequence(instrumented),
        "instrumentation_agrees_with_plan": instrumentation_agrees,
        "transitions": transitions,
        "terminal_delivery": {
            "node": terminal.node,
            "behaviour": terminal.behaviour,
            "inner_destination": inner,
            "declared_by_policy": declared_destination,
            "status": terminal_status,
            "observed_at": delivered_at,
        },
    })


# -- Rule 2: destination address ---------------------------------------------

def verify_destination_address(experiment, journey, evidence,
                               accounted_carriers, locator_block):
    """Did the destination address evolve as the declared uSID geometry says?

    Two things are checked. Every address the carrier is declared to hold was
    observed; and at every carrier-forwarding hop, both ends of the shift - the
    address entering the node and the shifted address leaving it - were observed
    at that node, under the Locator-Block and Locator-Node widths it declares.

    The shift record is deliberately PASS or INCOMPLETE only. Evidence is a
    per-interface tally of destination addresses, which cannot order two packets
    inside one node, so this rule does not claim to catch a node that shifted
    wrongly. It does not need to: a carrier that does not follow the declared
    geometry is either an address no declared local SID accounts for, which this
    rule reports as unaccounted, or an address that then fails to appear where
    the plan expects it, which the path rule reports as an unconfirmed hop.
    """
    progression = []
    statuses = []

    # Map each incoming carrier address to the node that consumes it.
    consumers = {}
    for hop in experiment.hops:
        if hop.da_in:
            consumers[hop.da_in] = hop.node

    for hop in experiment.hops:
        if not hop.da_out:
            continue
        points = _points(evidence.points_with(hop.da_out))
        packets = evidence.packets_with(hop.da_out)
        if points:
            status = PASS
        else:
            status = INCOMPLETE
        statuses.append(status)
        progression.append({
            "address": hop.da_out,
            "emitted_by": hop.node,
            "consumed_by": consumers.get(hop.da_out),
            "status": status,
            "packets": packets,
            "observed_at": points,
        })

    shifts = []
    for hop in experiment.hops:
        if hop.role != "transit":
            continue
        seen_in = bool(evidence.points_on(hop.node, hop.da_in))
        seen_out = bool(evidence.points_on(hop.node, hop.da_out))
        computed = shift_carrier(hop.da_in, hop.block_len, hop.node_len)
        if seen_in and seen_out:
            status = PASS
        else:
            status = INCOMPLETE
        statuses.append(status)

        if seen_in:
            observed_in = hop.da_in
        else:
            observed_in = None
        if seen_out:
            observed_out = hop.da_out
        else:
            observed_out = None

        shifts.append({
            "node": hop.node,
            "behaviour": hop.behaviour,
            "active_usid": active_usid(hop.da_in, hop.block_len, hop.node_len),
            "observed_in": observed_in,
            "observed_out": observed_out,
            "shift_of_observed_in": computed,
            "block_len": hop.block_len,
            "node_len": hop.node_len,
            "status": status,
        })

    # Stage 2 aimed its captures using a carrier progression of its own. If that
    # disagrees with the plan's, the evidence answers a different question.
    instrumented = {}
    for hop in journey.instrumented_hops:
        instrumented[hop.get("node")] = hop

    disagreements = []
    for hop in experiment.hops:
        if hop.node not in instrumented:
            continue
        instrumented_da_out = normalize(instrumented[hop.node].get("da_out"))
        if instrumented_da_out != hop.da_out:
            disagreements.append({
                "node": hop.node,
                "declared": hop.da_out,
                "instrumented": instrumented_da_out,
            })
    if disagreements:
        statuses.append(FAIL)

    # Carriers seen on this experiment's nodes that no declared policy explains.
    path_nodes = set(experiment.node_sequence)
    unaccounted = []
    for address in sorted(evidence.observed_addresses()):
        if address in accounted_carriers:
            continue
        if not in_block(address, locator_block):
            continue
        points = []
        for point in evidence.points_with(address):
            if evidence.captures[point].node in path_nodes:
                points.append(point)
        if points:
            unaccounted.append({"address": address, "observed_at": _points(points)})
    if unaccounted:
        statuses.append(FAIL)

    status = worst(statuses)

    observed_count = 0
    for entry in progression:
        if entry["status"] == PASS:
            observed_count = observed_count + 1

    if disagreements:
        reason = (
            f"the captures were aimed using a different carrier progression than the plan "
            f"declares, first at {disagreements[0]['node']}: the plan declares "
            f"{disagreements[0]['declared']}, the evidence was collected for "
            f"{disagreements[0]['instrumented']}"
        )
    elif unaccounted:
        first_points = unaccounted[0]["observed_at"][:3]
        reason = (
            f"{len(unaccounted)} carrier address(es) inside {locator_block} were observed on "
            "this experiment's path that no declared policy or local SID accounts for, first "
            f"{unaccounted[0]['address']} at {', '.join(first_points)}"
        )
    elif status == PASS:
        # Build the "a -> b -> c" progression string from the address list.
        progression_addresses = []
        for entry in progression:
            progression_addresses.append(entry["address"])
        reason = (
            "destination address evolution follows the declared uSID carrier progression "
            f"({' -> '.join(progression_addresses)}); at each "
            "carrier-forwarding hop the address observed leaving the node is the NEXT-CSID "
            "shift of the address observed entering it"
        )
    else:
        undecided = []
        for entry in shifts:
            if entry["status"] != PASS:
                undecided.append(entry["node"])
        parts = [f"{observed_count} of {len(progression)} declared carrier addresses "
                 "were observed"]
        if observed_count < len(progression):
            parts.append("the remainder produced no packet evidence at any capture point")
        if undecided:
            parts.append(
                f"the carrier shift at {', '.join(undecided)} could not be decided, because "
                "only one side of the shift was captured at that node"
            )
        reason = "; ".join(parts)

    # Build the observed progression list (only the PASS ones).
    observed_progression = []
    for entry in progression:
        if entry["status"] == PASS:
            observed_progression.append(entry["address"])

    # Build the expected progression list (every declared da_out).
    expected_progression = []
    for hop in experiment.hops:
        if hop.da_out:
            expected_progression.append(hop.da_out)

    return RuleResult("destination_address", status, reason, {
        "expected_progression": expected_progression,
        "observed_progression": observed_progression,
        "carrier_addresses": progression,
        "carrier_shifts": shifts,
        "unaccounted_carriers": unaccounted,
        "instrumented_progression_agrees_with_plan": not disagreements,
        "instrumented_progression_disagreements": disagreements,
    })


# -- Rule 3: SRH evolution ----------------------------------------------------

def _header_shape(header):
    """The fields of one observed routing header, as plain values."""
    if not header.get("srh_present"):
        return {"srh_present": False}

    segment_list = header.get("segment_list")
    if not segment_list:
        segment_list = []
    normalized = []
    for segment in segment_list:
        normalized.append(normalize(segment))

    return {
        "srh_present": True,
        "routing_type": header.get("routing_type"),
        "segments_left": header.get("segments_left"),
        "last_entry": header.get("last_entry"),
        "segment_list": normalized,
        "packets": header.get("packets"),
    }


def _structural_findings(point, shape):
    """Ways one routing header contradicts RFC 8754 on its own terms.

    These need no comparison against another hop: a segment list whose Last
    Entry does not index its own final element, or a Segments Left pointing past
    the list, is malformed whatever the deployment intended.
    """
    findings = []
    if not shape["srh_present"]:
        return findings

    routing_type = shape["routing_type"]
    if routing_type is not None and int(routing_type) != SRH_ROUTING_TYPE:
        findings.append(
            f"{point} carries routing type {routing_type}, not {SRH_ROUTING_TYPE} (SRH)"
        )

    segment_list = shape["segment_list"]
    last_entry = shape["last_entry"]
    if last_entry is not None and segment_list:
        # RFC 8754 Section 2: Last Entry is the index of the last element, so it
        # is one less than the number of segments.
        if int(last_entry) != len(segment_list) - 1:
            findings.append(
                f"{point} declares Last Entry {last_entry} for a {len(segment_list)}-segment "
                f"list (expected {len(segment_list) - 1})"
            )

    segments_left = shape["segments_left"]
    if segments_left is not None and segment_list:
        if int(segments_left) > len(segment_list) - 1:
            findings.append(
                f"{point} declares Segments Left {segments_left}, which indexes past its "
                f"{len(segment_list)}-segment list"
            )

    return findings


def verify_srh_evolution(experiment, journey, evidence):
    """Did the Segment Routing Header change the way the encoding requires?

    This is where the two encodings under study part company, and the rule holds
    each hop to the contract its own behaviour declares:

      NEXT-CSID (uN, uA)   the carrier advances inside the destination address.
                           The SRH is not consumed, so Segments Left and the
                           Segment List must both come out of the node exactly as
                           they went in. A decrementing Segments Left here would
                           mean the node processed the segment list rather than
                           shifting the carrier.

      uncompressed (End,   the node consumes one segment. Segments Left must
      End.X, End.T)        decrement by exactly one, the Segment List must be
                           unchanged, and the address leaving the node must be
                           the segment the new Segments Left indexes.

      decapsulation        the program ends. No routing header may remain on the
      (End.DX*, End.DT*)   exposed inner packet.

    Evidence is Stage 2's per-destination header tally, which cannot order two
    packets inside one node. So a hop whose two sides were not both captured is
    INCOMPLETE, never FAIL: a header that is absent from the evidence is an
    observation that was not made, and this rule reports only what was.
    """
    hops = []
    statuses = []
    findings = []

    for hop in experiment.hops:
        # The headend has no incoming carrier, so there is no before-and-after to
        # compare. Its SRH is the one the next hop reads, and is checked there.
        if hop.role == "encap":
            continue

        inbound = evidence.headers_on(hop.node, hop.da_in)
        if hop.da_out:
            outbound = evidence.headers_on(hop.node, hop.da_out)
        else:
            outbound = []

        # Structural checks apply to every header this node showed, regardless
        # of whether both sides of the hop were captured.
        for point, header in inbound + outbound:
            findings.extend(_structural_findings(point, _header_shape(header)))

        record = {
            "node": hop.node,
            "behaviour": hop.behaviour,
            "encoding": hop.compression,
            # Recorded on every hop, not only where it is true, so a reader can
            # tell "not a carrier boundary" from "this report predates the
            # multi-carrier check" - see _ends_carrier.
            "carrier_transition": _ends_carrier(hop, experiment),
            "observed_in": [point for point, _h in inbound],
            "observed_out": [point for point, _h in outbound],
        }

        if hop.role == "decap":
            # The program terminates here. What matters is the exposed packet:
            # every inner destination the policy names must leave this node with
            # no routing header on it.
            exposed = []
            for address in experiment.inner_destinations:
                exposed.extend(evidence.headers_on(hop.node, address))

            if not exposed:
                status = INCOMPLETE
                record["note"] = (
                    "no header evidence for the exposed inner packet at this node"
                )
            else:
                still_carrying = []
                for point, header in exposed:
                    if header.get("srh_present"):
                        still_carrying.append(point)
                if still_carrying:
                    status = FAIL
                    findings.append(
                        f"{hop.behaviour} at {hop.node} left a routing header on the "
                        f"exposed inner packet, observed at {', '.join(sorted(still_carrying))}"
                    )
                    record["note"] = "routing header survived decapsulation"
                else:
                    status = PASS
                    record["note"] = (
                        "no routing header on the exposed inner packet, as "
                        f"{hop.behaviour} requires"
                    )
                record["exposed_observed_at"] = sorted({p for p, _h in exposed})

            record["status"] = status
            statuses.append(status)
            hops.append(record)
            continue

        # A carrier-forwarding hop. Both sides must have been captured before
        # anything can be said about how the header changed.
        if not inbound or not outbound:
            record["status"] = INCOMPLETE
            record["note"] = (
                "only one side of this hop carried header evidence, so the change "
                "across it could not be read"
            )
            statuses.append(INCOMPLETE)
            hops.append(record)
            continue

        before = _header_shape(inbound[0][1])
        after = _header_shape(outbound[0][1])
        record["segments_left_in"] = before.get("segments_left")
        record["segments_left_out"] = after.get("segments_left")
        record["segment_list_in"] = before.get("segment_list")
        record["segment_list_out"] = after.get("segment_list")

        hop_findings = []

        if not before["srh_present"] or not after["srh_present"]:
            # A carrier-forwarding behaviour does not remove the encapsulation.
            # Losing the header mid-program contradicts the declared behaviour;
            # never having had one is a different deployment than declared.
            missing = []
            if not before["srh_present"]:
                missing.append("entering")
            if not after["srh_present"]:
                missing.append("leaving")
            hop_findings.append(
                f"{hop.behaviour} at {hop.node} shows no routing header "
                f"{' or '.join(missing)} the node, though it forwards the carrier"
            )
        else:
            if before["segment_list"] != after["segment_list"]:
                hop_findings.append(
                    f"{hop.behaviour} at {hop.node} altered the segment list "
                    f"({before['segment_list']} -> {after['segment_list']}); no endpoint "
                    "behaviour rewrites the segment list"
                )

            left_in = before["segments_left"]
            left_out = after["segments_left"]
            if left_in is None or left_out is None:
                record["note"] = "the evidence records no Segments Left for this hop"
            elif hop.compression in ("NEXT-CSID", "REPLACE-CSID") and _ends_carrier(hop, experiment):
                # The carrier is spent here, so the compressed behaviour falls
                # through to plain End: Segments Left decrements by one and the
                # destination becomes the segment it now indexes - the next
                # carrier. See _ends_carrier.
                if int(left_out) != int(left_in) - 1:
                    hop_findings.append(
                        f"{hop.behaviour} at {hop.node} exhausted its carrier but changed "
                        f"Segments Left {left_in} -> {left_out}; at a carrier boundary a "
                        f"{hop.compression} behaviour falls through to End and must "
                        "decrement it by exactly one"
                    )
                else:
                    segments = after["segment_list"]
                    index = int(left_out)
                    if 0 <= index < len(segments):
                        indexed = segments[index]
                        if indexed != normalize(hop.da_out):
                            hop_findings.append(
                                f"{hop.behaviour} at {hop.node} exhausted its carrier and "
                                f"left with destination {hop.da_out}, but Segment "
                                f"List[{index}] is {indexed}"
                            )
            elif hop.compression in ("NEXT-CSID", "REPLACE-CSID"):
                # RFC 9800 4.1.1: the shift happens in the destination address.
                # The SRH is untouched, so Segments Left must not move. This is
                # the observable that distinguishes uSID from classic SRv6.
                if int(left_in) != int(left_out):
                    hop_findings.append(
                        f"{hop.behaviour} at {hop.node} changed Segments Left "
                        f"{left_in} -> {left_out}; a {hop.compression} behaviour advances "
                        "the carrier in the destination address and must leave Segments "
                        "Left unchanged"
                    )
            else:
                # RFC 8986 4.1: the endpoint decrements Segments Left and copies
                # Segment List[Segments Left] into the destination address.
                if int(left_out) != int(left_in) - 1:
                    hop_findings.append(
                        f"{hop.behaviour} at {hop.node} changed Segments Left "
                        f"{left_in} -> {left_out}; an uncompressed endpoint behaviour must "
                        "decrement it by exactly one"
                    )
                else:
                    segments = after["segment_list"]
                    index = int(left_out)
                    if 0 <= index < len(segments):
                        indexed = segments[index]
                        if indexed != normalize(hop.da_out):
                            hop_findings.append(
                                f"{hop.behaviour} at {hop.node} left with destination "
                                f"{hop.da_out}, but Segment List[{index}] is {indexed}"
                            )

        if hop_findings:
            findings.extend(hop_findings)
            record["status"] = FAIL
            record["note"] = hop_findings[0]
            statuses.append(FAIL)
        else:
            record["status"] = PASS
            if record.get("carrier_transition"):
                record["note"] = (
                    f"carrier boundary: the carrier was exhausted here, so Segments Left "
                    f"decremented {record['segments_left_in']} -> "
                    f"{record['segments_left_out']} and the destination became the next "
                    "carrier in the segment list, as RFC 9800 requires at the end of a "
                    "carrier"
                )
            elif hop.compression in ("NEXT-CSID", "REPLACE-CSID"):
                record["note"] = (
                    f"Segments Left held at {record['segments_left_out']} and the segment "
                    "list was unchanged, as the compressed encoding requires"
                )
            else:
                record["note"] = (
                    f"Segments Left decremented {record['segments_left_in']} -> "
                    f"{record['segments_left_out']} and the destination matches the "
                    "segment it indexes"
                )
            statuses.append(PASS)

        hops.append(record)

    # A structural finding is a contradiction even where every hop was decided.
    if findings:
        statuses.append(FAIL)

    if not hops:
        status = INCOMPLETE
        reason = (
            "the experiment declares no hop past the headend, so no change in the "
            "routing header could be read"
        )
    else:
        status = worst(statuses)
        encodings = _sorted_unique_text(
            [h["encoding"] for h in hops if h.get("encoding") and h["encoding"] != "none"]
        )
        if encodings:
            encoding_text = ", ".join(encodings)
        else:
            encoding_text = "uncompressed"

        decided = 0
        for record in hops:
            if record["status"] == PASS:
                decided = decided + 1

        if findings:
            reason = (
                f"the routing header did not change as the {encoding_text} encoding "
                f"requires: {findings[0]}"
            )
        elif status == PASS:
            reason = (
                f"the routing header changed as the {encoding_text} encoding requires at "
                f"all {len(hops)} hop(s) past the headend"
            )
        else:
            undecided = []
            for record in hops:
                if record["status"] != PASS:
                    undecided.append(record["node"])
            reason = (
                f"{decided} of {len(hops)} hop(s) showed the header change the "
                f"{encoding_text} encoding requires; the change at "
                f"{', '.join(undecided)} could not be read, because header evidence was "
                "not captured on both sides of the node"
            )

    return RuleResult("srh_evolution", status, reason, {
        "hops": hops,
        "contradictions": findings,
    })


def _sorted_unique_text(values):
    """Unique values, sorted, preserving them as text."""
    unique = []
    for value in values:
        if value not in unique:
            unique.append(value)
    unique.sort()
    return unique


# -- Rule 4: behaviour execution ---------------------------------------------

def verify_behaviour_execution(experiment, journey, evidence):
    """Was each declared behaviour executed - not merely configured?

    Configuration is Stage 1's evidence. Here a behaviour counts as executed
    only when the packets show it happening: an encapsulation when the inner
    destination goes in and a carrier comes out, a carrier-forwarding hop when
    one carrier goes in and the shifted carrier comes out, a decapsulation when
    the carrier goes in and the inner destination comes out. Where the
    behaviour is bound to an adjacency - uA and End.DX6 are, uN is not - the
    result must be observed on that adjacency, which is what separates an
    executed End.X from an executed End.
    """
    inner = journey.target_address
    executions = []
    statuses = []

    for hop in experiment.hops:
        if hop.role == "encap":
            before = inner
            after = hop.da_out
        elif hop.role == "transit":
            before = hop.da_in
            after = hop.da_out
        else:
            before = hop.da_in
            after = inner

        in_points = _points(evidence.points_on(hop.node, before))
        out_points = _points(evidence.points_on(hop.node, after))

        if hop.bound_interface:
            bound_point = f"{hop.node}:{hop.bound_interface}"
        else:
            bound_point = None
        binding_required = hop.binds_interface and bound_point is not None
        binding_observed = bool(bound_point and bound_point in out_points)

        if not in_points or not out_points:
            # Both sides captured elsewhere but not paired here contradicts the
            # plan. A side captured nowhere is absent evidence, not a failure.
            elsewhere = bool(evidence.points_with(before)) and bool(evidence.points_with(after))
            if elsewhere:
                status = FAIL
            else:
                status = INCOMPLETE
            if not in_points:
                which_side = "input"
            else:
                which_side = "output"
            if elsewhere:
                tail = ""
            else:
                tail = ", and was not captured at any point"
            note = (
                f"{hop.behaviour} was not observed executing at {hop.node}: its "
                f"{which_side} was not captured there"
                + tail
            )
        elif binding_required and not binding_observed:
            status = FAIL
            note = (
                f"{hop.behaviour} executed at {hop.node}, but its result was not observed on "
                f"the bound adjacency {bound_point}"
            )
        else:
            status = PASS
            if binding_required:
                binding_tail = f" onto its bound adjacency {bound_point}"
            else:
                binding_tail = ""
            note = (
                f"{hop.behaviour} observed executing at {hop.node}"
                + binding_tail
            )

        statuses.append(status)

        if binding_required:
            bound_adjacency = bound_point
            bound_adjacency_observed = binding_observed
        else:
            bound_adjacency = None
            bound_adjacency_observed = None

        executions.append({
            "node": hop.node,
            "behaviour": hop.behaviour,
            "role": hop.role,
            "specification": hop.specification,
            "section": hop.section,
            "sid": hop.sid,
            "status": status,
            "note": note,
            "observed_in": {"address": before, "at": in_points},
            "observed_out": {"address": after, "at": out_points},
            "bound_adjacency": bound_adjacency,
            "bound_adjacency_observed": bound_adjacency_observed,
        })

    status = worst(statuses)

    executed = 0
    for entry in executions:
        if entry["status"] == PASS:
            executed = executed + 1

    # Distinct behaviour names, in first-seen order (dict keeps insertion order).
    name_order = {}
    for hop in experiment.hops:
        name_order[hop.behaviour] = True
    names = ", ".join(name_order.keys())

    if status == PASS:
        reason = (
            f"every behaviour on the declared path was observed executing at the node that "
            f"declares it - {executed} executions of {names} - each producing the "
            "transformation the behaviour defines"
        )
    elif status == FAIL:
        reason = (
            f"{executed} of {len(executions)} behaviours were observed executing; at least one "
            "did not produce its declared transformation at the node that declares it"
        )
    else:
        reason = (
            f"{executed} of {len(executions)} behaviours were observed executing; the remainder "
            "produced no packet evidence at the declaring node"
        )

    return RuleResult("behaviour_execution", status, reason, {
        "declared_behaviours": list(experiment.behaviours),
        "executions": executions,
    })


# -- Rule 4: observation coverage --------------------------------------------

def verify_observation_coverage(experiment, journey, evidence):
    """Did every planned observation point produce evidence?

    A point counts as covered when it recorded at least one packet belonging to
    this experiment - a declared carrier address, or the inner destination the
    experiment addressed. Silence is only acceptable where the plan allows it:
    on a declared ECMP alternative that was not taken. A group of alternatives
    is covered when one of its branches carried the traffic, which is the point
    of declaring them.
    """
    addresses = set(experiment.expected_addresses)
    if journey.target_address:
        addresses.add(journey.target_address)

    def packets_at(point):
        capture = evidence.captures.get(point)
        if capture is None:
            return None
        return capture.count_for(addresses)

    mandatory = []
    statuses = []
    for point in sorted(journey.mandatory_points):
        packets = packets_at(point)
        if packets is None:
            status = INCOMPLETE
            note = "no capture record in the evidence package"
        elif packets > 0:
            status = PASS
            note = "captured"
        else:
            status = INCOMPLETE
            note = "capture ran but recorded no packets for this experiment"
        statuses.append(status)
        if packets:
            packets_value = packets
        else:
            packets_value = 0
        mandatory.append({"point": point, "status": status,
                          "packets": packets_value, "note": note})

    # An alternative is judged per carrier, not per packet. A branch may carry a
    # different leg of the same journey - the path crosses some nodes twice - and
    # counting that as "this alternative was taken" would misread the evidence.
    carriers = experiment.carrier_progression
    alternatives = []
    group_index = 0
    for group in journey.ecmp_groups:
        group_index = group_index + 1
        branches = []
        branch_number = 0
        for branch in group:
            branch_number = branch_number + 1

            # Which declared carriers appear on any point of this branch.
            observed = []
            for carrier in carriers:
                carrier_seen = False
                for point in branch:
                    if point in evidence.captures:
                        if carrier in evidence.captures[point].destination_addresses:
                            carrier_seen = True
                            break
                if carrier_seen:
                    observed.append(carrier)

            # Total packets recorded across this branch's points.
            branch_packets = 0
            for point in branch:
                value = packets_at(point)
                if value:
                    branch_packets = branch_packets + value

            branches.append({
                "branch": branch_number,
                "points": _points(branch),
                "packets": branch_packets,
                "carriers": observed,
            })

        # For each carrier, which branch numbers carried it.
        routed = []
        for carrier in carriers:
            taken = []
            for entry in branches:
                if carrier in entry["carriers"]:
                    taken.append(entry["branch"])
            if taken:
                routed.append({"carrier": carrier, "branches": taken})

        if routed:
            status = PASS
        else:
            status = INCOMPLETE
        statuses.append(status)

        if not routed:
            note = "no branch of this group recorded a carrier of this experiment"
        else:
            note_parts = []
            for entry in routed:
                branch_numbers = []
                for number in entry["branches"]:
                    branch_numbers.append(str(number))
                part = (
                    f"{entry['carrier']} traversed branch "
                    + "/".join(branch_numbers)
                )
                if len(entry["branches"]) > 1:
                    part = part + " (the flow crossed more than one alternative)"
                note_parts.append(part)
            note = "; ".join(note_parts)

        alternatives.append({
            "group": group_index,
            "status": status,
            "carriers_routed": routed,
            "branches": branches,
            "note": note,
        })

    # Every point that belongs to any ECMP branch.
    ecmp_points = set()
    for group in journey.ecmp_groups:
        for branch in group:
            for point in branch:
                ecmp_points.add(point)

    mandatory_points = set(journey.mandatory_points)
    silent = []
    for point in sorted(journey.all_points):
        value = packets_at(point)
        if not value:
            value = 0
        if value > 0:
            continue
        if point in mandatory_points:
            classification = "mandatory, uncovered"
        elif point in ecmp_points:
            classification = "declared ECMP alternative, not taken"
        else:
            classification = "not required for this experiment"
        silent.append({"point": point, "classification": classification})

    status = worst(statuses)

    covered = 0
    for entry in mandatory:
        if entry["status"] == PASS:
            covered = covered + 1

    allowed_silence = 0
    for entry in silent:
        if entry["classification"] != "mandatory, uncovered":
            allowed_silence = allowed_silence + 1

    if status == PASS:
        reason = f"all {covered} mandatory observation points produced evidence"
        if alternatives:
            reason = reason + (
                f"; each of the {len(alternatives)} declared ECMP group(s) carried a leg of "
                "this experiment on one of its branches"
            )
        if allowed_silence:
            reason = reason + (
                f"; {allowed_silence} zero-packet capture(s) occurred only on points the plan "
                "does not require"
            )
    else:
        reason = (
            f"{covered} of {len(mandatory)} mandatory observation points produced evidence; "
            "the observation is not complete enough to describe the whole path"
        )

    return RuleResult("observation_coverage", status, reason, {
        "declared_observation_points": list(experiment.observation_points),
        "mandatory": mandatory,
        "ecmp_alternatives": alternatives,
        "points_without_evidence": silent,
    })


# -- Rule 5: evidence completeness -------------------------------------------

def _carried_summary(journey, evidence):
    """How much evidence stands behind each declared kind, in counts only.

    Read from whatever the package holds, so a deployment carrying no routing
    header, or several segments per header, is summarised as what it is.
    """
    captures = []
    for point in journey.all_points:
        if point in evidence.captures:
            captures.append(evidence.captures[point])

    examined = 0
    for capture in captures:
        value = capture.srh.get("packets_examined")
        if not value:
            value = 0
        examined = examined + int(value)

    with_srh = 0
    for capture in captures:
        value = capture.srh.get("with_srh")
        if not value:
            value = 0
        with_srh = with_srh + int(value)

    # Distinct routing headers seen, keyed by (dst, segment-list, segments-left).
    headers = set()
    for capture in captures:
        header_list = capture.srh.get("headers")
        if not header_list:
            header_list = ()
        for entry in header_list:
            if entry.get("srh_present"):
                segment_list = entry.get("segment_list")
                if not segment_list:
                    segment_list = ()
                key = (
                    entry.get("destination_address"),
                    tuple(segment_list),
                    entry.get("segments_left"),
                )
                headers.add(key)

    reporting = []
    for entry in evidence.routing_state:
        if entry.get("collected"):
            reporting.append(entry)

    # Total local SIDs recorded across all reporting nodes.
    local_sids_recorded = 0
    for entry in reporting:
        table = entry.get("localsid_table")
        if not table:
            table = ()
        local_sids_recorded = local_sids_recorded + len(table)

    return {
        "packets_examined_for_srh": examined,
        "packets_carrying_an_srh": with_srh,
        "packets_without_an_srh": examined - with_srh,
        "distinct_routing_headers": len(headers),
        "nodes_reporting_routing_state": len(reporting),
        "local_sids_recorded": local_sids_recorded,
    }


def verify_evidence_completeness(experiment, journey, evidence):
    """Was the evidence the plan asked for actually collected?

    Stage 1 declares what each experiment expects to observe. This rule checks
    the package carries those kinds of evidence and that the capture files it
    references are there. Missing evidence is reported as INCOMPLETE: it says
    the observation could not be made, not that the network misbehaved.

    What was carried is summarised alongside, so the rule says how much evidence
    stands behind each kind rather than only that the kind is there at all.
    """
    expected = list(experiment.expected_observations)

    present = []
    for kind in expected:
        if kind in evidence.provided_kinds:
            present.append(kind)

    missing = []
    for kind in expected:
        if kind not in evidence.provided_kinds:
            missing.append(kind)

    referenced = 0
    absent = []
    failed = []
    for point in sorted(journey.all_points):
        capture = evidence.captures.get(point)
        if capture is None:
            absent.append({"point": point, "problem": "no capture record"})
            continue
        referenced = referenced + 1
        if capture.error:
            failed.append({"point": point, "problem": f"capture error: {capture.error}"})
        elif capture.file_created and not capture.file_exists:
            absent.append({"point": point, "problem": f"referenced file missing: {capture.file}"})
        elif not capture.file_created:
            failed.append({"point": point, "problem": "no capture file was written"})

    statuses = [PASS]
    if missing or failed:
        statuses.append(INCOMPLETE)
    if absent:
        statuses.append(FAIL)
    status = worst(statuses)

    if status == PASS:
        reason = (
            f"every kind of observation the plan expects ({', '.join(expected)}) is carried by "
            f"the evidence package, and all {referenced} referenced capture files are present"
        )
    elif absent:
        reason = (
            f"{len(absent)} capture file(s) the package references are not present beside it, "
            "so the package does not describe the evidence that exists"
        )
    else:
        parts = []
        if missing:
            if present:
                present_text = ', '.join(present)
            else:
                present_text = 'none of these'
            parts.append(
                f"the plan expects {', '.join(expected)}; the package carries "
                f"{present_text}, and carries no "
                f"{' or '.join(missing)} evidence, so those observations could not be verified"
            )
        if failed:
            # Show up to the first three failed points.
            first_failed = failed[:3]
            failed_texts = []
            for entry in first_failed:
                failed_texts.append(f"{entry['point']} - {entry['problem']}")
            if len(failed) > 3:
                overflow = " ..."
            else:
                overflow = ""
            parts.append(
                f"{len(failed)} capture point(s) collected nothing: "
                + "; ".join(failed_texts)
                + overflow
            )
        reason = ". ".join(parts)

    return RuleResult("evidence_completeness", status, reason, {
        "expected_observations": expected,
        "present": present,
        "missing": missing,
        "carried": _carried_summary(journey, evidence),
        "capture_files_referenced": referenced,
        "capture_files_missing": absent,
        "captures_not_collected": failed,
        "traffic": {
            "source": journey.traffic.get("src_host"),
            "destination": journey.traffic.get("dst_host"),
            "echo_requests_sent": journey.traffic.get("echo_requests_sent"),
            "echo_replies_received": journey.traffic.get("echo_replies_received"),
        },
    })


# -- Running the rules -------------------------------------------------------

def _no_evidence(experiment):
    reason = (
        f"the evidence package records no journey for {experiment.id}, so none of its "
        "verification rules can be decided"
    )
    results = []
    for rule in RULE_ORDER:
        results.append(RuleResult(rule, INCOMPLETE, reason, {}))
    return tuple(results)


def verify_experiment(experiment, evidence, accounted_carriers, locator_block):
    journey = evidence.journey(experiment.id)
    if journey is None:
        return ExperimentVerification(experiment, None, _no_evidence(experiment))

    results = (
        verify_path(experiment, journey, evidence),
        verify_destination_address(
            experiment, journey, evidence, accounted_carriers, locator_block
        ),
        verify_srh_evolution(experiment, journey, evidence),
        verify_behaviour_execution(experiment, journey, evidence),
        verify_observation_coverage(experiment, journey, evidence),
        verify_evidence_completeness(experiment, journey, evidence),
    )
    return ExperimentVerification(experiment, journey, results)


def verify(plan, evidence):
    """Every declared experiment, held against the evidence collected for it."""
    # Every carrier address any experiment declares, gathered into one set.
    accounted_set = set()
    for experiment in plan.experiments:
        for address in experiment.carrier_progression:
            accounted_set.add(address)
    accounted = frozenset(accounted_set)

    verifications = []
    for experiment in plan.experiments:
        verifications.append(
            verify_experiment(experiment, evidence, accounted, plan.locator_block)
        )
    return tuple(verifications)


def summarize(verifications):
    """A tally of rules, for the report and for debugging a run."""
    # Flatten every rule result from every experiment into one list.
    results = []
    for verification in verifications:
        for result in verification.results:
            results.append(result)

    # Count how many results carry each status.
    counted = {}
    for wanted_status in (PASS, FAIL, INCOMPLETE):
        count = 0
        for result in results:
            if result.status == wanted_status:
                count = count + 1
        counted[wanted_status] = count

    all_statuses = []
    for result in results:
        all_statuses.append(result.status)

    return {
        "experiments": len(verifications),
        "rules_executed": len(results),
        "passed": counted[PASS],
        "failed": counted[FAIL],
        "incomplete": counted[INCOMPLETE],
        "status": worst(all_statuses),
    }


# -- Entry point -------------------------------------------------------------

def resolve_paths(plan_override, evidence_override, output_override):
    repo_root = Path(__file__).resolve().parents[2]
    if plan_override:
        plan_path = Path(plan_override)
    else:
        plan_path = repo_root / "scripts" / "declaration" / "observation_plan.yaml"
    if evidence_override:
        evidence_path = Path(evidence_override)
    else:
        evidence_path = repo_root / "scripts" / "collectors" / "evidence" / "evidence_package.yaml"
    if output_override:
        output_path = Path(output_override)
    else:
        output_path = Path(__file__).resolve().parent / "verification_report.yaml"
    return repo_root, plan_path.resolve(), evidence_path.resolve(), output_path.resolve()


def parse_args():
    parser = argparse.ArgumentParser(
        description="Stage 3, Evidence Verification: hold Stage 2's collected evidence "
                    "against Stage 1's Observation Plan and report, rule by rule, whether "
                    "the observed execution matched the intended network program. Reads "
                    "those two files and nothing else.")
    parser.add_argument("-p", "--plan", help="path to Stage 1's observation_plan.yaml")
    parser.add_argument("-e", "--evidence", help="path to Stage 2's evidence_package.yaml")
    parser.add_argument("-o", "--output", help="path of the Verification Report to write")
    parser.add_argument("--verbose", action="store_true", help="enable debug logging")
    return parser.parse_args()


def main():
    arguments = parse_args()
    if arguments.verbose:
        log_level = logging.DEBUG
    else:
        log_level = logging.INFO
    logging.basicConfig(
        level=log_level,
        format="%(levelname)s: %(message)s",
    )

    try:
        repo_root, plan_path, evidence_path, output_path = resolve_paths(
            arguments.plan, arguments.evidence, arguments.output
        )
        plan = load_plan(plan_path)
        evidence = load_evidence(evidence_path)
        verifications = verify(plan, evidence)
        written = exporter.write_report(
            plan=plan,
            evidence=evidence,
            verifications=verifications,
            summary=summarize(verifications),
            repo_root=repo_root,
            output_path=output_path,
        )
        exporter.print_summary(verifications, summarize(verifications), written)
        return 0
    except (PlanError, EvidenceError, OSError) as exc:
        logging.error("%s", exc)
        return 1


if __name__ == "__main__":
    sys.exit(main())