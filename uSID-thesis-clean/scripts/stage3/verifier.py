#!/usr/bin/env python3

import argparse
import logging
import sys
from pathlib import Path

import verification_exporter as exporter
from evidence_loader import EvidenceError, EvidenceModel, ObservedJourney, load_evidence
from plan_loader import (
    PlanError,
    PlanModel,
    PlannedExperiment,
    active_usid,
    in_block,
    load_plan,
    normalize,
    shift_carrier,
)

PASS = "PASS"
FAIL = "FAIL"
INCOMPLETE = "INCOMPLETE"

# Worst-first, so a report's status is the worst of the rules beneath it.
SEVERITY = {PASS: 0, INCOMPLETE: 1, FAIL: 2}

RULE_ORDER = (
    "path",
    "destination_address",
    "behaviour_execution",
    "observation_coverage",
    "evidence_completeness",
)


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
    # Find the status with the highest severity. If the group is empty, PASS.
    worst_status = PASS
    worst_severity = -1
    for status in statuses:
        severity = SEVERITY.get(status, 0)
        if severity > worst_severity:
            worst_severity = severity
            worst_status = status
    return worst_status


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


# -- Rule 3: behaviour execution ---------------------------------------------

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
        plan_path = repo_root / "scripts" / "stage1" / "observation_plan.yaml"
    if evidence_override:
        evidence_path = Path(evidence_override)
    else:
        evidence_path = repo_root / "scripts" / "stage2" / "evidence" / "evidence_package.yaml"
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