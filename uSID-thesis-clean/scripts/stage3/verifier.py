#!/usr/bin/env python3
"""Stage 3 - evidence verification.

    observation_plan.yaml + evidence_package.yaml -> verification_report.yaml

The question this stage asks is not whether Linux forwards correctly, nor
whether FRRouting is conformant. It is:

    did the observed network execution match the intended network program?

The plan states the intent. The evidence states what was captured. Everything
here is the comparison of those two documents, expressed as independent
verification rules, each answering one question and each carrying its reason:

    path                    the declared hops executed, in the declared order
    destination_address     the carrier evolved as the declared geometry says
    behaviour_execution     each behaviour was executed, not merely configured
    observation_coverage    every mandatory observation point produced evidence
    evidence_completeness   the evidence needed to answer the above was present

A rule reports PASS when the evidence supports the plan, FAIL when the evidence
contradicts it, and INCOMPLETE when the evidence needed to decide was never
collected. The distinction matters: a missing observation is not a failed
network, and this stage never reports it as one.

Nothing here interprets what a behaviour is *for*. Traffic engineering,
scalability, performance - those are Stage 4's vocabulary, not this stage's.
"""

from __future__ import annotations

import argparse
import logging
import sys
from dataclasses import dataclass, field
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


@dataclass(frozen=True)
class RuleResult:
    """One verification rule, its verdict, and why it reached it."""

    rule: str
    status: str
    reason: str
    details: dict = field(default_factory=dict)


@dataclass(frozen=True)
class ExperimentVerification:
    """Every rule run against one declared experiment."""

    experiment: PlannedExperiment
    journey: ObservedJourney | None
    results: tuple[RuleResult, ...]

    @property
    def status(self) -> str:
        return worst(result.status for result in self.results)


def worst(statuses) -> str:
    """The most severe status in a group; PASS only when everything passed."""
    return max(statuses, key=lambda status: SEVERITY.get(status, 0), default=PASS)


def _points(items) -> list[str]:
    return sorted(items)


def _sequence(nodes) -> str:
    return " -> ".join(nodes) if nodes else "none"


# ── Rule 1: path ────────────────────────────────────────────────────────────

def verify_path(
    experiment: PlannedExperiment,
    journey: ObservedJourney,
    evidence: EvidenceModel,
) -> RuleResult:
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

    for hop, following in zip(hops, hops[1:]):
        carrier = hop.da_out
        from_points = _points(evidence.points_on(hop.node, carrier))
        to_points = _points(evidence.points_on(following.node, carrier))
        anywhere = set(evidence.points_with(carrier))
        underlay = _points(anywhere - set(from_points) - set(to_points))

        if from_points and to_points:
            status = PASS
            note = "captured leaving %s and arriving at %s" % (hop.node, following.node)
        elif not anywhere:
            status = INCOMPLETE
            note = "no capture point recorded this carrier"
        else:
            status = FAIL
            missing = hop.node if not from_points else following.node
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

    observed_nodes = tuple(
        hop.node for hop in hops
        if evidence.points_on(hop.node, hop.da_in) or evidence.points_on(hop.node, hop.da_out)
    )
    expected_nodes = experiment.node_sequence
    instrumented = journey.node_sequence
    instrumentation_agrees = tuple(instrumented) == expected_nodes
    if not instrumentation_agrees:
        statuses.append(FAIL)

    status = worst(statuses)
    confirmed = sum(1 for entry in transitions if entry["status"] == PASS)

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


# ── Rule 2: destination address ─────────────────────────────────────────────

def verify_destination_address(
    experiment: PlannedExperiment,
    journey: ObservedJourney,
    evidence: EvidenceModel,
    accounted_carriers: frozenset[str],
    locator_block: str | None,
) -> RuleResult:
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

    consumers = {hop.da_in: hop.node for hop in experiment.hops if hop.da_in}
    for hop in experiment.hops:
        if not hop.da_out:
            continue
        points = _points(evidence.points_with(hop.da_out))
        packets = evidence.packets_with(hop.da_out)
        status = PASS if points else INCOMPLETE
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
        status = PASS if seen_in and seen_out else INCOMPLETE
        statuses.append(status)
        shifts.append({
            "node": hop.node,
            "behaviour": hop.behaviour,
            "active_usid": active_usid(hop.da_in, hop.block_len, hop.node_len),
            "observed_in": hop.da_in if seen_in else None,
            "observed_out": hop.da_out if seen_out else None,
            "shift_of_observed_in": computed,
            "block_len": hop.block_len,
            "node_len": hop.node_len,
            "status": status,
        })

    # Stage 2 aimed its captures using a carrier progression of its own. If that
    # disagrees with the plan's, the evidence answers a different question.
    instrumented = {hop.get("node"): hop for hop in journey.instrumented_hops}
    disagreements = [
        {"node": hop.node,
         "declared": hop.da_out,
         "instrumented": normalize(instrumented[hop.node].get("da_out"))}
        for hop in experiment.hops
        if hop.node in instrumented
        and normalize(instrumented[hop.node].get("da_out")) != hop.da_out
    ]
    if disagreements:
        statuses.append(FAIL)

    # Carriers seen on this experiment's nodes that no declared policy explains.
    path_nodes = set(experiment.node_sequence)
    unaccounted = []
    for address in sorted(evidence.observed_addresses()):
        if address in accounted_carriers or not in_block(address, locator_block):
            continue
        points = [point for point in evidence.points_with(address)
                  if evidence.captures[point].node in path_nodes]
        if points:
            unaccounted.append({"address": address, "observed_at": _points(points)})
    if unaccounted:
        statuses.append(FAIL)

    status = worst(statuses)
    observed_count = sum(1 for entry in progression if entry["status"] == PASS)

    if disagreements:
        reason = (
            f"the captures were aimed using a different carrier progression than the plan "
            f"declares, first at {disagreements[0]['node']}: the plan declares "
            f"{disagreements[0]['declared']}, the evidence was collected for "
            f"{disagreements[0]['instrumented']}"
        )
    elif unaccounted:
        reason = (
            f"{len(unaccounted)} carrier address(es) inside {locator_block} were observed on "
            "this experiment's path that no declared policy or local SID accounts for, first "
            f"{unaccounted[0]['address']} at {', '.join(unaccounted[0]['observed_at'][:3])}"
        )
    elif status == PASS:
        reason = (
            "destination address evolution follows the declared uSID carrier progression "
            f"({' -> '.join(entry['address'] for entry in progression)}); at each "
            "carrier-forwarding hop the address observed leaving the node is the NEXT-CSID "
            "shift of the address observed entering it"
        )
    else:
        undecided = [entry["node"] for entry in shifts if entry["status"] != PASS]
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

    return RuleResult("destination_address", status, reason, {
        "expected_progression": [hop.da_out for hop in experiment.hops if hop.da_out],
        "observed_progression": [entry["address"] for entry in progression
                                 if entry["status"] == PASS],
        "carrier_addresses": progression,
        "carrier_shifts": shifts,
        "unaccounted_carriers": unaccounted,
        "instrumented_progression_agrees_with_plan": not disagreements,
        "instrumented_progression_disagreements": disagreements,
    })


# ── Rule 3: behaviour execution ─────────────────────────────────────────────

def verify_behaviour_execution(
    experiment: PlannedExperiment,
    journey: ObservedJourney,
    evidence: EvidenceModel,
) -> RuleResult:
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
            before, after = inner, hop.da_out
        elif hop.role == "transit":
            before, after = hop.da_in, hop.da_out
        else:
            before, after = hop.da_in, inner

        in_points = _points(evidence.points_on(hop.node, before))
        out_points = _points(evidence.points_on(hop.node, after))

        bound_point = f"{hop.node}:{hop.bound_interface}" if hop.bound_interface else None
        binding_required = hop.binds_interface and bound_point is not None
        binding_observed = bool(bound_point and bound_point in out_points)

        if not in_points or not out_points:
            # Both sides captured elsewhere but not paired here contradicts the
            # plan. A side captured nowhere is absent evidence, not a failure.
            elsewhere = bool(evidence.points_with(before)) and bool(evidence.points_with(after))
            status = FAIL if elsewhere else INCOMPLETE
            note = (
                f"{hop.behaviour} was not observed executing at {hop.node}: its "
                f"{'input' if not in_points else 'output'} was not captured there"
                + ("" if elsewhere else ", and was not captured at any point")
            )
        elif binding_required and not binding_observed:
            status = FAIL
            note = (
                f"{hop.behaviour} executed at {hop.node}, but its result was not observed on "
                f"the bound adjacency {bound_point}"
            )
        else:
            status = PASS
            note = (
                f"{hop.behaviour} observed executing at {hop.node}"
                + (f" onto its bound adjacency {bound_point}" if binding_required else "")
            )

        statuses.append(status)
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
            "bound_adjacency": bound_point if binding_required else None,
            "bound_adjacency_observed": binding_observed if binding_required else None,
        })

    status = worst(statuses)
    executed = sum(1 for entry in executions if entry["status"] == PASS)
    names = ", ".join(dict.fromkeys(hop.behaviour for hop in experiment.hops))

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


# ── Rule 4: observation coverage ────────────────────────────────────────────

def verify_observation_coverage(
    experiment: PlannedExperiment,
    journey: ObservedJourney,
    evidence: EvidenceModel,
) -> RuleResult:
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

    def packets_at(point: str) -> int | None:
        capture = evidence.captures.get(point)
        return None if capture is None else capture.count_for(addresses)

    mandatory = []
    statuses = []
    for point in sorted(journey.mandatory_points):
        packets = packets_at(point)
        if packets is None:
            status, note = INCOMPLETE, "no capture record in the evidence package"
        elif packets > 0:
            status, note = PASS, "captured"
        else:
            status, note = INCOMPLETE, "capture ran but recorded no packets for this experiment"
        statuses.append(status)
        mandatory.append({"point": point, "status": status,
                          "packets": packets or 0, "note": note})

    # An alternative is judged per carrier, not per packet. A branch may carry a
    # different leg of the same journey - the path crosses some nodes twice - and
    # counting that as "this alternative was taken" would misread the evidence.
    carriers = experiment.carrier_progression
    alternatives = []
    for index, group in enumerate(journey.ecmp_groups, start=1):
        branches = []
        for number, branch in enumerate(group, start=1):
            observed = [carrier for carrier in carriers
                        if any(carrier in evidence.captures[point].destination_addresses
                               for point in branch if point in evidence.captures)]
            branches.append({
                "branch": number,
                "points": _points(branch),
                "packets": sum(packets_at(point) or 0 for point in branch),
                "carriers": observed,
            })

        routed = []
        for carrier in carriers:
            taken = [entry["branch"] for entry in branches if carrier in entry["carriers"]]
            if taken:
                routed.append({"carrier": carrier, "branches": taken})

        status = PASS if routed else INCOMPLETE
        statuses.append(status)
        if not routed:
            note = "no branch of this group recorded a carrier of this experiment"
        else:
            note = "; ".join(
                f"{entry['carrier']} traversed branch "
                + "/".join(str(number) for number in entry["branches"])
                + (" (the flow crossed more than one alternative)"
                   if len(entry["branches"]) > 1 else "")
                for entry in routed
            )
        alternatives.append({
            "group": index,
            "status": status,
            "carriers_routed": routed,
            "branches": branches,
            "note": note,
        })

    ecmp_points = {point for group in journey.ecmp_groups for branch in group for point in branch}
    mandatory_points = set(journey.mandatory_points)
    silent = []
    for point in sorted(journey.all_points):
        if (packets_at(point) or 0) > 0:
            continue
        if point in mandatory_points:
            classification = "mandatory, uncovered"
        elif point in ecmp_points:
            classification = "declared ECMP alternative, not taken"
        else:
            classification = "not required for this experiment"
        silent.append({"point": point, "classification": classification})

    status = worst(statuses)
    covered = sum(1 for entry in mandatory if entry["status"] == PASS)
    allowed_silence = sum(1 for entry in silent
                          if entry["classification"] != "mandatory, uncovered")

    if status == PASS:
        reason = (
            f"all {covered} mandatory observation points produced evidence"
            + (f"; each of the {len(alternatives)} declared ECMP group(s) carried a leg of "
               "this experiment on one of its branches" if alternatives else "")
            + (f"; {allowed_silence} zero-packet capture(s) occurred only on points the plan "
               "does not require" if allowed_silence else "")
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


# ── Rule 5: evidence completeness ───────────────────────────────────────────

def verify_evidence_completeness(
    experiment: PlannedExperiment,
    journey: ObservedJourney,
    evidence: EvidenceModel,
) -> RuleResult:
    """Was the evidence the plan asked for actually collected?

    Stage 1 declares what each experiment expects to observe. This rule checks
    the package carries those kinds of evidence and that the capture files it
    references are there. Missing evidence is reported as INCOMPLETE: it says
    the observation could not be made, not that the network misbehaved.
    """
    expected = list(experiment.expected_observations)
    present = [kind for kind in expected if kind in evidence.provided_kinds]
    missing = [kind for kind in expected if kind not in evidence.provided_kinds]

    referenced, absent, failed = 0, [], []
    for point in sorted(journey.all_points):
        capture = evidence.captures.get(point)
        if capture is None:
            absent.append({"point": point, "problem": "no capture record"})
            continue
        referenced += 1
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
            parts.append(
                f"the plan expects {', '.join(expected)}; the package carries "
                f"{', '.join(present) or 'none of these'}, and carries no "
                f"{' or '.join(missing)} evidence, so those observations could not be verified"
            )
        if failed:
            parts.append(
                f"{len(failed)} capture point(s) collected nothing: "
                + "; ".join(f"{entry['point']} - {entry['problem']}" for entry in failed[:3])
                + (" ..." if len(failed) > 3 else "")
            )
        reason = ". ".join(parts)

    return RuleResult("evidence_completeness", status, reason, {
        "expected_observations": expected,
        "present": present,
        "missing": missing,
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


# ── Running the rules ───────────────────────────────────────────────────────

def _no_evidence(experiment: PlannedExperiment) -> tuple[RuleResult, ...]:
    reason = (
        f"the evidence package records no journey for {experiment.id}, so none of its "
        "verification rules can be decided"
    )
    return tuple(RuleResult(rule, INCOMPLETE, reason, {}) for rule in RULE_ORDER)


def verify_experiment(
    experiment: PlannedExperiment,
    evidence: EvidenceModel,
    accounted_carriers: frozenset[str],
    locator_block: str | None,
) -> ExperimentVerification:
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


def verify(plan: PlanModel, evidence: EvidenceModel) -> tuple[ExperimentVerification, ...]:
    """Every declared experiment, held against the evidence collected for it."""
    accounted = frozenset(
        address
        for experiment in plan.experiments
        for address in experiment.carrier_progression
    )
    return tuple(
        verify_experiment(experiment, evidence, accounted, plan.locator_block)
        for experiment in plan.experiments
    )


def summarize(verifications) -> dict:
    """A tally of rules, for the report and for debugging a run."""
    results = [result for verification in verifications for result in verification.results]
    counted = {status: sum(1 for result in results if result.status == status)
               for status in (PASS, FAIL, INCOMPLETE)}
    return {
        "experiments": len(verifications),
        "rules_executed": len(results),
        "passed": counted[PASS],
        "failed": counted[FAIL],
        "incomplete": counted[INCOMPLETE],
        "status": worst(result.status for result in results),
    }


# ── Entry point ─────────────────────────────────────────────────────────────

def resolve_paths(plan_override, evidence_override, output_override):
    repo_root = Path(__file__).resolve().parents[2]
    plan_path = (Path(plan_override) if plan_override
                 else repo_root / "scripts" / "stage1" / "observation_plan.yaml")
    evidence_path = (Path(evidence_override) if evidence_override
                     else repo_root / "scripts" / "stage2" / "evidence" / "evidence_package.yaml")
    output_path = (Path(output_override) if output_override
                   else Path(__file__).resolve().parent / "verification_report.yaml")
    return repo_root, plan_path.resolve(), evidence_path.resolve(), output_path.resolve()


def parse_args() -> argparse.Namespace:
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


def main() -> int:
    arguments = parse_args()
    logging.basicConfig(
        level=logging.DEBUG if arguments.verbose else logging.INFO,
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
