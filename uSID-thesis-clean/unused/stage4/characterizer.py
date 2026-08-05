#!/usr/bin/env python3
"""Stage 4 - characterization of a verified SRv6 network program.

    verification report -> classification -> profile -> research reading

One rule governs everything in this module:

    Stage 4 asserts a fact only when the Stage 3 rule that carries it reached
    PASS. Anything else is reported together with the status Stage 3 gave it.

So a program whose `path` rule failed is never described as having taken that
path; a carrier rewrite recorded under a failing `destination_address` rule is
never described as a NEXT-CSID shift. The profile still mentions both, because
Stage 3 recorded them - but as what they are, not as established fact.

Classification is deliberately literal. A category is claimed only when a
behaviour that defines it appears in the chain, or when confirmed evidence
states the property directly. Nothing is learned, weighted, or guessed: an
unrecognised chain classifies as Unknown, not as the nearest familiar thing.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass

from report_loader import FAIL, INCOMPLETE, PASS, BehaviourExecution, RuleOutcome, VerifiedExperiment

LOGGER = logging.getLogger(__name__)

BASIC_ROUTING = "Basic Routing"
TRAFFIC_ENGINEERING = "Traffic Engineering"
VPN = "VPN"
SERVICE_FUNCTION_CHAINING = "Service Function Chaining"
HEADER_COMPRESSION = "Header Compression"
USID = "uSID"
LOAD_BALANCING = "Load Balancing"
UNKNOWN = "Unknown"

# How far verification got, which decides how strongly the profile may speak.
VERIFIED = "verified"
CONTRADICTED = "contradicted"
INCONCLUSIVE = "inconclusive"

# Read top to bottom: the first category present becomes the primary one.
# Service and tenant semantics outrank transport semantics, which outrank the
# encoding.
_PRECEDENCE = (
    SERVICE_FUNCTION_CHAINING,
    VPN,
    TRAFFIC_ENGINEERING,
    LOAD_BALANCING,
    USID,
    HEADER_COMPRESSION,
    BASIC_ROUTING,
)

_TRANSIT = frozenset({"end", "un"})
_ADJACENCY = frozenset({"end.x", "ua", "uda"})
_VPN = frozenset({
    "end.dt4", "end.dt6", "end.dt46", "end.dx2", "end.dx2v", "end.dx2m",
    "end.dx4", "end.dx6", "udt4", "udt6", "udt46", "udx2", "udx4", "udx6",
})
_SERVICE = frozenset({"end.as", "end.ad", "end.am", "end.bm", "uas", "uad", "uam"})
_BINDING = frozenset({"end.b6.encaps", "end.b6.encaps.red", "ub6.encaps", "ub6.insert"})

# The micro-segment flavours, derived from the tables above rather than from a
# "starts with u" guess: an unrecognised behaviour name must not claim uSID.
_USID = frozenset(key for key in _TRANSIT | _ADJACENCY | _VPN | _SERVICE | _BINDING if key.startswith("u"))

_EXPLICIT_POLICIES = frozenset({"explicit", "explicit path", "traffic engineering"})

_NETWORK_FUNCTION = {
    SERVICE_FUNCTION_CHAINING: "Ordered traversal of service instances",
    VPN: "Tenant traffic delivery across a shared SRv6 core",
    TRAFFIC_ENGINEERING: "Explicit path steering",
    LOAD_BALANCING: "Distribution of traffic across equal-cost branches",
    USID: "Compressed segment list forwarding",
    HEADER_COMPRESSION: "Compressed segment list forwarding",
    BASIC_ROUTING: "Shortest-path forwarding towards a node segment",
    UNKNOWN: "Not determined from the verified evidence",
}

_MEANING = {
    SERVICE_FUNCTION_CHAINING: "an ordered service chain expressed as a segment list",
    VPN: "tenant traffic carried across a shared core and delivered by a decapsulation segment",
    TRAFFIC_ENGINEERING: "a path chosen at the headend rather than by hop-by-hop routing alone",
    LOAD_BALANCING: "traffic spread over equal-cost branches beneath a single segment list",
    USID: "a segment list carried inside the destination address",
    HEADER_COMPRESSION: "a segment list carried inside the destination address",
    BASIC_ROUTING: "reachability to a node segment without additional steering",
    UNKNOWN: "a behaviour chain the classifier does not recognise",
}


@dataclass(frozen=True)
class Classification:
    """The category or categories the behaviour chain falls into."""

    primary: str
    categories: tuple[str, ...]
    rationale: tuple[str, ...]

    @property
    def program_name(self) -> str:
        """Name the program after its primary category, qualified by its encoding."""
        if self.primary in {UNKNOWN, USID, HEADER_COMPRESSION}:
            return self.primary
        if USID in self.categories:
            return f"{self.primary} (uSID / NEXT-CSID encoding)"
        return self.primary


@dataclass(frozen=True)
class NetworkProgramProfile:
    """The structured description of one SRv6 network program."""

    experiment: str
    program_name: str
    policy: str
    behaviour_chain: tuple[str, ...]
    network_function: str
    packet_behaviour: tuple[str, ...]
    forwarding_behaviour: str
    programming_behaviour: str
    research_finding: str
    research_insight: str
    verification_status: str
    verdict: str
    rules: tuple[RuleOutcome, ...]
    classification: Classification

    @property
    def verified(self) -> bool:
        return self.verdict == VERIFIED

    @property
    def status_phrase(self) -> str:
        """The verification status as a short, readable phrase."""
        if self.verdict == VERIFIED:
            return f"verified ({self.verification_status})"
        if self.verdict == CONTRADICTED:
            return f"contradicted by the evidence ({self.verification_status})"
        return f"not fully verified ({self.verification_status})"


# --------------------------------------------------------------------------
# classification
# --------------------------------------------------------------------------


def _named_behaviours(experiment: VerifiedExperiment) -> dict[str, str]:
    """Map each observed or declared behaviour's lookup key to its written name."""
    observed = [execution.behaviour for execution in experiment.executions]
    names: dict[str, str] = {}
    for behaviour in observed + list(experiment.behaviours):
        key = behaviour.strip().lower()
        if key:
            names.setdefault(key, behaviour.strip())
    return names


def _written(names: dict[str, str], keys: set[str]) -> str:
    """Render matched behaviours as they are written in the report."""
    return ", ".join(sorted(names[key] for key in keys))


def _service_rules(names: dict[str, str]) -> list[tuple[str, str]]:
    """Categories that come from service and tenant behaviours."""
    matches = []
    service = names.keys() & _SERVICE
    if service:
        matches.append((SERVICE_FUNCTION_CHAINING, f"service behaviours in the chain: {_written(names, service)}"))
    tenant = names.keys() & _VPN
    if tenant:
        matches.append((VPN, f"tenant decapsulation behaviours in the chain: {_written(names, tenant)}"))
    return matches


def _transport_rules(experiment: VerifiedExperiment, names: dict[str, str]) -> list[tuple[str, str]]:
    """Categories that come from how the path itself was expressed."""
    matches = []
    steering = (names.keys() & _ADJACENCY) | (names.keys() & _BINDING)
    if steering:
        matches.append((TRAFFIC_ENGINEERING, f"path-steering behaviours in the chain: {_written(names, steering)}"))
    elif experiment.policy.strip().lower() in _EXPLICIT_POLICIES:
        matches.append((TRAFFIC_ENGINEERING, f"the policy is declared as '{experiment.policy}'"))
    # Equal-cost spreading is an evidence claim, so it needs a passing rule.
    if experiment.rule_passed("observation_coverage"):
        shared = {entry.carrier for entry in experiment.ecmp_observations if entry.branch_count > 1}
        if shared:
            matches.append(
                (LOAD_BALANCING, f"a carrier was observed on several equal-cost branches: {', '.join(sorted(shared))}")
            )
    return matches


def _encoding_rules(experiment: VerifiedExperiment, names: dict[str, str]) -> list[tuple[str, str]]:
    """Categories that come from how the segment list was encoded."""
    micro = names.keys() & _USID
    shifts = experiment.confirmed_shifts
    if micro:
        reason = f"micro-segment behaviours in the chain: {_written(names, micro)}"
    elif shifts:
        reason = "the destination address was confirmed to be rewritten by NEXT-CSID shift"
    else:
        return []
    carried = (
        f"the segment list travelled in the destination address across {len(shifts)} confirmed shift(s)"
        if shifts
        else "the segment list is encoded in the destination address rather than in a routing header"
    )
    return [(USID, reason), (HEADER_COMPRESSION, carried)]


def _routing_rules(names: dict[str, str], matched: set[str]) -> list[tuple[str, str]]:
    """The fallback category for a chain that only reaches nodes."""
    transit = names.keys() & _TRANSIT
    if matched or not transit:
        return []
    return [(BASIC_ROUTING, f"only node-reaching behaviours in the chain: {_written(names, transit)}")]


def classify(experiment: VerifiedExperiment) -> Classification:
    """Classify one experiment into one or more program categories."""
    names = _named_behaviours(experiment)
    matches = _service_rules(names) + _transport_rules(experiment, names) + _encoding_rules(experiment, names)
    matches += _routing_rules(names, {category for category, _ in matches})
    if not matches:
        chain = ", ".join(sorted(names.values())) or "an empty chain"
        LOGGER.warning("%s: no classification rule matched %s", experiment.identifier, chain)
        return Classification(UNKNOWN, (UNKNOWN,), ("no classification rule matched the declared behaviours",))
    claimed = {category for category, _ in matches}
    ordered = tuple(category for category in _PRECEDENCE if category in claimed)
    LOGGER.debug("%s classified as %s", experiment.identifier, ", ".join(ordered))
    return Classification(ordered[0], ordered, tuple(reason for _, reason in matches))


# --------------------------------------------------------------------------
# the profile
# --------------------------------------------------------------------------


def _verdict(experiment: VerifiedExperiment) -> str:
    """How far verification got, in the three shapes Stage 4 can speak in."""
    if experiment.contradicted:
        return CONTRADICTED
    if experiment.verified:
        return VERIFIED
    return INCONCLUSIVE


def _rule_phrase(experiment: VerifiedExperiment, name: str) -> str:
    """Name a rule and the status Stage 3 gave it, for use inside a sentence."""
    outcome = experiment.rule(name)
    if outcome is None:
        return f"Stage 3 did not run the {name} rule"
    return f"Stage 3 recorded {name} as {outcome.status}"


def _confirmed_facts(experiment: VerifiedExperiment) -> list[str]:
    """What the report confirms happened to the packet."""
    facts = []
    for execution in experiment.confirmed_executions:
        if execution.role == "encap":
            facts.append(
                f"Outer IPv6 encapsulation added at {execution.node} ({execution.behaviour}); "
                f"destination address set to {execution.address_out}"
            )
    delivery = experiment.confirmed_delivery
    if delivery:
        facts.append(
            f"Outer encapsulation removed at {delivery.node} ({delivery.behaviour}); "
            f"inner packet delivered to {delivery.inner_destination}"
        )
    shifts = experiment.confirmed_shifts
    if shifts:
        nodes = ", ".join(shift.node for shift in shifts)
        facts.append(
            f"Destination address rewritten at {nodes} by NEXT-CSID shift, "
            f"advancing the segment list without an additional header"
        )
    elif experiment.rule_passed("destination_address") and experiment.carrier_progression:
        progression = " -> ".join(experiment.carrier_progression)
        facts.append(f"Destination address advanced through the observed progression {progression}")
    return facts


def _unconfirmed_facts(experiment: VerifiedExperiment) -> list[str]:
    """What the report records but does not establish."""
    facts = []
    confirmed = experiment.rule_passed("behaviour_execution")
    unconfirmed = [execution for execution in experiment.executions if not (confirmed and execution.passed)]
    if unconfirmed:
        listed = ", ".join(f"{execution.behaviour} at {execution.node}" for execution in unconfirmed)
        facts.append(f"Behaviour execution not confirmed for {listed}: {_rule_phrase(experiment, 'behaviour_execution')}")
    if experiment.carrier_shifts and not experiment.confirmed_shifts:
        nodes = ", ".join(shift.node for shift in experiment.carrier_shifts)
        facts.append(
            f"A destination-address rewrite is recorded at {nodes} but is not confirmed as a NEXT-CSID shift: "
            f"{_rule_phrase(experiment, 'destination_address')}"
        )
    delivery = experiment.terminal_delivery
    if delivery and experiment.confirmed_delivery is None:
        facts.append(
            f"Terminal delivery at {delivery.node} ({delivery.behaviour}) is recorded but not confirmed: "
            f"{_rule_phrase(experiment, 'path')}"
        )
    return facts


def _unobserved_facts(experiment: VerifiedExperiment) -> list[str]:
    """State plainly what the report says was never observed."""
    facts = []
    for observation in experiment.missing_observations:
        if observation.upper() == "SRH":
            facts.append(
                "SRH not observed: the verification report carries no SRH evidence, "
                "so segment list and Segments Left evolution are not characterised here"
            )
        else:
            facts.append(f"{observation} not observed: no evidence of it was collected")
    return facts


def _packet_behaviour(experiment: VerifiedExperiment) -> tuple[str, ...]:
    """Describe what happened to the packet, each line at its own confidence."""
    facts = _confirmed_facts(experiment) + _unconfirmed_facts(experiment) + _unobserved_facts(experiment)
    if not facts:
        LOGGER.warning("%s: no packet behaviour could be derived", experiment.identifier)
        facts = ["No packet transformation is recorded in the verification report"]
    return tuple(facts)


def _forwarding_behaviour(experiment: VerifiedExperiment, classification: Classification) -> str:
    """Describe the path the packet took, and how it was chosen."""
    path = " -> ".join(experiment.confirmed_path)
    if not path:
        if experiment.observed_path:
            recorded = " -> ".join(experiment.observed_path)
            return f"Path recorded but not confirmed: {recorded} ({_rule_phrase(experiment, 'path')})"
        return "No forwarding path is recorded in the verification report"
    if TRAFFIC_ENGINEERING in classification.categories:
        return f"Explicit forwarding path: {path}"
    if BASIC_ROUTING in classification.categories:
        return f"Shortest-path forwarding along: {path}"
    return f"Observed forwarding path: {path}"


def _programming_behaviour(experiment: VerifiedExperiment) -> str:
    """Describe how the behaviours composed into a program."""
    executions = experiment.confirmed_executions
    if not executions:
        if experiment.executions:
            return (
                f"{len(experiment.executions)} behaviour execution(s) are recorded but none is confirmed: "
                f"{_rule_phrase(experiment, 'behaviour_execution')}"
            )
        return "No behaviour execution is recorded in the verification report"
    chain = " -> ".join(experiment.behaviours) or "an undeclared chain"
    if experiment.confirmed_shifts:
        carrier = "encoded in the destination address"
    elif experiment.carrier_shifts:
        carrier = "with the segment encoding recorded but not confirmed"
    else:
        carrier = "encoded in the segment list"
    return (
        f"Sequential execution of {len(executions)} SRv6 behaviour instance(s) composing {chain}, "
        f"{carrier} and executed by the node that declares each segment"
    )


# --------------------------------------------------------------------------
# the research reading
# --------------------------------------------------------------------------


def _limit_clause(experiment: VerifiedExperiment) -> str:
    """State what the report says was not collected, or that nothing was."""
    if not experiment.missing_observations:
        return "no expected observation is recorded as missing"
    missing = " and ".join(experiment.missing_observations)
    return f"{missing} evidence was not collected, so no claim is made about it"


def _rule_names(outcomes: tuple[RuleOutcome, ...]) -> str:
    """List rules by name, for use inside a sentence."""
    return " and ".join(outcome.name for outcome in outcomes)


def _closing_reason(experiment: VerifiedExperiment) -> str:
    """Why Stage 3 closed the experiment where it did.

    The rules are named rather than quoted: their reasons are already carried
    beside their verdicts, and repeating them here only buries the sentence.
    """
    parts = []
    failed = experiment.rules_with(FAIL)
    if failed:
        parts.append(f"{_rule_names(failed)} reached FAIL")
    incomplete = experiment.rules_with(INCOMPLETE)
    if incomplete:
        clause = f"{_rule_names(incomplete)} could not be decided"
        if experiment.missing_observations:
            clause += f" - {' and '.join(experiment.missing_observations)} evidence was not collected"
        parts.append(clause)
    return "; ".join(parts) or "no rule recorded a blocking verdict"


def _status_sentence(experiment: VerifiedExperiment) -> str:
    """Describe how far verification got, in the report's own vocabulary."""
    if not experiment.rules:
        return f"The verification report carries no rule for {experiment.identifier}, which it closed as {experiment.status}."
    passing = ", ".join(outcome.name for outcome in experiment.rules_with(PASS)) or "no rule"
    if experiment.verified:
        return f"Stage 3 reached PASS on every rule ({passing})."
    return (
        f"Stage 3 reached PASS on {passing} and closed the experiment as {experiment.status}, "
        f"because {_closing_reason(experiment)}."
    )


def _research_finding(experiment: VerifiedExperiment, classification: Classification) -> str:
    """State, in one sentence, what the evidence establishes - or does not."""
    verdict = _verdict(experiment)
    chain = " -> ".join(experiment.behaviours) or "the declared chain"
    if verdict == CONTRADICTED:
        failing = _rule_names(experiment.rules_with(FAIL)) or "the experiment"
        return (
            f"The evidence contradicts the intended network program for {experiment.identifier}: "
            f"Stage 3 reached FAIL on {failing}, so no claim is made that {chain} executed as intended."
        )
    if not experiment.confirmed_executions:
        return (
            f"No behaviour execution is confirmed for {experiment.identifier}, so no network program is "
            f"described here; {_limit_clause(experiment)}."
        )
    reading = _MEANING.get(classification.primary, _MEANING[UNKNOWN])
    verb = "confirms" if verdict == VERIFIED else "supports"
    return (
        f"Verified evidence {verb} that {chain} executed as a composed network program realising {reading}; "
        f"{_limit_clause(experiment)}."
    )


def _mechanism_sentence(experiment: VerifiedExperiment) -> str:
    """Describe the forwarding mechanism the confirmed evidence shows."""
    confirmed = experiment.confirmed_shifts
    if confirmed:
        nodes = len({shift.node for shift in confirmed})
        return (
            f"At each of the {nodes} node(s) that rewrote the carrier, the destination address observed leaving "
            "the node is the NEXT-CSID shift of the address observed entering it, so the remainder of the program "
            "travelled with the packet instead of being installed per flow along the path."
        )
    recorded = experiment.carrier_shifts
    if recorded:
        nodes = len({shift.node for shift in recorded})
        return (
            f"A rewrite of the destination address is recorded at {nodes} node(s) but none of it is confirmed, "
            "so how the remainder of the program travelled is left open here."
        )
    return (
        "No rewrite of the destination address is recorded, so the segment list was not carried there; the "
        "program advanced by consuming one segment at each endpoint."
    )


def _grouped_executions(executions: tuple[BehaviourExecution, ...]) -> str:
    """Render executions as 'behaviour at node, node', in execution order."""
    order: list[str] = []
    nodes: dict[str, list[str]] = {}
    for execution in executions:
        if execution.behaviour not in nodes:
            order.append(execution.behaviour)
            nodes[execution.behaviour] = []
        nodes[execution.behaviour].append(execution.node)
    return "; ".join(f"{behaviour} at {', '.join(nodes[behaviour])}" for behaviour in order)


def _uncapitalised(text: str) -> str:
    """Lower the first letter only, so acronyms such as SRv6 survive."""
    return text[:1].lower() + text[1:] if text else text


def _research_insight(experiment: VerifiedExperiment, network_function: str) -> str:
    """Write the research paragraph for one characterized program."""
    if _verdict(experiment) == CONTRADICTED:
        failing = _rule_names(experiment.rules_with(FAIL)) or "no named rule"
        return (
            f"Stage 3 found that the observed execution contradicts the intended network program for "
            f"{experiment.identifier}: {failing} reached FAIL, and the reason recorded for each verdict is "
            f"carried beside it. The evidence therefore does not demonstrate the program, and this stage draws "
            f"no reading from it beyond recording the contradiction. {_status_sentence(experiment)}"
        )
    executions = experiment.confirmed_executions
    if not executions:
        return (
            f"No behaviour execution is confirmed for {experiment.identifier}, so the evidence does not "
            f"describe an executed network program. {_status_sentence(experiment)}"
        )
    path = " -> ".join(experiment.confirmed_path) or "a path the report does not confirm"
    return (
        f"The verification report confirms {len(executions)} behaviour execution(s) for "
        f"{experiment.identifier} - {_grouped_executions(executions)} - along the observed path {path}. "
        f"{_mechanism_sentence(experiment)} "
        f"The composition therefore demonstrates programmable forwarding through sequential execution of SRv6 "
        f"endpoint behaviours: the headend expressed the program, and each node executed only the behaviour bound "
        f"to its own segment, producing {_uncapitalised(network_function)}. "
        f"{_status_sentence(experiment)}"
    )


def characterize(experiment: VerifiedExperiment) -> NetworkProgramProfile:
    """Characterize one experiment as a network program profile.

    Args:
        experiment: the facts Stage 3 recorded about the experiment.

    Returns:
        The profile, with every field traceable to a fact in the report.
    """
    LOGGER.debug("characterizing %s", experiment.identifier)
    classification = classify(experiment)
    network_function = _NETWORK_FUNCTION.get(classification.primary, _NETWORK_FUNCTION[UNKNOWN])
    return NetworkProgramProfile(
        experiment=experiment.identifier,
        program_name=classification.program_name,
        policy=experiment.policy or "undeclared",
        behaviour_chain=experiment.behaviours,
        network_function=network_function,
        packet_behaviour=_packet_behaviour(experiment),
        forwarding_behaviour=_forwarding_behaviour(experiment, classification),
        programming_behaviour=_programming_behaviour(experiment),
        research_finding=_research_finding(experiment, classification),
        research_insight=_research_insight(experiment, network_function),
        verification_status=experiment.status,
        verdict=_verdict(experiment),
        rules=experiment.rules,
        classification=classification,
    )
