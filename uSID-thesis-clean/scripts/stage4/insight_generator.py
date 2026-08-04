#!/usr/bin/env python3
"""Stage 4 - the research reading of a verified program.

The paragraph produced here is the only place in the framework where evidence is
given a meaning, and it stays inside what the evidence supports: it counts what
executed, names the mechanism the report shows, and states the limit imposed by
whatever the report says was never collected. It draws no conclusion about
performance, scalability, or intent, because no stage measured those.
"""

from __future__ import annotations

import logging

import behaviour_classifier as classifier
from models import Classification, NetworkProgramProfile, VerifiedExperiment

LOGGER = logging.getLogger(__name__)

_MEANING = {
    classifier.SERVICE_FUNCTION_CHAINING: "an ordered service chain expressed as a segment list",
    classifier.VPN: "tenant traffic carried across a shared core and delivered by a decapsulation segment",
    classifier.TRAFFIC_ENGINEERING: "a path chosen at the headend rather than by hop-by-hop routing alone",
    classifier.LOAD_BALANCING: "traffic spread over equal-cost branches beneath a single segment list",
    classifier.USID: "a segment list carried inside the destination address",
    classifier.HEADER_COMPRESSION: "a segment list carried inside the destination address",
    classifier.BASIC_ROUTING: "reachability to a node segment without additional steering",
    classifier.UNKNOWN: "a behaviour chain the classifier does not recognise",
}


def _grouped_executions(experiment: VerifiedExperiment) -> list[str]:
    """Render executions as 'behaviour at node, node', in execution order."""
    order: list[str] = []
    nodes: dict[str, list[str]] = {}
    for execution in experiment.executions:
        if execution.behaviour not in nodes:
            order.append(execution.behaviour)
            nodes[execution.behaviour] = []
        nodes[execution.behaviour].append(execution.node)
    return [f"{behaviour} at {', '.join(nodes[behaviour])}" for behaviour in order]


def _limit_clause(experiment: VerifiedExperiment) -> str:
    """State what the report says was not collected, or that nothing was."""
    if not experiment.missing_observations:
        return "no expected observation is recorded as missing"
    missing = " and ".join(experiment.missing_observations)
    return f"{missing} evidence was not collected, so no claim is made about it"


def research_finding(experiment: VerifiedExperiment, classification: Classification) -> str:
    """State, in one sentence, what the verified evidence establishes.

    Args:
        experiment: the facts Stage 3 verified about the experiment.
        classification: the categories the behaviour chain fell into.

    Returns:
        A single sentence for the `research_finding` field of the profile.
    """
    if not experiment.executions:
        LOGGER.warning("%s: the report records no executed behaviour", experiment.identifier)
        return (
            f"The verification report records no executed behaviour for {experiment.identifier}, "
            f"so no network program is described here; {_limit_clause(experiment)}."
        )
    chain = " -> ".join(experiment.behaviours) or "the declared chain"
    reading = _MEANING.get(classification.primary, _MEANING[classifier.UNKNOWN])
    verb = "confirms" if experiment.verified else "supports"
    LOGGER.debug("%s: research finding derived from %d execution(s)", experiment.identifier, len(experiment.executions))
    return (
        f"Verified evidence {verb} that {chain} executed as a composed network program realising {reading}; "
        f"{_limit_clause(experiment)}."
    )


def _mechanism_sentence(experiment: VerifiedExperiment) -> str:
    """Describe the forwarding mechanism the report actually shows."""
    if experiment.carrier_shifts:
        return (
            f"At each of the {len(experiment.carrier_shifts)} transit node(s) the destination address observed "
            "leaving the node is the NEXT-CSID shift of the address observed entering it, so the remainder of "
            "the program travelled with the packet instead of being installed per flow along the path."
        )
    return (
        "The segment list was carried in a routing header rather than in the destination address, "
        "so the program advanced by consuming segments at each endpoint."
    )


def _uncapitalised(text: str) -> str:
    """Lower the first letter only, so acronyms such as SRv6 survive."""
    return text[:1].lower() + text[1:] if text else text


def _status_sentence(experiment: VerifiedExperiment) -> str:
    """Describe how far verification got, in the report's own vocabulary."""
    rules = ", ".join(experiment.passing_rules) or "no rule"
    if experiment.verified:
        return f"Stage 3 reached PASS on every rule ({rules})."
    return (
        f"Stage 3 reached PASS on {rules} and closed the experiment as {experiment.status}, "
        f"because {_limit_clause(experiment)}."
    )


def research_insight(experiment: VerifiedExperiment, profile: NetworkProgramProfile) -> str:
    """Write the research paragraph for one characterized program.

    Args:
        experiment: the facts Stage 3 verified about the experiment.
        profile: the profile built from those facts.

    Returns:
        One paragraph of objective prose, with no claim beyond the evidence.
    """
    if not experiment.executions:
        return (
            f"No behaviour execution is recorded for {experiment.identifier}, so the evidence does not "
            f"describe an executed network program. {_status_sentence(experiment)}"
        )
    listed = "; ".join(_grouped_executions(experiment))
    path = " -> ".join(experiment.observed_path) or "an unrecorded path"
    return (
        f"The verification report records {len(experiment.executions)} behaviour execution(s) for "
        f"{experiment.identifier} - {listed} - along the observed path {path}. "
        f"{_mechanism_sentence(experiment)} "
        f"The composition therefore demonstrates programmable forwarding through sequential execution of SRv6 "
        f"endpoint behaviours: the headend expressed the program, and each node executed only the behaviour bound "
        f"to its own segment, producing {_uncapitalised(profile.network_function)}. "
        f"{_status_sentence(experiment)}"
    )
