#!/usr/bin/env python3
"""Stage 4 - construction of the Network Program Profile.

Each field of the profile is a sentence about something Stage 3 verified. Where
the report records that an observation was never collected, the profile says so
rather than filling the gap: a program whose SRH was never captured is described
without reference to the SRH.
"""

from __future__ import annotations

import logging
from datetime import datetime
from typing import Any

import behaviour_classifier as classifier
from models import Classification, NetworkProgramProfile, VerifiedExperiment

LOGGER = logging.getLogger(__name__)

_NETWORK_FUNCTION = {
    classifier.SERVICE_FUNCTION_CHAINING: "Ordered traversal of service instances",
    classifier.VPN: "Tenant traffic delivery across a shared SRv6 core",
    classifier.TRAFFIC_ENGINEERING: "Explicit path steering",
    classifier.LOAD_BALANCING: "Distribution of traffic across equal-cost branches",
    classifier.USID: "Compressed segment list forwarding",
    classifier.HEADER_COMPRESSION: "Compressed segment list forwarding",
    classifier.BASIC_ROUTING: "Shortest-path forwarding towards a node segment",
    classifier.UNKNOWN: "Not determined from the verified evidence",
}


def _network_function(classification: Classification) -> str:
    """Name the function the program performed, from its primary category."""
    return _NETWORK_FUNCTION.get(classification.primary, _NETWORK_FUNCTION[classifier.UNKNOWN])


def _encapsulation_facts(experiment: VerifiedExperiment) -> list[str]:
    """What the report records about entering and leaving the SRv6 domain."""
    facts = []
    for execution in experiment.executions:
        if execution.role == "encap":
            facts.append(
                f"Outer IPv6 encapsulation added at {execution.node} ({execution.behaviour}); "
                f"destination address set to {execution.address_out}"
            )
    delivery = experiment.terminal_delivery
    if delivery:
        facts.append(
            f"Outer encapsulation removed at {delivery.node} ({delivery.behaviour}); "
            f"inner packet delivered to {delivery.inner_destination}"
        )
    return facts


def _rewrite_facts(experiment: VerifiedExperiment) -> list[str]:
    """What the report records about the destination address in transit."""
    shifts = [shift for shift in experiment.carrier_shifts if shift.status == "PASS"]
    if shifts:
        nodes = ", ".join(shift.node for shift in shifts)
        return [
            f"Destination address rewritten at {nodes} by NEXT-CSID shift, "
            f"advancing the segment list without an additional header"
        ]
    if experiment.carrier_progression:
        progression = " -> ".join(experiment.carrier_progression)
        return [f"Destination address advanced through the observed progression {progression}"]
    return []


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
    """Describe what happened to the packet, using verified facts only."""
    facts = _encapsulation_facts(experiment) + _rewrite_facts(experiment) + _unobserved_facts(experiment)
    if not facts:
        LOGGER.warning("%s: no packet behaviour could be derived", experiment.identifier)
        facts = ["No packet transformation is recorded in the verification report"]
    return tuple(facts)


def _forwarding_behaviour(experiment: VerifiedExperiment, classification: Classification) -> str:
    """Describe the path the packet took, and how it was chosen."""
    path = " -> ".join(experiment.observed_path)
    if not path:
        return "No forwarding path is recorded in the verification report"
    if classifier.TRAFFIC_ENGINEERING in classification.categories:
        return f"Explicit forwarding path: {path}"
    if classifier.BASIC_ROUTING in classification.categories:
        return f"Shortest-path forwarding along: {path}"
    return f"Observed forwarding path: {path}"


def _programming_behaviour(experiment: VerifiedExperiment) -> str:
    """Describe how the behaviours composed into a program."""
    executions = len(experiment.executions)
    if not executions:
        return "No behaviour execution is recorded in the verification report"
    chain = " -> ".join(experiment.behaviours) or "an undeclared chain"
    carrier = "encoded in the destination address" if experiment.carrier_shifts else "encoded in the segment list"
    return (
        f"Sequential execution of {executions} SRv6 behaviour instance(s) composing {chain}, "
        f"{carrier} and executed by the node that declares each segment"
    )


def build_profile(experiment: VerifiedExperiment, classification: Classification) -> NetworkProgramProfile:
    """Build the profile of one executed network program.

    Args:
        experiment: the facts Stage 3 verified about the experiment.
        classification: the categories the behaviour chain fell into.

    Returns:
        The profile, with `research_finding` left empty for the insight step.
    """
    LOGGER.debug("building profile for %s", experiment.identifier)
    return NetworkProgramProfile(
        experiment=experiment.identifier,
        program_name=classifier.program_name(classification),
        policy=experiment.policy or "undeclared",
        behaviour_chain=experiment.behaviours,
        network_function=_network_function(classification),
        packet_behaviour=_packet_behaviour(experiment),
        forwarding_behaviour=_forwarding_behaviour(experiment, classification),
        programming_behaviour=_programming_behaviour(experiment),
        research_finding="",
        verification_status=experiment.status,
        verified=experiment.verified,
        classification=classification,
    )


def profile_to_document(profile: NetworkProgramProfile) -> dict[str, Any]:
    """Render one profile as the mapping written to the profile document."""
    return {
        "experiment": profile.experiment,
        "program_name": profile.program_name,
        "verified": profile.verified,
        "verification_status": profile.verification_status,
        "classification": list(profile.classification.categories),
        "policy": profile.policy,
        "behaviour_chain": list(profile.behaviour_chain),
        "network_function": profile.network_function,
        "packet_behaviour": list(profile.packet_behaviour),
        "forwarding_behaviour": profile.forwarding_behaviour,
        "programming_behaviour": profile.programming_behaviour,
        "research_finding": profile.research_finding,
        "classification_rationale": list(profile.classification.rationale),
    }


def build_document(
    profiles: tuple[NetworkProgramProfile, ...],
    source: str,
    source_status: str,
) -> dict[str, Any]:
    """Assemble the complete `network_program_profile.yaml` document."""
    verified = [profile for profile in profiles if profile.verified]
    return {
        "network_program_profile": {
            "stage": "Stage 4 - Network Program Characterization",
            "produced_by": "scripts/stage4/main.py",
            "input": source,
            "generated": datetime.now().astimezone().isoformat(timespec="seconds"),
            "source_status": source_status,
            "note": "Every field restates a fact verified in Stage 3. Nothing here re-verifies it.",
        },
        "summary": {
            "programs": len(profiles),
            "fully_verified": len(verified),
            "classifications": sorted({profile.program_name for profile in profiles}),
        },
        "programs": [profile_to_document(profile) for profile in profiles],
    }
