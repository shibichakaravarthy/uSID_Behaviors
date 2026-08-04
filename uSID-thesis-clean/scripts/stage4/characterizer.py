#!/usr/bin/env python3
"""Stage 4 - the characterization pipeline.

    verification_report.yaml -> network_program_profile.yaml + characterization_report.md

The pipeline runs in one direction and reads one document:

    load report -> extract verified facts -> classify behaviour -> build profile
                -> generate insight -> generate report

Extraction is the only step that touches the Stage 3 schema, and it lifts facts
without judging them: a rule that did not reach PASS is carried through with its
status attached, so every later step can see how far verification actually got.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, replace
from typing import Any

import behaviour_classifier as classifier
import insight_generator as insight
import profile_builder as builder
import report_generator as reporter
import utils
from models import (
    BehaviourExecution,
    CarrierShift,
    EcmpObservation,
    NetworkProgramProfile,
    TerminalDelivery,
    VerifiedExperiment,
)

LOGGER = logging.getLogger(__name__)

_RULES = ("path", "destination_address", "behaviour_execution", "observation_coverage", "evidence_completeness")


@dataclass(frozen=True)
class CharacterizationResult:
    """What one run of the pipeline produced."""

    profiles: tuple[NetworkProgramProfile, ...]
    document: dict[str, Any]
    markdown: str


def _evidence(verification: dict[str, Any], rule: str, context: str) -> dict[str, Any]:
    """The evidence block of one verification rule, or an empty mapping."""
    block = utils.as_mapping(verification.get(rule), f"{context}.{rule}")
    return utils.as_mapping(block.get("evidence"), f"{context}.{rule}.evidence")


def _hops(text: str) -> tuple[str, ...]:
    """Split an 'a -> b -> c' hop sequence into its nodes."""
    return tuple(hop.strip() for hop in text.split("->") if hop.strip())


def _extract_executions(verification: dict[str, Any], context: str) -> tuple[BehaviourExecution, ...]:
    """Lift the behaviour executions Stage 3 observed."""
    evidence = _evidence(verification, "behaviour_execution", context)
    executions = []
    for entry in utils.mapping_list(evidence.get("executions"), f"{context}.executions"):
        observed_in = utils.as_mapping(entry.get("observed_in"), f"{context}.observed_in")
        observed_out = utils.as_mapping(entry.get("observed_out"), f"{context}.observed_out")
        executions.append(
            BehaviourExecution(
                node=utils.as_text(entry.get("node"), f"{context}.node", "unnamed node"),
                behaviour=utils.as_text(entry.get("behaviour"), f"{context}.behaviour", "unnamed behaviour"),
                role=utils.as_text(entry.get("role"), f"{context}.role"),
                specification=utils.as_text(entry.get("specification"), f"{context}.specification"),
                section=utils.as_text(entry.get("section"), f"{context}.section"),
                sid=utils.as_text(entry.get("sid"), f"{context}.sid"),
                status=utils.as_text(entry.get("status"), f"{context}.status", "UNKNOWN"),
                address_in=utils.as_text(observed_in.get("address"), f"{context}.observed_in.address"),
                address_out=utils.as_text(observed_out.get("address"), f"{context}.observed_out.address"),
                bound_adjacency=utils.as_text(entry.get("bound_adjacency"), f"{context}.bound_adjacency"),
            )
        )
    return tuple(executions)


def _extract_shifts(verification: dict[str, Any], context: str) -> tuple[CarrierShift, ...]:
    """Lift the destination-address rewrites Stage 3 observed."""
    evidence = _evidence(verification, "destination_address", context)
    shifts = []
    for entry in utils.mapping_list(evidence.get("carrier_shifts"), f"{context}.carrier_shifts"):
        shifts.append(
            CarrierShift(
                node=utils.as_text(entry.get("node"), f"{context}.node", "unnamed node"),
                behaviour=utils.as_text(entry.get("behaviour"), f"{context}.behaviour"),
                active_usid=utils.as_text(entry.get("active_usid"), f"{context}.active_usid"),
                observed_in=utils.as_text(entry.get("observed_in"), f"{context}.observed_in"),
                observed_out=utils.as_text(entry.get("observed_out"), f"{context}.observed_out"),
                status=utils.as_text(entry.get("status"), f"{context}.status", "UNKNOWN"),
            )
        )
    return tuple(shifts)


def _extract_terminal(verification: dict[str, Any], context: str) -> TerminalDelivery | None:
    """Lift the terminal delivery, when the report records one."""
    evidence = _evidence(verification, "path", context)
    entry = utils.as_mapping(evidence.get("terminal_delivery"), f"{context}.terminal_delivery")
    if not entry:
        LOGGER.debug("%s: no terminal delivery recorded", context)
        return None
    return TerminalDelivery(
        node=utils.as_text(entry.get("node"), f"{context}.node", "unnamed node"),
        behaviour=utils.as_text(entry.get("behaviour"), f"{context}.behaviour"),
        inner_destination=utils.as_text(entry.get("inner_destination"), f"{context}.inner_destination"),
        status=utils.as_text(entry.get("status"), f"{context}.status", "UNKNOWN"),
    )


def _extract_ecmp(verification: dict[str, Any], context: str) -> tuple[EcmpObservation, ...]:
    """Lift, per carrier, how many equal-cost branches carried it."""
    evidence = _evidence(verification, "observation_coverage", context)
    observations = []
    for group in utils.mapping_list(evidence.get("ecmp_alternatives"), f"{context}.ecmp_alternatives"):
        label = utils.as_text(group.get("group"), f"{context}.group", "unnamed group")
        for routed in utils.mapping_list(group.get("carriers_routed"), f"{context}.carriers_routed"):
            branches = utils.as_sequence(routed.get("branches"), f"{context}.branches")
            carrier = utils.as_text(routed.get("carrier"), f"{context}.carrier", "unnamed carrier")
            observations.append(EcmpObservation(group=label, carrier=carrier, branch_count=len(branches)))
    return tuple(observations)


def _extract_experiment(block: dict[str, Any], index: int) -> VerifiedExperiment:
    """Lift every verified fact Stage 4 uses out of one experiment block."""
    identifier = utils.as_text(block.get("experiment"), f"experiments[{index}]", f"experiment-{index + 1}")
    verification = utils.as_mapping(block.get("verification"), f"{identifier}.verification")
    path = _evidence(verification, "path", identifier)
    destination = _evidence(verification, "destination_address", identifier)
    completeness = _evidence(verification, "evidence_completeness", identifier)
    statuses = tuple(
        (rule, utils.as_text(utils.as_mapping(verification.get(rule), rule).get("status"), rule, "ABSENT"))
        for rule in _RULES
        if rule in verification
    )
    return VerifiedExperiment(
        identifier=identifier,
        policy=utils.as_text(block.get("policy"), f"{identifier}.policy"),
        headend=utils.as_text(block.get("headend"), f"{identifier}.headend"),
        status=utils.as_text(block.get("status"), f"{identifier}.status", "UNKNOWN"),
        behaviours=utils.text_list(block.get("behaviours"), f"{identifier}.behaviours"),
        rule_status=statuses,
        observed_path=_hops(utils.as_text(path.get("observed"), f"{identifier}.path.observed")),
        carrier_progression=utils.text_list(destination.get("observed_progression"), f"{identifier}.progression"),
        executions=_extract_executions(verification, identifier),
        carrier_shifts=_extract_shifts(verification, identifier),
        terminal_delivery=_extract_terminal(verification, identifier),
        ecmp_observations=_extract_ecmp(verification, identifier),
        missing_observations=utils.text_list(completeness.get("missing"), f"{identifier}.missing"),
    )


def extract_verified_facts(document: dict[str, Any]) -> tuple[VerifiedExperiment, ...]:
    """Lift every experiment out of the verification report.

    Args:
        document: the parsed verification report.

    Returns:
        One record per experiment, in report order.

    Raises:
        ReportSchemaError: the document declares no experiment to characterize.
    """
    blocks = utils.mapping_list(document.get("experiments"), "experiments")
    if not blocks:
        raise utils.ReportSchemaError("the verification report declares no experiments to characterize")
    experiments = tuple(_extract_experiment(block, index) for index, block in enumerate(blocks))
    LOGGER.info("extracted %d experiment(s) from the verification report", len(experiments))
    return experiments


def _characterize_one(experiment: VerifiedExperiment) -> tuple[NetworkProgramProfile, str]:
    """Run classify -> build -> insight for one experiment."""
    classification = classifier.classify(experiment)
    profile = builder.build_profile(experiment, classification)
    profile = replace(profile, research_finding=insight.research_finding(experiment, classification))
    return profile, insight.research_insight(experiment, profile)


def _source_status(document: dict[str, Any]) -> str:
    """The overall status Stage 3 recorded, when it recorded one."""
    summary = utils.as_mapping(document.get("summary"), "summary")
    return utils.as_text(summary.get("status"), "summary.status", "UNKNOWN")


def characterize(document: dict[str, Any], source: str) -> CharacterizationResult:
    """Characterize every experiment in a verification report.

    Args:
        document: the parsed verification report.
        source: the report's path, recorded in the outputs for traceability.

    Returns:
        The profile document and the Markdown report.

    Raises:
        ReportSchemaError: the report carries nothing that can be characterized.
    """
    experiments = extract_verified_facts(document)
    programs = [_characterize_one(experiment) for experiment in experiments]
    profiles = tuple(profile for profile, _ in programs)
    profile_document = builder.build_document(profiles, source, _source_status(document))
    metadata = profile_document["network_program_profile"]
    markdown = reporter.render_report(programs, metadata)
    LOGGER.info("characterized %d network program(s)", len(profiles))
    return CharacterizationResult(profiles=profiles, document=profile_document, markdown=markdown)
