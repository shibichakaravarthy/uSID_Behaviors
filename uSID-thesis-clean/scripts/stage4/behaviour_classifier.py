#!/usr/bin/env python3
"""Stage 4 - rule-based classification of a verified behaviour chain.

The rules read the behaviour names the experiment declared and the facts Stage 3
verified about them. They are deliberately literal: a category is claimed only
when a behaviour that defines it was observed executing, or when an observation
in the report states the property directly. Nothing is learned, weighted, or
guessed - an unrecognised chain classifies as Unknown rather than as the nearest
familiar thing.
"""

from __future__ import annotations

import logging

from models import Classification, VerifiedExperiment

LOGGER = logging.getLogger(__name__)

BASIC_ROUTING = "Basic Routing"
TRAFFIC_ENGINEERING = "Traffic Engineering"
VPN = "VPN"
SERVICE_FUNCTION_CHAINING = "Service Function Chaining"
HEADER_COMPRESSION = "Header Compression"
USID = "uSID"
LOAD_BALANCING = "Load Balancing"
UNKNOWN = "Unknown"

# Read top to bottom: the first category present becomes the primary one. Service
# and tenant semantics outrank transport semantics, which outrank the encoding.
_PRECEDENCE = (
    SERVICE_FUNCTION_CHAINING,
    VPN,
    TRAFFIC_ENGINEERING,
    LOAD_BALANCING,
    USID,
    HEADER_COMPRESSION,
    BASIC_ROUTING,
)

_TRANSIT = {"end", "un"}
_ADJACENCY = {"end.x", "ua", "uda"}
_VPN = {
    "end.dt4", "end.dt6", "end.dt46", "end.dx2", "end.dx2v", "end.dx2m",
    "end.dx4", "end.dx6", "udt4", "udt6", "udt46", "udx2", "udx4", "udx6",
}
_SERVICE = {"end.as", "end.ad", "end.am", "end.bm", "uas", "uad", "uam"}
_BINDING = {"end.b6.encaps", "end.b6.encaps.red", "ub6.encaps", "ub6.insert"}


def _key(behaviour: str) -> str:
    """Normalise a behaviour name for table lookup."""
    return behaviour.strip().lower()


def _is_usid(behaviour: str) -> bool:
    """True for the micro-segment (NEXT-CSID) flavour of a behaviour."""
    key = _key(behaviour)
    return key.startswith("u") and key not in {"unknown", ""}


def _executed(experiment: VerifiedExperiment) -> dict[str, str]:
    """Map each observed or declared behaviour's lookup key to its written name."""
    names = {}
    for behaviour in [execution.behaviour for execution in experiment.executions] + list(experiment.behaviours):
        key = _key(behaviour)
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
        matches.append((SERVICE_FUNCTION_CHAINING, f"service behaviours executed: {_written(names, service)}"))
    tenant = names.keys() & _VPN
    if tenant:
        matches.append((VPN, f"tenant decapsulation behaviours executed: {_written(names, tenant)}"))
    return matches


def _transport_rules(experiment: VerifiedExperiment, names: dict[str, str]) -> list[tuple[str, str]]:
    """Categories that come from how the path itself was expressed."""
    matches = []
    steering = (names.keys() & _ADJACENCY) | (names.keys() & _BINDING)
    if steering:
        matches.append((TRAFFIC_ENGINEERING, f"path-steering behaviours executed: {_written(names, steering)}"))
    elif experiment.policy.strip().lower() in {"explicit", "explicit path", "traffic engineering"}:
        matches.append((TRAFFIC_ENGINEERING, f"the policy is declared as '{experiment.policy}'"))
    shared = [entry for entry in experiment.ecmp_observations if entry.branch_count > 1]
    if shared:
        carriers = ", ".join(sorted({entry.carrier for entry in shared}))
        matches.append((LOAD_BALANCING, f"a carrier was observed on several equal-cost branches: {carriers}"))
    return matches


def _encoding_rules(experiment: VerifiedExperiment, names: dict[str, str]) -> list[tuple[str, str]]:
    """Categories that come from how the segment list was encoded."""
    micro = {key for key in names if _is_usid(key)}
    if not micro and not experiment.carrier_shifts:
        return []
    if micro:
        reason = f"micro-segment behaviours executed: {_written(names, micro)}"
    else:
        reason = "the destination address was rewritten by NEXT-CSID shift"
    shifts = len(experiment.carrier_shifts)
    return [
        (USID, reason),
        (HEADER_COMPRESSION, f"the segment list travelled in the destination address across {shifts} shift(s)"),
    ]


def _routing_rules(names: dict[str, str], matched: set[str]) -> list[tuple[str, str]]:
    """The fallback category for a chain that only reaches nodes."""
    transit = names.keys() & _TRANSIT
    if matched or not transit:
        return []
    return [(BASIC_ROUTING, f"only node-reaching behaviours executed: {_written(names, transit)}")]


def classify(experiment: VerifiedExperiment) -> Classification:
    """Classify one verified experiment into one or more program categories.

    Args:
        experiment: the facts Stage 3 verified about the experiment.

    Returns:
        The primary category, every category matched, and the reason for each.
    """
    names = _executed(experiment)
    matches = _service_rules(names) + _transport_rules(experiment, names) + _encoding_rules(experiment, names)
    matches += _routing_rules(names, {category for category, _ in matches})
    if not matches:
        chain = ", ".join(sorted(names.values())) or "an empty chain"
        LOGGER.warning("%s: no classification rule matched %s", experiment.identifier, chain)
        return Classification(UNKNOWN, (UNKNOWN,), ("no classification rule matched the verified behaviours",))
    ordered = tuple(category for category in _PRECEDENCE if category in {name for name, _ in matches})
    LOGGER.debug("%s classified as %s", experiment.identifier, ", ".join(ordered))
    return Classification(ordered[0], ordered, tuple(reason for _, reason in matches))


def program_name(classification: Classification) -> str:
    """Name the program after its primary category, qualified by its encoding."""
    if classification.primary in {UNKNOWN, USID, HEADER_COMPRESSION}:
        return classification.primary
    if USID in classification.categories:
        return f"{classification.primary} (uSID / NEXT-CSID encoding)"
    return classification.primary
