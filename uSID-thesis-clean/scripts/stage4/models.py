#!/usr/bin/env python3
"""Stage 4 - the records the characterizer moves between its steps.

Two families live here. `VerifiedExperiment` and its parts hold facts lifted
out of the Stage 3 report; nothing is added to them and nothing is inferred.
`Classification` and `NetworkProgramProfile` hold what Stage 4 derives from
those facts, and every field of theirs can be traced back to one of them.
"""

from __future__ import annotations

from dataclasses import dataclass

PASS = "PASS"
FAIL = "FAIL"
INCOMPLETE = "INCOMPLETE"


@dataclass(frozen=True)
class BehaviourExecution:
    """One SRv6 behaviour observed executing at one node."""

    node: str
    behaviour: str
    role: str
    specification: str
    section: str
    sid: str
    status: str
    address_in: str
    address_out: str
    bound_adjacency: str


@dataclass(frozen=True)
class CarrierShift:
    """One destination-address rewrite observed at a carrier-forwarding node."""

    node: str
    behaviour: str
    active_usid: str
    observed_in: str
    observed_out: str
    status: str


@dataclass(frozen=True)
class TerminalDelivery:
    """The end of the program: where the inner packet left the SRv6 domain."""

    node: str
    behaviour: str
    inner_destination: str
    status: str


@dataclass(frozen=True)
class EcmpObservation:
    """One carrier address and the equal-cost branches it was observed on."""

    group: str
    carrier: str
    branch_count: int


@dataclass(frozen=True)
class VerifiedExperiment:
    """Everything Stage 3 verified about one experiment, and nothing else."""

    identifier: str
    policy: str
    headend: str
    status: str
    behaviours: tuple[str, ...]
    rule_status: tuple[tuple[str, str], ...]
    observed_path: tuple[str, ...]
    carrier_progression: tuple[str, ...]
    executions: tuple[BehaviourExecution, ...]
    carrier_shifts: tuple[CarrierShift, ...]
    terminal_delivery: TerminalDelivery | None
    ecmp_observations: tuple[EcmpObservation, ...]
    missing_observations: tuple[str, ...]

    @property
    def verified(self) -> bool:
        """True when Stage 3 reached PASS on every rule of this experiment."""
        return self.status == PASS

    @property
    def passing_rules(self) -> tuple[str, ...]:
        """The names of the rules that reached PASS."""
        return tuple(rule for rule, status in self.rule_status if status == PASS)


@dataclass(frozen=True)
class Classification:
    """The category or categories the verified behaviour chain falls into."""

    primary: str
    categories: tuple[str, ...]
    rationale: tuple[str, ...]


@dataclass(frozen=True)
class NetworkProgramProfile:
    """The structured description of one executed SRv6 network program."""

    experiment: str
    program_name: str
    policy: str
    behaviour_chain: tuple[str, ...]
    network_function: str
    packet_behaviour: tuple[str, ...]
    forwarding_behaviour: str
    programming_behaviour: str
    research_finding: str
    verification_status: str
    verified: bool
    classification: Classification
