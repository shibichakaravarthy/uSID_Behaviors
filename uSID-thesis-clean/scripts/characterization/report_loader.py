#!/usr/bin/env python3

import logging
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

_SCRIPTS_ROOT = Path(__file__).resolve().parents[1]
if str(_SCRIPTS_ROOT) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_ROOT))

from common.documents import (  # noqa: E402  (path bootstrap must precede this)
    as_mapping,
    as_mapping_list,
    as_sequence,
    as_text,
    as_text_list,
    read_mapping,
)
# The four status words Stage 3 can give to a fact or a rule. Imported rather
# than re-declared: Stage 4's whole discipline is that it asserts nothing Stage 3
# did not conclude, which it cannot do if it keeps its own copy of Stage 3's
# vocabulary. See common/status.py.
from common.status import FAIL, INCOMPLETE, PASS, UNKNOWN  # noqa: E402,F401

LOGGER = logging.getLogger(__name__)

# The rules Stage 3 runs, in the order it reports them.
RULES = ("path", "destination_address", "srh_evolution", "behaviour_execution", "observation_coverage", "evidence_completeness")


class Stage4Error(Exception):
    """Base class for every error Stage 4 raises on purpose."""


class ReportLoadError(Stage4Error):
    """The verification report could not be read or parsed."""


class ReportSchemaError(Stage4Error):
    """The verification report parsed, but is not a verification report."""


class OutputError(Stage4Error):
    """An output document could not be written."""


# --------------------------------------------------------------------------
# defensive readers
# --------------------------------------------------------------------------


# These four names are kept as the module's own so the readers below stay
# readable, but the implementations are shared - Stage 3's evidence loader has
# the same job of reading a generated document that may have been hand-edited.
_mapping = as_mapping
_sequence = as_sequence
_text = as_text
_text_list = as_text_list
_mapping_list = as_mapping_list


# --------------------------------------------------------------------------
# the facts, each with the status Stage 3 gave it
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class RuleOutcome:
    """One Stage 3 verification rule: its verdict and the reason for it."""

    name: str
    status: str
    reason: str

    @property
    def passed(self):
        return self.status == PASS


@dataclass(frozen=True)
class BehaviourExecution:
    """One SRv6 behaviour observed executing at one node."""

    node: str
    behaviour: str
    role: str
    specification: str
    section: str
    status: str
    address_in: str
    address_out: str

    @property
    def passed(self):
        return self.status == PASS


@dataclass(frozen=True)
class CarrierShift:
    """One destination-address rewrite observed at a carrier-forwarding node."""

    node: str
    behaviour: str
    observed_in: str
    observed_out: str
    status: str

    @property
    def passed(self):
        return self.status == PASS


@dataclass(frozen=True)
class TerminalDelivery:
    """The end of the program: where the inner packet left the SRv6 domain."""

    node: str
    behaviour: str
    inner_destination: str
    status: str

    @property
    def passed(self):
        return self.status == PASS


@dataclass(frozen=True)
class EcmpObservation:
    """One carrier address and the equal-cost branches it was observed on."""

    group: str
    carrier: str
    branch_count: int


@dataclass(frozen=True)
class VerifiedExperiment:
    """Everything Stage 3 recorded about one experiment, and nothing else."""

    identifier: str
    policy: str
    headend: str
    status: str
    behaviours: tuple
    rules: tuple
    observed_path: tuple
    carrier_progression: tuple
    executions: tuple
    carrier_shifts: tuple
    terminal_delivery: Optional[TerminalDelivery]
    ecmp_observations: tuple
    missing_observations: tuple

    def rule(self, name):
        """The outcome of one rule, or None when the report does not carry it."""
        # Look through every rule and return the first one whose name matches.
        for outcome in self.rules:
            if outcome.name == name:
                return outcome
        return None

    def rule_passed(self, name):
        """True only when the report carries `name` and it reached PASS.

        Absence is not success: a rule Stage 3 never ran supports no assertion.
        """
        outcome = self.rule(name)
        if outcome is None:
            return False
        return outcome.passed

    def rules_with(self, status):
        """Every rule that reached `status`."""
        # Collect all rules whose status matches the one asked for.
        matching = []
        for outcome in self.rules:
            if outcome.status == status:
                matching.append(outcome)
        return tuple(matching)

    @property
    def verified(self):
        """True when the experiment closed at PASS with no rule saying otherwise."""
        if self.status != PASS:
            return False
        if len(self.rules_with(FAIL)) > 0:
            return False
        if len(self.rules_with(INCOMPLETE)) > 0:
            return False
        return True

    @property
    def contradicted(self):
        """True when the evidence contradicts the plan somewhere."""
        if self.status == FAIL:
            return True
        if len(self.rules_with(FAIL)) > 0:
            return True
        return False

    @property
    def confirmed_executions(self):
        """The executions Stage 4 may state as fact."""
        if not self.rule_passed("behaviour_execution"):
            return ()
        # Keep only the executions that themselves passed.
        confirmed = []
        for execution in self.executions:
            if execution.passed:
                confirmed.append(execution)
        return tuple(confirmed)

    @property
    def confirmed_shifts(self):
        """The carrier rewrites Stage 4 may state as fact."""
        if not self.rule_passed("destination_address"):
            return ()
        # Keep only the carrier shifts that themselves passed.
        confirmed = []
        for shift in self.carrier_shifts:
            if shift.passed:
                confirmed.append(shift)
        return tuple(confirmed)

    @property
    def confirmed_delivery(self):
        """The terminal delivery Stage 4 may state as fact, when there is one."""
        delivery = self.terminal_delivery
        if delivery is None:
            return None
        if not delivery.passed:
            return None
        if not self.rule_passed("path"):
            return None
        return delivery

    @property
    def confirmed_path(self):
        """The forwarding path Stage 4 may state as fact."""
        if self.rule_passed("path"):
            return self.observed_path
        return ()


# --------------------------------------------------------------------------
# extraction
# --------------------------------------------------------------------------


def _evidence(verification, rule, context):
    """The evidence block of one verification rule, or an empty mapping."""
    block = _mapping(verification.get(rule), context + "." + rule)
    return _mapping(block.get("evidence"), context + "." + rule + ".evidence")


def _hops(text):
    """Split an 'a -> b -> c' hop sequence into its nodes."""
    # Split on the arrow, then trim each piece and drop the empty ones.
    hops = []
    for piece in text.split("->"):
        piece = piece.strip()
        if piece:
            hops.append(piece)
    return tuple(hops)


def _rules(verification, context):
    """Lift the verdict and reason of every rule the report carries."""
    outcomes = []
    for name in RULES:
        if name not in verification:
            LOGGER.debug("%s: rule %s is absent from the report", context, name)
            continue
        block = _mapping(verification.get(name), context + "." + name)
        status = _text(block.get("status"), context + "." + name + ".status", UNKNOWN)
        reason = _text(block.get("reason"), context + "." + name + ".reason", "no reason recorded")
        outcome = RuleOutcome(name=name, status=status, reason=reason)
        outcomes.append(outcome)
    return tuple(outcomes)


def _executions(verification, context):
    """Lift the behaviour executions Stage 3 examined."""
    evidence = _evidence(verification, "behaviour_execution", context)
    executions = []
    for entry in _mapping_list(evidence.get("executions"), context + ".executions"):
        observed_in = _mapping(entry.get("observed_in"), context + ".observed_in")
        observed_out = _mapping(entry.get("observed_out"), context + ".observed_out")
        execution = BehaviourExecution(
            node=_text(entry.get("node"), context + ".node", "unnamed node"),
            behaviour=_text(entry.get("behaviour"), context + ".behaviour", "unnamed behaviour"),
            role=_text(entry.get("role"), context + ".role"),
            specification=_text(entry.get("specification"), context + ".specification"),
            section=_text(entry.get("section"), context + ".section"),
            status=_text(entry.get("status"), context + ".status", UNKNOWN),
            address_in=_text(observed_in.get("address"), context + ".observed_in.address"),
            address_out=_text(observed_out.get("address"), context + ".observed_out.address"),
        )
        executions.append(execution)
    return tuple(executions)


def _shifts(verification, context):
    """Lift the destination-address rewrites Stage 3 examined."""
    evidence = _evidence(verification, "destination_address", context)
    shifts = []
    for entry in _mapping_list(evidence.get("carrier_shifts"), context + ".carrier_shifts"):
        shift = CarrierShift(
            node=_text(entry.get("node"), context + ".node", "unnamed node"),
            behaviour=_text(entry.get("behaviour"), context + ".behaviour"),
            observed_in=_text(entry.get("observed_in"), context + ".observed_in"),
            observed_out=_text(entry.get("observed_out"), context + ".observed_out"),
            status=_text(entry.get("status"), context + ".status", UNKNOWN),
        )
        shifts.append(shift)
    return tuple(shifts)


def _terminal(verification, context):
    """Lift the terminal delivery, when the report records one."""
    evidence = _evidence(verification, "path", context)
    entry = _mapping(evidence.get("terminal_delivery"), context + ".terminal_delivery")
    if not entry:
        LOGGER.debug("%s: no terminal delivery recorded", context)
        return None
    return TerminalDelivery(
        node=_text(entry.get("node"), context + ".node", "unnamed node"),
        behaviour=_text(entry.get("behaviour"), context + ".behaviour"),
        inner_destination=_text(entry.get("inner_destination"), context + ".inner_destination"),
        status=_text(entry.get("status"), context + ".status", UNKNOWN),
    )


def _ecmp(verification, context):
    """Lift, per carrier, how many equal-cost branches carried it."""
    evidence = _evidence(verification, "observation_coverage", context)
    observations = []
    for group in _mapping_list(evidence.get("ecmp_alternatives"), context + ".ecmp_alternatives"):
        label = _text(group.get("group"), context + ".group", "unnamed group")
        for routed in _mapping_list(group.get("carriers_routed"), context + ".carriers_routed"):
            branches = _sequence(routed.get("branches"), context + ".branches")
            carrier = _text(routed.get("carrier"), context + ".carrier", "unnamed carrier")
            observation = EcmpObservation(group=label, carrier=carrier, branch_count=len(branches))
            observations.append(observation)
    return tuple(observations)


def _experiment(block, index):
    """Lift every fact Stage 4 uses out of one experiment block."""
    identifier = _text(block.get("experiment"), "experiments[" + str(index) + "]", "experiment-" + str(index + 1))
    verification = _mapping(block.get("verification"), identifier + ".verification")
    path = _evidence(verification, "path", identifier)
    destination = _evidence(verification, "destination_address", identifier)
    completeness = _evidence(verification, "evidence_completeness", identifier)
    return VerifiedExperiment(
        identifier=identifier,
        policy=_text(block.get("policy"), identifier + ".policy"),
        headend=_text(block.get("headend"), identifier + ".headend"),
        status=_text(block.get("status"), identifier + ".status", UNKNOWN),
        behaviours=_text_list(block.get("behaviours"), identifier + ".behaviours"),
        rules=_rules(verification, identifier),
        observed_path=_hops(_text(path.get("observed"), identifier + ".path.observed")),
        carrier_progression=_text_list(destination.get("observed_progression"), identifier + ".progression"),
        executions=_executions(verification, identifier),
        carrier_shifts=_shifts(verification, identifier),
        terminal_delivery=_terminal(verification, identifier),
        ecmp_observations=_ecmp(verification, identifier),
        missing_observations=_text_list(completeness.get("missing"), identifier + ".missing"),
    )


def load_document(path):
    """Read `path` and return its root mapping.

    Raises:
        ReportLoadError: the file is missing, unreadable, or not valid YAML.
        ReportSchemaError: the file parsed but its root is not a mapping.
    """
    LOGGER.debug("reading %s", path)
    return read_mapping(
        path,
        "verification report",
        error=ReportLoadError,
        schema_error=ReportSchemaError,
    )


def extract_experiments(document):
    """Lift every experiment out of the verification report, in report order.

    Raises:
        ReportSchemaError: the document declares no experiment to characterize.
    """
    blocks = _mapping_list(document.get("experiments"), "experiments")
    if not blocks:
        raise ReportSchemaError("the verification report declares no experiments to characterize")
    # Turn each raw experiment block into a VerifiedExperiment, keeping the order.
    experiments = []
    index = 0
    for block in blocks:
        experiments.append(_experiment(block, index))
        index = index + 1
    LOGGER.info("read %d experiment(s) from the verification report", len(experiments))
    return tuple(experiments)


def source_status(document):
    """The overall status Stage 3 recorded, when it recorded one."""
    summary = _mapping(document.get("summary"), "summary")
    return _text(summary.get("status"), "summary.status", UNKNOWN)