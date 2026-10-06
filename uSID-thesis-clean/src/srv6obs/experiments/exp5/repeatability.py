"""Experiment 5 — the repeatability layer over the Experiment 1 observation.

This module computes only *repeatability*.  It parses no packet, opens no
capture and reconstructs no execution event: every observed value it reads was
produced by the Experiment 1 pipeline and frozen in the run's own ``derived/``
tree, and every expected value it reads was produced by :mod:`srv6obs.expect`
from declared data before that run transmitted anything.  The two never meet
until :func:`compare_state` (§21).

The comparison unit is the pair (instruction, correlated probe).  A condition's
five repetitions each carry 100 probes through the same m instructions, so a
condition holds 5 x m x 100 independent instruction observations.  A metric
defined over runs (D_T, TC_j, SC_x,j) collapses the probe axis first, by
requiring the instruction to hold for **every** correlated probe of that run:
a run in which one probe out of a hundred deviated has not reproduced the
program, and averaging it to 0.99 would hide that.  The probe-level share is
reported beside every such metric so the collapse is never lossy in practice.

Nothing here decides PASS/FAIL (§Rule 12).  A parameter no evidence establishes
is ``U``; an expected component the model marks not-applicable leaves the
denominator entirely and is never read as a failure to observe.
"""

from __future__ import annotations

import collections
import ipaddress
import json
import math
import re
import statistics
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

import yaml

from srv6obs.core.csid import parse_active_da, policy_model
from srv6obs.policy import load_policy
from srv6obs.represent import load_allocation

REPO_ROOT = Path(__file__).resolve().parents[4]
E5_ROOT = REPO_ROOT / "results" / "EXP5"
RUNS_ROOT = E5_ROOT / "runs"

EXPERIMENT = "E5"
POLICIES = ("P01", "P02", "P03")
REPRESENTATIONS = ("classic", "usid")

# --- comparison outcomes ---------------------------------------------------
MATCH = "MATCH"
MISMATCH = "MISMATCH"
NOT_APPLICABLE = "NA"          # the declared model constrains nothing here
NOT_ESTABLISHED = "NO_EVIDENCE"  # constrained, but the run carries no evidence

#: The one forwarding basis that binds an interface to the instruction itself.
#: Published by ``catalogue/behaviours.yaml`` as ``transition.forwarding_basis``
#: and carried into every expected state, so this module reads the distinction
#: rather than deciding it.
ADJACENCY_BOUND = "adjacency bound to the local SID"

# --- observation classes (§11.5) -------------------------------------------
DIRECT = "D"
INFERABLE = "I"
UNAVAILABLE = "U"

#: The published meaning of each class.  A reader must be able to check a
#: classification against this rule, so it travels with the results.
CLASS_DEFINITIONS = {
    DIRECT: "directly observable: the parameter's value is read from collected "
            "evidence as it stands — a field carried by a captured frame, or a "
            "line of archived node state — with no inference step.",
    INFERABLE: "uniquely inferable: the parameter is not carried as such, but is "
               "uniquely determined by other collected evidence of this same run "
               "together with declared geometry (for example the active logical "
               "instruction, decoded from the observed Destination Address under "
               "the declared locator-block and per-behaviour LNFL values).",
    UNAVAILABLE: "unavailable: no evidence collected by this run establishes the "
                 "parameter. Never converted into an inference.",
}


# ---------------------------------------------------------------------------
# Corpus discovery
# ---------------------------------------------------------------------------

@dataclass
class RunRef:
    policy_id: str
    representation: str
    repetition: int
    run_dir: Path
    run_id: str
    admitted: bool
    validation: dict[str, Any] = field(default_factory=dict)

    @property
    def label(self) -> str:
        return f"R{self.repetition:02d}"

    @property
    def condition(self) -> str:
        return f"{self.policy_id}-{self.representation}"


def _json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text()) if path.is_file() else {}


def _yaml(path: Path) -> dict[str, Any]:
    return (yaml.safe_load(path.read_text()) or {}) if path.is_file() else {}


def _jsonl(path: Path) -> Iterable[dict[str, Any]]:
    if not path.is_file():
        return
    for line in path.read_text().splitlines():
        if line.strip():
            yield json.loads(line)


def discover_corpus() -> list[RunRef]:
    """Every E5 run on disk, with its admission decision.

    Membership is the declared rule of ``results/EXP5/campaign.json``: the run's
    own frozen ``run.yaml`` must say ``experiment: E5``.  A directory that says
    anything else is not relabelled, it is refused.
    """
    runs: list[RunRef] = []
    if not RUNS_ROOT.is_dir():
        return runs
    for policy_dir in sorted(RUNS_ROOT.iterdir()):
        if not policy_dir.is_dir():
            continue
        for representation_dir in sorted(policy_dir.iterdir()):
            if not representation_dir.is_dir():
                continue
            for run_dir in sorted(representation_dir.iterdir()):
                if not run_dir.is_dir() or not run_dir.name.startswith("R"):
                    continue
                document = _yaml(run_dir / "run.yaml")
                if str(document.get("experiment", "")).upper() not in ("E5", "EXP5"):
                    continue
                validation = _json(
                    E5_ROOT / "validation"
                    / f"post_{policy_dir.name}_{representation_dir.name}_{run_dir.name}.json")
                runs.append(RunRef(
                    policy_id=policy_dir.name,
                    representation=representation_dir.name,
                    repetition=int(run_dir.name[1:]),
                    run_dir=run_dir,
                    run_id=document.get("run_id", run_dir.name),
                    admitted=bool(validation.get("admitted")),
                    validation=validation,
                ))
    return runs


def conditions(runs: list[RunRef]) -> dict[tuple[str, str], list[RunRef]]:
    grouped: dict[tuple[str, str], list[RunRef]] = collections.defaultdict(list)
    for run in runs:
        grouped[(run.policy_id, run.representation)].append(run)
    for value in grouped.values():
        value.sort(key=lambda r: r.repetition)
    return dict(grouped)


# ---------------------------------------------------------------------------
# The expected trace  (tau_E) — declared, never derived from an observation
# ---------------------------------------------------------------------------

def _address(value: Any) -> str | None:
    """Canonical form of an IPv6 address, so two spellings compare equal."""
    if not isinstance(value, str) or not value:
        return None
    try:
        return str(ipaddress.IPv6Address(value))
    except ipaddress.AddressValueError:
        return None


def _groups_after_block(address: str, block_bits: int = 32) -> list[str]:
    """The non-zero 16-bit storage groups a uSID DA still carries.

    The address is expanded, the locator block removed, and the trailing all-zero
    groups (the padding a consumed carrier leaves behind) dropped.  These are
    wire storage units, not logical instruction boundaries: a 32-bit LNFL
    consumes two adjacent groups.
    """
    canonical = _address(address)
    if canonical is None:
        return []
    groups = ipaddress.IPv6Address(canonical).exploded.split(":")
    remainder = groups[block_bits // 16:]
    while remainder and remainder[-1] == "0000":
        remainder.pop()
    return [g.lstrip("0") or "0" for g in remainder]


@dataclass
class Instruction:
    """One declared instruction and the expected state it must produce."""
    index: int                 # j, 1-based, as the expected trace numbers it
    declared_order: int        # the engine's 0-based label on execution events
    node: str
    behaviour: str
    expected: dict[str, Any]
    forwarding_basis: str          # the catalogue's own basis for F_i
    egress_interface: str | None   # the bound adjacency, None when the instruction binds none
    forwarding_entry: str | None   # the address whose installed entry realises F_i


def load_expected(run: RunRef) -> tuple[dict[str, Any], list[Instruction]]:
    """tau_E and its instruction list, from the run's own frozen artefacts."""
    trace = _json(run.run_dir / "expected" / "expected_execution.json")
    deployment = _json(run.run_dir / "deployment_manifest.json")
    # Which instruction actually constrains an egress interface is decided by the
    # behaviour catalogue's own `forwarding_basis`, republished in each expected
    # state, and not by this module. Only ADJACENCY_BOUND names an interface: an
    # End.X binds one adjacency to its local SID, so the packet must leave on it.
    # End.DX6 declares a *next hop* and End.DT6 a *table*; for both, the egress is
    # whichever interface the routing lookup for that next hop or table resolves
    # to, which the program does not state. Reading the `dev` that iproute2
    # requires on the route command as though it were a bound adjacency reported
    # a mismatch at every End.DX6 in every run: the installed route reads
    # `... action End.DX6 nh6 fc00:1000:c210::2 dev eth1` while the topology gives
    # edge4:eth1 to the firewall and edge4:eth2 to ce2, which owns that next hop.
    # The packets left on eth2, correctly; the expectation was wrong.
    bound = {e["node"]: e.get("interface") for e in deployment.get("entries", [])}
    # The address whose installed forwarding entry realises F_i at each node: the
    # local SID for a behaviour node, and the steered destination for the headend.
    entry_address = {e["node"]: e.get("sid") for e in deployment.get("entries", [])}
    headend = deployment.get("headend_policy") or {}
    if headend.get("node"):
        entry_address.setdefault(headend["node"], headend.get("destination"))

    instructions: list[Instruction] = []
    for state in trace.get("states", []):
        if state.get("node") is None:
            continue  # X_0: the inner packet before the domain; not an instruction
        behaviour = (state.get("instruction") or {}).get("behaviour", "")
        basis = (state.get("forwarding_state") or {}).get("description", "")
        adjacency_bound = basis == ADJACENCY_BOUND
        instructions.append(Instruction(
            index=state["step"],
            declared_order=state["step"] - 1,
            node=state["node"],
            behaviour=behaviour,
            expected=state,
            forwarding_basis=basis,
            egress_interface=bound.get(state["node"]) if adjacency_bound else None,
            forwarding_entry=entry_address.get(state["node"]),
        ))
    return trace, instructions


def load_semantic_model(run: RunRef) -> dict[str, Any] | None:
    """Policy-aware uSID model used only to decode observed/expected DAs.

    The acquisitions predate explicit ``sid_geometry`` metadata in their
    frozen allocation.  Their frozen policy remains the declaration; the
    latest corrected allocation supplies only the missing geometry used by
    this final interpretation pass.
    """
    if run.representation != "usid":
        return None
    policy_path = run.run_dir / "inputs" / "policies" / f"{run.policy_id}.yaml"
    allocation_path = run.run_dir / "inputs" / "catalogue" / "sid_allocation.yaml"
    allocation = load_allocation(allocation_path)
    if not allocation.get("sid_geometry"):
        allocation = load_allocation(REPO_ROOT / "catalogue" / "sid_allocation.yaml")
    return policy_model(load_policy(policy_path).program(), allocation)


# ---------------------------------------------------------------------------
# The observed trace  (tau_r) — read back from frozen derived evidence
# ---------------------------------------------------------------------------

def observed_events(run: RunRef) -> dict[tuple[str, int], dict[str, Any]]:
    """The exercised execution event for each (probe, instruction) of this run.

    Forward direction only: a policy programs one direction, and a transition
    seen on the return path is a real observation but is not evidence about this
    program.  A declared node crossed a second time as a plain transit hop
    (``evidence_status == NOT_APPLICABLE``) is not the instruction's own
    execution and is kept out of this index — it is counted separately.
    """
    index: dict[tuple[str, int], dict[str, Any]] = {}
    for event in _jsonl(run.run_dir / "derived" / "execution_events.jsonl"):
        if event.get("traffic_direction") != "forward":
            continue
        if not event.get("behaviour_is_declared"):
            continue
        if event.get("evidence_status") == "NOT_APPLICABLE":
            continue  # transit crossing of a declared node, not the instruction
        key = (event.get("packet_correlation_id", ""), event.get("declared_order"))
        # A packet that genuinely exercises the same instruction twice would
        # collide here; the first crossing is the instruction's execution.
        index.setdefault(key, event)
    return index


def correlated_probes(run: RunRef) -> list[str]:
    """The forward-direction probes this run correlated across observation points."""
    seen: set[str] = set()
    for record in _jsonl(run.run_dir / "derived" / "observations.jsonl"):
        if record.get("traffic_direction") != "forward":
            continue
        if (record.get("probe") or {}).get("fingerprint_status") != "present":
            continue
        seen.add(record.get("packet_id", ""))
    return sorted(seen)


# ---------------------------------------------------------------------------
# Expected vs observed:  the state-variable comparison  (§11.3, §5)
# ---------------------------------------------------------------------------

#: The state variables compared at every instruction, in presentation order.
#: Which of them are constrained at a given instruction is decided per state by
#: the declared model, never by the observation.
STATE_VARIABLES = (
    "ipv6_destination",
    "segments_left",
    "hop_limit",
    "packet_length",
    "srh_presence",
    "active_sid",        # Classic: the segment the SRH says is active
    "active_csid",       # compatibility name: leading 16-bit storage group
    "carrier_state",     # number of non-zero 16-bit storage groups in the DA
    "logical_instruction",  # policy-aware instruction decoded from the DA
    "egress_interface",
)


def _outcome(status: str, expected: Any = None, observed: Any = None,
             note: str = "") -> dict[str, Any]:
    return {"status": status, "expected": expected, "observed": observed,
            "note": note}


def _state_field(state: dict[str, Any] | None, *path: str) -> Any:
    node: Any = state or {}
    for part in path:
        if not isinstance(node, dict):
            return None
        node = node.get(part)
    return node


def compare_state(instruction: Instruction, event: dict[str, Any],
                  representation: str,
                  semantic_model: dict[str, Any] | None = None
                  ) -> dict[str, dict[str, Any]]:
    """One instruction's expected state against one probe's observed transition.

    ``NA`` means the declared model constrains nothing here — a component it
    marked not-applicable or unconstrained.  ``NO_EVIDENCE`` means it does
    constrain the value and the run carries none.  The two are never merged:
    the first leaves the denominator, the second stays in it.
    """
    expected = instruction.expected
    before = event.get("state_before") or {}
    after = event.get("state_after") or {}
    result: dict[str, dict[str, Any]] = {}

    # --- d_i: the active Destination Address after the instruction ---------
    component = expected.get("ipv6_destination") or {}
    if component.get("status") == "declared":
        want = _address(component.get("value"))
        got = _address(_state_field(after, "transport", "destination_address"))
        result["ipv6_destination"] = _outcome(
            MATCH if (got is not None and got == want) else
            (NOT_ESTABLISHED if got is None else MISMATCH), want, got)
    else:
        result["ipv6_destination"] = _outcome(
            NOT_APPLICABLE, None, _address(_state_field(after, "transport",
                                                        "destination_address")),
            component.get("reason") or component.get("status", ""))

    # --- SL_i: Segments Left ----------------------------------------------
    component = expected.get("segments_left") or {}
    if component.get("status") == "declared":
        want = component.get("value")
        got = _state_field(after, "srh", "segments_left")
        result["segments_left"] = _outcome(
            MATCH if got == want else (NOT_ESTABLISHED if got is None else MISMATCH),
            want, got)
    else:
        result["segments_left"] = _outcome(
            NOT_APPLICABLE, None, _state_field(after, "srh", "segments_left"),
            "the declared model marks Segments Left not applicable at this step")

    # --- HL_i: the Hop Limit rule T_b states ------------------------------
    rule = (expected.get("hop_limit") or {}).get("rule")
    hl_before = _state_field(before, "transport", "hop_limit")
    hl_after = _state_field(after, "transport", "hop_limit")
    if rule == "DECREMENT":
        if hl_before is None or hl_after is None:
            result["hop_limit"] = _outcome(NOT_ESTABLISHED, "before - 1", None)
        else:
            result["hop_limit"] = _outcome(
                MATCH if hl_after == hl_before - 1 else MISMATCH,
                hl_before - 1, hl_after)
    elif rule == "UNCHANGED":
        result["hop_limit"] = _outcome(
            MATCH if (hl_after is not None and hl_after == hl_before) else
            (NOT_ESTABLISHED if hl_after is None else MISMATCH), hl_before, hl_after)
    else:
        result["hop_limit"] = _outcome(
            NOT_APPLICABLE, rule, hl_after,
            "the declared rule leaves the Hop Limit unconstrained at this step")

    # --- L_i: the packet-length rule --------------------------------------
    rule = (expected.get("packet_length") or {}).get("rule")
    len_before = _state_field(before, "transport", "packet_length")
    len_after = _state_field(after, "transport", "packet_length")
    if rule in ("GROWS", "SHRINKS", "UNCHANGED"):
        if len_before is None or len_after is None:
            result["packet_length"] = _outcome(NOT_ESTABLISHED, rule, None)
        else:
            holds = {"GROWS": len_after > len_before,
                     "SHRINKS": len_after < len_before,
                     "UNCHANGED": len_after == len_before}[rule]
            result["packet_length"] = _outcome(
                MATCH if holds else MISMATCH, f"{rule} from {len_before}", len_after)
    else:
        result["packet_length"] = _outcome(NOT_APPLICABLE, rule, len_after)

    # --- SRH_i: presence, and the segment list where one is declared -------
    component = expected.get("srh") or {}
    if component.get("status") == "declared":
        want = bool(component.get("present"))
        got = _state_field(after, "srh", "present")
        result["srh_presence"] = _outcome(
            MATCH if bool(got) == want else MISMATCH, want, bool(got))
    else:
        result["srh_presence"] = _outcome(NOT_APPLICABLE, None,
                                          _state_field(after, "srh", "present"))

    # --- the active instruction pointer, per representation ---------------
    # Classic carries it twice: as the Destination Address, and as the entry the
    # SRH's own Segments Left indexes. NEXT-CSID carries it once, inside the
    # Destination Address, and it is read back by decoding that address under
    # the declared carrier geometry. Reporting both under one name would hide
    # exactly the representation difference this experiment is asked about.
    if representation == "classic":
        segments = _state_field(after, "srh", "segment_list")
        segments_left = _state_field(after, "srh", "segments_left")
        want = _address((expected.get("ipv6_destination") or {}).get("value"))
        if want is None:
            result["active_sid"] = _outcome(NOT_APPLICABLE, None, None,
                                            "no segment is active after this step")
        elif isinstance(segments, list) and isinstance(segments_left, int) \
                and 0 <= segments_left < len(segments):
            got = _address(segments[segments_left])
            result["active_sid"] = _outcome(
                MATCH if got == want else MISMATCH, want, got,
                "read from SRH segment_list[Segments Left]")
        else:
            result["active_sid"] = _outcome(
                NOT_ESTABLISHED, want, None,
                "the observed SRH does not index an active segment at this step")
        result["active_csid"] = _outcome(NOT_APPLICABLE, None, None,
                                         "Classic SRv6 carries no compressed carrier group")
        result["carrier_state"] = _outcome(NOT_APPLICABLE, None, None,
                                           "Classic SRv6 carries no uSID carrier")
    else:
        want_groups = _groups_after_block(
            (expected.get("ipv6_destination") or {}).get("value") or "")
        observed_active = _state_field(after, "usid", "active_carrier_group_16bit")
        if observed_active is None:  # compatibility with pre-regeneration rows
            observed_active = _state_field(after, "usid", "active_microsid")
        if not want_groups:
            result["active_csid"] = _outcome(
                NOT_APPLICABLE, None, observed_active,
                "no non-zero 16-bit carrier group remains after this step")
        elif observed_active is None:
            result["active_csid"] = _outcome(NOT_ESTABLISHED, want_groups[0], None)
        else:
            got = str(observed_active).lstrip("0") or "0"
            result["active_csid"] = _outcome(
                MATCH if got == want_groups[0] else MISMATCH, want_groups[0], got,
                "leading 16-bit storage group decoded from the observed Destination Address")

        # c_i: how many 16-bit storage groups remain. Logical progress is the
        # separate policy-aware comparison below; both are independent of SL.
        component = expected.get("carrier_state") or {}
        if component.get("status") != "declared" or not want_groups:
            result["carrier_state"] = _outcome(
                NOT_APPLICABLE, None,
                _state_field(after, "usid", "carrier_groups_16bit_remaining"))
        else:
            got = _state_field(after, "usid", "carrier_groups_16bit_remaining")
            if got is None:  # compatibility with pre-regeneration rows
                got = _state_field(after, "usid", "remaining_microsids")
            result["carrier_state"] = _outcome(
                MATCH if got == len(want_groups) else
                (NOT_ESTABLISHED if got is None else MISMATCH),
                len(want_groups), got,
                "non-zero 16-bit storage groups still carried by the active DA; "
                "not a logical-instruction count")
        result["active_sid"] = _outcome(NOT_APPLICABLE, None, None,
                                         "NEXT-CSID carries no per-segment SID list")

        expected_logical = parse_active_da(
            (expected.get("ipv6_destination") or {}).get("value"),
            semantic_model) if semantic_model else None
        observed_index = _state_field(after, "usid", "logical_instruction_index")
        observed_name = _state_field(after, "usid", "logical_instruction")
        if expected_logical is None:
            result["logical_instruction"] = _outcome(
                NOT_APPLICABLE, None, observed_name,
                "no active SRv6 logical instruction remains after this step")
        elif observed_index is None:
            result["logical_instruction"] = _outcome(
                NOT_ESTABLISHED,
                expected_logical["logical_instruction_index"], None,
                "logical identity requires policy-aware decoding of the observed DA")
        else:
            result["logical_instruction"] = _outcome(
                MATCH if observed_index == expected_logical["logical_instruction_index"]
                else MISMATCH,
                expected_logical["logical_instruction_index"], observed_index,
                "DERIVED from DA plus frozen policy and authoritative 16/32-bit geometry")

    if representation == "classic":
        result["logical_instruction"] = _outcome(
            NOT_APPLICABLE, None, None,
            "Classic active instruction is already compared as a full SID")

    # --- FW_i: the egress the instruction bound ---------------------------
    if instruction.egress_interface:
        got = _state_field(event, "observed_at_after", "interface")
        result["egress_interface"] = _outcome(
            MATCH if got == instruction.egress_interface else
            (NOT_ESTABLISHED if got is None else MISMATCH),
            instruction.egress_interface, got,
            "the adjacency the controller bound to this local SID")
    else:
        result["egress_interface"] = _outcome(
            NOT_APPLICABLE, None, _state_field(event, "observed_at_after", "interface"),
            f"forwarding basis is {instruction.forwarding_basis!r}: the instruction "
            "binds no adjacency, so the egress is resolved by a routing lookup and "
            "is not constrained by the declared program. Its run-to-run agreement is "
            "reported as forwarding repeatability instead")
    return result


# ---------------------------------------------------------------------------
# Observation coverage:  D / I / U  (§11.5, §11.6)
# ---------------------------------------------------------------------------

def _forwarding_entry_archived(run: RunRef, instruction: Instruction) -> bool:
    """Whether this run archived the actual forwarding entry that realises F_i.

    Read from the frozen pre-window node-state archive, and matched on the
    address itself rather than on the word "seg6" appearing somewhere in the
    node's state: a node that carries any SRv6 route at all would satisfy that,
    and F_i is a claim about *this* instruction's entry. The route output spells
    the address in its own compressed form, so both sides are canonicalised.

    A miss is not filled in from the deployment manifest. The manifest is what
    the controller declared it installed, not an observation of the node (§Rule 3).
    """
    address = _address(instruction.forwarding_entry or "")
    root = run.run_dir / "raw" / "node_state" / "pre" / instruction.node
    if address is None or not root.is_dir():
        return False
    for path in sorted(root.glob("ip_route_show*")):
        try:
            text = path.read_text(errors="ignore")
        except OSError:
            continue
        for line in text.splitlines():
            if "seg6" not in line:
                continue
            destination = line.split(maxsplit=1)[0] if line.split() else ""
            if _address(destination.split("/", 1)[0]) == address:
                return True
    return False


def classify_parameters(instruction: Instruction, event: dict[str, Any] | None,
                        run: RunRef, entry_archived: bool) -> dict[str, str]:
    """The D/I/U class of every parameter tau_E requires at this instruction.

    N_req is the ``required_parameters`` list the expected model published for
    this state — computed from the declaration alone, and read here without ever
    consulting the expected *values* beside it.
    """
    required = [p["parameter"] for p in instruction.expected.get("required_parameters", [])]
    classes: dict[str, str] = {}
    after = (event or {}).get("state_after") or {}
    before = (event or {}).get("state_before") or {}

    for parameter in required:
        if event is None:
            classes[parameter] = UNAVAILABLE
            continue

        if parameter == "executing_node":
            basis = event.get("bracket_basis")
            classes[parameter] = (
                DIRECT if basis == "same_node" else
                INFERABLE if basis == "bracketed" else UNAVAILABLE)

        elif parameter == "ipv6_destination":
            classes[parameter] = (
                DIRECT if _state_field(after, "transport", "destination_address")
                is not None else UNAVAILABLE)

        elif parameter == "segments_left":
            classes[parameter] = (
                DIRECT if _state_field(after, "srh", "segments_left") is not None
                else UNAVAILABLE)

        elif parameter == "srh":
            classes[parameter] = (
                DIRECT if _state_field(after, "srh", "present") is not None
                else UNAVAILABLE)

        elif parameter == "hop_limit":
            classes[parameter] = (
                DIRECT if _state_field(after, "transport", "hop_limit") is not None
                and _state_field(before, "transport", "hop_limit") is not None
                else UNAVAILABLE)

        elif parameter == "packet_length":
            classes[parameter] = (
                DIRECT if _state_field(after, "transport", "packet_length") is not None
                and _state_field(before, "transport", "packet_length") is not None
                else UNAVAILABLE)

        elif parameter == "carrier_state":
            # Not carried as a field. The carrier is recovered by decoding the
            # observed Destination Address under the declared locator-block and
            # function lengths, which is a unique inference, not a reading.
            classes[parameter] = (
                INFERABLE if _state_field(after, "usid", "carrier") is not None
                else UNAVAILABLE)

        elif parameter == "forwarding_state":
            # F_i is the matched local SID plus the egress. The SID line is read
            # directly from archived node state where the run collected it; with
            # only the observed egress interface it is an inference; with
            # neither it is unavailable.
            egress = _state_field(event, "observed_at_after", "interface")
            classes[parameter] = (
                DIRECT if entry_archived else
                INFERABLE if egress else UNAVAILABLE)
        else:
            classes[parameter] = UNAVAILABLE
    return classes


# ---------------------------------------------------------------------------
# Per-run analysis
# ---------------------------------------------------------------------------

def analyse_run(run: RunRef, instructions: list[Instruction]) -> dict[str, Any]:
    """Everything Experiment 5 measures about one repetition."""
    events = observed_events(run)
    probes = correlated_probes(run)
    representation = run.representation
    semantic_model = load_semantic_model(run)

    correlation = _json(run.run_dir / "derived" / "correlation_summary.json")
    completeness = _json(run.run_dir / "derived" / "capture_completeness.json")
    manifests = _json(run.run_dir / "raw" / "traffic" / "traffic_manifest.json").get(
        "manifests", [])
    generated = sum(len(m.get("packets", [])) for m in manifests)

    # --- per instruction, per probe ---------------------------------------
    per_instruction: list[dict[str, Any]] = []
    parameter_classes: dict[str, list[str]] = collections.defaultdict(list)

    for instruction in instructions:
        entry_archived = _forwarding_entry_archived(run, instruction)
        variable_counts: dict[str, collections.Counter] = {
            name: collections.Counter() for name in STATE_VARIABLES}
        observed_probes = 0
        exemplar: dict[str, dict[str, Any]] | None = None
        deltas = collections.Counter()
        ingress_seen: collections.Counter = collections.Counter()
        egress_seen: collections.Counter = collections.Counter()

        for probe in probes:
            event = events.get((probe, instruction.declared_order))
            if event is None:
                for name in STATE_VARIABLES:
                    variable_counts[name][NOT_ESTABLISHED] += 1
                continue
            observed_probes += 1
            ingress_seen[_state_field(event, "observed_at_before", "interface")] += 1
            egress_seen[_state_field(event, "observed_at_after", "interface")] += 1
            comparison = compare_state(
                instruction, event, representation, semantic_model)
            if exemplar is None:
                exemplar = comparison
            for name, outcome in comparison.items():
                variable_counts[name][outcome["status"]] += 1

            # The NEXT-CSID question §5 insists on: did the instruction pointer
            # advance while Segments Left stood still?
            sl_before = _state_field(event.get("state_before"), "srh", "segments_left")
            sl_after = _state_field(event.get("state_after"), "srh", "segments_left")
            da_before = _address(_state_field(event.get("state_before"), "transport",
                                             "destination_address"))
            da_after = _address(_state_field(event.get("state_after"), "transport",
                                             "destination_address"))
            deltas[(
                "SL_ABSENT" if sl_before is None and sl_after is None else
                "SL_APPEARS" if sl_before is None else
                "SL_REMOVED" if sl_after is None else
                "SL_UNCHANGED" if sl_before == sl_after else
                "SL_DECREMENT" if sl_after == sl_before - 1 else "SL_OTHER",
                "DA_REWRITTEN" if (da_before is not None and da_after is not None
                                   and da_before != da_after) else "DA_UNCHANGED",
            )] += 1

        # D/I/U is a property of the run's evidence at this instruction, so it is
        # classified once from a representative observed event.
        representative = next(
            (events[(p, instruction.declared_order)] for p in probes
             if (p, instruction.declared_order) in events), None)
        classes = classify_parameters(instruction, representative, run, entry_archived)
        for parameter, value in classes.items():
            parameter_classes[parameter].append(value)

        # An instruction is consistent in this run when every variable the
        # declared model constrains matched for every correlated probe.
        constrained = [name for name in STATE_VARIABLES
                       if variable_counts[name][MATCH] + variable_counts[name][MISMATCH]
                       + variable_counts[name][NOT_ESTABLISHED] > 0]
        consistent = bool(probes) and observed_probes == len(probes) and all(
            variable_counts[name][MISMATCH] == 0
            and variable_counts[name][NOT_ESTABLISHED] == 0
            for name in constrained)

        per_instruction.append({
            "instruction_index": instruction.index,
            "declared_order": instruction.declared_order,
            "node": instruction.node,
            "behaviour": instruction.behaviour,
            "probes_expected": len(probes),
            "probes_observed": observed_probes,
            "evidence_supported": observed_probes > 0,
            "consistent": consistent,
            "variables": {
                name: {
                    "match": variable_counts[name][MATCH],
                    "mismatch": variable_counts[name][MISMATCH],
                    "no_evidence": variable_counts[name][NOT_ESTABLISHED],
                    "not_applicable": variable_counts[name][NOT_APPLICABLE],
                    "constrained": name in constrained,
                    "match_share": (
                        variable_counts[name][MATCH]
                        / (variable_counts[name][MATCH] + variable_counts[name][MISMATCH]
                           + variable_counts[name][NOT_ESTABLISHED])
                        if name in constrained else None),
                    "expected": (exemplar or {}).get(name, {}).get("expected"),
                    "observed_example": (exemplar or {}).get(name, {}).get("observed"),
                    "note": (exemplar or {}).get(name, {}).get("note", ""),
                }
                for name in STATE_VARIABLES
            },
            "parameter_classes": classes,
            "sl_da_deltas": {f"{a}|{b}": n for (a, b), n in sorted(deltas.items())},
            "node_state_sid_archived": entry_archived,
            # F_i as observed. Where the instruction binds no adjacency these are
            # not compared against an expectation; their run-to-run agreement is
            # forwarding repeatability, which §24 keeps separate from execution
            # repeatability.
            "observed_ingress_modal": (ingress_seen.most_common(1)[0][0]
                                       if ingress_seen else None),
            "observed_egress_modal": (egress_seen.most_common(1)[0][0]
                                      if egress_seen else None),
            "observed_ingress_within_run_share": (
                ingress_seen.most_common(1)[0][1] / sum(ingress_seen.values())
                if ingress_seen else None),
            "observed_egress_within_run_share": (
                egress_seen.most_common(1)[0][1] / sum(egress_seen.values())
                if egress_seen else None),
        })

    # --- C_trace (§11.4) ---------------------------------------------------
    supported = sum(1 for row in per_instruction if row["evidence_supported"])
    c_trace = supported / len(instructions) if instructions else None

    # --- D_T contribution (§11.1) -----------------------------------------
    trace_match = bool(per_instruction) and all(row["consistent"] for row in per_instruction)
    probe_level_match = None
    if probes and instructions:
        matched = 0
        for probe in probes:
            ok = True
            for instruction in instructions:
                event = events.get((probe, instruction.declared_order))
                if event is None:
                    ok = False
                    break
                comparison = compare_state(
                    instruction, event, representation, semantic_model)
                if any(o["status"] in (MISMATCH, NOT_ESTABLISHED)
                       for o in comparison.values()):
                    ok = False
                    break
            matched += 1 if ok else 0
        probe_level_match = matched / len(probes)

    # --- C_obs, C_D, C_I, C_U (§11.5) --------------------------------------
    flat = [value for values in parameter_classes.values() for value in values]
    n_req = len(flat)
    counts = collections.Counter(flat)
    coverage = {
        "N_req": n_req,
        "N_D": counts[DIRECT], "N_I": counts[INFERABLE], "N_U": counts[UNAVAILABLE],
        "C_obs": (counts[DIRECT] + counts[INFERABLE]) / n_req if n_req else None,
        "C_D": counts[DIRECT] / n_req if n_req else None,
        "C_I": counts[INFERABLE] / n_req if n_req else None,
        "C_U": counts[UNAVAILABLE] / n_req if n_req else None,
    }
    if n_req:
        total = coverage["C_D"] + coverage["C_I"] + coverage["C_U"]
        coverage["partition_check"] = round(total, 12)
        coverage["partition_holds"] = math.isclose(total, 1.0, rel_tol=0, abs_tol=1e-9)

    # --- C_corr (§11.7) ----------------------------------------------------
    forward_correlated = (correlation.get("uniquely_correlated_packets_by_direction", {})
                          .get("forward", 0))
    c_corr = forward_correlated / generated if generated else None

    # --- C_cap (§11.8) -----------------------------------------------------
    selected = completeness.get("interfaces_selected") or 0
    readable = completeness.get("capture_files_readable") or 0
    c_cap = readable / selected if selected else None
    # A finer reading of the same question: of the node brackets the expected
    # trace requires (one per instruction per correlated probe), how many did the
    # capture actually deliver?
    required_brackets = len(instructions) * len(probes)
    observed_brackets = sum(row["probes_observed"] for row in per_instruction)
    bracket_completeness = (observed_brackets / required_brackets
                            if required_brackets else None)

    performance = _json(run.run_dir / "raw" / "performance" / "performance.json")

    return {
        "run_id": run.run_id,
        "policy_id": run.policy_id,
        "representation": run.representation,
        "repetition": run.repetition,
        "run_label": run.label,
        "run_directory": str(run.run_dir.relative_to(REPO_ROOT)),
        "admitted": run.admitted,
        "probes_generated": generated,
        "probes_correlated_forward": forward_correlated,
        "probes_in_trace": len(probes),
        "capture_points": selected,
        "capture_files_readable": readable,
        "expected_instructions": len(instructions),
        "observed_instructions": supported,
        "trace_match": trace_match,
        "probe_level_trace_match": probe_level_match,
        "C_trace": c_trace,
        "C_corr": c_corr,
        "C_cap": c_cap,
        "bracket_completeness": bracket_completeness,
        "observation_coverage": coverage,
        "per_instruction": per_instruction,
        "parameter_classes": dict(parameter_classes),
        "rtt_summary_ms": performance.get("rtt_summary_ms", {}),
        "delivery": performance.get("delivery", {}),
        "correlation_counts": correlation.get("correlation_counts", {}),
    }


# ---------------------------------------------------------------------------
# Per-condition aggregation
# ---------------------------------------------------------------------------

def _describe(values: list[float]) -> dict[str, Any]:
    """Mean, sample SD and CV (§11.9-11.11), undefined where undefined.

    A single observation has no sample standard deviation; reporting 0 for it
    would make one run look perfectly repeatable.
    """
    data = [float(v) for v in values
            if isinstance(v, (int, float)) and not isinstance(v, bool)]
    if not data:
        return {"n": 0, "mean": None, "sd": None, "cv_pct": None,
                "min": None, "max": None}
    mean = statistics.fmean(data)
    sd = statistics.stdev(data) if len(data) > 1 else None
    return {
        "n": len(data), "mean": mean, "sd": sd,
        "cv_pct": (sd / mean * 100) if (sd is not None and mean not in (0, None)) else None,
        "min": min(data), "max": max(data),
    }


def analyse_condition(policy_id: str, representation: str,
                      runs: list[RunRef]) -> dict[str, Any]:
    """Every §11 metric for one (policy, representation) condition."""
    admitted = [r for r in runs if r.admitted]
    if not admitted:
        return {"policy_id": policy_id, "representation": representation,
                "runs": 0, "note": "no admitted run in this condition"}

    trace, instructions = load_expected(admitted[0])

    # The expected trace is declared data. Every repetition of a condition must
    # therefore have frozen the same one; if not, the condition is not a single
    # controlled condition and the comparison would be meaningless.
    signatures = set()
    for run in admitted:
        _, other = load_expected(run)
        signatures.add(tuple((i.index, i.node, i.behaviour,
                              json.dumps(i.expected.get("ipv6_destination"), sort_keys=True))
                             for i in other))
    expected_stable = len(signatures) == 1

    run_results = [analyse_run(run, instructions) for run in admitted]
    n = len(run_results)

    # --- D_T (§11.1) -------------------------------------------------------
    d_t = sum(1 for r in run_results if r["trace_match"]) / n

    # --- TC_j and TC_P (§11.2) --------------------------------------------
    transition_consistency = []
    for position, instruction in enumerate(instructions):
        per_run = [r["per_instruction"][position] for r in run_results]
        consistent = sum(1 for row in per_run if row["consistent"])
        transition_consistency.append({
            "instruction_index": instruction.index,
            "node": instruction.node,
            "behaviour": instruction.behaviour,
            "runs": n,
            "runs_consistent": consistent,
            "TC_j": consistent / n,
            "per_run_consistent": [row["consistent"] for row in per_run],
            "adjacency_bound": instruction.egress_interface is not None,
            "forwarding_basis": instruction.forwarding_basis,
            "observed_egress_per_run": [row["observed_egress_modal"] for row in per_run],
            "observed_ingress_per_run": [row["observed_ingress_modal"] for row in per_run],
            "egress_cross_run_agreement": (
                collections.Counter(row["observed_egress_modal"]
                                    for row in per_run).most_common(1)[0][1] / n
                if per_run else None),
            "ingress_cross_run_agreement": (
                collections.Counter(row["observed_ingress_modal"]
                                    for row in per_run).most_common(1)[0][1] / n
                if per_run else None),
            "probe_match_share": _describe(
                [row["variables"]["ipv6_destination"]["match_share"] for row in per_run
                 if row["variables"]["ipv6_destination"]["match_share"] is not None]),
        })
    tc_p = (statistics.fmean([t["TC_j"] for t in transition_consistency])
            if transition_consistency else None)

    # --- SC_{x,j} (§11.3) --------------------------------------------------
    state_consistency = []
    for position, instruction in enumerate(instructions):
        for name in STATE_VARIABLES:
            per_run = [r["per_instruction"][position]["variables"][name]
                       for r in run_results]
            constrained = [row for row in per_run if row["constrained"]]
            if not constrained:
                state_consistency.append({
                    "instruction_index": instruction.index,
                    "node": instruction.node, "behaviour": instruction.behaviour,
                    "variable": name, "applicable": False, "SC": None,
                    "runs_matching": None, "runs": n,
                    "note": per_run[0]["note"] or
                            "not constrained by the declared model at this instruction",
                })
                continue
            matching = sum(1 for row in per_run
                           if row["constrained"] and row["mismatch"] == 0
                           and row["no_evidence"] == 0)
            state_consistency.append({
                "instruction_index": instruction.index,
                "node": instruction.node, "behaviour": instruction.behaviour,
                "variable": name, "applicable": True,
                "runs": n, "runs_matching": matching, "SC": matching / n,
                "expected": constrained[0]["expected"],
                "probe_match_share": _describe(
                    [row["match_share"] for row in per_run
                     if row["match_share"] is not None]),
                "note": constrained[0]["note"],
            })

    # --- OCS_x (§11.6) -----------------------------------------------------
    parameters = sorted({p for r in run_results for p in r["parameter_classes"]})
    class_stability = []
    for parameter in parameters:
        # One classification per (run, instruction). The parameter is stable when
        # the same class was reached at the same instruction in every run.
        by_instruction = collections.defaultdict(list)
        for result in run_results:
            for position, value in enumerate(result["parameter_classes"].get(parameter, [])):
                by_instruction[position].append(value)
        per_position = []
        for position, values in sorted(by_instruction.items()):
            counts = collections.Counter(values)
            per_position.append({
                "instruction_index": instructions[position].index
                if position < len(instructions) else None,
                "node": instructions[position].node if position < len(instructions) else None,
                "classes": dict(counts),
                "OCS": max(counts.values()) / len(values) if values else None,
                "modal_class": counts.most_common(1)[0][0] if counts else None,
            })
        overall = collections.Counter(
            v for values in by_instruction.values() for v in values)
        total = sum(overall.values())
        class_stability.append({
            "parameter": parameter,
            "OCS_x": (statistics.fmean([p["OCS"] for p in per_position])
                      if per_position else None),
            "class_counts": dict(overall),
            "modal_class": overall.most_common(1)[0][0] if overall else None,
            "single_class": len(overall) == 1,
            "N_D": overall[DIRECT], "N_I": overall[INFERABLE], "N_U": overall[UNAVAILABLE],
            "N_total": total,
            "per_instruction": per_position,
        })

    # --- numerical stability (§11.9-11.11) ---------------------------------
    def series(key: str) -> list[float]:
        return [r[key] for r in run_results if r.get(key) is not None]

    numerical = {
        "C_trace": _describe(series("C_trace")),
        "C_obs": _describe([r["observation_coverage"]["C_obs"] for r in run_results
                            if r["observation_coverage"].get("C_obs") is not None]),
        "C_corr": _describe(series("C_corr")),
        "C_cap": _describe(series("C_cap")),
        "bracket_completeness": _describe(series("bracket_completeness")),
        "probes_correlated_forward": _describe(
            [float(r["probes_correlated_forward"]) for r in run_results]),
        "observed_instructions": _describe(
            [float(r["observed_instructions"]) for r in run_results]),
        "mean_rtt_ms": _describe(
            [r["rtt_summary_ms"].get("mean_rtt") for r in run_results
             if r["rtt_summary_ms"].get("mean_rtt") is not None]),
    }

    coverage_totals = collections.Counter()
    for result in run_results:
        coverage_totals[DIRECT] += result["observation_coverage"]["N_D"]
        coverage_totals[INFERABLE] += result["observation_coverage"]["N_I"]
        coverage_totals[UNAVAILABLE] += result["observation_coverage"]["N_U"]
    total_req = sum(coverage_totals.values())

    return {
        "policy_id": policy_id,
        "representation": representation,
        "runs": n,
        "run_ids": [r["run_id"] for r in run_results],
        "expected_trace_identical_across_runs": expected_stable,
        "expected_instruction_count": len(instructions),
        "instructions": [
            {"index": i.index, "node": i.node, "behaviour": i.behaviour,
             "declared_egress": i.egress_interface}
            for i in instructions
        ],
        "D_T": d_t,
        "runs_matching_expected_trace": sum(1 for r in run_results if r["trace_match"]),
        "TC_P": tc_p,
        "transition_consistency": transition_consistency,
        "state_consistency": state_consistency,
        "observation_class_stability": class_stability,
        "observation_coverage_pooled": {
            "N_req": total_req,
            "C_D": coverage_totals[DIRECT] / total_req if total_req else None,
            "C_I": coverage_totals[INFERABLE] / total_req if total_req else None,
            "C_U": coverage_totals[UNAVAILABLE] / total_req if total_req else None,
            "C_obs": ((coverage_totals[DIRECT] + coverage_totals[INFERABLE]) / total_req
                      if total_req else None),
        },
        "numerical_stability": numerical,
        "per_run": run_results,
        "expected_trace_provenance": {
            "source": "expected/expected_execution.json, generated by srv6obs.expect "
                      "from the declared program, the behaviour catalogue and the SID "
                      "allocation before the run transmitted anything",
            "schema": trace.get("schema"),
            "predicted_srh_size_bytes": trace.get("predicted_srh_size_bytes"),
            "encapsulation_assumptions": trace.get("encapsulation_assumptions"),
        },
    }


def compare_representations(analyses: dict[tuple[str, str], dict[str, Any]],
                            ) -> list[dict[str, Any]]:
    """Delta TC, Delta C_obs, Delta C_trace and friends (§11.12).

    A difference is reported as a difference in repeatability or observability.
    It is never read as one representation performing better than the other.
    """
    rows = []
    for policy_id in POLICIES:
        classic = analyses.get((policy_id, "classic"))
        usid = analyses.get((policy_id, "usid"))
        if not classic or not usid or not classic.get("runs") or not usid.get("runs"):
            continue

        def metric(name: str, getter, interpretation: str) -> None:
            a, b = getter(classic), getter(usid)
            rows.append({
                "policy_id": policy_id, "metric": name,
                "classic": a, "usid": b,
                "difference": (b - a) if (a is not None and b is not None) else None,
                "interpretation": interpretation,
            })

        metric("D_T", lambda c: c["D_T"],
               "share of repetitions whose every instruction reproduced the declared "
               "expected state for every correlated probe")
        metric("TC_P", lambda c: c["TC_P"],
               "program-level transition consistency, the mean of TC_j")
        metric("C_trace (mean)", lambda c: c["numerical_stability"]["C_trace"]["mean"],
               "share of the declared instructions that evidence supported, averaged "
               "over repetitions")
        metric("C_obs (pooled)", lambda c: c["observation_coverage_pooled"]["C_obs"],
               "share of required state parameters that were directly observable or "
               "uniquely inferable")
        metric("C_D (pooled)", lambda c: c["observation_coverage_pooled"]["C_D"],
               "share of required parameters read directly from collected evidence")
        metric("C_I (pooled)", lambda c: c["observation_coverage_pooled"]["C_I"],
               "share of required parameters that had to be inferred from other "
               "collected evidence")
        metric("C_U (pooled)", lambda c: c["observation_coverage_pooled"]["C_U"],
               "share of required parameters no collected evidence established")
        metric("mean OCS_x", lambda c: statistics.fmean(
            [p["OCS_x"] for p in c["observation_class_stability"]
             if p["OCS_x"] is not None]) if c["observation_class_stability"] else None,
               "observation-class stability: whether a parameter stayed in the same "
               "observability class across repetitions")
        metric("C_corr (mean)", lambda c: c["numerical_stability"]["C_corr"]["mean"],
               "share of generated probes correlated across observation points")
        metric("C_cap (mean)", lambda c: c["numerical_stability"]["C_cap"]["mean"],
               "share of planned capture points that produced readable evidence")
        metric("expected instructions", lambda c: float(c["expected_instruction_count"]),
               "length of the declared program under this representation")
    return rows


def analyse_corpus() -> dict[str, Any]:
    """Every condition, plus the Classic-vs-NEXT-CSID comparison."""
    runs = discover_corpus()
    grouped = conditions(runs)
    analyses: dict[tuple[str, str], dict[str, Any]] = {}
    for policy_id in POLICIES:
        for representation in REPRESENTATIONS:
            key = (policy_id, representation)
            analyses[key] = analyse_condition(policy_id, representation,
                                              grouped.get(key, []))
    return {
        "schema": "e5-repeatability-v1",
        "experiment": EXPERIMENT,
        "class_definitions": CLASS_DEFINITIONS,
        "corpus": [
            {"policy_id": r.policy_id, "representation": r.representation,
             "repetition": r.repetition, "run_id": r.run_id, "admitted": r.admitted,
             "run_directory": str(r.run_dir.relative_to(REPO_ROOT))}
            for r in runs
        ],
        "conditions": {f"{p}-{r}": analyses[(p, r)]
                       for p in POLICIES for r in REPRESENTATIONS},
        "representation_comparison": compare_representations(analyses),
    }
