#!/usr/bin/env python3
"""Stage 3 - observation plan loader.

    observation_plan.yaml -> declared experiments -> expected execution

Reads Stage 1's Observation Plan and nothing else: no router config, no
topology file, no provisioning script. Those were consumed by Stage 1 and their
outcome is what the plan records.

The one thing this module derives rather than copies is the *expected execution*
of each experiment: the ordered hops, and the destination address the carrier
holds on each of them. That derivation is pure declaration - the policy's
segment list decomposed against the declared local SIDs, using the declared
NEXT-CSID parameters. No packet is consulted. What comes out is the statement
the evidence will be held against, not a reading of the network.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from pathlib import Path

import yaml

HEADEND_BEHAVIOUR = "H.Encaps"

# Fallback NEXT-CSID geometry, used only when a local SID omits lblen/nflen.
DEFAULT_BLOCK_LEN = 32
DEFAULT_NODE_LEN = 16

# A 128-bit address after a 32-bit block holds at most six 16-bit uSIDs; the
# bound only stops a malformed local-SID set from shifting forever.
MAX_CARRIER_HOPS = 16

# Used only when the behaviour catalogue does not classify a behaviour.
FALLBACK_FORWARDING = frozenset({"uN", "uA", "End", "End.X", "End.T"})


class PlanError(RuntimeError):
    """Raised when the Observation Plan cannot be read as a set of experiments."""


# ── Address arithmetic ──────────────────────────────────────────────────────

def normalize(addr: str | None) -> str | None:
    """Canonical IPv6 string, so a full-form and a compressed DA compare equal."""
    if not addr:
        return None
    try:
        return str(ipaddress.IPv6Address(str(addr).strip()))
    except ValueError:
        return str(addr)


def bare_address(value: str | None) -> str | None:
    """An address with any prefix length removed."""
    if not value:
        return None
    try:
        return str(ipaddress.IPv6Interface(str(value).strip()).ip)
    except ValueError:
        return normalize(value)


def shift_carrier(addr: str, block_len: int, node_len: int) -> str:
    """The carrier after one NEXT-CSID shift: drop the active uSID, zero-fill.

    Keeps the leading `block_len` bits - the Locator-Block - and shifts the
    remainder left by one uSID. This is the transformation uN and uA apply to
    the destination address (RFC 9800 4.1.1, 4.1.2), so it is also the
    transformation the observed addresses are checked against.
    """
    value = int(ipaddress.IPv6Address(addr))
    block_mask = ((1 << block_len) - 1) << (128 - block_len)
    tail_bits = 128 - block_len
    shifted = ((value & ~block_mask) << node_len) & ((1 << tail_bits) - 1)
    return str(ipaddress.IPv6Address((value & block_mask) | shifted))


def active_usid(addr: str, block_len: int, node_len: int) -> str:
    """The uSID sitting in the active position, as it appears in the address."""
    value = int(ipaddress.IPv6Address(addr))
    return format((value >> (128 - block_len - node_len)) & ((1 << node_len) - 1), "x")


def in_block(addr: str, block: str | None) -> bool:
    """Whether an address falls inside the declared SRv6 Locator-Block."""
    if not block:
        return False
    try:
        return ipaddress.IPv6Address(addr) in ipaddress.IPv6Network(block, strict=False)
    except ValueError:
        return False


# ── Declared model ──────────────────────────────────────────────────────────

@dataclass(frozen=True)
class ExpectedHop:
    """One hop of the declared network program, and the carrier it acts on."""

    node: str
    behaviour: str
    role: str                      # encap | transit | decap
    da_in: str | None
    da_out: str | None
    bound_interface: str | None    # the adjacency the behaviour is bound to
    sid: str | None
    forwards_carrier: bool
    binds_interface: bool
    specification: str | None = None
    section: str | None = None
    block_len: int = DEFAULT_BLOCK_LEN
    node_len: int = DEFAULT_NODE_LEN


@dataclass(frozen=True)
class PlannedExperiment:
    """One declared experiment, resolved into what should happen and where."""

    id: str
    scenario: str | None
    policy_name: str
    intent: str | None
    headend: str
    steers: str | None
    segment_list: tuple[str, ...]
    behaviours: tuple[str, ...]
    observation_points: tuple[str, ...]
    expected_observations: tuple[str, ...]
    hops: tuple[ExpectedHop, ...]
    inner_destinations: tuple[str, ...]
    notes: tuple[str, ...] = ()

    @property
    def node_sequence(self) -> tuple[str, ...]:
        return tuple(hop.node for hop in self.hops)

    @property
    def carrier_progression(self) -> tuple[str, ...]:
        """Every destination address the carrier is declared to hold, in order."""
        return tuple(hop.da_out for hop in self.hops if hop.da_out)

    @property
    def expected_addresses(self) -> frozenset[str]:
        """Carrier addresses plus the inner destinations they are carrying."""
        return frozenset(self.carrier_progression) | frozenset(self.inner_destinations)


@dataclass(frozen=True)
class PlanModel:
    """Everything Stage 3 is allowed to know about what was declared."""

    path: Path
    stage: str | None
    locator_block: str | None
    experiments: tuple[PlannedExperiment, ...]
    behaviour_catalogue: dict = field(default_factory=dict)
    terminology: dict = field(default_factory=dict)

    def experiment(self, experiment_id: str) -> PlannedExperiment | None:
        for experiment in self.experiments:
            if experiment.id == experiment_id:
                return experiment
        return None


# ── Reading ─────────────────────────────────────────────────────────────────

def read_plan(path: Path) -> dict:
    if not path.exists():
        raise PlanError(f"Observation plan not found: {path}")
    try:
        document = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise PlanError(f"Invalid YAML in {path}") from exc
    if not isinstance(document, dict):
        raise PlanError(f"Observation plan is not a mapping: {path}")
    for section in ("environment", "experiments"):
        if section not in document:
            raise PlanError(f"Observation plan has no '{section}' section: {path}")
    return document


def _sid_index(localsids: dict) -> list[tuple[ipaddress.IPv6Network, str, dict]]:
    """Declared local SIDs, longest prefix first, for matching a carrier DA."""
    index: list[tuple[ipaddress.IPv6Network, str, dict]] = []
    for node, block in (localsids or {}).items():
        for entry in block.get("localsids", []) or []:
            sid = entry.get("sid")
            if not sid:
                continue
            try:
                network = ipaddress.IPv6Network(sid, strict=False)
            except ValueError as exc:
                raise PlanError(f"Invalid local SID '{sid}' declared on {node}") from exc
            index.append((network, node, entry))
    index.sort(key=lambda item: item[0].prefixlen, reverse=True)
    return index


def _match_sid(index, addr: str) -> tuple[str, dict] | None:
    """Longest declared local SID covering an address, with its owning node."""
    try:
        address = ipaddress.IPv6Address(addr)
    except ValueError:
        return None
    for network, node, entry in index:
        if address in network:
            return node, entry
    return None


def _behaviour_traits(catalogue: dict, behaviour: str) -> dict:
    """What the catalogue says a behaviour does; conservative when it is silent."""
    entry = (catalogue or {}).get(behaviour)
    if isinstance(entry, dict):
        return entry
    return {
        "forwards_carrier": behaviour in FALLBACK_FORWARDING,
        "binds_interface": False,
        "specification": None,
        "section": None,
    }


def _policy_record(srv6_policies: dict, headend: str, segments: tuple[str, ...]) -> dict:
    """The provisioned policy backing an experiment, matched on its segment list."""
    declared = (srv6_policies or {}).get(headend, {}).get("policies", []) or []
    wanted = tuple(normalize(segment) for segment in segments)
    for policy in declared:
        listed = tuple(normalize(segment) for segment in policy.get("segments", []) or [])
        if listed == wanted:
            return policy
    return declared[0] if len(declared) == 1 else {}


def _inner_destinations(hosts: dict, names) -> tuple[str, ...]:
    """The addresses of the hosts the policy is declared to serve."""
    addresses = []
    for name in names or []:
        address = bare_address((hosts or {}).get(name, {}).get("ipv6"))
        if address:
            addresses.append(address)
    return tuple(addresses)


def _geometry(entry: dict, locators: dict, node: str) -> tuple[int, int]:
    """NEXT-CSID Locator-Block and Locator-Node widths, as declared."""
    locator = (locators.get(node) or {}).get("locator") or {}
    block_len = entry.get("lblen") or locator.get("block_len") or DEFAULT_BLOCK_LEN
    node_len = entry.get("nflen") or locator.get("node_len") or DEFAULT_NODE_LEN
    return int(block_len), int(node_len)


def derive_expected_hops(
    experiment: dict,
    policy: dict,
    sid_index,
    catalogue: dict,
    locators: dict,
) -> tuple[tuple[ExpectedHop, ...], tuple[str, ...]]:
    """Decompose the declared carrier into the hops that should execute it.

    The policy's segment list is the address the headend encapsulates with. Each
    uSID is peeled off in turn and matched against a declared local SID: a
    carrier-forwarding behaviour shifts and continues, a terminating behaviour
    ends the program. Everything here comes from the plan.
    """
    declared = experiment.get("policy", {}) or {}
    headend = declared.get("headend")
    segments = [normalize(segment) for segment in declared.get("segment_list", []) or []]
    notes: list[str] = []

    if not headend:
        raise PlanError(f"Experiment {experiment.get('id')} declares no headend")
    if not segments:
        raise PlanError(f"Experiment {experiment.get('id')} declares no segment list")
    if len(segments) > 1:
        notes.append(
            f"policy declares {len(segments)} segments; only the first is carried in the "
            "destination address, the remainder require SRH evidence to verify"
        )

    headend_traits = _behaviour_traits(catalogue, HEADEND_BEHAVIOUR)
    carrier = segments[0]
    hops = [ExpectedHop(
        node=headend,
        behaviour=HEADEND_BEHAVIOUR,
        role="encap",
        da_in=None,
        da_out=carrier,
        bound_interface=policy.get("interface"),
        sid=None,
        forwards_carrier=bool(headend_traits.get("forwards_carrier", True)),
        binds_interface=bool(headend_traits.get("binds_interface", True)),
        specification=headend_traits.get("specification"),
        section=str(headend_traits.get("section")) if headend_traits.get("section") else None,
    )]

    for _ in range(MAX_CARRIER_HOPS):
        match = _match_sid(sid_index, carrier)
        if match is None:
            notes.append(
                f"no declared local SID covers {carrier}; the expected path is "
                "resolved only as far as this address"
            )
            break

        node, entry = match
        behaviour = entry.get("behaviour") or entry.get("action_keyword") or "unknown"
        traits = _behaviour_traits(catalogue, behaviour)
        block_len, node_len = _geometry(entry, locators, node)
        forwards = bool(traits.get("forwards_carrier", behaviour in FALLBACK_FORWARDING))
        shifted = shift_carrier(carrier, block_len, node_len) if forwards else None

        hops.append(ExpectedHop(
            node=node,
            behaviour=behaviour,
            role="transit" if forwards else "decap",
            da_in=carrier,
            da_out=shifted,
            bound_interface=entry.get("interface"),
            sid=entry.get("sid"),
            forwards_carrier=forwards,
            binds_interface=bool(traits.get("binds_interface", False)),
            specification=traits.get("specification"),
            section=str(traits.get("section")) if traits.get("section") else None,
            block_len=block_len,
            node_len=node_len,
        ))

        if not forwards:
            break
        if shifted == carrier:
            notes.append(f"carrier {carrier} does not advance under its declared geometry")
            break
        carrier = shifted
    else:
        notes.append("carrier decomposition stopped at the hop limit")

    return tuple(hops), tuple(notes)


def load_plan(path: Path) -> PlanModel:
    """The Observation Plan as the statement Stage 3 verifies evidence against."""
    document = read_plan(path)
    environment = document.get("environment", {}) or {}
    routing = environment.get("routing", {}) or {}
    srv6 = environment.get("srv6", {}) or {}
    hosts = environment.get("hosts", {}) or {}
    catalogue = (document.get("behaviour_catalogue", {}) or {}).get("detected", {}) or {}

    sid_index = _sid_index(srv6.get("localsids", {}))
    locators = routing.get("routers", {}) or {}

    experiments = []
    for entry in document.get("experiments", []) or []:
        declared = entry.get("policy", {}) or {}
        segments = tuple(normalize(s) for s in declared.get("segment_list", []) or [])
        policy = _policy_record(srv6.get("policies", {}), declared.get("headend"), segments)
        hops, notes = derive_expected_hops(entry, policy, sid_index, catalogue, locators)

        experiments.append(PlannedExperiment(
            id=entry.get("id") or "unnamed",
            scenario=entry.get("scenario"),
            policy_name=declared.get("name") or "unnamed",
            intent=declared.get("intent"),
            headend=declared.get("headend"),
            steers=declared.get("steers"),
            segment_list=segments,
            behaviours=tuple(entry.get("behaviours", []) or []),
            observation_points=tuple(entry.get("observation_points", []) or []),
            expected_observations=tuple(entry.get("expected_observations", []) or []),
            hops=hops,
            inner_destinations=_inner_destinations(hosts, declared.get("destination")),
            notes=notes,
        ))

    if not experiments:
        raise PlanError(f"Observation plan declares no experiments: {path}")

    return PlanModel(
        path=path,
        stage=(document.get("observation_plan", {}) or {}).get("stage"),
        locator_block=routing.get("locator_block"),
        experiments=tuple(experiments),
        behaviour_catalogue=catalogue,
        terminology=(document.get("behaviour_catalogue", {}) or {}).get("terminology", {}) or {},
    )
