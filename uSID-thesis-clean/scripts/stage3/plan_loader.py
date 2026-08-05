#!/usr/bin/env python3

# We need the ipaddress module because SRv6 uSID addresses are 128-bit IPv6
# addresses and the NEXT-CSID "shift" is bit arithmetic on them. Doing that by
# hand would be error-prone, so we keep this standard-library helper.
import ipaddress
from pathlib import Path

import yaml

# Used only when an experiment names no behaviour the catalogue marks as the
# headend (list_position: headend); the plan normally says which one it is,
# since `encap.red` and `l2encap` policies enter the domain through a different
# one.
DEFAULT_HEADEND_BEHAVIOUR = "H.Encaps"

# Fallback NEXT-CSID geometry, used only when a local SID omits lblen/nflen.
DEFAULT_BLOCK_LEN = 32
DEFAULT_NODE_LEN = 16

# A 128-bit address after a 32-bit block holds at most six 16-bit uSIDs; the
# bound only stops a malformed local-SID set from shifting forever.
MAX_CARRIER_HOPS = 16

# Used only when the behaviour catalogue does not classify a behaviour.
# A plain set of the behaviour names that forward the carrier by default.
FALLBACK_FORWARDING = {"uN", "uA", "End", "End.X", "End.T"}


class PlanError(RuntimeError):
    """Raised when the Observation Plan cannot be read as a set of experiments."""


# -- Address arithmetic ------------------------------------------------------

def normalize(addr):
    """Canonical IPv6 string, so a full-form and a compressed DA compare equal."""
    # An empty value (None or "") has no canonical form, so report None.
    if not addr:
        return None
    # Turn the value into a clean string first, then try to parse it as IPv6.
    text = str(addr).strip()
    try:
        parsed_address = ipaddress.IPv6Address(text)
        return str(parsed_address)
    except ValueError:
        # Not a valid IPv6 address, so just hand back the original string.
        return str(addr)


def bare_address(value):
    """An address with any prefix length removed."""
    if not value:
        return None
    text = str(value).strip()
    try:
        # IPv6Interface understands "address/prefixlen"; ".ip" drops the prefix.
        interface = ipaddress.IPv6Interface(text)
        return str(interface.ip)
    except ValueError:
        # No prefix (or not parseable that way): fall back to normalize().
        return normalize(value)


def shift_carrier(addr, block_len, node_len):
    """The carrier after one NEXT-CSID shift: drop the active uSID, zero-fill.

    Keeps the leading `block_len` bits - the Locator-Block - and shifts the
    remainder left by one uSID. This is the transformation uN and uA apply to
    the destination address (RFC 9800 4.1.1, 4.1.2), so it is also the
    transformation the observed addresses are checked against.
    """
    # Work on the address as a single 128-bit integer.
    value = int(ipaddress.IPv6Address(addr))

    # block_mask has 1s in the top `block_len` bits (the Locator-Block) and 0s
    # everywhere else.
    block_mask = ((1 << block_len) - 1) << (128 - block_len)

    # How many bits sit below the Locator-Block.
    tail_bits = 128 - block_len

    # Take the part below the block, shift it left by one uSID (node_len bits),
    # then keep only the bits that still fit under the block.
    tail_value = value & ~block_mask
    tail_shifted_left = tail_value << node_len
    tail_keep_mask = (1 << tail_bits) - 1
    shifted = tail_shifted_left & tail_keep_mask

    # Put the untouched Locator-Block back on top of the shifted tail.
    block_part = value & block_mask
    result_value = block_part | shifted
    return str(ipaddress.IPv6Address(result_value))


def active_usid(addr, block_len, node_len):
    """The uSID sitting in the active position, as it appears in the address."""
    value = int(ipaddress.IPv6Address(addr))
    # Slide the active uSID down to the low bits, then keep just node_len bits.
    shift_amount = 128 - block_len - node_len
    node_mask = (1 << node_len) - 1
    active_bits = (value >> shift_amount) & node_mask
    # Format as lowercase hex with no leading zeros, matching the original.
    return format(active_bits, "x")


def in_block(addr, block):
    """Whether an address falls inside the declared SRv6 Locator-Block."""
    if not block:
        return False
    try:
        address = ipaddress.IPv6Address(addr)
        network = ipaddress.IPv6Network(block, strict=False)
        return address in network
    except ValueError:
        return False


# -- Declared model ----------------------------------------------------------

class ExpectedHop:
    """One hop of the declared network program, and the carrier it acts on."""

    def __init__(self, node, behaviour, role, da_in, da_out, bound_interface,
                 sid, forwards_carrier, binds_interface,
                 specification=None, section=None,
                 block_len=DEFAULT_BLOCK_LEN, node_len=DEFAULT_NODE_LEN):
        self.node = node
        self.behaviour = behaviour
        self.role = role                      # encap | transit | decap
        self.da_in = da_in
        self.da_out = da_out
        self.bound_interface = bound_interface  # the adjacency the behaviour is bound to
        self.sid = sid
        self.forwards_carrier = forwards_carrier
        self.binds_interface = binds_interface
        self.specification = specification
        self.section = section
        self.block_len = block_len
        self.node_len = node_len


class PlannedExperiment:
    """One declared experiment, resolved into what should happen and where."""

    def __init__(self, id, scenario, policy_name, intent, headend, steers,
                 segment_list, behaviours, observation_points,
                 expected_observations, hops, inner_destinations, notes=()):
        self.id = id
        self.scenario = scenario
        self.policy_name = policy_name
        self.intent = intent
        self.headend = headend
        self.steers = steers
        self.segment_list = segment_list
        self.behaviours = behaviours
        self.observation_points = observation_points
        self.expected_observations = expected_observations
        self.hops = hops
        self.inner_destinations = inner_destinations
        self.notes = notes

    @property
    def node_sequence(self):
        # The list of node names, in hop order, as a tuple.
        nodes = []
        for hop in self.hops:
            nodes.append(hop.node)
        return tuple(nodes)

    @property
    def carrier_progression(self):
        """Every destination address the carrier is declared to hold, in order."""
        addresses = []
        for hop in self.hops:
            if hop.da_out:
                addresses.append(hop.da_out)
        return tuple(addresses)

    @property
    def expected_addresses(self):
        """Carrier addresses plus the inner destinations they are carrying."""
        # Collect every carrier address and every inner destination into one set.
        addresses = set()
        for address in self.carrier_progression:
            addresses.add(address)
        for address in self.inner_destinations:
            addresses.add(address)
        return frozenset(addresses)


class PlanModel:
    """Everything Stage 3 is allowed to know about what was declared."""

    def __init__(self, path, stage, locator_block, experiments,
                 behaviour_catalogue=None, terminology=None):
        self.path = path
        self.stage = stage
        self.locator_block = locator_block
        self.experiments = experiments
        # Default empty dicts, created fresh so instances never share one dict.
        if behaviour_catalogue is None:
            behaviour_catalogue = {}
        if terminology is None:
            terminology = {}
        self.behaviour_catalogue = behaviour_catalogue
        self.terminology = terminology

    def experiment(self, experiment_id):
        for experiment in self.experiments:
            if experiment.id == experiment_id:
                return experiment
        return None


# -- Reading -----------------------------------------------------------------

def read_plan(path):
    if not path.exists():
        raise PlanError(f"Observation plan not found: {path}")
    try:
        text = path.read_text(encoding="utf-8")
        document = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise PlanError(f"Invalid YAML in {path}") from exc
    if not isinstance(document, dict):
        raise PlanError(f"Observation plan is not a mapping: {path}")
    for section in ("environment", "experiments"):
        if section not in document:
            raise PlanError(f"Observation plan has no '{section}' section: {path}")
    return document


def _sid_index(localsids):
    """Declared local SIDs, longest prefix first, for matching a carrier DA."""
    # Each item is (network, node_name, sid_entry).
    index = []
    if not localsids:
        localsids = {}
    for node, block in localsids.items():
        entries = block.get("localsids", [])
        if not entries:
            entries = []
        for entry in entries:
            sid = entry.get("sid")
            if not sid:
                continue
            try:
                network = ipaddress.IPv6Network(sid, strict=False)
            except ValueError as exc:
                raise PlanError(f"Invalid local SID '{sid}' declared on {node}") from exc
            index.append((network, node, entry))

    # Sort so the longest prefix (most specific SID) comes first.
    def prefix_length_of(item):
        network = item[0]
        return network.prefixlen

    index.sort(key=prefix_length_of, reverse=True)
    return index


def _match_sid(index, addr):
    """Longest declared local SID covering an address, with its owning node."""
    try:
        address = ipaddress.IPv6Address(addr)
    except ValueError:
        return None
    for network, node, entry in index:
        if address in network:
            return node, entry
    return None


def _behaviour_traits(catalogue, behaviour):
    """What the catalogue says a behaviour does; conservative when it is silent."""
    if not catalogue:
        catalogue = {}
    entry = catalogue.get(behaviour)
    if isinstance(entry, dict):
        return entry
    # The catalogue does not describe this behaviour, so fall back to defaults.
    default_forwards = behaviour in FALLBACK_FORWARDING
    return {
        "forwards_carrier": default_forwards,
        "binds_interface": False,
        "specification": None,
        "section": None,
    }


def _headend_behaviour(experiment, catalogue):
    """The headend behaviour the experiment declares, per the catalogue."""
    behaviours = experiment.get("behaviours", [])
    if not behaviours:
        behaviours = []
    for behaviour in behaviours:
        traits = _behaviour_traits(catalogue, behaviour)
        if traits.get("list_position") == "headend":
            return behaviour
    return DEFAULT_HEADEND_BEHAVIOUR


def _policy_record(srv6_policies, headend, segments):
    """The provisioned policy backing an experiment, matched on its segment list."""
    if not srv6_policies:
        srv6_policies = {}
    headend_block = srv6_policies.get(headend, {})
    declared = headend_block.get("policies", [])
    if not declared:
        declared = []

    # Build the normalized segment list we are looking for.
    wanted = []
    for segment in segments:
        wanted.append(normalize(segment))
    wanted = tuple(wanted)

    for policy in declared:
        policy_segments = policy.get("segments", [])
        if not policy_segments:
            policy_segments = []
        listed = []
        for segment in policy_segments:
            listed.append(normalize(segment))
        listed = tuple(listed)
        if listed == wanted:
            return policy

    # No exact match. If exactly one policy was declared, use it; else nothing.
    if len(declared) == 1:
        return declared[0]
    return {}


def _inner_destinations(hosts, names):
    """The addresses of the hosts the policy is declared to serve."""
    if not hosts:
        hosts = {}
    addresses = []
    if not names:
        names = []
    for name in names:
        host = hosts.get(name, {})
        address = bare_address(host.get("ipv6"))
        if address:
            addresses.append(address)
    return tuple(addresses)


def _geometry(entry, locators, node):
    """NEXT-CSID Locator-Block and Locator-Node widths, as declared."""
    router = locators.get(node)
    if not router:
        router = {}
    locator = router.get("locator")
    if not locator:
        locator = {}

    # Prefer the per-SID lblen/nflen, then the locator's widths, then defaults.
    block_len = entry.get("lblen")
    if not block_len:
        block_len = locator.get("block_len")
    if not block_len:
        block_len = DEFAULT_BLOCK_LEN

    node_len = entry.get("nflen")
    if not node_len:
        node_len = locator.get("node_len")
    if not node_len:
        node_len = DEFAULT_NODE_LEN

    return int(block_len), int(node_len)


def derive_expected_hops(experiment, policy, sid_index, catalogue, locators):
    """Decompose the declared carrier into the hops that should execute it.

    The policy's segment list is the address the headend encapsulates with. Each
    uSID is peeled off in turn and matched against a declared local SID: a
    carrier-forwarding behaviour shifts and continues, a terminating behaviour
    ends the program. Everything here comes from the plan.
    """
    declared = experiment.get("policy", {})
    if not declared:
        declared = {}
    headend = declared.get("headend")

    raw_segments = declared.get("segment_list", [])
    if not raw_segments:
        raw_segments = []
    segments = []
    for segment in raw_segments:
        segments.append(normalize(segment))

    notes = []

    if not headend:
        raise PlanError(f"Experiment {experiment.get('id')} declares no headend")
    if not segments:
        raise PlanError(f"Experiment {experiment.get('id')} declares no segment list")
    if len(segments) > 1:
        notes.append(
            f"policy declares {len(segments)} segments; only the first is carried in the "
            "destination address, the remainder require SRH evidence to verify"
        )

    headend_behaviour = _headend_behaviour(experiment, catalogue)
    headend_traits = _behaviour_traits(catalogue, headend_behaviour)
    carrier = segments[0]

    # The first hop is the headend that encapsulates the packet.
    headend_section = None
    if headend_traits.get("section"):
        headend_section = str(headend_traits.get("section"))

    first_hop = ExpectedHop(
        node=headend,
        behaviour=headend_behaviour,
        role="encap",
        da_in=None,
        da_out=carrier,
        bound_interface=policy.get("interface"),
        sid=None,
        forwards_carrier=bool(headend_traits.get("forwards_carrier", True)),
        binds_interface=bool(headend_traits.get("binds_interface", True)),
        specification=headend_traits.get("specification"),
        section=headend_section,
    )
    hops = [first_hop]

    # This flag mirrors Python's "for/else": it becomes True only if the loop
    # runs to its full length without breaking (i.e. we hit the hop limit).
    hit_hop_limit = True

    for _ in range(MAX_CARRIER_HOPS):
        match = _match_sid(sid_index, carrier)
        if match is None:
            notes.append(
                f"no declared local SID covers {carrier}; the expected path is "
                "resolved only as far as this address"
            )
            hit_hop_limit = False
            break

        node, entry = match
        behaviour = entry.get("behaviour")
        if not behaviour:
            behaviour = entry.get("action_keyword")
        if not behaviour:
            behaviour = "unknown"

        traits = _behaviour_traits(catalogue, behaviour)
        block_len, node_len = _geometry(entry, locators, node)

        default_forwards = behaviour in FALLBACK_FORWARDING
        forwards = bool(traits.get("forwards_carrier", default_forwards))

        if forwards:
            shifted = shift_carrier(carrier, block_len, node_len)
        else:
            shifted = None

        if forwards:
            role = "transit"
        else:
            role = "decap"

        entry_section = None
        if traits.get("section"):
            entry_section = str(traits.get("section"))

        hops.append(ExpectedHop(
            node=node,
            behaviour=behaviour,
            role=role,
            da_in=carrier,
            da_out=shifted,
            bound_interface=entry.get("interface"),
            sid=entry.get("sid"),
            forwards_carrier=forwards,
            binds_interface=bool(traits.get("binds_interface", False)),
            specification=traits.get("specification"),
            section=entry_section,
            block_len=block_len,
            node_len=node_len,
        ))

        if not forwards:
            hit_hop_limit = False
            break
        if shifted == carrier:
            notes.append(f"carrier {carrier} does not advance under its declared geometry")
            hit_hop_limit = False
            break
        carrier = shifted

    # If the loop above never broke, it ran the full MAX_CARRIER_HOPS times.
    if hit_hop_limit:
        notes.append("carrier decomposition stopped at the hop limit")

    return tuple(hops), tuple(notes)


def load_plan(path):
    """The Observation Plan as the statement Stage 3 verifies evidence against."""
    document = read_plan(path)

    environment = document.get("environment", {})
    if not environment:
        environment = {}
    routing = environment.get("routing", {})
    if not routing:
        routing = {}
    srv6 = environment.get("srv6", {})
    if not srv6:
        srv6 = {}
    hosts = environment.get("hosts", {})
    if not hosts:
        hosts = {}

    behaviour_section = document.get("behaviour_catalogue", {})
    if not behaviour_section:
        behaviour_section = {}
    catalogue = behaviour_section.get("detected", {})
    if not catalogue:
        catalogue = {}

    sid_index = _sid_index(srv6.get("localsids", {}))
    locators = routing.get("routers", {})
    if not locators:
        locators = {}

    experiment_entries = document.get("experiments", [])
    if not experiment_entries:
        experiment_entries = []

    experiments = []
    for entry in experiment_entries:
        declared = entry.get("policy", {})
        if not declared:
            declared = {}

        raw_segments = declared.get("segment_list", [])
        if not raw_segments:
            raw_segments = []
        segments = []
        for segment in raw_segments:
            segments.append(normalize(segment))
        segments = tuple(segments)

        policy = _policy_record(srv6.get("policies", {}), declared.get("headend"), segments)
        hops, notes = derive_expected_hops(entry, policy, sid_index, catalogue, locators)

        experiment_id = entry.get("id")
        if not experiment_id:
            experiment_id = "unnamed"

        policy_name = declared.get("name")
        if not policy_name:
            policy_name = "unnamed"

        behaviours_list = entry.get("behaviours", [])
        if not behaviours_list:
            behaviours_list = []

        observation_points_list = entry.get("observation_points", [])
        if not observation_points_list:
            observation_points_list = []

        expected_observations_list = entry.get("expected_observations", [])
        if not expected_observations_list:
            expected_observations_list = []

        experiments.append(PlannedExperiment(
            id=experiment_id,
            scenario=entry.get("scenario"),
            policy_name=policy_name,
            intent=declared.get("intent"),
            headend=declared.get("headend"),
            steers=declared.get("steers"),
            segment_list=segments,
            behaviours=tuple(behaviours_list),
            observation_points=tuple(observation_points_list),
            expected_observations=tuple(expected_observations_list),
            hops=hops,
            inner_destinations=_inner_destinations(hosts, declared.get("destination")),
            notes=notes,
        ))

    if not experiments:
        raise PlanError(f"Observation plan declares no experiments: {path}")

    observation_plan_section = document.get("observation_plan", {})
    if not observation_plan_section:
        observation_plan_section = {}

    terminology = behaviour_section.get("terminology", {})
    if not terminology:
        terminology = {}

    return PlanModel(
        path=path,
        stage=observation_plan_section.get("stage"),
        locator_block=routing.get("locator_block"),
        experiments=tuple(experiments),
        behaviour_catalogue=catalogue,
        terminology=terminology,
    )