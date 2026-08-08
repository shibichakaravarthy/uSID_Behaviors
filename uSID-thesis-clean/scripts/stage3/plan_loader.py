#!/usr/bin/env python3

import sys
from pathlib import Path

# The NEXT-CSID arithmetic lives in scripts/common/ so that every stage shifts a
# carrier the same way. Stage 3 must not carry its own copy: if it did, it would
# be checking observed addresses against its own arithmetic rather than against
# the arithmetic Stage 1 used to plan the experiment.
_SCRIPTS_ROOT = Path(__file__).resolve().parents[1]
if str(_SCRIPTS_ROOT) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_ROOT))

from common import sids  # noqa: E402
from common.documents import read_mapping  # noqa: E402
from common.sids import (  # noqa: E402
    DEFAULT_HEADEND_BEHAVIOUR,
    FORWARDING_BEHAVIOURS as FALLBACK_FORWARDING,
)
from common.usid import (  # noqa: E402  (path bootstrap must precede this)
    DEFAULT_BLOCK_LEN,
    DEFAULT_NODE_LEN,
    END_OF_CARRIER,
    MAX_CARRIER_HOPS,
    active_usid,
    bare_address,
    in_block,
    normalize,
    shift_carrier,
)

# `DEFAULT_HEADEND_BEHAVIOUR` is used only when an experiment names no behaviour
# the catalogue marks as the headend (list_position: headend); the plan normally
# says which one it is, since `encap.red` and `l2encap` policies enter the domain
# through a different one. `FALLBACK_FORWARDING` is used only when the behaviour
# catalogue does not classify a behaviour. Both are shared with Stage 2 - see
# common/sids.py for why they must not be re-declared here.


class PlanError(RuntimeError):
    """Raised when the Observation Plan cannot be read as a set of experiments."""


# -- Declared model ----------------------------------------------------------

class ExpectedHop:
    """One hop of the declared network program, and the carrier it acts on."""

    def __init__(self, node, behaviour, role, da_in, da_out, bound_interface,
                 sid, forwards_carrier, binds_interface,
                 specification=None, section=None,
                 block_len=DEFAULT_BLOCK_LEN, node_len=DEFAULT_NODE_LEN,
                 compression="none"):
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
        # The compressed-encoding flavor the catalogue records for this
        # behaviour: "none", "NEXT-CSID" or "REPLACE-CSID". It decides which SRH
        # contract the hop is held to - a NEXT-CSID hop advances inside the
        # destination address and must leave Segments Left alone, while an
        # uncompressed hop consumes one SRH segment and must decrement it.
        self.compression = compression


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
    return read_mapping(
        path,
        "Observation plan",
        error=PlanError,
        require=("environment", "experiments"),
    )


def _sid_index(localsids):
    """Declared local SIDs, longest prefix first, for matching a carrier DA."""
    return sids.build_index(localsids, error=PlanError)


def _match_sid(index, addr):
    """Longest declared local SID covering an address, with its owning node."""
    return sids.match(index, addr)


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


def derive_expected_hops(experiment, policy, sid_index, catalogue, locators,
                         compressed=True):
    """Decompose the declared program into the hops that should execute it.

    Under uSID the policy's first segment is a carrier holding the whole path:
    each uSID is peeled off in turn and matched against a declared local SID, a
    carrier-forwarding behaviour shifts and continues, a terminating behaviour
    ends the program.

    Under uncompressed SRv6 the destination address holds only the current
    segment, so there is nothing to peel: the path is the declared segment list
    walked in order. Shifting there would decompose an address that was never a
    carrier, which is what made an uncompressed lab resolve only its first hop.

    Everything here comes from the plan.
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
    if len(segments) > 1 and compressed:
        notes.append(
            f"policy declares {len(segments)} uSID carriers; each is carried in the "
            "destination address in turn, the next becoming the DA when the "
            "previous one is exhausted (its uSIDs consumed down to the reserved 0)"
        )
    elif len(segments) > 1:
        notes.append(
            f"policy declares {len(segments)} segments, carried uncompressed in the SRH; "
            "the expected path is the declared list walked in order, one segment consumed "
            "per hop"
        )

    headend_behaviour = _headend_behaviour(experiment, catalogue)
    headend_traits = _behaviour_traits(catalogue, headend_behaviour)
    carrier = segments[0]

    # Position in the declared carrier list. A program longer than one carrier
    # (six uSIDs at the 32/16 geometry) is encoded as several, and the walk below
    # steps from one to the next when a carrier runs out. See the matching note
    # in stage2/journey_builder.build_hop_model: both stages must model this the
    # same way, or Stage 3 reports a mismatch that only exists in its own model.
    segment_index = 0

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
        compression=str(headend_traits.get("compression", "none")),
    )
    hops = [first_hop]

    # This flag mirrors Python's "for/else": it becomes True only if the loop
    # runs to its full length without breaking (i.e. we hit the hop limit).
    hit_hop_limit = True

    # Under uSID the walk is bounded by the hop limit, because the carrier is
    # decomposed one uSID at a time and only the addresses say when it ends.
    # Uncompressed, the declared list is the bound: one hop per segment.
    if compressed:
        walk_length = MAX_CARRIER_HOPS
    else:
        walk_length = len(segments)

    for position in range(walk_length):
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

        if not forwards:
            shifted = None
        elif compressed:
            shifted = shift_carrier(carrier, block_len, node_len)
            # End of this carrier: the shift has consumed the last uSID and left
            # the reserved 0 in the active position. The address says nothing
            # more — End with NEXT-CSID falls through to plain End and takes the
            # DA from the next SRH entry, so the next declared carrier is what
            # this node actually forwards on.
            if int(active_usid(shifted, block_len, node_len), 16) == END_OF_CARRIER:
                if segment_index + 1 < len(segments):
                    segment_index = segment_index + 1
                    shifted = segments[segment_index]
        elif position + 1 < len(segments):
            # The next declared segment becomes the destination address; the SRH
            # holds it already, so nothing is derived from the current address.
            shifted = segments[position + 1]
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
            compression=str(traits.get("compression", "none")),
        ))

        if not forwards:
            hit_hop_limit = False
            break
        if shifted is None:
            # Uncompressed only: the list ran out while still on a behaviour
            # that forwards, so the declared program never delivers the packet.
            notes.append(
                f"the segment list ends at {carrier} on {behaviour}, which forwards "
                "the carrier; no segment follows it and no behaviour delivers the packet"
            )
            hit_hop_limit = False
            break
        if shifted == carrier:
            notes.append(f"carrier {carrier} does not advance under its declared geometry")
            hit_hop_limit = False
            break
        carrier = shifted

    # If the loop above never broke, it used up its whole budget: the hop limit
    # under uSID, or the declared segment list when uncompressed.
    if hit_hop_limit and compressed:
        notes.append("carrier decomposition stopped at the hop limit")
    elif hit_hop_limit:
        notes.append(
            "the declared segment list was walked to its end without reaching a "
            "terminating behaviour"
        )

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

    # Which encoding the lab declared. It decides how the expected path is
    # derived from the segment list; see derive_expected_hops. A plan written
    # before the mode was recorded describes the compressed walk.
    mode = environment.get("mode", {})
    if not mode:
        mode = {}
    compressed = mode.get("encoding") != "uncompressed"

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
        hops, notes = derive_expected_hops(
            entry, policy, sid_index, catalogue, locators, compressed
        )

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