#!/usr/bin/env python3
"""Which nodes to observe, and what each one was programmed to be.

Stage 2 already knows how to look at a packet on a wire. This module answers the
question that comes before that: which nodes exist, what each one is, and
therefore which observations are worth asking it for.

Everything here is read from Stage 1's observation plan and from the journeys
Stage 2 built out of it. No node name, interface name, behaviour name, SID value,
locator or topology size appears in this file. A laboratory with different
routers, a different encoding, a different policy or a different number of hops
produces different profiles from the same code, which is what lets a new
experiment be added by editing the topology and configuration alone.

The profile carries no judgement. A node that declares a local SID no journey
ever reaches is profiled as exactly that, so the evidence can record it as
present and unexercised rather than omitting it.
"""

import sys
from pathlib import Path

# The collectors were split by evidence source (cli / packet / control_plane /
# data_plane) but still import each other by bare module name, as they did when
# they shared one directory. Putting the collectors root and each source
# directory on the path keeps those imports working at either depth, so the
# split is a change of layout rather than a rewrite of every call site.
_COLLECTORS = Path(__file__).resolve().parents[0]
_SCRIPTS_ROOT = _COLLECTORS.parent
for _path in (_SCRIPTS_ROOT, _COLLECTORS, _COLLECTORS / "cli", _COLLECTORS / "packet",
              _COLLECTORS / "control_plane", _COLLECTORS / "data_plane"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from common.documents import as_mapping, as_sequence  # noqa: E402
from common.usid import DEFAULT_BLOCK_LEN, DEFAULT_NODE_LEN  # noqa: E402


# The plan labels every topology node with what it is. We observe the ones it
# calls routers; hosts and bridges carry no SRv6 state of their own and are the
# traffic's endpoints rather than its processors. The word is read from the plan
# rather than fixed here, so a plan that grows a new class of node does not
# silently drop it.
ROUTER_ROLE = "router"

# A node that no journey traverses is still questioned, and is labelled with
# this so the difference between "not on the path" and "on the path but silent"
# stays visible in the evidence.
OFF_PATH_ROLE = "off-path"

# A node that imposes a policy is the point where a journey enters the SR
# domain. The plan states which nodes those are; this is only the word used for
# them in the profile.
HEADEND_ROLE = "headend"


class NodeProfile:
    """One node as the plan declares it, with its part in each journey.

    This is a container, not a model: every field is copied from the plan or
    from a journey Stage 2 already built. Nothing is inferred beyond joining
    those two views of the same node together.
    """

    def __init__(self, name):
        self.name = name

        # From environment.topology.nodes
        self.kind = None
        self.topology_role = None
        self.interfaces = ()

        # From environment.routing.routers
        self.config_source = None
        self.protocols = ()
        self.srv6 = False
        self.locator = None
        self.loopback = None
        self.addresses = {}
        self.routing_interfaces = ()

        # From environment.srv6
        self.localsids = []
        self.policies = []

        # From the journeys Stage 2 built
        self.roles = ()
        self.hops = []
        self.capture_interfaces = ()
        self.journey_ids = ()

    @property
    def on_path(self):
        """Does any journey in this run traverse this node?"""
        return len(self.hops) > 0

    @property
    def declared_behaviours(self):
        """Every behaviour this node declares a local SID or a policy for.

        The names come from the plan, so whatever the laboratory declared is
        what is reported - this module knows no behaviour names of its own.
        """
        names = []
        for entry in self.localsids:
            behaviour = entry.get("behaviour")
            if not behaviour:
                behaviour = entry.get("action_keyword")
            if behaviour and behaviour not in names:
                names.append(behaviour)
        return tuple(names)

    @property
    def observed_behaviours(self):
        """Every behaviour a journey in this run expects this node to execute."""
        names = []
        for entry in self.hops:
            behaviour = entry["hop"].get("behaviour")
            if behaviour and behaviour not in names:
                names.append(behaviour)
        return tuple(names)


def lab_profile(plan):
    """The experiment-wide facts every node evidence file opens with.

    These are the answers to "what kind of experiment is this?" - the encoding,
    the locator geometry, the routing protocols, the behaviours in play - and
    they are what makes the per-node files self-describing when they are read
    on their own, months later, in an appendix.
    """
    environment = as_mapping(plan.get("environment"), "environment")
    mode = as_mapping(environment.get("mode"), "environment.mode")
    routing = as_mapping(environment.get("routing"), "environment.routing")
    topology = as_mapping(environment.get("topology"), "environment.topology")
    catalogue = as_mapping(plan.get("behaviour_catalogue"), "behaviour_catalogue")
    detected = as_mapping(catalogue.get("detected"), "behaviour_catalogue.detected")

    profile = {
        "topology": topology.get("name"),
        "node_count": topology.get("node_count"),
        "link_count": topology.get("link_count"),
        "mode": mode.get("name"),
        "encoding": mode.get("encoding"),
        "mode_determined_by": mode.get("determined_by"),
        "locator_block": routing.get("locator_block"),
        "protocols": tuple(as_sequence(routing.get("protocols"), "routing.protocols")),
        "behaviours": tuple(sorted(detected.keys())),
    }

    # The compressed encodings pack several SIDs into one 128-bit address, so
    # how many fit is a property of the declared geometry rather than a constant.
    # An uncompressed run has no carrier, and reporting a capacity for it would
    # invent a field the encoding does not have.
    geometry = _locator_geometry(routing)
    profile["block_len"] = geometry[0]
    profile["node_len"] = geometry[1]
    profile["carrier_capacity"] = carrier_capacity(
        profile["encoding"], geometry[0], geometry[1]
    )
    return profile


def carrier_capacity(encoding, block_len, node_len):
    """How many compressed SIDs one 128-bit address can carry, or None.

    RFC 9800 gives this as floor((128 - LBL) / LNFL) when every CSID is the same
    width. It is returned as None for an encoding that does not compress, and
    for a plan that does not state the geometry.
    """
    if not encoding:
        return None
    if str(encoding).lower() == "uncompressed":
        return None
    if not block_len or not node_len:
        return None
    if block_len >= 128 or node_len <= 0:
        return None
    return (128 - block_len) // node_len


def _locator_geometry(routing):
    """The block and node lengths the routers declare, if they agree on them.

    Read from the routers rather than assumed, and left as None when the plan
    does not say. The shared defaults are used only as a last resort, and only
    for the block length, which the locator block itself usually pins.
    """
    block_lengths = set()
    node_lengths = set()

    routers = as_mapping(routing.get("routers"), "routing.routers")
    for node in routers:
        locator = as_mapping(routers[node], "routing.routers." + node).get("locator")
        if not isinstance(locator, dict):
            continue
        if locator.get("block_len"):
            block_lengths.add(locator["block_len"])
        if locator.get("node_len"):
            node_lengths.add(locator["node_len"])

    # A lab whose routers disagree on the geometry has no single answer, so we
    # report none rather than picking one of them.
    block_len = None
    if len(block_lengths) == 1:
        block_len = block_lengths.pop()
    node_len = None
    if len(node_lengths) == 1:
        node_len = node_lengths.pop()

    # Fall back to the declared locator block's own prefix length.
    if block_len is None:
        locator_block = routing.get("locator_block")
        if locator_block and "/" in str(locator_block):
            tail = str(locator_block).split("/")[-1]
            if tail.isdigit():
                block_len = int(tail)

    return block_len, node_len


def observed_nodes(plan, journeys=()):
    """Every node worth questioning, in a stable order.

    The union of four sources, so a node that any one of them knows about is
    still observed: the topology's own routers, the nodes the plan gives routing
    configuration to, the nodes that carry SRv6 state, and the nodes a journey
    actually crosses. Ordering puts the nodes this run exercised first, in path
    order, and the rest after them by name, so the evidence directory reads in
    the order the packet travelled.
    """
    environment = as_mapping(plan.get("environment"), "environment")
    topology = as_mapping(environment.get("topology"), "environment.topology")
    routing = as_mapping(environment.get("routing"), "environment.routing")
    srv6 = as_mapping(environment.get("srv6"), "environment.srv6")

    candidates = set()

    # Nodes the topology itself calls routers.
    nodes = as_mapping(topology.get("nodes"), "topology.nodes")
    for node in nodes:
        entry = as_mapping(nodes[node], "topology.nodes." + node)
        if entry.get("role") == ROUTER_ROLE:
            candidates.add(node)

    # Nodes the plan gives a routing configuration to.
    for node in as_mapping(routing.get("routers"), "routing.routers"):
        candidates.add(node)

    # Nodes that carry SRv6 state, whatever the sections above say.
    for section in ("localsids", "policies"):
        for node in as_mapping(srv6.get(section), "srv6." + section):
            candidates.add(node)

    # Nodes a journey crosses, whatever the plan's own inventory says.
    path_order = []
    for journey in journeys:
        for hop in journey.hops:
            node = hop.get("node")
            if node:
                candidates.add(node)
                if node not in path_order:
                    path_order.append(node)

    # Path nodes first, in the order the traffic met them, then the rest by name.
    ordered = []
    for node in path_order:
        if node in candidates:
            ordered.append(node)
    remaining = []
    for node in candidates:
        if node not in ordered:
            remaining.append(node)
    remaining.sort()
    return ordered + remaining


def build_node_profiles(plan, journeys=()):
    """One profile per observed node, keyed by node name.

    Joins the plan's declared view of a node with the part the journeys give it,
    so the collector can decide what to ask each node without reading the plan
    again, and the exporter can describe it without reading the plan at all.
    """
    environment = as_mapping(plan.get("environment"), "environment")
    topology_nodes = as_mapping(
        as_mapping(environment.get("topology"), "topology").get("nodes"), "topology.nodes"
    )
    routers = as_mapping(
        as_mapping(environment.get("routing"), "routing").get("routers"), "routing.routers"
    )
    srv6 = as_mapping(environment.get("srv6"), "environment.srv6")
    declared_localsids = as_mapping(srv6.get("localsids"), "srv6.localsids")
    declared_policies = as_mapping(srv6.get("policies"), "srv6.policies")

    profiles = {}
    for node in observed_nodes(plan, journeys):
        profile = NodeProfile(node)

        # -- what the topology says it is ------------------------------------
        topology_entry = as_mapping(topology_nodes.get(node), "topology.nodes." + node)
        profile.kind = topology_entry.get("kind")
        profile.topology_role = topology_entry.get("role")
        profile.interfaces = tuple(
            as_sequence(topology_entry.get("interfaces"), "topology.nodes." + node)
        )

        # -- what the routing configuration says it does ----------------------
        router_entry = as_mapping(routers.get(node), "routing.routers." + node)
        profile.config_source = router_entry.get("source")
        profile.protocols = tuple(
            as_sequence(router_entry.get("protocols"), "routers." + node + ".protocols")
        )
        profile.loopback = router_entry.get("loopback")
        profile.addresses = as_mapping(
            router_entry.get("addresses"), "routers." + node + ".addresses"
        )
        profile.routing_interfaces = tuple(
            as_sequence(
                router_entry.get("isis_interfaces"), "routers." + node + ".isis_interfaces"
            )
        )
        locator = router_entry.get("locator")
        if isinstance(locator, dict):
            profile.locator = locator

        # -- what SRv6 state it carries ---------------------------------------
        localsid_entry = as_mapping(
            declared_localsids.get(node), "srv6.localsids." + node
        )
        profile.localsids = list(
            as_sequence(localsid_entry.get("localsids"), "srv6.localsids." + node)
        )
        policy_entry = as_mapping(declared_policies.get(node), "srv6.policies." + node)
        profile.policies = list(
            as_sequence(policy_entry.get("policies"), "srv6.policies." + node)
        )

        # A node is treated as SRv6-capable when the plan says so, or when it
        # carries SRv6 state regardless of what the flag says. The two can
        # disagree, and the safe direction is to ask.
        profile.srv6 = bool(router_entry.get("srv6"))
        if profile.localsids or profile.policies or profile.locator:
            profile.srv6 = True

        profiles[node] = profile

    _attach_journeys(profiles, journeys)
    return profiles


def _attach_journeys(profiles, journeys):
    """Give each profile its part in every journey: hops, roles, captures."""
    for journey in journeys:
        # The hop model, with each hop's position along the path kept, because
        # the same node can appear at more than one position and the evidence
        # should say which one it is describing.
        position = 0
        for hop in journey.hops:
            node = hop.get("node")
            position = position + 1
            if node not in profiles:
                continue
            profiles[node].hops.append({
                "journey_id": journey.id,
                "position": position,
                "hop_count": len(journey.hops),
                "hop": hop,
            })

        # The interfaces Stage 2 captured on for this journey.
        for capture in journey.capture_points:
            profile = profiles.get(capture.node)
            if not profile:
                continue
            if capture.interface not in profile.capture_interfaces:
                profile.capture_interfaces = profile.capture_interfaces + (
                    capture.interface,
                )

    # Roles and journey membership are derived once, after every journey has
    # been folded in, so a node that transits one journey and terminates another
    # is described as both.
    for node in profiles:
        profile = profiles[node]

        roles = []
        journey_ids = []
        for entry in profile.hops:
            role = entry["hop"].get("role")
            if role and role not in roles:
                roles.append(role)
            if entry["journey_id"] not in journey_ids:
                journey_ids.append(entry["journey_id"])

        # A node that imposes a policy is where a journey enters the SR domain,
        # whether or not this run's hop model happens to label it.
        if profile.policies and HEADEND_ROLE not in roles:
            roles.append(HEADEND_ROLE)

        if not roles:
            roles.append(OFF_PATH_ROLE)

        profile.roles = tuple(roles)
        profile.journey_ids = tuple(journey_ids)
