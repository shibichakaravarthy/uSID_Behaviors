#!/usr/bin/env python3

import ipaddress
import sys
from pathlib import Path

from evidence_collector import CaptureInterface

# The NEXT-CSID arithmetic lives in scripts/common/ so that the shift Stage 2
# uses to label a journey's hops is the same shift Stage 1 planned with and
# Stage 3 verifies against.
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

from common.usid import (  # noqa: E402  (path bootstrap must precede this)
    DEFAULT_BLOCK_LEN,
    DEFAULT_NODE_LEN,
    END_OF_CARRIER,
    MAX_CARRIER_HOPS,
    active_usid,
    bare_address,
    shift_carrier,
)
from common.usid import normalize as normalize_addr  # noqa: E402
from common import sids  # noqa: E402
from common.documents import read_mapping  # noqa: E402
from common.sids import (  # noqa: E402
    DEFAULT_HEADEND_BEHAVIOUR,
    FORWARDING_BEHAVIOURS,
)


# Whether a behaviour forwards the carrier on, or ends the path, is normally
# read from the catalogue that Stage 1 puts in the plan. `FORWARDING_BEHAVIOURS`
# is only a fallback, used when the plan names a behaviour the catalogue does not
# cover. (uA is the uSID End.X and shifts the carrier on, so leaving it out would
# make every uA transit hop look like an endpoint.) It and
# `DEFAULT_HEADEND_BEHAVIOUR` are shared with Stage 3 - see common/sids.py.

# Kept as the name this module has always used for the uSID width; the value now
# comes from the shared module so there is one definition of the geometry.
DEFAULT_USID_LEN = DEFAULT_NODE_LEN


class PlanError(RuntimeError):
    """Raised when the observation plan cannot be turned into a journey."""


class Journey:
    """One experiment resolved into somewhere to look and something to send."""

    def __init__(self, id, policy, traffic, hops, capture_points,
                 mandatory_points, alternative_groups=()):
        self.id = id
        self.policy = policy
        self.traffic = traffic
        self.hops = hops
        self.capture_points = capture_points
        self.mandatory_points = mandatory_points
        self.alternative_groups = alternative_groups


def is_terminating_behaviour(behaviour, catalogue=None):
    """Whether a local-SID behaviour decapsulates (ends the path) vs forwards."""
    if catalogue is None:
        catalogue = {}

    entry = catalogue.get(behaviour)
    # If the catalogue knows this behaviour and says whether it forwards the
    # carrier, trust that answer.
    if isinstance(entry, dict) and "forwards_carrier" in entry:
        forwards = entry["forwards_carrier"]
        return not forwards

    # Otherwise fall back to the name list: a known forwarding name is not
    # terminating; anything else with a real name is treated as terminating.
    if not behaviour:
        return False
    return behaviour not in FORWARDING_BEHAVIOURS


def headend_behaviour(behaviours, catalogue=None):
    """The behaviour the plan declares at the ingress point of a journey."""
    if catalogue is None:
        catalogue = {}
    if not behaviours:
        behaviours = ()

    # Return the first behaviour the catalogue marks as the headend.
    for behaviour in behaviours:
        entry = catalogue.get(behaviour)
        if not entry:
            entry = {}
        if entry.get("list_position") == "headend":
            return behaviour

    # If none of them is marked as the headend, use the default.
    return DEFAULT_HEADEND_BEHAVIOUR


def host_address(host):
    """The bare address of a host entry, without its prefix length."""
    if not host:
        host = {}
    return bare_address(host.get("ipv6"))


# The carrier shift itself is `common.usid.shift_carrier`. This module keeps the
# older local name so the call sites below read as they always have.
usid_shift = shift_carrier


def build_sid_index(localsids):
    """Declared local SIDs, longest prefix first, for matching a carrier DA."""
    return sids.build_index(localsids, error=PlanError)


def match_sid(index, addr):
    """Longest-prefix local SID owning this destination address, if any."""
    return sids.match(index, addr)


def build_hop_model(headend, carrier, sid_index, dst_host, default_block_len,
                    catalogue=None, encap_behaviour=DEFAULT_HEADEND_BEHAVIOUR,
                    segments=None, compressed=True):
    """The ordered SRv6 hops one policy's segment list implies.

    The two encodings advance the destination address differently, so the walk
    differs with them:

    uSID compresses the segment list into the destination address, so the
    per-hop change is the carrier shift (the active uSID advancing), not a
    Segments-Left decrement. The whole path is derivable from one address.

    Uncompressed SRv6 carries the segments in the SRH and puts only the current
    one in the destination address, so the path is not derivable from that
    address - it is the declared segment list, walked in order, with Segments
    Left decrementing. Shifting the address here would be meaningless: an
    uncompressed SID has no following uSID to shift into.

    Either way each hop records the destination it forwards on and what that
    becomes after its behaviour runs; a terminating behaviour (like End.DX6)
    decapsulates instead.
    """
    if not compressed:
        return _build_uncompressed_hop_model(
            headend, segments, sid_index, dst_host, catalogue, encap_behaviour
        )

    chain = []
    current = normalize_addr(carrier)

    # A uSID program may need more than one carrier. A 128-bit carrier with a
    # 32-bit block holds six 16-bit uSIDs, so a program longer than that is
    # encoded as several carriers in the SRH, and `segments` holds them in order.
    #
    # Within a carrier the walk is a shift. At the END of a carrier the shift
    # produces a block with nothing but zeroes after it - uSID 0 is the reserved
    # end-of-carrier marker (RFC 9800 Section 2) - and the next destination is
    # not derivable from the address at all: End with NEXT-CSID falls through to
    # plain End, which decrements Segments Left and takes the DA from the next
    # SRH entry. So at that point the walk must step to the next declared
    # segment instead of shifting again.
    #
    # Without this the walk shifted off the end of carrier 1 into the bare block
    # (fcbb:3000::), matched no local SID, and every multi-carrier program - the
    # C5 rung of Policy 5 and its return policy - failed to build a journey.
    carrier_list = [normalize_addr(segment) for segment in (segments or [carrier])]
    try:
        segment_index = carrier_list.index(current)
    except ValueError:
        # The starting carrier was not in the declared list; treat it as the
        # whole program rather than guessing at a position in it.
        carrier_list = [current]
        segment_index = 0

    # Keep track of the carriers we have already seen, to detect loops.
    seen = set()
    seen.add(current)

    # We walk at most MAX_CARRIER_HOPS steps. We use a flag to remember whether
    # the path ended properly (instead of Python's for/else construct).
    terminated = False

    for _step in range(MAX_CARRIER_HOPS):
        match = match_sid(sid_index, current)
        if match is None:
            raise PlanError(
                "No declared local SID matches carrier " + str(current)
                + " (policy on " + headend + "); cannot resolve the capture path."
            )
        node = match[0]
        entry = match[1]

        # The behaviour may be stored under either of two keys.
        behaviour = entry.get("behaviour")
        if not behaviour:
            behaviour = entry.get("action_keyword")

        # Block and uSID lengths, with defaults if not specified.
        block_len = entry.get("lblen", default_block_len)
        usid_len = entry.get("nflen", DEFAULT_USID_LEN)

        # If this behaviour ends the path, record a "decap" hop and stop.
        if is_terminating_behaviour(behaviour, catalogue):
            decap_hop = {
                "node": node,
                "role": "decap",
                "behaviour": behaviour,
                "active_usid_in": active_usid(current, block_len, usid_len),
                "active_usid_out": None,
                "da_in": current,
                "da_out": None,
                "next_node": dst_host,
            }
            chain.append(decap_hop)
            terminated = True
            break

        # Otherwise this is a transit hop: compute the next carrier by shifting.
        nxt = usid_shift(current, block_len, usid_len)

        # End of this carrier? Then the shift said nothing; the SRH does. Step
        # to the next declared carrier, which is the destination the endpoint
        # will actually write. Running out of carriers here is a real error and
        # is reported below by the usual "no local SID matches" path.
        if int(active_usid(nxt, block_len, usid_len), 16) == END_OF_CARRIER:
            if segment_index + 1 < len(carrier_list):
                segment_index = segment_index + 1
                nxt = carrier_list[segment_index]

        transit_hop = {
            "node": node,
            "role": "transit",
            "behaviour": behaviour,
            "active_usid_in": active_usid(current, block_len, usid_len),
            "active_usid_out": active_usid(nxt, block_len, usid_len),
            "da_in": current,
            "da_out": nxt,
            "next_node": None,
        }
        chain.append(transit_hop)

        # If the next carrier repeats one we have seen, the SIDs form a loop.
        if nxt in seen:
            raise PlanError(
                "Carrier " + str(carrier) + " loops back to " + str(nxt)
                + "; local SIDs are inconsistent."
            )
        seen.add(nxt)
        current = nxt

    # If we used up all the hops without terminating, the carrier never ended.
    if not terminated:
        raise PlanError(
            "Carrier " + str(carrier) + " did not terminate within "
            + str(MAX_CARRIER_HOPS) + " hops."
        )

    # For each transit hop, fill in "next_node" using the node of the hop after
    # it (the decap hop already has its next_node set to the destination host).
    for position in range(len(chain) - 1):
        hop = chain[position]
        following = chain[position + 1]
        if hop["next_node"] is None:
            hop["next_node"] = following["node"]

    # The first entry in the returned list is the encapsulation hop at the
    # headend, followed by all the hops we just built.
    encap_hop = {
        "node": headend,
        "role": "encap",
        "behaviour": encap_behaviour,
        "active_usid_in": None,
        "active_usid_out": chain[0]["active_usid_in"],
        "da_in": None,
        "da_out": normalize_addr(carrier),
        "next_node": chain[0]["node"],
    }

    full_model = [encap_hop]
    for hop in chain:
        full_model.append(hop)
    return full_model


def _build_uncompressed_hop_model(headend, segments, sid_index, dst_host,
                                  catalogue, encap_behaviour):
    """The hop model for classic SRv6, walked from the declared segment list.

    Returns the same shape as the compressed walk so everything downstream is
    indifferent to the encoding. The uSID columns are None throughout: there is
    no active uSID in an uncompressed carrier, and reporting one would invent a
    field the encoding does not have.

    The walk is bounded by the segment list itself rather than by a hop limit,
    so it cannot loop - a list is finite and each segment is visited once.
    """
    if not segments:
        raise PlanError(
            "Policy on " + headend + " declares no segment list; an uncompressed "
            "SRv6 path cannot be derived without one."
        )

    chain = []
    terminated = False

    for position, segment in enumerate(segments):
        current = normalize_addr(segment)
        match = match_sid(sid_index, current)
        if match is None:
            raise PlanError(
                "No declared local SID matches segment " + str(current)
                + " (policy on " + headend + "); cannot resolve the capture path."
            )
        node = match[0]
        entry = match[1]

        behaviour = entry.get("behaviour")
        if not behaviour:
            behaviour = entry.get("action_keyword")

        if is_terminating_behaviour(behaviour, catalogue):
            chain.append({
                "node": node,
                "role": "decap",
                "behaviour": behaviour,
                "active_usid_in": None,
                "active_usid_out": None,
                "da_in": current,
                "da_out": None,
                "next_node": dst_host,
            })
            terminated = True
            break

        # A forwarding behaviour takes the next declared segment as its new
        # destination address. Running out of segments here means the list ends
        # on a behaviour that forwards rather than one that delivers.
        if position + 1 >= len(segments):
            raise PlanError(
                "Segment list for the policy on " + headend + " ends on "
                + str(behaviour) + " at " + str(current) + ", which forwards the "
                "carrier; no segment follows it and no behaviour delivers the "
                "packet."
            )

        chain.append({
            "node": node,
            "role": "transit",
            "behaviour": behaviour,
            "active_usid_in": None,
            "active_usid_out": None,
            "da_in": current,
            "da_out": normalize_addr(segments[position + 1]),
            "next_node": None,
        })

    if not terminated:
        raise PlanError(
            "Segment list for the policy on " + headend + " never reaches a "
            "terminating behaviour; the packet would not be delivered."
        )

    for position in range(len(chain) - 1):
        hop = chain[position]
        if hop["next_node"] is None:
            hop["next_node"] = chain[position + 1]["node"]

    encap_hop = {
        "node": headend,
        "role": "encap",
        "behaviour": encap_behaviour,
        "active_usid_in": None,
        "active_usid_out": None,
        "da_in": None,
        "da_out": normalize_addr(segments[0]),
        "next_node": chain[0]["node"],
    }

    return [encap_hop] + chain


# --------------------------------------------------------------------------
# Topology
# --------------------------------------------------------------------------

def parse_links(topology):
    """Stage 1 writes links as 'nodeA:ifA <-> nodeB:ifB'."""
    links = []
    for raw in topology.get("links", []):
        try:
            # Split the two sides on the arrow, and strip surrounding spaces.
            sides = raw.split("<->")
            left = sides[0].strip()
            right = sides[1].strip()

            # Each side is "node:interface".
            left_parts = left.split(":")
            node_a = left_parts[0]
            iface_a = left_parts[1]

            right_parts = right.split(":")
            node_b = right_parts[0]
            iface_b = right_parts[1]
        except (ValueError, IndexError) as exc:
            raise PlanError("Malformed topology link: " + repr(raw)) from exc

        links.append(((node_a, iface_a), (node_b, iface_b)))
    return links


class Topology:
    """Adjacency and interface lookups over the declared links."""

    def __init__(self, topology):
        self.links = parse_links(topology)

        # adj[node_a][node_b] = (interface on A toward B, interface on B toward A)
        self.adj = {}
        # iface_neighbor[(node, interface)] = the node on the other end
        self.iface_neighbor = {}
        # link_by_pair[frozenset({A, B})] = the full link record between A and B
        self.link_by_pair = {}

        for link in self.links:
            side_a = link[0]
            side_b = link[1]
            node_a = side_a[0]
            iface_a = side_a[1]
            node_b = side_b[0]
            iface_b = side_b[1]

            # Record adjacency in both directions.
            if node_a not in self.adj:
                self.adj[node_a] = {}
            self.adj[node_a][node_b] = (iface_a, iface_b)

            if node_b not in self.adj:
                self.adj[node_b] = {}
            self.adj[node_b][node_a] = (iface_b, iface_a)

            # Record which node sits on the far side of each interface.
            self.iface_neighbor[(node_a, iface_a)] = node_b
            self.iface_neighbor[(node_b, iface_b)] = node_a

            # Record the whole link, keyed by the unordered pair of node names.
            pair_key = frozenset((node_a, node_b))
            self.link_by_pair[pair_key] = ((node_a, iface_a), (node_b, iface_b))

    def all_shortest_paths(self, src, dst):
        """Every equal-cost (minimum-hop) path from `src` to `dst`.

        Every link in this lab costs the same, so a leg with several minimum-hop
        paths is true ECMP. We capture on all of them and let Stage 3 accept
        whichever one the kernel actually used.
        """
        # A path from a node to itself is just that node.
        if src == dst:
            return [[src]]

        # Breadth-first search. dist holds the hop distance from src. preds[n]
        # holds every node that can come just before n on a shortest path.
        dist = {src: 0}
        preds = {}
        queue = [src]

        while queue:
            node = queue.pop(0)
            neighbors = self.adj.get(node, {})
            for neighbor in neighbors:
                if neighbor not in dist:
                    # First time we reach this neighbor: record its distance.
                    dist[neighbor] = dist[node] + 1
                    preds[neighbor] = [node]
                    queue.append(neighbor)
                elif dist[neighbor] == dist[node] + 1:
                    # Another equally-short way to reach this neighbor.
                    preds[neighbor].append(node)

        if dst not in dist:
            raise PlanError("No path found between " + src + " and " + dst)

        # Rebuild all shortest paths by walking backwards from dst to src using
        # the predecessor lists. This is done by a small recursive helper.
        paths = []
        self._collect_paths(src, dst, preds, [], paths)
        return paths

    def _collect_paths(self, src, node, preds, tail, paths):
        # tail is the part of the path we have already built, from `node` to dst.
        if node == src:
            full_path = [src]
            for step in tail:
                full_path.append(step)
            paths.append(full_path)
            return

        for pred in preds.get(node, []):
            # Put `node` in front of the current tail and recurse toward src.
            new_tail = [node]
            for step in tail:
                new_tail.append(step)
            self._collect_paths(src, pred, preds, new_tail, paths)

    def shortest_path(self, src, dst):
        return self.all_shortest_paths(src, dst)[0]


# --------------------------------------------------------------------------
# Journey derivation
# --------------------------------------------------------------------------

def _forwarding_interface(localsids, node, catalogue=None):
    """Interface a forwarding local SID pins this node's egress to (uA/End.X)."""
    node_data = localsids.get(node, {})
    for entry in node_data.get("localsids", []):
        behaviour = entry.get("behaviour")
        if not behaviour:
            behaviour = entry.get("action_keyword")
        if not is_terminating_behaviour(behaviour, catalogue) and entry.get("interface"):
            return entry["interface"]
    return None


def _terminating_interface(localsids, node, catalogue=None):
    """Interface a decapsulating local SID (End.DX6, ...) hands packets out on."""
    node_data = localsids.get(node, {})
    for entry in node_data.get("localsids", []):
        behaviour = entry.get("behaviour")
        if not behaviour:
            behaviour = entry.get("action_keyword")
        if is_terminating_behaviour(behaviour, catalogue) and entry.get("interface"):
            return entry["interface"]
    return None


def _find_policy(policies, headend, name):
    node_policies = policies.get(headend, {})
    declared = node_policies.get("policies", [])
    if not declared:
        raise PlanError("No SRv6 policy declared on headend " + headend + ".")

    # If a name was given, try to find the policy with that name.
    if name:
        for policy in declared:
            if policy.get("name") == name:
                return policy

    # Otherwise (or if no name matched) use the first declared policy.
    return declared[0]


def _leg_points(node_chain, topo, planned):
    # For a chain of nodes, collect the "node:interface" points that both lie on
    # the links between them AND were planned (already scheduled for capture).
    points = set()
    for position in range(len(node_chain) - 1):
        node_a = node_chain[position]
        node_b = node_chain[position + 1]

        pair_key = frozenset((node_a, node_b))
        link = topo.link_by_pair.get(pair_key)
        if not link:
            raise PlanError("No topology link between " + node_a + " and " + node_b + ".")

        for side in link:
            node_name = side[0]
            iface = side[1]
            if (node_name, iface) in planned:
                points.add(node_name + ":" + iface)
    return points


def _split_mandatory(transit_legs, topo, planned):
    """Separate points every ECMP branch crosses from the branch-specific ones.

    This is derived from the topology alone: it says which points *can* differ
    between equal-cost paths, not which one the kernel chose. Stage 3 reads this
    to decide what a complete traversal looks like.
    """
    mandatory = set()
    alternative_groups = []

    for leg in transit_legs:
        # Work out the set of capture points for each candidate path of this leg.
        paths = leg.get("paths", [[]])
        path_sets = []
        for path in paths:
            node_chain = [leg["from"]]
            for middle_node in path:
                node_chain.append(middle_node)
            node_chain.append(leg["to"])
            path_sets.append(_leg_points(node_chain, topo, planned))

        # If this leg has zero or one candidate path, every point on it is
        # mandatory (there is no branching to choose between).
        if len(path_sets) <= 1:
            if path_sets:
                mandatory.update(path_sets[0])
            continue

        # With several candidate paths: the points shared by all of them are
        # mandatory; the points unique to each path form an alternative group.
        shared = set.intersection(*path_sets)
        mandatory.update(shared)

        exclusive = []
        for points in path_sets:
            only_here = points - shared
            if only_here:
                exclusive.append(frozenset(only_here))

        if exclusive:
            alternative_groups.append(tuple(exclusive))

    # Any planned point not already covered (as mandatory or in an alternative
    # group) is treated as mandatory too.
    covered = set()
    for point in mandatory:
        covered.add(point)
    for group in alternative_groups:
        for branch in group:
            for point in branch:
                covered.add(point)

    for node_iface in planned:
        node = node_iface[0]
        iface = node_iface[1]
        point_text = node + ":" + iface
        if point_text not in covered:
            mandatory.add(point_text)

    mandatory_frozen = frozenset(sorted(mandatory))
    alternatives_tuple = tuple(alternative_groups)
    return mandatory_frozen, alternatives_tuple


def build_journeys(plan):
    """Turn each declared experiment into a concrete journey to observe."""
    environment = plan.get("environment")
    if not environment:
        environment = {}

    experiments = plan.get("experiments")
    if not experiments:
        raise PlanError("Observation plan declares no experiments.")

    topo = Topology(environment.get("topology") or {})
    hosts = environment.get("hosts") or {}
    srv6 = environment.get("srv6") or {}
    localsids = srv6.get("localsids") or {}
    policies = srv6.get("policies") or {}
    sid_index = build_sid_index(localsids)

    # The behaviour catalogue Stage 1 recorded. It says whether each behaviour
    # forwards the carrier or ends it.
    behaviour_catalogue = plan.get("behaviour_catalogue") or {}
    catalogue = behaviour_catalogue.get("detected") or {}

    # Which encoding the lab declared. The two advance the destination address
    # differently, so the hop model is walked differently; see build_hop_model.
    # Absent a mode, assume the compressed walk, which is what every plan
    # written before the mode was recorded described.
    mode = environment.get("mode") or {}
    compressed = mode.get("encoding") != "uncompressed"

    # Work out the default locator-block length from the environment, or use the
    # standard default if none is given.
    routing = environment.get("routing") or {}
    locator_block = routing.get("locator_block")
    if locator_block:
        block_network = ipaddress.IPv6Network(locator_block, strict=False)
        default_block_len = block_network.prefixlen
    else:
        default_block_len = DEFAULT_BLOCK_LEN

    journeys = []
    for experiment in experiments:
        declared = experiment.get("policy") or {}
        headend = declared.get("headend")
        if not headend:
            raise PlanError("Experiment " + str(experiment.get("id")) + " declares no headend.")

        policy = _find_policy(policies, headend, declared.get("name"))

        # The segment list may come from the policy or from the declaration.
        segments = policy.get("segments")
        if not segments:
            segments = declared.get("segment_list")
        if not segments:
            segments = []
        if not segments:
            raise PlanError("Policy on " + headend + " declares no segment list.")

        # Find a source host and a destination host that both exist in the
        # environment's host list.
        src_host = None
        for candidate in declared.get("source") or []:
            if candidate in hosts:
                src_host = candidate
                break

        dst_host = None
        for candidate in declared.get("destination") or []:
            if candidate in hosts:
                dst_host = candidate
                break

        if not src_host or not dst_host:
            raise PlanError(
                "Experiment " + str(experiment.get("id"))
                + " names source/destination hosts that are not in environment.hosts."
            )

        dst_addr = host_address(hosts[dst_host])

        # Build the SRv6 hop model for this experiment's first segment.
        chosen_headend_behaviour = headend_behaviour(experiment.get("behaviours"), catalogue)
        hops = build_hop_model(
            headend,
            segments[0],
            sid_index,
            dst_host,
            default_block_len,
            catalogue,
            chosen_headend_behaviour,
            segments,
            compressed,
        )

        # The "anchors" are the headend followed by the node of every hop after
        # the first one.
        anchors = [headend]
        for hop in hops[1:]:
            anchors.append(hop["node"])

        planned = []
        transit_legs = []

        # Pre-encap ingress at the headend, coming from the source-host side.
        src_path = topo.shortest_path(src_host, headend)
        if len(src_path) >= 2:
            node_before_headend = src_path[-2]
            interface_pair = topo.adj[headend][node_before_headend]
            headend_in_iface = interface_pair[0]
            planned.append((headend, headend_in_iface))

        # Walk each leg of the policy. The first hop of each leg is pinned (the
        # headend leaves on the policy device, and each uSID hop on its own
        # forwarding interface). The rest of the leg is normal FIB routing, so
        # every equal-cost path is a candidate and is recorded for Stage 3.
        for index in range(len(anchors) - 1):
            start = anchors[index]
            end = anchors[index + 1]

            # Decide the pinned first interface for this leg.
            if index == 0:
                first_iface = policy.get("interface")
            else:
                first_iface = _forwarding_interface(localsids, start, catalogue)

            # If we know the pinned interface and its neighbor, start the path
            # search from that neighbor. Otherwise search from the start node.
            if first_iface and (start, first_iface) in topo.iface_neighbor:
                neighbor = topo.iface_neighbor[(start, first_iface)]
                raw_paths = topo.all_shortest_paths(neighbor, end)
                options = []
                for path in raw_paths:
                    # Drop the final node (it is `end`, added back later).
                    options.append(path[:-1])
            else:
                raw_paths = topo.all_shortest_paths(start, end)
                options = []
                for path in raw_paths:
                    # Drop both the first node (start) and the last node (end).
                    options.append(path[1:-1])

            transit_legs.append({"from": start, "to": end, "paths": options})

            # For every candidate path, record the capture points on both ends
            # of each link along the way.
            for path in options:
                chain = [start]
                for middle_node in path:
                    chain.append(middle_node)
                chain.append(end)

                for position in range(len(chain) - 1):
                    node_a = chain[position]
                    node_b = chain[position + 1]
                    interface_pair = topo.adj[node_a][node_b]
                    out_iface = interface_pair[0]
                    in_iface = interface_pair[1]
                    planned.append((node_a, out_iface))
                    planned.append((node_b, in_iface))

        # Decap egress at the terminating node, toward the destination host.
        term_iface = _terminating_interface(localsids, anchors[-1], catalogue)
        if term_iface:
            planned.append((anchors[-1], term_iface))

        # Remove duplicate planned points while keeping their first-seen order.
        unique_planned = []
        seen_points = set()
        for point in planned:
            if point not in seen_points:
                seen_points.add(point)
                unique_planned.append(point)

        mandatory, alternatives = _split_mandatory(transit_legs, topo, seen_points)

        # Build the capture-point objects for this journey.
        capture_points = []
        for point in unique_planned:
            node = point[0]
            iface = point[1]
            capture_points.append(CaptureInterface(node=node, interface=iface))

        # Work out the journey id: use the experiment id if given, otherwise
        # build one from the headend and policy name.
        journey_id = experiment.get("id")
        if not journey_id:
            policy_name = policy.get("name", "POL")
            journey_id = headend + "-" + policy_name

        # The "steers" value can come from the policy or the declaration.
        steers = policy.get("destination")
        if not steers:
            steers = declared.get("steers")

        policy_summary = {
            "name": policy.get("name"),
            "headend": headend,
            "steers": steers,
            "segments": segments,
            "interface": policy.get("interface"),
            "behaviours": experiment.get("behaviours") or [],
        }

        traffic_summary = {
            "src_host": src_host,
            "dst_host": dst_host,
            "dst_addr": dst_addr,
        }

        journey = Journey(
            id=journey_id,
            policy=policy_summary,
            traffic=traffic_summary,
            hops=hops,
            capture_points=capture_points,
            mandatory_points=mandatory,
            alternative_groups=alternatives,
        )
        journeys.append(journey)

    return journeys


def load_plan(path):
    """Stage 1's observation plan, read as a mapping."""
    return read_mapping(path, "Observation plan", error=PlanError)


def collect_unique_interfaces(journeys):
    """Every interface any journey needs, captured once."""
    unique = {}
    for journey in journeys:
        for capture in journey.capture_points:
            key = (capture.node, capture.interface)
            if key not in unique:
                unique[key] = capture

    # Return the capture interfaces sorted by node then interface. We use a
    # small named helper for the sort key instead of a lambda.
    values = list(unique.values())
    values.sort(key=_node_then_interface)
    return values


def _node_then_interface(capture):
    return (capture.node, capture.interface)


def routing_state_targets(journeys):
    """Every instrumented node, with the addresses that explain its forwarding.

    Each node is asked about the addresses the journeys captured there carry:
    every carrier the hop model puts on the wire, plus the destination the
    traffic was sent to. That covers the underlay nodes too, without naming any
    node or behaviour here.
    """
    targets = {}

    for journey in journeys:
        # Collect all the addresses this journey's hops put on the wire.
        addresses = set()
        for hop in journey.hops:
            for key in ("da_in", "da_out"):
                value = hop.get(key)
                if value:
                    addresses.add(value)

        # Add the traffic destination address, if any.
        dst_addr = journey.traffic.get("dst_addr")
        if dst_addr:
            addresses.add(dst_addr)

        # Attach this set of addresses to every node the journey captured on.
        for capture in journey.capture_points:
            if capture.node not in targets:
                targets[capture.node] = set()
            targets[capture.node].update(addresses)

    # Turn each set of addresses into a sorted list, with nodes in sorted order.
    result = {}
    for node in sorted(targets):
        result[node] = sorted(targets[node])
    return result