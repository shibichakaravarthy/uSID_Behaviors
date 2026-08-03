#!/usr/bin/env python3
"""Stage 2 - journey construction.

    observation_plan.yaml -> resolve -> logical journey -> capture interfaces

Stage 1 declares *what* is to be observed in abstract terms (an experiment, a
policy, "Ingress / Execution / Egress"). This module turns that into the
concrete question the lab can answer: which nodes the uSID carrier visits, and
therefore which node:interface pairs must be captured.

Resolving the path means decomposing the carrier. Stage 1's plan records the
policy's segment list as the encapsulated address itself
(`fcbb:3000:1:7:8:10:100::`), not as a resolved per-hop path, so the uSIDs are
peeled off one at a time and matched against the declared local SIDs.

What comes out is an execution plan - where to point tcpdump - not a prediction
to be scored. It says where packets should be looked for, never whether they
were found. That comparison is Stage 3.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass

from evidence_collector import CaptureInterface

# Local-SID behaviours that forward the carrier on rather than terminating it.
# Everything else (End.DX6, End.DT6, ...) decapsulates, ending the SRv6 path.
# Names must agree with the `behaviour` field Stage 1 writes under
# environment.srv6.localsids: uA is the uSID End.X and shifts the carrier on,
# so omitting it here would make every uA transit hop look like an endpoint.
FORWARDING_BEHAVIOURS = frozenset({"uN", "uA", "End", "End.X", "End.T"})

# A carrier holds at most 6 uSIDs after a 32-bit block; the bound just stops a
# malformed local-SID set from looping forever.
MAX_CARRIER_HOPS = 16

DEFAULT_USID_LEN = 16
DEFAULT_BLOCK_LEN = 32


class PlanError(RuntimeError):
    """Raised when the observation plan cannot be turned into a journey."""


@dataclass(frozen=True)
class Journey:
    """One experiment resolved into somewhere to look and something to send."""

    id: str
    policy: dict
    traffic: dict
    hops: list[dict]
    capture_points: list[CaptureInterface]
    mandatory_points: frozenset[str]
    alternative_groups: tuple[tuple[frozenset[str], ...], ...] = ()


def is_terminating_behaviour(behaviour: str | None) -> bool:
    """Whether a local-SID behaviour decapsulates (ends the path) vs forwards."""
    return bool(behaviour) and behaviour not in FORWARDING_BEHAVIOURS


def normalize_addr(addr: str | None) -> str | None:
    """Canonical IPv6 string, so a full-form and a compressed DA compare equal."""
    if not addr:
        return None
    try:
        return str(ipaddress.IPv6Address(addr))
    except ValueError:
        return addr


def host_address(host: dict) -> str | None:
    """The bare address of a host entry, without its prefix length."""
    raw = (host or {}).get("ipv6")
    if not raw:
        return None
    return str(ipaddress.IPv6Interface(raw).ip)


# --------------------------------------------------------------------------
# uSID carrier arithmetic
# --------------------------------------------------------------------------

def usid_shift(addr: str, block_len: int, usid_len: int) -> str:
    """The carrier after one NEXT-CSID shift: drop the active uSID, zero-fill.

    Keeps the leading `block_len` bits (the locator block) and shifts the rest
    left by one uSID, which is exactly what uN/uA do to the destination address.
    """
    value = int(ipaddress.IPv6Address(addr))
    block_mask = ((1 << block_len) - 1) << (128 - block_len)
    tail_bits = 128 - block_len
    shifted = ((value & ~block_mask) << usid_len) & ((1 << tail_bits) - 1)
    return str(ipaddress.IPv6Address((value & block_mask) | shifted))


def active_usid(addr: str, block_len: int, usid_len: int) -> str:
    """The uSID currently in the active position, as it appears in the address."""
    value = int(ipaddress.IPv6Address(addr))
    return format((value >> (128 - block_len - usid_len)) & ((1 << usid_len) - 1), "x")


def build_sid_index(localsids: dict) -> list[tuple[ipaddress.IPv6Network, str, dict]]:
    """Declared local SIDs, longest prefix first, for matching a carrier DA."""
    index: list[tuple[ipaddress.IPv6Network, str, dict]] = []
    for node, data in (localsids or {}).items():
        for entry in data.get("localsids", []):
            sid = entry.get("sid")
            if not sid:
                continue
            try:
                index.append((ipaddress.IPv6Network(sid, strict=False), node, entry))
            except ValueError as exc:
                raise PlanError(f"Invalid local SID '{sid}' on {node}") from exc
    index.sort(key=lambda item: item[0].prefixlen, reverse=True)
    return index


def match_sid(index: list[tuple[ipaddress.IPv6Network, str, dict]], addr: str):
    """Longest-prefix local SID owning this destination address, if any."""
    target = ipaddress.IPv6Address(addr)
    for network, node, entry in index:
        if target in network:
            return node, entry
    return None


def build_hop_model(
    headend: str,
    carrier: str,
    sid_index: list[tuple[ipaddress.IPv6Network, str, dict]],
    dst_host: str | None,
    default_block_len: int,
) -> list[dict]:
    """The ordered SRv6 hops one policy's carrier implies.

    uSID compresses the segment list into the destination address, so the
    per-hop change is the DA carrier shift - the active uSID advancing - not a
    Segments-Left decrement (the SRH carries one segment, SL stays 0). Each hop
    records the active uSID and DA it forwards on and what they become after
    its behaviour runs; a terminating behaviour (End.DX6) decapsulates instead.
    """
    chain: list[dict] = []
    current = normalize_addr(carrier)
    seen: set[str] = {current}

    for _ in range(MAX_CARRIER_HOPS):
        match = match_sid(sid_index, current)
        if match is None:
            raise PlanError(
                f"No declared local SID matches carrier {current} "
                f"(policy on {headend}); cannot resolve the capture path."
            )
        node, entry = match
        behaviour = entry.get("behaviour") or entry.get("action_keyword")
        block_len = entry.get("lblen", default_block_len)
        usid_len = entry.get("nflen", DEFAULT_USID_LEN)

        if is_terminating_behaviour(behaviour):
            chain.append({
                "node": node,
                "role": "decap",
                "behaviour": behaviour,
                "active_usid_in": active_usid(current, block_len, usid_len),
                "active_usid_out": None,
                "da_in": current,
                "da_out": None,
                "next_node": dst_host,
            })
            break

        nxt = usid_shift(current, block_len, usid_len)
        chain.append({
            "node": node,
            "role": "transit",
            "behaviour": behaviour,
            "active_usid_in": active_usid(current, block_len, usid_len),
            "active_usid_out": active_usid(nxt, block_len, usid_len),
            "da_in": current,
            "da_out": nxt,
            "next_node": None,
        })
        if nxt in seen:
            raise PlanError(f"Carrier {carrier} loops back to {nxt}; local SIDs are inconsistent.")
        seen.add(nxt)
        current = nxt
    else:
        raise PlanError(f"Carrier {carrier} did not terminate within {MAX_CARRIER_HOPS} hops.")

    for hop, following in zip(chain, chain[1:]):
        if hop["next_node"] is None:
            hop["next_node"] = following["node"]

    return [
        {
            "node": headend,
            "role": "encap",
            "behaviour": "H.Encaps",
            "active_usid_in": None,
            "active_usid_out": chain[0]["active_usid_in"],
            "da_in": None,
            "da_out": normalize_addr(carrier),
            "next_node": chain[0]["node"],
        },
        *chain,
    ]


# --------------------------------------------------------------------------
# Topology
# --------------------------------------------------------------------------

def parse_links(topology: dict) -> list[tuple[tuple[str, str], tuple[str, str]]]:
    """Stage 1 writes links as 'nodeA:ifA <-> nodeB:ifB'."""
    links = []
    for raw in topology.get("links", []):
        try:
            left, right = (side.strip() for side in raw.split("<->"))
            node_a, iface_a = left.split(":")
            node_b, iface_b = right.split(":")
        except ValueError as exc:
            raise PlanError(f"Malformed topology link: {raw!r}") from exc
        links.append(((node_a, iface_a), (node_b, iface_b)))
    return links


class Topology:
    """Adjacency and interface lookups over the declared links."""

    def __init__(self, topology: dict):
        self.links = parse_links(topology)
        self.adj: dict[str, dict[str, tuple[str, str]]] = {}
        self.iface_neighbor: dict[tuple[str, str], str] = {}
        self.link_by_pair: dict[frozenset[str], tuple[tuple[str, str], tuple[str, str]]] = {}
        for (node_a, iface_a), (node_b, iface_b) in self.links:
            self.adj.setdefault(node_a, {})[node_b] = (iface_a, iface_b)
            self.adj.setdefault(node_b, {})[node_a] = (iface_b, iface_a)
            self.iface_neighbor[(node_a, iface_a)] = node_b
            self.iface_neighbor[(node_b, iface_b)] = node_a
            self.link_by_pair[frozenset((node_a, node_b))] = ((node_a, iface_a), (node_b, iface_b))

    def all_shortest_paths(self, src: str, dst: str) -> list[list[str]]:
        """Every equal-cost (minimum-hop) path from `src` to `dst`.

        IS-IS carries no per-link metric in this lab, so all links cost the same
        and a leg with several minimum-hop paths is true ECMP: the kernel picks
        one by flow-hash, unknowable from the declared config. Capture plans for
        all of them, and Stage 3 accepts whichever the kernel used.
        """
        if src == dst:
            return [[src]]
        dist = {src: 0}
        preds: dict[str, list[str]] = {}
        queue = [src]
        while queue:
            node = queue.pop(0)
            for neighbor in self.adj.get(node, {}):
                if neighbor not in dist:
                    dist[neighbor] = dist[node] + 1
                    preds[neighbor] = [node]
                    queue.append(neighbor)
                elif dist[neighbor] == dist[node] + 1:
                    preds[neighbor].append(node)
        if dst not in dist:
            raise PlanError(f"No path found between {src} and {dst}")

        paths: list[list[str]] = []

        def build(node: str, tail: list[str]) -> None:
            if node == src:
                paths.append([src, *tail])
                return
            for pred in preds.get(node, []):
                build(pred, [node, *tail])

        build(dst, [])
        return paths

    def shortest_path(self, src: str, dst: str) -> list[str]:
        return self.all_shortest_paths(src, dst)[0]


# --------------------------------------------------------------------------
# Journey derivation
# --------------------------------------------------------------------------

def _forwarding_interface(localsids: dict, node: str) -> str | None:
    """Interface a forwarding local SID pins this node's egress to (uA/End.X)."""
    for entry in localsids.get(node, {}).get("localsids", []):
        behaviour = entry.get("behaviour") or entry.get("action_keyword")
        if not is_terminating_behaviour(behaviour) and entry.get("interface"):
            return entry["interface"]
    return None


def _terminating_interface(localsids: dict, node: str) -> str | None:
    """Interface a decapsulating local SID (End.DX6, ...) hands packets out on."""
    for entry in localsids.get(node, {}).get("localsids", []):
        behaviour = entry.get("behaviour") or entry.get("action_keyword")
        if is_terminating_behaviour(behaviour) and entry.get("interface"):
            return entry["interface"]
    return None


def _find_policy(policies: dict, headend: str, name: str | None) -> dict:
    declared = policies.get(headend, {}).get("policies", [])
    if not declared:
        raise PlanError(f"No SRv6 policy declared on headend {headend}.")
    if name:
        for policy in declared:
            if policy.get("name") == name:
                return policy
    return declared[0]


def _leg_points(
    node_chain: list[str],
    topo: Topology,
    planned: set[tuple[str, str]],
) -> set[str]:
    points: set[str] = set()
    for node_a, node_b in zip(node_chain, node_chain[1:]):
        link = topo.link_by_pair.get(frozenset((node_a, node_b)))
        if not link:
            raise PlanError(f"No topology link between {node_a} and {node_b}.")
        for node_name, iface in link:
            if (node_name, iface) in planned:
                points.add(f"{node_name}:{iface}")
    return points


def _split_mandatory(
    transit_legs: list[dict],
    topo: Topology,
    planned: set[tuple[str, str]],
) -> tuple[frozenset[str], tuple[tuple[frozenset[str], ...], ...]]:
    """Separate points every ECMP branch crosses from the branch-specific ones.

    Derived from topology alone - it says which points *can* differ between
    equal-cost paths, not which one the kernel chose. Stage 3 reads this to
    decide what a complete traversal looks like.
    """
    mandatory: set[str] = set()
    alternative_groups: list[tuple[frozenset[str], ...]] = []

    for leg in transit_legs:
        path_sets = [
            _leg_points([leg["from"], *path, leg["to"]], topo, planned)
            for path in leg.get("paths", [[]])
        ]
        if len(path_sets) <= 1:
            mandatory.update(path_sets[0] if path_sets else set())
            continue

        shared = set.intersection(*path_sets)
        mandatory.update(shared)
        exclusive = tuple(
            frozenset(points - shared) for points in path_sets if points - shared
        )
        if exclusive:
            alternative_groups.append(exclusive)

    covered = mandatory | {
        point for group in alternative_groups for branch in group for point in branch
    }
    mandatory.update({f"{node}:{iface}" for node, iface in planned} - covered)
    return frozenset(sorted(mandatory)), tuple(alternative_groups)


def build_journeys(plan: dict) -> list[Journey]:
    """Turn each declared experiment into a concrete journey to observe."""
    environment = plan.get("environment") or {}
    experiments = plan.get("experiments") or []
    if not experiments:
        raise PlanError("Observation plan declares no experiments.")

    topo = Topology(environment.get("topology") or {})
    hosts = environment.get("hosts") or {}
    srv6 = environment.get("srv6") or {}
    localsids = srv6.get("localsids") or {}
    policies = srv6.get("policies") or {}
    sid_index = build_sid_index(localsids)

    locator_block = (environment.get("routing") or {}).get("locator_block")
    default_block_len = (
        ipaddress.IPv6Network(locator_block, strict=False).prefixlen
        if locator_block
        else DEFAULT_BLOCK_LEN
    )

    journeys: list[Journey] = []
    for experiment in experiments:
        declared = experiment.get("policy") or {}
        headend = declared.get("headend")
        if not headend:
            raise PlanError(f"Experiment {experiment.get('id')} declares no headend.")

        policy = _find_policy(policies, headend, declared.get("name"))
        segments = policy.get("segments") or declared.get("segment_list") or []
        if not segments:
            raise PlanError(f"Policy on {headend} declares no segment list.")

        src_host = next((h for h in declared.get("source") or [] if h in hosts), None)
        dst_host = next((h for h in declared.get("destination") or [] if h in hosts), None)
        if not src_host or not dst_host:
            raise PlanError(
                f"Experiment {experiment.get('id')} names source/destination hosts "
                f"that are not in environment.hosts."
            )
        dst_addr = host_address(hosts[dst_host])

        hops = build_hop_model(headend, segments[0], sid_index, dst_host, default_block_len)
        anchors = [headend] + [hop["node"] for hop in hops[1:]]

        planned: list[tuple[str, str]] = []
        transit_legs: list[dict] = []

        # Pre-encap ingress at the headend, from the source-host side.
        src_path = topo.shortest_path(src_host, headend)
        if len(src_path) >= 2:
            planned.append((headend, topo.adj[headend][src_path[-2]][0]))

        # Walk each policy leg. The headend leaves on the policy dev and each
        # uSID hop on its own forwarding interface (uA/End.X pins its dev),
        # which fixes the first hop; the rest of the leg is FIB, so every
        # equal-cost path is a candidate. Each leg's options are recorded so
        # Stage 3 can require the shared hops and accept any one ECMP branch.
        for index in range(len(anchors) - 1):
            start, end = anchors[index], anchors[index + 1]
            first_iface = (
                policy.get("interface") if index == 0 else _forwarding_interface(localsids, start)
            )

            if first_iface and (start, first_iface) in topo.iface_neighbor:
                neighbor = topo.iface_neighbor[(start, first_iface)]
                options = [path[:-1] for path in topo.all_shortest_paths(neighbor, end)]
            else:
                options = [path[1:-1] for path in topo.all_shortest_paths(start, end)]

            transit_legs.append({"from": start, "to": end, "paths": options})

            for path in options:
                chain = [start, *path, end]
                for node_a, node_b in zip(chain, chain[1:]):
                    out_iface, in_iface = topo.adj[node_a][node_b]
                    planned.append((node_a, out_iface))
                    planned.append((node_b, in_iface))

        # Decap egress at the terminating node, toward the destination host.
        term_iface = _terminating_interface(localsids, anchors[-1])
        if term_iface:
            planned.append((anchors[-1], term_iface))

        unique_planned: list[tuple[str, str]] = []
        seen_points: set[tuple[str, str]] = set()
        for point in planned:
            if point not in seen_points:
                seen_points.add(point)
                unique_planned.append(point)

        mandatory, alternatives = _split_mandatory(transit_legs, topo, seen_points)

        journeys.append(
            Journey(
                id=experiment.get("id") or f"{headend}-{policy.get('name', 'POL')}",
                policy={
                    "name": policy.get("name"),
                    "headend": headend,
                    "steers": policy.get("destination") or declared.get("steers"),
                    "segments": segments,
                    "interface": policy.get("interface"),
                    "behaviours": experiment.get("behaviours") or [],
                },
                traffic={"src_host": src_host, "dst_host": dst_host, "dst_addr": dst_addr},
                hops=hops,
                capture_points=[
                    CaptureInterface(node=node, interface=iface)
                    for node, iface in unique_planned
                ],
                mandatory_points=mandatory,
                alternative_groups=alternatives,
            )
        )

    return journeys


def collect_unique_interfaces(journeys: list[Journey]) -> list[CaptureInterface]:
    """Every interface any journey needs, captured once."""
    unique: dict[tuple[str, str], CaptureInterface] = {}
    for journey in journeys:
        for capture in journey.capture_points:
            unique.setdefault((capture.node, capture.interface), capture)
    return sorted(unique.values(), key=lambda item: (item.node, item.interface))
