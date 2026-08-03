#!/usr/bin/env python3
"""expectation.py — Phase 5: what should this program have done?

The expectation model. It is not an observation, not evidence and not an
execution — it exists solely to answer the question verification asks, which
is why it belongs to Phase 5 rather than to any earlier phase.

Built from two inputs, neither of which is a measurement:

    Phase 2 program definition   headend, segment list, uSID path, traffic
    Phase 1 topology             the graph, for equal-cost transit legs

Nothing here reads the evidence. The expected behaviour is derived before any
observation is consulted, so the comparison in verify.py is between two
independently produced descriptions.

Note on the forwarding path: Phase 2's program record carries a `traffic.path`,
but that is a shortest-path walk used to choose a source host — not an
expectation about SRv6 forwarding. A steered program leaves the shortest path
wherever its segment list says so, so the expected path is built here from the
waypoint chain instead.

The graph, transit-leg enumeration, waypoint construction and path expansion
are ported from the previously working implementation (Phase 3's synthesize.py
and Phase 4's validate.py); the algorithms are unchanged, only their home.
"""

import sys
from collections import deque
from itertools import product
from pathlib import Path

PHASE5_DIR = Path(__file__).resolve().parent
PHASE3_DIR = PHASE5_DIR.parent / "phase3"
sys.path.insert(0, str(PHASE3_DIR))

# pyrefly: ignore [missing-import]
import usid_math


# ── topology graph (bridges are transparent connectors) ──────────────────

def build_graph(topology: dict) -> dict:
    """Adjacency over the topology links.

    Linux-bridge nodes carry no L3 identity of their own, so their members are
    contracted into a clique and the bridge never appears as a hop — which is
    what makes the expected path comparable to a path observed from captures.
    """
    role = {name: (spec or {}).get("role")
            for name, spec in topology["nodes"].items()}
    raw: dict[str, set] = {}
    for endpoint_a, endpoint_b in topology["links"]:
        a, b = endpoint_a.split(":")[0], endpoint_b.split(":")[0]
        raw.setdefault(a, set()).add(b)
        raw.setdefault(b, set()).add(a)

    adjacency: dict[str, set] = {}

    def link(a, b):
        adjacency.setdefault(a, set()).add(b)
        adjacency.setdefault(b, set()).add(a)

    for node in topology["nodes"]:
        if role.get(node) == "bridge":
            continue
        for neighbour in raw.get(node, ()):
            if role.get(neighbour) == "bridge":
                for member in raw.get(neighbour, ()):
                    if member != node and role.get(member) != "bridge":
                        link(node, member)
            else:
                link(node, neighbour)
    return adjacency


def shortest_intermediates(adjacency: dict, source: str,
                           target: str) -> list:
    """Every minimum-hop path from source to target, as intermediate nodes.

    Hop count is the only metric Phase 1 exposes — no IS-IS link costs are
    recorded — so ties are enumerated as equal-cost alternatives. Which one
    the kernel picked is an observation, not a deviation.
    """
    if source == target:
        return [[]]
    distance = {source: 0}
    queue = deque([source])
    while queue:
        node = queue.popleft()
        for neighbour in adjacency.get(node, ()):
            if neighbour not in distance:
                distance[neighbour] = distance[node] + 1
                queue.append(neighbour)
    if target not in distance:
        return []

    paths = []

    def walk(node, accumulated):
        if node == target:
            paths.append(accumulated[1:-1])
            return
        for neighbour in adjacency.get(node, ()):
            if distance.get(neighbour) == distance[node] + 1:
                walk(neighbour, accumulated + [neighbour])

    walk(source, [source])
    return paths


# ── the expected program ─────────────────────────────────────────────────

def waypoints(program: dict) -> list:
    """The expected executed program: the headend's encapsulation followed by
    every segment endpoint, with the outer destination advancing one uSID per
    uN and terminating at the decapsulating behaviour."""
    container = (program["segment_list"] or [None])[0]
    traffic = program.get("traffic") or {}

    chain = [{"node": program["headend"], "behavior": "H.Encaps",
              "da_in": traffic.get("destination_address"),
              "da_out": container}]

    destination = container
    for hop in program.get("usid_path", []):
        behavior = hop.get("behavior") or ""
        if behavior.startswith("uN"):
            advanced = usid_math.shift(destination)
            chain.append({"node": hop["node"], "behavior": "uN",
                          "da_in": destination, "da_out": advanced})
            destination = advanced
        else:
            chain.append({"node": hop["node"], "behavior": behavior,
                          "da_in": destination, "da_out": None})
    return chain


def acceptable_paths(chain: list, adjacency: dict) -> list:
    """Every expected forwarding path: the waypoint chain joined by each
    combination of equal-cost transit alternatives."""
    nodes = [waypoint["node"] for waypoint in chain]
    legs = [shortest_intermediates(adjacency, frm, to) or [[]]
            for frm, to in zip(nodes, nodes[1:])]

    paths = []
    for combination in product(*legs):
        path = [nodes[0]]
        for transit, waypoint in zip(combination, nodes[1:]):
            path += list(transit) + [waypoint]
        paths.append(path)
    return paths


def sid_order(chain: list) -> list:
    """The active micro-SID executed at each uN waypoint, in order.

    The SID a node consumes is the one active on arrival, so this reads the
    incoming destination rather than the outgoing one.
    """
    order = []
    for waypoint in chain:
        if waypoint["behavior"] != "uN" or not waypoint["da_in"]:
            continue
        remaining = usid_math.usid_list(waypoint["da_in"])
        order.append(usid_math.usid_hex(remaining[0]) if remaining else None)
    return order


def unsteered_reference(chain: list, adjacency: dict) -> dict:
    """The path the packet would have taken with no segment list.

    Not an expectation and never verified against: a program that follows its
    segment list has no obligation to match the shortest path, and comparing
    the two would report correct steering as a deviation. It is published
    because Phase 6 needs a counterfactual to state what the program caused —
    which nodes it bypassed, and how the hop count differed — and deriving it
    there would duplicate this module's graph and shortest-path code.
    """
    if len(chain) < 2:
        return {"paths": [], "hops": None}
    headend, egress = chain[0]["node"], chain[-1]["node"]
    intermediates = shortest_intermediates(adjacency, headend, egress)
    return {
        "from": headend,
        "to": egress,
        "paths": [[headend] + path + [egress] for path in intermediates],
        "hops": (min(len(path) for path in intermediates) + 2
                 if intermediates else None),
        "note": ("shortest path ignoring the segment list; topology context "
                 "for Phase 6 consequence derivation, not verified against"),
    }


def build(program: dict, topology: dict) -> dict:
    """The complete expectation for one network program."""
    adjacency = build_graph(topology)
    chain = waypoints(program)
    terminal = chain[-1] if chain else {}
    traffic = program.get("traffic") or {}

    return {
        "program_id": program["program_id"],
        "headend": program["headend"],
        "egress_node": terminal.get("node"),
        "terminal_behavior": terminal.get("behavior"),
        "source_host": traffic.get("source"),
        "destination_host": traffic.get("destination"),
        "segment_list": program.get("segment_list", []),
        "waypoints": chain,
        "acceptable_paths": acceptable_paths(chain, adjacency),
        "sid_order": sid_order(chain),
        "sid_transitions": sum(1 for w in chain if w["behavior"] == "uN"),
        "unsteered_reference": unsteered_reference(chain, adjacency),
        "destination_evolution": [
            {"node": w["node"], "behavior": w["behavior"],
             "da_in": w["da_in"], "da_out": w["da_out"]} for w in chain],
    }
