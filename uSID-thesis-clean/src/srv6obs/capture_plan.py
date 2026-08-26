"""Where the packet is expected to go, and where to point tcpdump.

Two jobs, in order:

    derive_path()        the node sequence the declared policy should produce,
                         by shortest path over the declared topology graph
    build_capture_plan() the interfaces to capture, derived from that path

The capture model is **one capture per link**, not two captures per node.

    A --[capture 1]-- B --[capture 2]-- C

Capture 1 is the departing observation for A *and* the arriving observation for
B. Two captures sitting on two different links that share exactly one node
bracket that node; two captures on the same link bracket nothing at all. So a
path of n links needs n captures and brackets n-1 nodes. Capturing both physical
ends of one wire would double the stored bytes and record every frame twice
without bracketing a single extra node.

The before/after pairing requirement §9 asks for is therefore a *derived view*
over shared link captures, built later in ``events.py`` — not duplicated pcaps.

Nothing here reads a capture, contacts a container or decides whether a run
worked. It plans, from declared data only.
"""

from __future__ import annotations

from typing import Any

from srv6obs.policy import Policy
from srv6obs.topology import Topology


class CapturePlanError(RuntimeError):
    """The declared policy cannot be turned into a path or a capture plan."""


# ---------------------------------------------------------------------------
# The expected path
# ---------------------------------------------------------------------------

def _shortest_paths(graph: dict[str, dict[str, str]], source: str,
                    target: str) -> list[list[str]]:
    """Every shortest path from *source* to *target*, by breadth-first search.

    All of them are returned, not one. Where the Clos fabric offers equal-cost
    paths the hop count is determined but the specific route is not — IS-IS SPF
    chooses it, and the declaration does not. Returning one candidate and
    instrumenting only that one would leave an ECMP branch uninstrumented, and
    finding nothing there would look like a network defect rather than a gap in
    the observation.
    """
    if source == target:
        return [[source]]
    frontier = [[source]]
    seen = {source: 0}
    complete: list[list[str]] = []
    depth = 0
    while frontier and not complete:
        depth += 1
        next_frontier: list[list[str]] = []
        for path in frontier:
            for neighbour in graph.get(path[-1], {}):
                if seen.get(neighbour, depth) < depth:
                    continue
                seen.setdefault(neighbour, depth)
                extended = path + [neighbour]
                if neighbour == target:
                    complete.append(extended)
                else:
                    next_frontier.append(extended)
        frontier = next_frontier
    return complete


def derive_path(policy: Policy, topology: Topology) -> dict[str, Any]:
    """The node sequence the declared policy is expected to produce.

    The waypoints are the headend followed by each instruction's node, in the
    order the policy declares them. The route *between* consecutive waypoints is
    not declared — IS-IS resolves it — so it is derived here by shortest path
    and every equal-cost alternative is recorded rather than discarded.

    If the policy also declares ``expected_path``, it is compared against the
    derived one and any disagreement is reported. It is never used to overrule
    the derivation, and the derivation never overwrites it: both are kept.
    """
    graph = topology.adjacency()
    waypoints = [policy.headend] + policy.behaviour_nodes()

    nodes: list[str] = [waypoints[0]]
    legs: list[dict[str, Any]] = []
    for start, end in zip(waypoints, waypoints[1:]):
        candidates = _shortest_paths(graph, start, end)
        if not candidates:
            raise CapturePlanError(
                f"{topology.source_file}: no path from {start!r} to {end!r}. "
                f"Policy {policy.policy_id} names a waypoint the laboratory cannot reach."
            )
        legs.append({
            "from": start,
            "to": end,
            "hops": len(candidates[0]) - 1,
            "shortest_path_count": len(candidates),
            "path": candidates[0],
            "equal_cost_alternatives": candidates[1:],
        })
        nodes.extend(candidates[0][1:])

    ambiguous_legs = [leg for leg in legs if leg["shortest_path_count"] > 1]

    path: dict[str, Any] = {
        "waypoints": waypoints,
        "nodes": nodes,
        "hop_count": len(nodes) - 1,
        "legs": legs,
        "unique": not ambiguous_legs,
        "derivation": (
            "breadth-first shortest path over the declared topology graph in "
            f"{topology.source_file}"
        ),
    }

    if policy.expected_path is not None:
        declared = list(policy.expected_path)
        path["declared_path"] = declared
        path["declared_matches_derived"] = declared == nodes
        if declared != nodes:
            # Recorded, not resolved. Either the declaration is wrong or the
            # topology is not what the author believed; both are findings.
            path["declared_path_note"] = (
                f"policy {policy.policy_id} declares a path that differs from the one "
                f"derived from {topology.source_file}. Declared: {' -> '.join(declared)}. "
                f"Derived: {' -> '.join(nodes)}. Both are recorded and both are "
                "instrumented; neither overrules the other."
            )
    return path


def _candidate_paths(path: dict[str, Any]) -> list[list[str]]:
    """Every node sequence worth instrumenting.

    The primary derived path, plus each leg's equal-cost alternatives, plus a
    declared path that disagrees with the derivation. Instrumenting all of them
    is what stops "no packets at this point" being ambiguous between a network
    result and an instrumentation gap.
    """
    candidates: list[list[str]] = [list(path["nodes"])]
    for leg in path["legs"]:
        for alternative in leg["equal_cost_alternatives"]:
            candidates.append(list(alternative))
    declared = path.get("declared_path")
    if declared is not None and not path.get("declared_matches_derived", True):
        candidates.append(list(declared))
    return candidates


# ---------------------------------------------------------------------------
# The capture plan
# ---------------------------------------------------------------------------

def _add_point(points: list[dict[str, Any]], seen: set[frozenset[str]],
               topology: Topology, node: str, interface: str, role: str, rationale: str) -> None:
    """Record one capture point, unless that exact physical link is already planned.

    De-duplication is on the physical link (the set of the two nodes), which is
    what enforces the one-capture-per-link rule: if the link A-B is captured at
    A, it must not be captured again at B, even if the path traverses it twice.
    """
    neighbour = None
    for iface in topology.nodes[node].interfaces:
        if iface.name == interface:
            neighbour = iface.connects_to
            break
    
    if neighbour is None:
        return

    link = frozenset((node, neighbour))
    if link in seen:
        return
    seen.add(link)
    points.append({
        "node": node,
        "interface": interface,
        "role": role,
        "rationale": rationale,
        "capture_file": f"raw/pcaps/{node}_{interface}.pcap",
    })


def _plan_policy_path(policy: Policy, topology: Topology,
                      path: dict[str, Any]) -> list[dict[str, Any]]:
    """One capture per link of every candidate path, plus the domain endpoints."""
    points: list[dict[str, Any]] = []
    seen: set[frozenset[str]] = set()

    primary = path["nodes"]
    for candidate in _candidate_paths(path):
        on_primary = candidate == primary
        for upstream, downstream in zip(candidate, candidate[1:]):
            interface = topology.interface_toward(upstream, downstream)
            _add_point(
                points, seen, topology, upstream, interface,
                role="path_link" if on_primary else "ecmp_alternative",
                rationale=(
                    f"the {upstream}-{downstream} link"
                    + ("" if on_primary else " (equal-cost alternative)")
                    + "; with the neighbouring link it brackets the node between them"
                ),
            )

    # The first and last nodes of the path are bracketed by nothing so far: the
    # headend's encapsulation is only visible with a capture on the link the
    # packet *arrives* on, and the egress node's decapsulation only with a
    # capture on the link it *leaves* on. Both are links to off-path neighbours.
    on_path = set(primary)
    for endpoint, role in ((primary[0], "domain_ingress"), (primary[-1], "domain_egress")):
        for interface in topology.nodes[endpoint].interfaces:
            if interface.connects_to in on_path:
                continue
            _add_point(
                points, seen, topology, endpoint, interface.name, role=role,
                rationale=(
                    f"the {endpoint}-{interface.connects_to} link, off the SR path; together "
                    f"with the first/last path link it brackets {endpoint} itself"
                ),
            )

    # Add capture points for traffic source and destination (to capture the actual egress/ingress interfaces).
    for endpoint, role in ((policy.source_node, "traffic_source"), (policy.destination_node, "traffic_destination")):
        if endpoint in topology.nodes:
            for interface in topology.nodes[endpoint].interfaces:
                _add_point(
                    points, seen, topology, endpoint, interface.name, role=role,
                    rationale=f"{endpoint} is the {role}; capturing its interfaces"
                )

    # A declared failure moves traffic off the primary path. The link the
    # traffic is expected to move *to* must be instrumented before the failure,
    # or the reroute is invisible.
    if policy.failure is not None:
        for node in policy.failure.link:
            for interface in topology.nodes[node].interfaces:
                _add_point(
                    points, seen, topology, node, interface.name, role="failure_scope",
                    rationale=(
                        f"{node} is an endpoint of the declared failure link "
                        f"{policy.failure.link[0]}-{policy.failure.link[1]}; every one of its "
                        "links is captured so a reroute away from the failure is observable"
                    ),
                )
    return points


def _plan_full_topology(topology: Topology) -> list[dict[str, Any]]:
    """Every interface of every SR-capable node. A debugging mode."""
    points: list[dict[str, Any]] = []
    seen: set[frozenset[str]] = set()
    for node in topology.sr_capable_nodes():
        for interface in topology.nodes[node].interfaces:
            _add_point(
                points, seen, topology, node, interface.name, role="full_topology",
                rationale="capture.mode is 'full_topology': every SR-capable interface",
            )
    return points


def build_capture_plan(policy: Policy, topology: Topology,
                       path: dict[str, Any]) -> dict[str, Any]:
    """Choose the interfaces to capture, from the topology and the policy."""
    if policy.capture_mode == "policy_path":
        points = _plan_policy_path(policy, topology, path)
    elif policy.capture_mode == "full_topology":
        points = _plan_full_topology(topology)
    else:
        raise CapturePlanError(f"unknown capture mode {policy.capture_mode!r}")

    if not points:
        raise CapturePlanError(
            f"policy {policy.policy_id}: the expected path has no links to observe"
        )

    return {
        "schema": "capture-plan-v1",
        "policy_id": policy.policy_id,
        "representation": topology.representation,
        "mode": policy.capture_mode,
        "expected_path": path,
        "points": points,
        "bracketed_nodes": bracketed_nodes(points, topology),
        "note": (
            "One capture per link. Two captures on adjacent links bracket the node "
            "between them; two captures on the same link bracket nothing."
        ),
    }


def bracketed_nodes(points: list[dict[str, Any]], topology: Topology) -> list[str]:
    """Which nodes this set of capture points can actually bracket.

    A node is bracketed when two planned captures sit on two *different* links
    that share exactly that node. Reported up front so the plan states, before
    any traffic is sent, which nodes an execution event could be attributed to
    and which could not. ``events.py`` re-derives this per packet from the
    captures that were actually produced; this is the same rule applied to the
    plan.
    """
    # Each capture point sits on the link between its node and that interface's
    # neighbour. A link is identified by the unordered pair of its endpoints.
    links: set[frozenset[str]] = set()
    for point in points:
        node = point["node"]
        neighbour = None
        for interface in topology.nodes[node].interfaces:
            if interface.name == point["interface"]:
                neighbour = interface.connects_to
                break
        if neighbour is not None:
            links.add(frozenset((node, neighbour)))

    bracketed = []
    link_list = sorted(links, key=lambda pair: sorted(pair))
    for index, first in enumerate(link_list):
        for second in link_list[index + 1:]:
            shared = first & second
            if len(shared) == 1:
                node = next(iter(shared))
                if node not in bracketed:
                    bracketed.append(node)
    return sorted(bracketed)
