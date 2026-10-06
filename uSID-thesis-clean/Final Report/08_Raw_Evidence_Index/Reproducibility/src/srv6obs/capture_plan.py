"""Where the packet is expected to go, and where to point tcpdump.

Two jobs, in order:

    derive_path()        the node sequence the declared policy should produce,
                         by shortest path over the declared topology graph
    build_capture_plan() the interfaces to capture, derived from that path

There are two capture models, and the policy's ``capture.mode`` picks one.

---------------------------------------------------------------------------
Model A — one capture per link (``policy_path``, ``full_topology``)
---------------------------------------------------------------------------

    A --[capture 1]-- B --[capture 2]-- C

Capture 1 is the departing observation for A *and* the arriving observation for
B. Two captures sitting on two different links that share exactly one node
bracket that node; two captures on the same link bracket nothing at all. So a
path of n links needs n captures and brackets n-1 nodes. Capturing both physical
ends of one wire would double the stored bytes and record every frame twice
without bracketing a single extra node.

The before/after pairing requirement §9 asks for is therefore a *derived view*
over shared link captures, built later in ``events.py`` — not duplicated pcaps.

Which *end* of a link hosts its single capture is chosen, not arbitrary. A link
is captured on its upstream node, so that walking the path leaves each node
bracketed by the capture before it and the capture after it. The exception is
the last link of the path: the packet arrives at the egress node over it and
nothing comes after, so that capture is hosted on the *egress* node's interface
instead. Both observations of the egress node's execution — the packet as it
arrives, still encapsulated, and as it leaves toward the off-path neighbour —
then sit on interfaces of the egress node itself, rather than one of them
sitting on an upstream neighbour that did not perform the behaviour.

Hosts outside the SR domain (the traffic source and destination) are not capture
points. They sit behind the CE routers, see only plain IPv6, and carry no
evidence of any SR behaviour; the domain edge captures already witness delivery.

---------------------------------------------------------------------------
Model B — every interface of every SR-capable node (``all_srv6_interfaces``)
---------------------------------------------------------------------------

Model A plans from the *expected path*, and that is exactly its limit: a packet
that leaves the expected path leaves the instrumented set in the same step, so
"nothing was seen at R8" reads identically whether R8 never saw the packet or
was never watched. Model A cannot tell those apart, in principle, because the
prediction chose where to look.

Model B fixes the scope to the laboratory instead of to the prediction: every
declared interface of every SR-capable node, both ends of every wire. The extra
bytes buy two things Model A cannot provide. An observation inside the SRv6
domain can no longer fall on an uninstrumented interface, so a missing
observation is a fact about the network rather than about the instrument. And
every SR-capable node is bracketed between two of *its own* interfaces, so a
node the prediction never named can still be bracketed, and a node that
hairpins is read from its own captures rather than from a neighbour's.

Selection under Model B reads the topology file and the provisioning scripts
only — never the policy, the derived path, or any SID — so the expected model
cannot influence what is observed. The per-policy view of an interface is
attached afterwards, as a separate ``policy_relation`` annotation, so that the
two can never be mistaken for one another. See ``SELECTION_RULE``.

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
    candidates = _candidate_paths(path)

    # The link the packet *arrives* on at the last node of the path is captured
    # on that node's own interface, not on its upstream neighbour's. This is
    # still one capture on that wire — the only choice being made is which end
    # of it hosts the capture — and hosting it here is what lets the egress
    # node's decapsulation be read from two interfaces of the egress node
    # itself: arriving on this one, leaving on the link to its off-path
    # neighbour below. The link walk skips these links so that they are not
    # also captured on the upstream neighbour's side.
    egress = primary[-1]
    # {the arriving link: (the upstream node, whether it is on the primary path)}.
    # The primary path wins if an alternative arrives over the same link.
    arrivals: dict[frozenset[str], tuple[str, bool]] = {}
    for candidate in candidates:
        # A leg's equal-cost alternative ends at that leg's waypoint, not at the
        # end of the path; only a candidate that actually reaches the egress
        # node contributes an arriving link.
        if len(candidate) < 2 or candidate[-1] != egress:
            continue
        upstream = candidate[-2]
        link = frozenset((upstream, egress))
        on_primary = candidate == primary
        if on_primary or link not in arrivals:
            arrivals[link] = (upstream, on_primary)

    for candidate in candidates:
        on_primary = candidate == primary
        for upstream, downstream in zip(candidate, candidate[1:]):
            if downstream == egress and frozenset((upstream, downstream)) in arrivals:
                continue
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

    for upstream, on_primary in arrivals.values():
        _add_point(
            points, seen, topology, egress,
            topology.interface_toward(egress, upstream),
            role="path_link" if on_primary else "ecmp_alternative",
            rationale=(
                f"the {upstream}-{egress} link"
                + ("" if on_primary else " (equal-cost alternative)")
                + f", captured on {egress}'s own interface so that {egress} is "
                f"bracketed between two of its own interfaces"
            ),
        )

    # The first node of the path is bracketed by nothing so far: the headend's
    # encapsulation is only visible with a capture on the link the packet
    # *arrives* on, which is a link to an off-path neighbour. The egress node
    # needs the matching capture on the link it *leaves* on, also off-path; its
    # arriving link was planned above.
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


#: What each mode captures, and what that scope can and cannot discover. Stored
#: in the plan so an archived run states which of these it was built under.
MODE_NOTES = {
    "policy_path": (
        "One capture per link of the derived path and its equal-cost alternatives. "
        "Two captures on adjacent links bracket the node between them; two captures "
        "on the same link bracket nothing. The scope follows the prediction, so a "
        "packet that leaves the predicted path also leaves the instrumented set."
    ),
    "full_topology": (
        "One capture per link of the SR-capable subgraph. Broader than policy_path, "
        "but still one end per wire, so a node is bracketed only via its neighbours' "
        "captures."
    ),
    "all_srv6_interfaces": (
        "Every declared interface of every SR-capable node, both ends of every wire. "
        "The scope is a property of the laboratory rather than of the prediction, so "
        "no observation inside the SRv6 domain can fall on an uninstrumented "
        "interface, and every SR-capable node can be bracketed between two of its own "
        "interfaces."
    ),
}


def build_capture_plan(policy: Policy, topology: Topology,
                       path: dict[str, Any]) -> dict[str, Any]:
    """Choose the interfaces to capture, from the topology and the policy."""
    scope: dict[str, Any] | None = None
    if policy.capture_mode == "policy_path":
        points = _plan_policy_path(policy, topology, path)
    elif policy.capture_mode == "full_topology":
        points = _plan_full_topology(topology)
    elif policy.capture_mode == "all_srv6_interfaces":
        scope = capture_scope(policy, topology, path)
        points = scope["points"]
    else:
        raise CapturePlanError(f"unknown capture mode {policy.capture_mode!r}")

    if not points:
        raise CapturePlanError(
            f"policy {policy.policy_id}: the expected path has no links to observe"
        )

    plan = {
        "schema": "capture-plan-v2",
        "policy_id": policy.policy_id,
        "representation": topology.representation,
        "mode": policy.capture_mode,
        "expected_path": path,
        "points": points,
        "bracketed_nodes": bracketed_nodes(points, topology),
        "note": MODE_NOTES[policy.capture_mode],
    }
    if scope is not None:
        # The scope document carries what the plan alone cannot: which nodes were
        # considered and rejected, which interfaces were excluded, and the rule
        # that decided both. It is stored with the plan rather than beside it so
        # that the run has one authoritative record of its own capture scope.
        plan["scope"] = {k: v for k, v in scope.items() if k != "points"}
    return plan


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


# ---------------------------------------------------------------------------
# Full SRv6-domain capture scope
# ---------------------------------------------------------------------------
#
# The modes above plan captures from the *expected path*: they answer "where
# should the packet go, and where must tcpdump sit to bracket that". That is a
# sound plan only while the expected path is also the observed one, and it
# cannot ever discover otherwise, because a packet that leaves the expected path
# leaves the instrumented set at the same moment. "No evidence at R8" then reads
# identically whether R8 never saw the packet or was simply never watched.
#
# The mode below removes that ambiguity by making the capture scope independent
# of the expected path: every interface of every SR-capable node, whether or not
# the policy names it. The scope is then a property of the laboratory, not of
# the prediction, and an observation on an uninstrumented interface stops being
# possible inside the SRv6 domain.

#: The role vocabulary. ``interface_role`` is a property of the *laboratory*:
#: it is derived from the declared topology alone and is identical for every
#: policy. Where a policy is in play, ``policy_relation`` below carries the
#: per-policy view separately, so that the two can never be confused.
INTERFACE_ROLES = (
    "transit",         # faces another SR-capable router inside the domain
    "service-facing",  # faces a service node (firewall, IDS) inside the domain
    "host-facing",     # faces a CE, host or bridge outside the SR domain
    "loopback",        # not a wire; carries no forwarded frame
    "management",      # the container runtime's own management interface
    "other",           # declared, but none of the above
)

#: The per-policy annotation vocabulary, applied *after* selection and never
#: used to select. Recorded so §17's "unexpected interface observation" finding
#: has something to be unexpected against.
POLICY_RELATIONS = (
    "ingress-facing",     # the domain-ingress link of this policy's headend
    "egress-facing",      # the domain-egress link of this policy's last node
    "expected-path",      # a link the derived path traverses
    "ecmp-alternative",   # a link an equal-cost alternative traverses
    "failure-scope",      # an interface of a declared failure link's endpoint
    "off-expected-path",  # instrumented, but the prediction does not use it
)

#: Why an interface is captured, and why the ones that are not are not. Stated
#: once, stored in every plan and every manifest, so the scope is reproducible
#: from the record rather than from reading this file.
SELECTION_RULE = (
    "capture-scope-v1. Captured: every interface the declared Containerlab "
    "topology file gives to a node that the provisioning scripts make "
    "SR-capable (Topology.sr_capable_nodes). Selection reads the topology file "
    "and the provisioning scripts and nothing else -- not the policy, not the "
    "derived path, not a SID value, not a live node -- so the expected model "
    "cannot determine which interfaces are observed. Not captured: interfaces "
    "the topology does not declare as links, namely the container runtime's "
    "management interface (eth0) and the loopback (lo). Neither carries a "
    "forwarded data-plane frame of the emulated topology, and capturing eth0 "
    "would collect container-management traffic that is not evidence about "
    "SRv6 execution. Nodes that are not SR-capable (hosts, bridges, CE "
    "routers) are outside the SRv6 program and are not captured; the domain "
    "edge captures already witness what enters and leaves."
)


def classify_interface_role(topology: Topology, node: str, interface: str) -> tuple[str, str]:
    """``(role, why)`` for one declared interface, from the topology alone.

    The role follows from what sits on the far end of the wire, which is the
    only thing the declaration knows about an interface. It is deliberately
    policy-independent: R7:eth4 is a transit interface whether or not today's
    policy sends anything over it.
    """
    entry = topology.nodes.get(node)
    peer_name = next(
        (i.connects_to for i in (entry.interfaces if entry else ()) if i.name == interface),
        None,
    )
    if peer_name is None:
        return "other", f"{interface} is not declared as a link endpoint in {topology.source_file}"
    peer = topology.nodes.get(peer_name)
    if peer is None:
        return "other", f"{interface} faces {peer_name}, which the topology does not declare"
    if peer.role == "service":
        return "service-facing", f"faces {peer_name}, a service node inside the SR domain"
    if peer.sr_capable:
        return "transit", f"faces {peer_name}, an SR-capable router inside the SR domain"
    return "host-facing", (
        f"faces {peer_name} (role {peer.role}), which is outside the SR domain"
    )


def undeclared_interfaces(topology: Topology, node: str) -> list[dict[str, str]]:
    """The interfaces this node has that the topology declares no wire for.

    Containerlab gives every container an ``eth0`` on the management network and
    a loopback, and neither appears in ``links:``. They are enumerated here so
    the record states that they were considered and excluded, rather than
    leaving their absence to be inferred from silence.
    """
    return [
        {"interface": "eth0", "role": "management",
         "excluded_because": "the container runtime's management interface; "
                             "declared by no link in the topology and carries no "
                             "forwarded frame of the emulated data plane"},
        {"interface": "lo", "role": "loopback",
         "excluded_because": "the loopback; it hosts the node's SIDs but is not a "
                             "wire, so no frame is forwarded across it"},
    ]


def _policy_relations(policy: Policy, topology: Topology,
                      path: dict[str, Any]) -> dict[tuple[str, str], str]:
    """``{(node, interface): policy_relation}``, computed AFTER selection.

    Annotation only. Nothing in this function may change which interfaces are
    captured; it exists so that a later stage can say "this observation was on
    an interface the prediction does not use" without re-deriving the
    prediction. RULE 10 holds because the caller has already fixed the scope.
    """
    relations: dict[tuple[str, str], str] = {}

    def mark(node: str, interface: str | None, relation: str) -> None:
        if interface is None:
            return
        # First writer wins, and the list below runs from weakest to strongest,
        # so a link that is both an ECMP alternative and on the derived path is
        # recorded as being on the derived path.
        relations.setdefault((node, interface), relation)

    if policy.failure is not None:
        for node in policy.failure.link:
            for interface in topology.nodes[node].interfaces:
                mark(node, interface.name, "failure-scope")

    for leg in path["legs"]:
        for alternative in leg["equal_cost_alternatives"]:
            for upstream, downstream in zip(alternative, alternative[1:]):
                mark(upstream, topology.neighbours(upstream).get(downstream), "ecmp-alternative")
                mark(downstream, topology.neighbours(downstream).get(upstream), "ecmp-alternative")

    primary = path["nodes"]
    for upstream, downstream in zip(primary, primary[1:]):
        mark(upstream, topology.neighbours(upstream).get(downstream), "expected-path")
        mark(downstream, topology.neighbours(downstream).get(upstream), "expected-path")

    on_path = set(primary)
    for endpoint, relation in ((primary[0], "ingress-facing"), (primary[-1], "egress-facing")):
        for interface in topology.nodes[endpoint].interfaces:
            if interface.connects_to in on_path:
                continue
            relations[(endpoint, interface.name)] = relation

    return relations


def _plan_all_srv6_interfaces(policy: Policy, topology: Topology,
                              path: dict[str, Any]) -> list[dict[str, Any]]:
    """Every declared interface of every SR-capable node. No de-duplication.

    The path-driven modes capture one end of each wire, because one capture per
    link is all that bracketing a *predicted* path needs. This mode captures
    both ends deliberately. Two captures on one wire are not redundant here:
    they are the departing observation of one node and the arriving observation
    of the other, recorded on each node's own interface, which is what lets a
    node be bracketed between two of its own interfaces without appeal to a
    neighbour's capture -- and what lets a node that the prediction never named
    be bracketed at all.
    """
    relations = _policy_relations(policy, topology, path)
    points: list[dict[str, Any]] = []
    for node in topology.sr_capable_nodes():
        entry = topology.nodes[node]
        for interface in entry.interfaces:
            role, why = classify_interface_role(topology, node, interface.name)
            points.append({
                "node": node,
                "container": entry.container,
                "interface": interface.name,
                # The laboratory's own view of this interface.
                "interface_role": role,
                "interface_role_reason": why,
                "peer_node": interface.connects_to,
                "peer_interface": topology.neighbours(interface.connects_to).get(node),
                # The prediction's view of it, attached after the fact.
                "policy_relation": relations.get((node, interface.name), "off-expected-path"),
                # Retained for the modes that read it; every point in this mode
                # is selected for the same reason.
                "role": "srv6_domain_interface",
                "rationale": (
                    f"{node} is SR-capable and {topology.source_file} declares "
                    f"{interface.name} on it ({why}); the SRv6 domain is captured in "
                    "full so that an observation cannot fall outside the instrumented set"
                ),
                "selected_by": "capture-scope-v1",
                "capture_file": f"raw/pcaps/{node}_{interface.name}.pcap",
            })
    return points


def capture_scope(policy: Policy, topology: Topology, path: dict[str, Any]) -> dict[str, Any]:
    """The full SRv6-domain capture scope, with the reasoning kept alongside it.

    Returned as a document rather than a bare list so that "which nodes were
    considered, which were selected, and why each interface was or was not
    captured" is answerable from one stored artefact.
    """
    points = _plan_all_srv6_interfaces(policy, topology, path)
    considered = []
    for node in topology.all_nodes():
        entry = topology.nodes[node]
        considered.append({
            "node": node,
            "container": entry.container,
            "role": entry.role,
            "sr_capable": entry.sr_capable,
            "sr_evidence": entry.sr_evidence,
            "declared_interfaces": [i.name for i in entry.interfaces],
            "selected": entry.sr_capable,
            "reason": (
                f"SR-capable: {entry.sr_evidence}" if entry.sr_capable
                else f"not SR-capable: {entry.sr_evidence}"
            ),
        })
    return {
        "schema": "capture-scope-v1",
        "selection_rule": SELECTION_RULE,
        "derived_from": {
            "topology_file": topology.source_file,
            "deployment_dir": topology.deployment_dir,
        },
        "nodes_considered": considered,
        "nodes_selected": topology.sr_capable_nodes(),
        "interfaces_selected": len(points),
        "interfaces_excluded_per_node": {
            node: undeclared_interfaces(topology, node)
            for node in topology.sr_capable_nodes()
        },
        "interface_role_vocabulary": list(INTERFACE_ROLES),
        "policy_relation_vocabulary": list(POLICY_RELATIONS),
        "points": points,
    }
