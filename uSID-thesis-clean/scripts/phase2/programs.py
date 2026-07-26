#!/usr/bin/env python3

import ipaddress
from collections import deque


def _network(value):
    """An address or prefix as a network, or None if it is neither."""
    try:
        return ipaddress.ip_network(value, strict=False)
    except ValueError:
        return None


def _address(value):
    """The host address of an interface-style value ('addr/len' or 'addr')."""
    try:
        return ipaddress.ip_interface(value).ip
    except ValueError:
        return None


def build_adjacency(topology: dict) -> dict:
    """node -> set of neighbouring nodes, from the collected link list."""
    adjacency = {}
    for link in topology.get("links", []):
        if len(link) != 2:
            continue
        node_a = link[0].split(":")[0]
        node_b = link[1].split(":")[0]
        adjacency.setdefault(node_a, set()).add(node_b)
        adjacency.setdefault(node_b, set()).add(node_a)
    return adjacency


def shortest_path(adjacency: dict, source: str, target: str) -> list:
    """Fewest-hop node path, or [] if the two are not connected.

    Neighbours are visited in sorted order so that a tie between equal-length
    paths always resolves the same way. Phase 2 must produce the same
    definitions on every run against the same environment.
    """
    if source == target:
        return [source]
    queue = deque([[source]])
    seen = {source}
    while queue:
        path = queue.popleft()
        for neighbour in sorted(adjacency.get(path[-1], ())):
            if neighbour in seen:
                continue
            if neighbour == target:
                return path + [neighbour]
            seen.add(neighbour)
            queue.append(path + [neighbour])
    return []


def hosts_in(destination: str, hosts: dict) -> list:
    """Every host whose address lies inside the policy's steered destination.

    A policy may steer a single host (/128) or a whole subnet, so this is a
    list rather than a lookup. Sorted, so the choice of representative is
    deterministic.
    """
    network = _network(destination)
    if network is None:
        return []
    matched = []
    for name, host in hosts.items():
        address = _address(host.get("ipv6", ""))
        if address is not None and address in network:
            matched.append(name)
    return sorted(matched)


def resolve_traffic(headend, destination_hosts, collected, adjacency):
    """The source and destination host that exercise this program.

    The destination is a host the policy steers to. The source is any host
    whose shortest path to that destination passes through the headend —
    which is what makes its traffic subject to the steering policy. Both are
    chosen deterministically from sorted candidates.

    Returns (traffic, problem). `problem` names why traffic could not be
    resolved, so an unexercisable program is recorded as such instead of
    being silently dropped from the phase.
    """
    if not destination_hosts:
        return None, "no host in the environment lies inside the steered destination"

    hosts = collected["hosts"]
    destination = destination_hosts[0]

    sources = []
    for name in sorted(hosts):
        if name in destination_hosts:
            continue
        path = shortest_path(adjacency, name, destination)
        if path and headend in path:
            sources.append((name, path))

    if not sources:
        return None, f"no host reaches {destination} through headend {headend}"

    source, path = sources[0]
    traffic = {
        "source": source,
        "source_address": str(_address(hosts[source]["ipv6"])),
        "source_interface": hosts[source].get("interface"),
        "destination": destination,
        "destination_address": str(_address(hosts[destination]["ipv6"])),
        "destination_candidates": destination_hosts,
        "path": path,
    }
    return traffic, None


def program_id(headend: str, policy: dict, index: int) -> str:
    """Stable identifier for a program.

    Derived from the headend and the policy's own declared name. A policy
    that declares no name falls back to its position on that headend, so
    every program is identifiable without requiring the lab to name them.
    """
    name = (policy.get("name") or f"policy{index}").strip()
    safe = "".join(ch if ch.isalnum() or ch in "-_." else "_" for ch in name)
    return f"{headend}-{safe}"


def build_program(headend, policy, index, collected, adjacency) -> dict:
    """One declared policy resolved into an executable program definition."""
    destination_hosts = hosts_in(policy.get("destination", ""), collected["hosts"])
    traffic, problem = resolve_traffic(headend, destination_hosts,
                                       collected, adjacency)

    # The egress is where the program's last SID terminates the
    # encapsulation. Phase 1 resolves it while decoding the uSID carrier;
    # an unresolved path leaves it null, which is recorded rather than
    # guessed at.
    usid_path = policy.get("usid_path") or []

    return {
        "program_id": program_id(headend, policy, index),
        "policy_name": policy.get("name"),
        # The intent declared alongside the policy, carried forward for the
        # phases that judge a measured effect against what was intended.
        "objective": policy.get("description"),
        "headend": headend,
        # The headend is the node that encapsulates, and is therefore the
        # ingress to the SR domain. Named separately because the definition
        # of a program refers to both roles.
        "ingress_node": headend,
        "egress_node": policy.get("egress"),
        "steered_destination": policy.get("destination"),
        "encapsulation_mode": policy.get("mode"),
        "segment_list": policy.get("segments", []),
        "output_interface": policy.get("interface"),
        "usid_path": [
            {"usid": hop.get("usid"), "address": hop.get("address"),
             "node": hop.get("node"), "behavior": hop.get("behavior")}
            for hop in usid_path
        ],
        "usid_count": policy.get("usid_count", len(usid_path)),
        "resolved": bool(policy.get("resolved")),
        "declared_in": collected["policies"][headend].get("source"),
        "traffic": traffic,
        "definition_problem": problem,
        "executable": traffic is not None,
    }


def discover(collected: dict) -> list:
    """Every network program declared in the environment.

    Sorted by identifier so that the phase reports programs in the same order
    on every run.
    """
    adjacency = build_adjacency(collected["topology"])
    programs = []
    for headend in sorted(collected["policies"]):
        declared = collected["policies"][headend].get("policies") or []
        for index, policy in enumerate(declared, start=1):
            programs.append(build_program(headend, policy, index,
                                          collected, adjacency))
    return sorted(programs, key=lambda p: p["program_id"])
