"""synthesize.py — assemble Phase 3's `state` from Phase 1's JSON outputs.

Phase 1 (`scripts/phase1/info_collector.py`) writes one JSON file per
section into `scripts/phase1/collected/` — experiment, topology, routers,
hosts, localsids, policies. Phase 3 used to consume a single pre-assembled
`expected_state.json` (with a synthesized `expected_journeys` section) that
Phase 1 no longer produces. This module rebuilds that same `state`
structure directly from the collected section files, deriving
`expected_journeys` from the policies as they stand right now — so the
model self-corrects whenever the deployed policy changes.

Nothing here re-reads configs or touches the lab: it is pure knowledge
assembly over Phase 1's outputs, using the shared uSID arithmetic
(`usid_math`) for the per-hop destination evolution and a bridge-transparent
topology graph for the equal-cost transit legs and the IGP baseline.
"""

from collections import deque
from ipaddress import IPv6Interface, IPv6Network
from pathlib import Path

import usid_math
from common import PHASE1_COLLECTED_DIR, git_revision, read_json

SECTION_FILES = ("experiment", "topology", "routers", "hosts",
                 "localsids", "policies")

# Sensible defaults for the descriptive experiment fields Phase 1's
# experiment.json does not carry (only `scenario` is consumed downstream).
EXPERIMENT_DEFAULTS = {"scenario": "uSID Basic", "srv6_mode": "uSID",
                       "traffic_profile": "ICMPv6", "capture_enabled": True}


# ── topology graph (bridges are transparent connectors) ──────────────────

def _build_graph(topology: dict) -> dict[str, set[str]]:
    """Adjacency over the topology links. Linux-bridge nodes carry no L3
    identity of their own, so their members are contracted into a clique
    and the bridge itself never appears as a hop."""
    role = {n: (spec or {}).get("role") for n, spec in
            topology["nodes"].items()}
    raw: dict[str, set[str]] = {}
    for endpoint_a, endpoint_b in topology["links"]:
        a = endpoint_a.split(":")[0]
        b = endpoint_b.split(":")[0]
        raw.setdefault(a, set()).add(b)
        raw.setdefault(b, set()).add(a)

    adj: dict[str, set[str]] = {}

    def link(a: str, b: str):
        adj.setdefault(a, set()).add(b)
        adj.setdefault(b, set()).add(a)

    for node in topology["nodes"]:
        if role.get(node) == "bridge":
            continue
        for neighbor in raw.get(node, ()):
            if role.get(neighbor) == "bridge":
                for member in raw.get(neighbor, ()):
                    if member != node and role.get(member) != "bridge":
                        link(node, member)
            else:
                link(node, neighbor)
    return adj


def _shortest_intermediates(adj: dict, src: str, dst: str) -> list[list[str]]:
    """Every minimum-hop path from src to dst, each returned as its list of
    intermediate nodes (endpoints stripped). Hop count is the only metric
    Phase 1's outputs expose — no ISIS link costs are recorded — so ties are
    enumerated as equal-cost (ECMP) alternatives."""
    if src == dst:
        return [[]]
    dist = {src: 0}
    queue = deque([src])
    while queue:
        node = queue.popleft()
        for neighbor in adj.get(node, ()):
            if neighbor not in dist:
                dist[neighbor] = dist[node] + 1
                queue.append(neighbor)
    if dst not in dist:
        return []
    paths: list[list[str]] = []

    def walk(node: str, acc: list[str]):
        if node == dst:
            paths.append(acc[1:-1])
            return
        for neighbor in adj.get(node, ()):
            if dist.get(neighbor) == dist[node] + 1:
                walk(neighbor, acc + [neighbor])

    walk(src, [src])
    return paths


# ── host resolution ──────────────────────────────────────────────────────

def _host_for_destination(destination: str, hosts: dict) -> tuple:
    """The (host, address) a policy's steered prefix delivers to: an exact
    /128 endpoint if named, otherwise the first host inside the subnet."""
    network = IPv6Network(destination, strict=False)
    exact = network.prefixlen == 128
    for name, info in hosts.items():
        addr = IPv6Interface(info["ipv6"]).ip
        if exact and addr == network.network_address:
            return name, str(addr)
        if not exact and addr in network:
            return name, str(addr)
    return None, None


def _source_host(headend: str, dst_host: str, hosts: dict,
                 adj: dict) -> tuple:
    """The first host whose shortest path to the destination is steered
    through this headend (so its traffic actually exercises the policy)."""
    for name, info in hosts.items():
        if name == dst_host:
            continue
        for path in _shortest_intermediates(adj, name, dst_host):
            if headend in ([name] + path + [dst_host]):
                return name, str(IPv6Interface(info["ipv6"]).ip)
    for name, info in hosts.items():             # fallback: any other host
        if name != dst_host:
            return name, str(IPv6Interface(info["ipv6"]).ip)
    return None, None


# ── per-policy journey synthesis ─────────────────────────────────────────

def _waypoints(headend: str, container: str, usid_path: list,
               dst_addr: str, routers: dict, localsids: dict) -> list[dict]:
    """The executed uSID program: the headend's H.Encaps followed by every
    segment endpoint, with the outer destination evolving by one uSID shift
    per uN and terminating at the decapsulating behavior."""
    waypoints = [{"node": headend, "behavior": "H.Encaps",
                  "da_in": dst_addr, "da_out": container}]
    da = container
    for entry in usid_path:
        node = entry["node"]
        behavior = entry["behavior"]
        if behavior.startswith("uN"):
            da_out = usid_math.shift(da)
            waypoint = {"node": node, "behavior": "uN",
                        "matched_sid": _locator_of(node, routers),
                        "da_in": da, "da_out": da_out}
            da = da_out
        else:                                    # decapsulating endpoint
            waypoint = {"node": node, "behavior": behavior,
                        "matched_sid": _localsid_of(node, behavior, localsids),
                        "da_in": da, "da_out": None}
        waypoints.append(waypoint)
    return waypoints


def _locator_of(node: str, routers: dict) -> str | None:
    return (routers.get(node, {}).get("locator") or {}).get("prefix")


def _localsid_of(node: str, behavior: str, localsids: dict) -> str | None:
    for sid in localsids.get(node, {}).get("localsids", []):
        if sid.get("behavior") == behavior:
            return sid.get("sid")
    return None


def _overhead(segments: list, waypoints: list) -> dict:
    """Encapsulation cost of the program, in bytes and executed behaviors."""
    srh_segments = len(segments)
    srh_bytes = 8 + srh_segments * 16                 # SRH header + segments
    non_headend = len(waypoints) - 1
    return {
        "encap_bytes": 40 + srh_bytes,                # outer IPv6 + SRH
        "srh_bytes": srh_bytes,
        "srh_segments": srh_segments,
        "usid_shifts": sum(w["behavior"] == "uN" for w in waypoints),
        "behaviors_executed": len(waypoints),
        "uncompressed_equivalent_srh_bytes": 8 + non_headend * 16,
    }


def _journey(headend: str, policy: dict, hosts: dict, routers: dict,
             localsids: dict, adj: dict) -> tuple:
    container = policy["segments"][0]
    dst_host, dst_addr = _host_for_destination(policy["destination"], hosts)
    src_host, src_addr = _source_host(headend, dst_host, hosts, adj)

    waypoints = _waypoints(headend, container, policy["usid_path"],
                           dst_addr, routers, localsids)
    waypoint_nodes = [w["node"] for w in waypoints]

    transit_legs = []
    transit_nodes: set[str] = set()
    for frm, to in zip(waypoint_nodes, waypoint_nodes[1:]):
        legs = _shortest_intermediates(adj, frm, to) or [[]]
        transit_legs.append({"from": frm, "to": to, "paths": legs})
        transit_nodes.update(node for path in legs for node in path)

    egress = waypoint_nodes[-1]
    igp = _shortest_intermediates(adj, headend, egress)
    igp_hops = (min(len(p) for p in igp) + 2) if igp else None

    capture_nodes = sorted(set(waypoint_nodes) | transit_nodes)

    journey = {
        "policy": policy["name"],
        "headend": headend,
        "steered_prefix": policy["destination"],
        "mode": policy.get("mode", "encap"),
        "segments": policy["segments"],
        "container": container,
        "usids": [usid_math.usid_hex(v) for v in usid_math.usid_list(container)],
        "resolved": policy.get("resolved", False),
        "waypoints": waypoints,
        "transit_legs": transit_legs,
        "igp_shortest": {"from": headend, "to": egress, "paths": igp,
                         "hops": igp_hops},
        "traffic": {"src_host": src_host, "src_addr": src_addr,
                    "dst_host": dst_host, "dst_addr": dst_addr},
        "capture_nodes": capture_nodes,
        "expected_overhead": _overhead(policy["segments"], waypoints),
    }
    return f"{headend}-{policy['name']}", journey


# ── state assembly ───────────────────────────────────────────────────────

def _bridges(topology: dict) -> dict:
    """Rebuild the bridges section (members per linux-bridge node) for
    provenance; nothing downstream consumes it, but the snapshot kept it."""
    role = {n: (spec or {}).get("role") for n, spec in
            topology["nodes"].items()}
    members: dict[str, set[str]] = {}
    for endpoint_a, endpoint_b in topology["links"]:
        a = endpoint_a.split(":")[0]
        b = endpoint_b.split(":")[0]
        if role.get(a) == "bridge":
            members.setdefault(a, set()).add(b)
        if role.get(b) == "bridge":
            members.setdefault(b, set()).add(a)
    return {name: {"members": sorted(m)} for name, m in members.items()}


def build_state(collected_dir: Path | None = None) -> dict:
    """Assemble the Phase 3 `state` from Phase 1's collected section files.
    Returns the same structure Phase 3 previously loaded from
    expected_state.json, with expected_journeys synthesized from the
    current policies."""
    collected = Path(collected_dir) if collected_dir else PHASE1_COLLECTED_DIR
    sections = {name: read_json(collected / f"{name}.json")
                for name in SECTION_FILES}

    topology = sections["topology"]
    routers = sections["routers"]
    hosts = sections["hosts"]
    localsids = sections["localsids"]
    adj = _build_graph(topology)

    expected_journeys: dict[str, dict] = {}
    for headend, entry in sections["policies"].items():
        for policy in entry.get("policies", []):
            journey_id, journey = _journey(headend, policy, hosts, routers,
                                           localsids, adj)
            expected_journeys[journey_id] = journey

    return {
        "experiment": {**EXPERIMENT_DEFAULTS, **sections["experiment"]},
        "sources": {"topology": topology.get("source"),
                    "git_revision": git_revision()},
        "topology": topology,
        "routers": routers,
        "hosts": hosts,
        "bridges": _bridges(topology),
        "localsids": localsids,
        "policies": sections["policies"],
        "expected_journeys": expected_journeys,
    }
