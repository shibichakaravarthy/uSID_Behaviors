from collections import deque
from pathlib import Path

import usid_math
from common import PHASE1_COLLECTED_DIR, REPO_ROOT, read_json

SECTION_FILES = ("experiment", "topology", "routers", "hosts",
                 "localsids", "policies")

# Phase 2's execution records: the authoritative source of program identity
# and traffic endpoints.
PHASE2_EXECUTION_DIR = (REPO_ROOT / "scripts" / "phase2" / "results"
                        / "execution")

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


# ── program identity and traffic (produced by Phase 2) ───────────────────

def _load_programs(execution_dir: Path | None = None) -> dict:
    """Phase 2's program definitions, keyed by (headend, policy name).

    Reads the execution records as an artefact; nothing is imported from
    Phase 2, so the phases share an interface rather than an implementation.
    """
    directory = Path(execution_dir) if execution_dir else PHASE2_EXECUTION_DIR
    programs = {}
    if not directory.is_dir():
        return programs
    for path in sorted(directory.glob("*.json")):
        if path.name == "summary.json":
            continue
        try:
            program = read_json(path).get("program") or {}
        except (OSError, ValueError):
            continue
        if program.get("program_id") and program.get("headend"):
            programs[(program["headend"], program.get("policy_name"))] = program
    return programs


def _traffic_of(program: dict) -> dict:
    """Phase 2's traffic block in the key names Phase 3's consumers expect.

    A mapping, not a re-derivation: observe.py and collect.py read
    src_host/src_addr/dst_host/dst_addr, so the names are translated while
    the values stay Phase 2's.
    """
    traffic = program.get("traffic") or {}
    return {"src_host": traffic.get("source"),
            "src_addr": traffic.get("source_address"),
            "dst_host": traffic.get("destination"),
            "dst_addr": traffic.get("destination_address")}


# ── per-policy journey synthesis ─────────────────────────────────────────

def _waypoints(headend: str, container: str, usid_path: list,
               dst_addr: str, routers: dict, localsids: dict) -> list[dict]:
    """The executed uSID program: the headend's H.Encaps followed by every
    segment endpoint, with the outer destination evolving by one uSID shift
    per carrier-shift behavior (uN/uA) and terminating at the decapsulating
    behavior."""
    waypoints = [{"node": headend, "behavior": "H.Encaps",
                  "da_in": dst_addr, "da_out": container}]
    da = container
    for entry in usid_path:
        node = entry["node"]
        behavior = entry["behavior"]
        if behavior in ("uN", "uA"):             # uSID carrier-shift behaviors
            da_out = usid_math.shift(da)
            waypoint = {"node": node, "behavior": behavior,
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
        "usid_shifts": sum(w["behavior"] in ("uN", "uA") for w in waypoints),
        "behaviors_executed": len(waypoints),
        "uncompressed_equivalent_srh_bytes": 8 + non_headend * 16,
    }


def _journey(headend: str, policy: dict, program: dict, routers: dict,
             localsids: dict, adj: dict) -> tuple:
    container = policy["segments"][0]
    traffic = _traffic_of(program)

    waypoints = _waypoints(headend, container, policy["usid_path"],
                           traffic["dst_addr"], routers, localsids)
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
        "traffic": traffic,
        "capture_nodes": capture_nodes,
        "expected_overhead": _overhead(policy["segments"], waypoints),
    }
    # Phase 2's program identifier, so the two phases key the same program
    # by construction rather than by two derivations happening to agree.
    return program["program_id"], journey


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

    programs = _load_programs()
    if not programs:
        raise SystemExit(
            f"no Phase 2 execution records under {PHASE2_EXECUTION_DIR} — "
            "Phase 3 observes an execution, and takes each program's "
            "identity and traffic endpoints from Phase 2 rather than "
            "re-deriving them. Run scripts/phase2/run.py first.")

    expected_journeys: dict[str, dict] = {}
    for headend, entry in sections["policies"].items():
        for policy in entry.get("policies", []):
            program = programs.get((headend, policy.get("name")))
            if program is None:
                raise SystemExit(
                    f"policy {policy.get('name')!r} on {headend} has no "
                    f"Phase 2 execution record under {PHASE2_EXECUTION_DIR} "
                    "— regenerate it with scripts/phase2/run.py")
            journey_id, journey = _journey(headend, policy, program, routers,
                                           localsids, adj)
            expected_journeys[journey_id] = journey

    return {
        "experiment": {**EXPERIMENT_DEFAULTS, **sections["experiment"]},
        "sources": {"topology": topology.get("source")},
        "topology": topology,
        "routers": routers,
        "hosts": hosts,
        "bridges": _bridges(topology),
        "localsids": localsids,
        "policies": sections["policies"],
        "expected_journeys": expected_journeys,
    }
