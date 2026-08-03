

from ipaddress import AddressValueError, IPv6Address
from itertools import product

# pyrefly: ignore [missing-import]
from common import log, provenance, write_json

# wire operations that are SRv6 behaviors (order is the executed program)
BEHAVIOR_OPS = ("H.Encaps", "uN", "uA", "End.DX6", "unknown-rewrite")

# uSID carrier-shift behaviors. On the wire a uN (shift + FIB lookup) and a uA
# (shift + cross-connect) are indistinguishable — both advance the active uSID
# by one — so observe.py reports every shift as "uN". Comparison therefore
# canonicalizes both to a single shift token, letting a wire-observed uN
# satisfy a configured uA.
SHIFT_BEHAVIORS = frozenset({"uN", "uA"})


def canon_behavior(op: str) -> str:
    """Collapse the uSID carrier-shift behaviors to one comparison token."""
    return "uN" if op in SHIFT_BEHAVIORS else op


def same_addr(a, b) -> bool:
    """True when two IPv6 destination-address strings denote the same
    address. The pcap dissector and the Phase 1 model can render the same
    uSID container in different textual forms (e.g. a trailing ``:0`` group
    vs. a ``::`` fill), so raw string comparison yields false mismatches."""
    if a == b:
        return True
    try:
        return IPv6Address(a) == IPv6Address(b)
    except (AddressValueError, ValueError, TypeError):
        return False


def acceptable_paths(journey: dict) -> list[list[str]]:
    """Every expected router path: the waypoint chain joined by each
    combination of enumerated equal-cost transit alternatives."""
    waypoint_nodes = [w["node"] for w in journey["waypoints"]]
    leg_options = [leg["paths"] or [[]] for leg in journey["transit_legs"]]
    paths = []
    for combo in product(*leg_options):
        path = [waypoint_nodes[0]]
        for transit, waypoint in zip(combo, waypoint_nodes[1:]):
            path += list(transit) + [waypoint]
        paths.append(path)
    return paths


def validate_probe(probe: dict, journey: dict,
                   paths: list[list[str]]) -> dict:
    traffic = journey["traffic"]
    expected_behaviors = [(w["node"], canon_behavior(w["behavior"]))
                          for w in journey["waypoints"]]

    observed_behaviors = [(h["node"], canon_behavior(h["operation"]))
                          for h in probe["hops"]
                          if h["operation"] in BEHAVIOR_OPS]
    observed_path = [n for n in probe["path"]
                     if n not in (traffic["src_host"], traffic["dst_host"])]

    deviations = []
    if not probe["completed"]:
        last = probe["path"][-1] if probe["path"] else "nowhere"
        deviations.append(f"incomplete: last seen at {last}")

    behavior_match = observed_behaviors == expected_behaviors
    if not behavior_match:
        deviations.append(
            f"behavior sequence {observed_behaviors} != expected "
            f"{expected_behaviors}")

    matched_path = next((p for p in paths if p == observed_path), None)
    if matched_path is None:
        deviations.append(f"path {observed_path} not among "
                          f"{len(paths)} acceptable expected paths")

    # uSID shift count: observed uN operations vs the expected number.
    # Validation is the only place expected and observed are compared.
    observed_shifts = sum(1 for _, op in observed_behaviors if op == "uN")
    expected_shifts = journey["expected_overhead"]["usid_shifts"]
    shift_match = observed_shifts == expected_shifts
    if not shift_match:
        deviations.append(f"uSID shifts {observed_shifts} != expected "
                          f"{expected_shifts}")

    # outer-DA check at every behavior waypoint (headend checks da_out only:
    # its da_in is the un-encapsulated inner destination)
    da_match = True
    observed_by_node = {h["node"]: h for h in probe["hops"]}
    for waypoint in journey["waypoints"]:
        hop = observed_by_node.get(waypoint["node"])
        if hop is None:
            da_match = False
            deviations.append(f"waypoint {waypoint['node']} never observed")
            continue
        for key in ("da_in", "da_out"):
            expected_da = waypoint.get(key)
            if waypoint["behavior"] == "H.Encaps" and key == "da_in":
                continue
            if expected_da and not same_addr(hop[key], expected_da):
                da_match = False
                deviations.append(
                    f"{waypoint['node']}: {key} {hop[key]} != expected "
                    f"{expected_da}")

    return {"probe_id": probe["probe_id"],
            "behavior_match": behavior_match,
            "path_match": matched_path is not None,
            "da_match": da_match,
            "shift_match": shift_match,
            "observed_behaviors": observed_behaviors,
            "observed_shifts": observed_shifts,
            "observed_path": observed_path,
            "matched_path": matched_path,
            "deviations": deviations}


def validate(state: dict, observations: dict, out_path) -> dict:
    validation = {"provenance": provenance("validate.py"), "journeys": {}}
    for journey_id, observed in observations["journeys"].items():
        journey = state["expected_journeys"][journey_id]
        paths = acceptable_paths(journey)
        probes = [validate_probe(p, journey, paths)
                  for p in observed["probes"]]

        path_counts: dict[str, int] = {}
        for record in probes:
            key = " → ".join(record["observed_path"])
            path_counts[key] = path_counts.get(key, 0) + 1

        n = len(probes) or 1
        summary = {
            "probes": len(probes),
            "completed": sum(p["completed"] for p in observed["probes"]),
            "behavior_match": sum(r["behavior_match"] for r in probes) / n,
            "path_match": sum(r["path_match"] for r in probes) / n,
            "da_match": sum(r["da_match"] for r in probes) / n,
            "shift_match": sum(r["shift_match"] for r in probes) / n,
            "observed_path_counts": path_counts,
        }
        # The expected side of every comparison, plus the programmed policy
        # descriptors, published here so the analysis stage reads only
        # observed data + this validation artifact (never Phase 1 directly).
        overhead = journey["expected_overhead"]
        validation["journeys"][journey_id] = {
            "expected_behaviors": [[w["node"], w["behavior"]]
                                   for w in journey["waypoints"]],
            "expected": {
                "behaviors": overhead["behaviors_executed"],
                "shifts": overhead["usid_shifts"],
                "encap_bytes": overhead["encap_bytes"],
                "uncompressed_equivalent_srh_bytes":
                    overhead["uncompressed_equivalent_srh_bytes"],
                "srh_segments": overhead["srh_segments"],
                "srh_bytes": overhead["srh_bytes"],
                "micro_sids": len(journey["usids"]),
            },
            "acceptable_paths": paths,
            "probes": probes,
            "summary": summary,
        }
        log.info("validate[%s]: %d probes — behavior %.0f%%, path %.0f%%, "
                 "DA %.0f%%, shifts %.0f%%", journey_id, len(probes),
                 100 * summary["behavior_match"],
                 100 * summary["path_match"], 100 * summary["da_match"],
                 100 * summary["shift_match"])
    write_json(out_path, validation)
    return validation
