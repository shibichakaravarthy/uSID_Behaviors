#!/usr/bin/env python3

import ipaddress
import re

from lab import node_exec, node_is_running


def _canonical(value: str) -> str:
    """Canonical form of an address, so textual variants compare equal."""
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return value


def _canonical_network(value: str) -> str:
    try:
        return str(ipaddress.ip_network(value, strict=False))
    except ValueError:
        return value


def _check(name, ok, expected, observed):
    return {"check": name, "ok": bool(ok),
            "expected": str(expected), "observed": str(observed)}


def find_encap_route(prefix: str, headend: str, destination: str):
    """The `encap seg6` route on the headend for this steered destination.

    Matched on the destination the program declares, so a headend carrying
    several steering policies yields the one belonging to this program.
    """
    rc, out = node_exec(prefix, headend, ["ip", "-6", "route", "show"])
    if rc != 0:
        return None, out.strip()

    want = _canonical_network(destination)
    for line in out.splitlines():
        line = line.strip()
        if " encap seg6 " not in line:
            continue
        if _canonical_network(line.split()[0]) == want:
            return line, None
    return None, None


def parse_segments(route_line: str) -> list:
    """Segment list from an iproute2 route line: `segs N [ a b c ]`."""
    match = re.search(r"segs\s+\d+\s+\[(.*?)\]", route_line)
    if not match:
        return []
    return [_canonical(segment) for segment in match.group(1).split()]


def configure(prefix: str, program: dict) -> dict:
    """Verify one program's steering policy on its headend."""
    headend = program["headend"]
    checks = []

    if not node_is_running(prefix, headend):
        checks.append(_check("headend-reachable", False,
                             f"{headend} container running", "not reachable"))
        return {"configured": False, "checks": checks, "route": None}
    checks.append(_check("headend-reachable", True,
                         f"{headend} container running", "running"))

    route, error = find_encap_route(prefix, headend,
                                    program["steered_destination"])
    if error:
        checks.append(_check("steering-policy-present", False,
                             "encap seg6 route present", f"query failed: {error}"))
        return {"configured": False, "checks": checks, "route": None}
    if route is None:
        checks.append(_check("steering-policy-present", False,
                             f"encap seg6 route for "
                             f"{program['steered_destination']}", "not installed"))
        return {"configured": False, "checks": checks, "route": None}
    checks.append(_check("steering-policy-present", True,
                         f"encap seg6 route for {program['steered_destination']}",
                         "installed"))

    declared = [_canonical(segment) for segment in program["segment_list"]]
    installed = parse_segments(route)
    checks.append(_check("segment-list-matches", installed == declared,
                         declared, installed or "no segment list parsed"))

    interface = program.get("output_interface")
    if interface:
        present = re.search(rf"\bdev\s+{re.escape(interface)}\b", route) is not None
        checks.append(_check("output-interface-matches", present,
                             f"dev {interface}",
                             f"dev {interface}" if present else route))

    # The encapsulation mode is part of the declaration, so a policy
    # installed in a different mode is a configuration divergence even
    # though the segment list is right.
    mode = program.get("encapsulation_mode")
    if mode:
        present = f" mode {mode} " in f" {route} "
        checks.append(_check("encap-mode-matches", present,
                             f"mode {mode}",
                             f"mode {mode}" if present else route))

    return {
        "configured": all(check["ok"] for check in checks),
        "checks": checks,
        "route": route,
    }
