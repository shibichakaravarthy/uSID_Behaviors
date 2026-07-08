"""deployment/install_verifier.py — the installation gate.

Three mechanical sub-checks, run after deployment and before any traffic:

    gate-1  kernel seg6local route present with the exact action/flavor
            attributes, and NOT bound to a forbidden device (dev lo
            installs silently and never matches — Phase 1 finding)
    gate-2  `ip -6 route get <test DA>` actually resolves to that
            seg6local route (catches shadowing and the dev-lo trap)
    gate-3  required sysctls set

Installed != executed: passing this gate only admits the run to traffic
execution; execution verification is verify.py's job. A failed gate maps
to verdict NOT_SUPPORTED and traffic is skipped.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from common import FAIL, PASS, node_sh, utc_now, write_json


def _check(name, description, expected, observed, ok):
    return {"check": name, "description": description,
            "expected": expected, "observed": observed,
            "result": PASS if ok else FAIL}


def verify_installation(expected: dict, run_dir: Path) -> dict:
    env = expected["environment"]
    inst = expected["installation"]
    prefix, dut = env["lab_prefix"], env["dut"]["node"]
    checks = []

    # gate-1: route present, attributes exact, device sane
    prefix_str = inst["route_prefix"]
    rc, routes = node_sh(prefix, dut, "ip -6 route show " + prefix_str)
    route_line = routes.strip().splitlines()[0] if routes.strip() else ""
    tokens_ok = all(t in route_line
                    for t in inst["kernel_route_must_contain"])
    checks.append(_check(
        "gate1-route-present",
        f"seg6local route for {prefix_str} with exact attributes",
        " AND ".join(inst["kernel_route_must_contain"]),
        route_line or "<no route>", rc == 0 and tokens_ok))
    dev_ok = f"dev {inst['forbidden_dev']}" not in route_line
    checks.append(_check(
        "gate1-route-device",
        "route not bound to forbidden device",
        f"dev != {inst['forbidden_dev']}",
        route_line or "<no route>", bool(route_line) and dev_ok))

    # gate-2: FIB resolution of the actual test DA
    target = inst["route_get_target"]
    rc, resolved = node_sh(prefix, dut, f"ip -6 route get {target}")
    resolved_line = resolved.strip().splitlines()[0] if resolved.strip() \
        else "<unresolved>"
    checks.append(_check(
        "gate2-route-get",
        f"test DA {target} resolves to the seg6local route",
        "encap seg6local in resolution",
        resolved_line, rc == 0 and "seg6local" in resolved))

    # gate-3: sysctls
    for key, want in inst["required_sysctls"].items():
        rc, out = node_sh(prefix, dut, f"sysctl -n {key}")
        got = out.strip()
        checks.append(_check(
            f"gate3-sysctl-{key}", f"sysctl {key}", want, got,
            rc == 0 and got == want))

    gate_passed = all(c["result"] == PASS for c in checks)
    result = {"timestamp": utc_now(), "node": dut,
              "checks": checks, "gate_passed": gate_passed}
    write_json(run_dir / "install_verification.json", result)
    return result
