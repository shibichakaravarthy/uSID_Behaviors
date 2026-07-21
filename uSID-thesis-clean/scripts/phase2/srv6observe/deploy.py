"""deploy.py — install the behavior on the DUT and confirm it installed.

Answers RQ1 (which behavior is programmed on the platform). The install
action and the installation check live together because they answer the
same question. This proves only that the seg6local route exists and is
sane — NOT that it forwards correctly. Whether it executes correctly is
verify.py's job. "installed != executed" is a deliberate, defensible
separation: a behavior that FRR configures but the kernel never programs
comes out here as NOT_INSTALLED, which is a platform finding, not an error.

The installation gate is three sub-checks (all must hold for `installed`):
  1. the seg6local route is present with the expected attribute tokens and
     is not silently bound to `dev lo`;
  2. `ip -6 route get <test DA>` actually resolves to that seg6local route
     (catches shadowing by a more specific route);
  3. required sysctls are set (recorded; forwarding/seg6 must be on for the
     behavior to execute at all).
"""

from .lab import dexec_sh

SYSCTLS = ["net.ipv6.conf.all.forwarding", "net.ipv6.conf.all.seg6_enabled"]


def _check(name, ok, detail):
    return {"name": name, "ok": bool(ok), "detail": detail}


def deploy(lab, behavior) -> dict:
    inst = behavior["install"]
    locator = behavior["locator"]

    # clean any stale state first (fresh start each run)
    if inst.get("cleanup"):
        dexec_sh(lab, "dut", inst["cleanup"])

    # install
    if inst.get("method") == "frr":
        cmds = " ".join(f"-c '{line}'" for line in inst["command"])
        rc, out = dexec_sh(lab, "dut", f"vtysh {cmds}")
    else:                                    # iproute2: command is one shell line
        rc, out = dexec_sh(lab, "dut", inst["command"])

    checks = []

    # gate 1 — route present, right attributes, not dev lo
    _, route = dexec_sh(lab, "dut", f"ip -6 route show {locator}")
    line = route.strip().splitlines()[0] if route.strip() else ""
    tokens_ok = bool(line) and all(t in line
                                   for t in inst.get("route_must_contain", []))
    not_lo = bool(line) and "dev lo" not in line
    checks.append(_check("route-present", tokens_ok and not_lo,
                         line or "<no route>"))

    # gate 2 — the actual test DA resolves to the seg6local route
    resolves_target = inst.get("resolves")
    resolves_ok = True
    if resolves_target:
        _, res = dexec_sh(lab, "dut", f"ip -6 route get {resolves_target}")
        res_line = res.strip().splitlines()[0] if res.strip() else "<none>"
        required = inst.get("route_must_contain", [])
        resolves_ok = all(token in res_line for token in required)
        checks.append(_check(f"route-get {resolves_target}", resolves_ok,
                             res_line))

    # gate 3 — required sysctls (recorded; must be on to execute)
    sysctls_ok = True
    for key in SYSCTLS:
        _, val = dexec_sh(lab, "dut", f"sysctl -n {key}")
        on = val.strip() == "1"
        sysctls_ok = sysctls_ok and on
        checks.append(_check(f"sysctl {key}", on, val.strip() or "<unset>"))

    installed = (tokens_ok and not_lo) and resolves_ok and sysctls_ok

    return {
        "method": inst.get("method", "iproute2"),
        "install_rc": rc,
        "install_output": out.strip(),
        "installed_route": line or "<no route>",
        "install_checks": checks,
        "installed": installed,
    }


def cleanup(lab, behavior):
    """Remove behavior state so the next run starts clean. Covers both the
    iproute2 route and any FRR locator a `frr` run may have left behind."""
    inst = behavior["install"]
    if inst.get("cleanup"):
        dexec_sh(lab, "dut", inst["cleanup"])
    # FRR-side: drop the locator if a frr run configured one (harmless
    # otherwise; rc ignored).
    dexec_sh(lab, "dut",
             "vtysh -c 'configure terminal' -c 'segment-routing' "
             "-c 'srv6' -c 'locators' -c 'no locator MAIN' "
             "-c 'end' 2>/dev/null || true")