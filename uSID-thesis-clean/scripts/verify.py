"""Two-stage verification for the experiment framework.

Stage 1 (environment): is the lab up and are the needed containers alive?
Stage 2 (behavior):    are the behavior's abstract structural metrics
                       satisfied on the target node?

Design note on the abstraction boundary
----------------------------------------
behaviors.json describes *what* to check using abstract metric NAMES in
`structural_metrics` (e.g. "fib_entry_present"). It does NOT tell Python
which Linux command to run -- the `verify` field there is human-readable
documentation only. This module owns *how* each named metric is checked,
via the CHECKERS registry below. That keeps Linux commands out of the
data layer: the KB stays declarative, Python stays the executor.

Both stages return a dict with "status" in {"PASS","FAIL"} plus a
"checks" list, so the manager can short-circuit and the result file is
auditable.
"""

import subprocess


def _run(cmd):
    """Run a command on the host, no shell. Returns (rc, stdout, stderr).

    `cmd` is a list so node names / addresses are never re-parsed by a
    shell -- the same convention every check relies on.
    """
    proc = subprocess.run(cmd, capture_output=True, text=True)
    return proc.returncode, proc.stdout, proc.stderr


def _node_exec(container, argv):
    # Single primitive for "run argv inside this container". The exec
    # convention lives here only, so verify.py and traffic.py agree.
    return _run(["docker", "exec", container, *argv])


# --------------------------------------------------------------------------
# Stage 1: environment
# --------------------------------------------------------------------------

def verify_environment(required_containers):
    # One `docker ps`, then membership tests: cheaper than one exec per
    # container, and it also surfaces a dead docker daemon in one place.
    rc, out, err = _run(["docker", "ps", "--format", "{{.Names}}"])
    if rc != 0:
        return {
            "status": "FAIL",
            "checks": [{"check": "docker_ps", "ok": False, "detail": err.strip()}],
        }

    running = set(out.split())
    checks = []
    all_ok = True
    for name in required_containers:
        ok = name in running
        all_ok = all_ok and ok
        checks.append({"check": f"container_running:{name}", "ok": ok})

    return {"status": "PASS" if all_ok else "FAIL", "checks": checks}


# --------------------------------------------------------------------------
# Stage 2: behavior -- one checker function per abstract metric name
# --------------------------------------------------------------------------

def _check_fib_entry_present(node, behavior):
    """Is a uSID local-SID installed on the node, inside the behavior's block?

    Why not just string-equal the KB locator against a route prefix:
    the KB locator (e.g. fcbb:3000:1::/48) is the *block* a behavior lives
    in, but FRR installs the actual local SID at a node-specific, often
    more-specific prefix. So we (1) resolve what the node actually has via
    FRR/seg6local and (2) confirm it falls inside the behavior's block,
    using real IPv6 network math rather than substring matching
    (a substring like "fcbb:3000:1" would also hit "fcbb:3000:10::/48").
    """
    import ipaddress

    block_str = behavior["locator"]
    try:
        block = ipaddress.ip_network(block_str, strict=False)
    except ValueError as exc:
        return {"check": "fib_entry_present", "ok": False,
                "locator": block_str, "detail": f"bad locator in KB: {exc}"}

    rc, out, err = _node_exec(node, ["ip", "-6", "route", "show"])
    if rc != 0:
        return {"check": "fib_entry_present", "ok": False,
                "locator": block_str, "detail": err.strip()}

    matched = None
    for line in out.splitlines():
        line = line.strip()
        if not line:
            continue
        prefix = line.split()[0]  # route prefix is the first token
        # Only consider lines whose first token parses as an IPv6 network;
        # skips "default", "unreachable", blank lines, etc.
        try:
            net = ipaddress.ip_network(prefix, strict=False)
        except ValueError:
            continue
        # Subnet-of the behavior block = a local SID for this behavior.
        if net.version == 6 and net.subnet_of(block):
            matched = prefix
            break

    return {"check": "fib_entry_present", "ok": matched is not None,
            "locator": block_str, "installed_prefix": matched}


# Registry: maps an abstract metric name from the KB to its checker.
# Adding BH003/BH004/BH008 later means adding entries here (e.g.
# "decap_correct", "vrf_table_binding_correct") -- the KB and the
# manager stay untouched.
CHECKERS = {
    "fib_entry_present": _check_fib_entry_present,
}


def verify_behavior(behavior_node, behavior):
    """Run every structural metric the KB lists for this behavior.

    Unknown metric names are reported as skipped (not silently dropped,
    not a hard error) so a KB that lists a metric we haven't implemented
    yet is visible in the result file rather than failing opaquely.
    """
    checks = []
    all_ok = True

    for metric in behavior.get("structural_metrics", []):
        checker = CHECKERS.get(metric)
        if checker is None:
            checks.append({"check": metric, "ok": None, "status": "SKIPPED",
                           "detail": "no checker implemented"})
            continue
        result = checker(behavior_node, behavior)
        all_ok = all_ok and bool(result.get("ok"))
        checks.append(result)

    # If the KB listed no implemented metrics at all, that's a FAIL:
    # we cannot claim behavior verification passed with zero evidence.
    implemented = [c for c in checks if c.get("ok") is not None]
    if not implemented:
        return {"status": "FAIL", "checks": checks,
                "detail": "no implemented structural metrics ran"}

    return {"status": "PASS" if all_ok else "FAIL", "checks": checks}