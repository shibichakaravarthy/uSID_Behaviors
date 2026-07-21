"""checks.py — the reusable verification helper.

Each check is a pure function (probe_result, param) -> (ok: bool, msg: str)
operating on the expectation-blind evolution that characterize.py
produced. Behaviors are expressed by *composing* these checks in the YAML
`expect:` block, never by adding code. Phase 3 reuses them per-hop on
composed programs.

    destination_changed_to   final DA equals the expected value
                             (uSID shift; DA copied from SRH)
    hop_limit_decremented    outer hop limit changed by exactly `delta`
                             (proof the packet was forwarded, not bridged)
    srh_transition           SRH present/absent at each point, optional
                             Segments-Left delta (SRH keep/pop, SL decrement)
    payload_transition       inner packet byte-identical, and either kept
                             encapsulated ("preserved") or the outer/SRH
                             removed ("decapsulated")
    forwarded                packet appeared at egress, or not
                             (normal forwarding / negative-control drop)
    pair_completeness        every injected packet completed the path
                             (catches partial packet loss)

A value can be an {"inconsistent": [...]} marker when the behaviour was
not repeatable across probes; `_ok` treats that as a failure so
non-determinism never passes silently.
"""


def _ok(value) -> bool:
    return not (isinstance(value, dict) and "inconsistent" in value)


def destination_changed_to(pr, expected):
    got = pr["evolution"]["outer_dst"][1]
    return _ok(got) and got == expected, \
        f"egress DA {got} (expected {expected})"


def hop_limit_decremented(pr, delta):
    got = pr["evolution"]["hop_limit_delta"]
    return _ok(got) and got == delta, \
        f"hop limit delta {got} (expected {delta})"


def srh_transition(pr, spec):
    evo = pr["evolution"]
    ing = "present" if evo["srh_ingress"] else "absent"
    egr = "present" if evo["srh_egress"] else "absent"
    ok = ing == spec["ingress"] and egr == spec["egress"]
    msg = f"SRH {ing}->{egr} (expected {spec['ingress']}->{spec['egress']})"
    if "sl_delta" in spec:
        got = evo["sl_delta"]
        ok = ok and _ok(got) and got == spec["sl_delta"]
        msg += f"; SL delta {got} (expected {spec['sl_delta']})"
    return ok, msg


def payload_transition(pr, mode):
    evo = pr["evolution"]
    identical = evo["payload_identical"]
    decapsulated = evo["decapsulated"]
    if mode == "preserved":
        ok = identical and not decapsulated          # transit, outer kept
    elif mode == "decapsulated":
        ok = identical and decapsulated              # outer/SRH removed
    else:
        return False, f"unknown payload mode '{mode}'"
    return ok, (f"inner identical={identical}, decapsulated={decapsulated} "
                f"(mode {mode})")


def forwarded(pr, expected):
    seen = pr["egress_seen"]
    return seen == bool(expected), \
        f"egress observed={seen} (expected {bool(expected)})"


def pair_completeness(pr, _param):
    got, want = pr["matched_pairs"], pr["injected"]
    return got == want, \
        f"{got}/{want} packets completed ingress->egress"
