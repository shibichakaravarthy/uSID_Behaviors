"""checks.py — the reusable verification helper.

Each check is a pure function (probe_result, param) -> (ok: bool, msg: str)
operating on the expectation-blind evolution that characterize.py
produced. Behaviors are expressed by *composing* these checks in the YAML
`expect:` block, never by adding code. Phase 3 reuses them per-hop on
composed programs.

    destination_changed_to   final DA equals the expected value
                             (uSID shift; DA copied from SRH)
    next_csid_shift          egress DA is the ingress DA with one uSID
                             consumed: block kept, tail shifted left by
                             one function length (RFC 9800 §4.1.1)
    argument_zero_fallback   ingress DA.Argument is zero and the egress
                             DA shows no uSID shift — the NEXT-CSID
                             flavor fell through to the plain behavior
                             (RFC 9800 §4.1.1 N01 false branch)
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

A value is an {"inconsistent": [...]} marker when the behaviour was not
repeatable across the probe's packets. `_ok` treats that as a failure so
non-determinism can never pass silently, and `_render` reports the values
that were actually observed rather than printing a raw dict.
"""


import ipaddress


def _inconsistent(value) -> bool:
    return isinstance(value, dict) and "inconsistent" in value


def _ok(value) -> bool:
    """A value that varied across the probe's packets cannot satisfy any
    expectation: there is no single observed value to compare against."""
    return not _inconsistent(value)


def _render(value) -> str:
    """Human-readable form of a value that may be an inconsistency marker."""
    if _inconsistent(value):
        return f"INCONSISTENT{value['inconsistent']}"
    return str(value)


def _usid_format(param):
    """Resolve the C-SID format from the expect value: `true` means the
    F3216 format (lblen 32, nflen 16 — the format this lab programs);
    a mapping may override either length. Returns (lblen, nflen, error)."""
    if param is True:
        return 32, 16, None
    if isinstance(param, dict):
        return param.get("lblen", 32), param.get("nflen", 16), None
    return None, None, (f"expectation must be true or a "
                        f"{{lblen:, nflen:}} mapping, got {param!r}")


def _shift(addr: str, lblen: int, nflen: int) -> ipaddress.IPv6Address:
    """The DA after one NEXT-CSID shift: block (top lblen bits) kept,
    the remainder shifted left by nflen bits, zero-filled (RFC 9800
    §4.1.1)."""
    i = int(ipaddress.IPv6Address(addr))
    tail_mask = (1 << (128 - lblen)) - 1
    shifted_tail = ((i & tail_mask) << nflen) & tail_mask
    return ipaddress.IPv6Address((i & ~tail_mask) | shifted_tail)


def _outer_dst_pair(pr):
    """(ingress DA, egress DA, error) with inconsistency/absence handled."""
    ing, egr = pr["evolution"]["outer_dst"]
    if not _ok(ing) or not _ok(egr):
        return None, None, (f"outer DA varied across the probe's packets "
                            f"(ingress {_render(ing)}, egress {_render(egr)})")
    if ing is None or egr is None:
        return None, None, "no matched ingress/egress pair to evaluate"
    return ing, egr, None


def next_csid_shift(pr, param):
    lblen, nflen, err = _usid_format(param)
    if err:
        return False, err
    ing, egr, err = _outer_dst_pair(pr)
    if err:
        return False, err
    expected = _shift(ing, lblen, nflen)
    ok = ipaddress.IPv6Address(egr) == expected
    return ok, (f"egress DA {egr} (NEXT-CSID shift of {ing} "
                f"with lblen {lblen}/nflen {nflen} gives {expected})")


def argument_zero_fallback(pr, param):
    lblen, nflen, err = _usid_format(param)
    if err:
        return False, err
    ing, egr, err = _outer_dst_pair(pr)
    if err:
        return False, err
    arg_mask = (1 << (128 - lblen - nflen)) - 1
    if int(ipaddress.IPv6Address(ing)) & arg_mask:
        return False, (f"ingress DA {ing} has a non-zero Argument; the "
                       f"fallback branch (N01 false) was not exercised")
    shifted = _shift(ing, lblen, nflen)
    ok = ipaddress.IPv6Address(egr) != shifted
    return ok, (f"ingress DA.Argument is zero; egress DA {egr} "
                f"{'shows no' if ok else 'shows a'} uSID shift "
                f"(a shift would have produced {shifted})")


def destination_changed_to(pr, expected):
    got = pr["evolution"]["outer_dst"][1]
    return _ok(got) and got == expected, \
        f"egress DA {_render(got)} (expected {expected})"


def hop_limit_decremented(pr, delta):
    got = pr["evolution"]["hop_limit_delta"]
    return _ok(got) and got == delta, \
        f"hop limit delta {_render(got)} (expected {delta})"


def srh_transition(pr, spec):
    """`spec` requires `ingress` and `egress` ('present'/'absent') and may
    carry an `sl_delta`. A missing or misspelled key is a configuration
    error and fails closed rather than raising a bare KeyError."""
    if not isinstance(spec, dict):
        return False, f"srh expectation must be a mapping, got {type(spec).__name__}"
    for key in ("ingress", "egress"):
        if key not in spec:
            return False, f"srh expectation is missing required key '{key}'"
        if spec[key] not in ("present", "absent"):
            return False, (f"srh.{key} must be 'present' or 'absent', "
                           f"got {spec[key]!r}")

    evo = pr["evolution"]
    ing_srh, egr_srh = evo["srh_ingress"], evo["srh_egress"]

    # An SRH that differed across packets has no single presence state.
    if not _ok(ing_srh) or not _ok(egr_srh):
        return False, (f"SRH varied across the probe's packets "
                       f"(ingress {_render(ing_srh)}, egress {_render(egr_srh)})")

    ing = "present" if ing_srh else "absent"
    egr = "present" if egr_srh else "absent"
    ok = ing == spec["ingress"] and egr == spec["egress"]
    msg = f"SRH {ing}->{egr} (expected {spec['ingress']}->{spec['egress']})"

    if "sl_delta" in spec:
        got = evo["sl_delta"]
        ok = ok and _ok(got) and got == spec["sl_delta"]
        msg += f"; SL delta {_render(got)} (expected {spec['sl_delta']})"
    return ok, msg


def payload_transition(pr, mode):
    evo = pr["evolution"]
    identical, decapsulated = evo["payload_identical"], evo["decapsulated"]
    if mode not in ("preserved", "decapsulated"):
        return False, (f"unknown payload mode {mode!r} "
                       f"(expected 'preserved' or 'decapsulated')")
    if not _ok(identical) or not _ok(decapsulated):
        return False, (f"payload evolution varied across the probe's packets "
                       f"(identical {_render(identical)}, "
                       f"decapsulated {_render(decapsulated)})")
    if mode == "preserved":
        ok = identical and not decapsulated       # transit, outer kept
    else:
        ok = identical and decapsulated           # outer/SRH removed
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