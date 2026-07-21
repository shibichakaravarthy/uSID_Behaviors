"""verify.py — VERIFY stage.

Applies the RFC checks declared in each probe's `expect:` block, using
the reusable functions in checks.py, and derives the verdict. The verdict
is a CONSEQUENCE of the observed packet evolution — not a separate
measurement. verify.py never touches pcaps; it reads only the
characterization and the behavior file, so the judgment is fully
traceable to the description characterize.py produced.

Whenever a probe was observed at egress, a `packet_consistency` check is
added automatically: if the evolution differed across the repeated probes
it FAILs, so non-deterministic behaviour cannot be reported as VERIFIED.

    NOT_INSTALLED   the behavior did not program on this platform
    VERIFIED        installed, and every declared check passed
    MISMATCH        installed, but at least one check failed
"""

from . import checks

# maps an `expect:` key to (check function, how to read its parameter)
_DISPATCH = {
    "destination":     (checks.destination_changed_to, lambda e: e["destination"]),
    "hop_limit_delta": (checks.hop_limit_decremented,  lambda e: e["hop_limit_delta"]),
    "srh":             (checks.srh_transition,          lambda e: e["srh"]),
    "payload":         (checks.payload_transition,      lambda e: e["payload"]),
    "forwarded":       (checks.forwarded,               lambda e: e["forwarded"]),
    "complete":        (checks.pair_completeness,       lambda e: e["complete"]),
}


def _run_probe(probe, pr) -> dict:
    expect = probe["expect"]
    results = {}
    for key, (fn, param) in _DISPATCH.items():
        if key in expect:
            ok, msg = fn(pr, param(expect))
            results[fn.__name__] = {"result": "PASS" if ok else "FAIL",
                                    "detail": msg}
    # automatic: was the observed behaviour repeatable across probes?
    if pr["matched_pairs"] > 0:
        c = pr["evolution"].get("consistent", True)
        results["packet_consistency"] = {
            "result": "PASS" if c else "FAIL",
            "detail": (f"identical evolution across {pr['matched_pairs']} "
                       f"packets" if c
                       else "evolution DIFFERED across repeated packets")}
    return results


def verify(behavior, characterization: dict, installed: bool) -> dict:
    probes = {p["name"]: p for p in behavior["probes"]}
    per_probe, all_pass = {}, True

    for name, pr in characterization.items():
        results = _run_probe(probes[name], pr)
        passed = bool(results) and all(r["result"] == "PASS"
                                       for r in results.values())
        all_pass = all_pass and passed
        per_probe[name] = {"checks": results, "passed": passed}

    if not installed:
        verdict = "NOT_INSTALLED"
    elif characterization and all_pass:
        verdict = "VERIFIED"
    else:
        verdict = "MISMATCH"

    return {"verdict": verdict, "probes": per_probe}
