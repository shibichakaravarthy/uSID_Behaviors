"""verification/invariants.py — the reusable invariant library.

Each invariant is a pure function

    (vector: characterized-vector dict, counters: dict, params: dict)
        -> (result, expected_str, observed_str)

result is PASS / FAIL / SKIP; SKIP means the evidence needed to decide is
unavailable (caps the verdict at PARTIALLY_VERIFIED — never silently
passes). expected.json references invariants by name + params, so adding
a behavior means composing these, not writing new verification code.
Phase 3 reuses the same library per-hop on composed network programs.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from common import FAIL, PASS, SKIP


def _fact(vector, name):
    return vector.get("facts", {}).get(name)


def _consistent(value):
    """Aggregated facts are single values when consistent across pairs."""
    return not (isinstance(value, dict) and "inconsistent" in value)


def pair_completeness(vector, counters, params):
    want, got = params["expected_pairs"], vector.get("matched_pairs", 0)
    return (PASS if got == want else FAIL,
            f"{want} ingress/egress pairs", f"{got} pairs "
            f"({vector.get('ingress_frames', 0)} ingress, "
            f"{vector.get('egress_frames', 0)} egress)")


def da_shift(vector, counters, params):
    if not vector.get("matched_pairs"):
        return SKIP, "DA shift observable", "no pairs to inspect"
    ok_shift = _fact(vector, "da_shift16_after_block32")
    da_after = _fact(vector, "da_after")
    want = params["expected_da"]
    ok = ok_shift is True and _consistent(da_after) and da_after == want
    return (PASS if ok else FAIL,
            f"16-bit shift after 32-bit block; DA -> {want}",
            f"shift_fact={ok_shift}, DA_after={da_after}")


def da_from_srh(vector, counters, params):
    if not vector.get("matched_pairs"):
        return SKIP, "DA from SRH observable", "no pairs to inspect"
    idx = _fact(vector, "da_equals_ingress_srh_segment")
    da_after = _fact(vector, "da_after")
    want = params["expected_da"]
    ok = idx is not None and _consistent(da_after) and da_after == want
    return (PASS if ok else FAIL,
            f"egress DA copied from SRH segment list ({want})",
            f"matched_segment_index={idx}, DA_after={da_after}")


def sa_unchanged(vector, counters, params):
    if not vector.get("matched_pairs"):
        return SKIP, "SA observable", "no pairs to inspect"
    v = _fact(vector, "sa_unchanged")
    return (PASS if v is True else FAIL, "source address unchanged", str(v))


def srh_state(vector, counters, params):
    if not vector.get("matched_pairs"):
        return SKIP, "SRH observable", "no pairs to inspect"
    got_in, got_out = _fact(vector, "srh_ingress"), _fact(vector,
                                                          "srh_egress")
    ok = got_in == params["ingress"] and got_out == params["egress"]
    return (PASS if ok else FAIL,
            f"SRH {params['ingress']} at ingress, "
            f"{params['egress']} at egress",
            f"{got_in} at ingress, {got_out} at egress")


def sl_delta(vector, counters, params):
    if not vector.get("matched_pairs"):
        return SKIP, "Segments Left observable", "no pairs to inspect"
    v = _fact(vector, "sl_delta")
    ok = _consistent(v) and v == params["delta"]
    return (PASS if ok else FAIL,
            f"Segments Left delta {params['delta']}", str(v))


def segment_list_unchanged(vector, counters, params):
    if not vector.get("matched_pairs"):
        return SKIP, "segment list observable", "no pairs to inspect"
    v = _fact(vector, "segment_list_unchanged")
    return (PASS if v is True else FAIL, "segment list unchanged", str(v))


def hl_delta(vector, counters, params):
    if not vector.get("matched_pairs"):
        return SKIP, "hop limit observable", "no pairs to inspect"
    v = _fact(vector, "hl_delta")
    ok = _consistent(v) and v == params["delta"]
    return (PASS if ok else FAIL,
            f"hop limit delta {params['delta']}", str(v))


def payload_identical(vector, counters, params):
    if not vector.get("matched_pairs"):
        return SKIP, "payload observable", "no pairs to inspect"
    v = _fact(vector, "payload_identical")
    return (PASS if v is True else FAIL,
            "inner packet byte-identical (no decap/re-encap)", str(v))


def counters_min_delta(vector, counters, params):
    rx = counters.get(params["rx_point"], {}).get("rx_delta")
    tx = counters.get(params["tx_point"], {}).get("tx_delta")
    if rx is None or tx is None:
        return (SKIP, "counter deltas available",
                f"missing counters for {params['rx_point']}/"
                f"{params['tx_point']}")
    ok = rx >= params["min_delta"] and tx >= params["min_delta"]
    return (PASS if ok else FAIL,
            f"rx({params['rx_point']}) and tx({params['tx_point']}) "
            f">= {params['min_delta']}",
            f"rx_delta={rx}, tx_delta={tx}")


def dropped(vector, counters, params):
    ingress = vector.get("ingress_frames", 0)
    pairs = vector.get("matched_pairs", 0)
    egress = vector.get("egress_frames", 0)
    ok = ingress >= params["min_ingress"] and \
        pairs == params["expected_pairs"] and egress == 0
    return (PASS if ok else FAIL,
            f">={params['min_ingress']} ingress, 0 egress (dropped)",
            f"{ingress} ingress, {egress} egress, {pairs} pairs")


INVARIANTS = {
    "pair_completeness": pair_completeness,
    "da_shift": da_shift,
    "da_from_srh": da_from_srh,
    "sa_unchanged": sa_unchanged,
    "srh_state": srh_state,
    "sl_delta": sl_delta,
    "segment_list_unchanged": segment_list_unchanged,
    "hl_delta": hl_delta,
    "payload_identical": payload_identical,
    "counters_min_delta": counters_min_delta,
    "dropped": dropped,
}
