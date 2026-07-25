"""analysis/execution.py — Dimension 3: Execution Characteristics.

Cost of executing the SRv6 program:
  header_overhead     — bytes added by encapsulation (measured at the
                        headend) vs the original packet, and vs what a
                        classic uncompressed SRv6 SID list would have added
  sid_shift_count     — observed uN shifts per probe vs expected, plus the
                        per-hop record of which router shifted the DA
  execution_complexity— weighted operation sum (weights from weights.json,
                        one visible table: encap 2, shift 1, decap 2)
  relative_forwarding_latency
                      — inter-hop delay: arrival at the next hop minus
                        arrival at the current hop, attributed to the
                        current router (forwarding through it plus the
                        outgoing link), SRv6-executing routers vs plain
                        transit routers. CONTAINERLAB APPROXIMATION: veth
                        capture-point deltas on a shared host kernel,
                        never router processing time; reported median +
                        IQR + sample count only.
  policy_complexity   — configuration descriptors of the SRv6 program
                        itself (segments, micro-SIDs, SRH bytes); reported
                        for context, never scored into the composites

All measured values come from the observed probes; every expected value
(comparison references and the policy descriptors) is read from the
validation artifact, so this module never touches the Phase 1 model.
"""

from pathlib import Path

from analysis import median_iqr, modal
from common import read_json

# analysis weights live with Phase 4 (parent directory of analysis/)
WEIGHTS_PATH = Path(__file__).resolve().parents[1] / "weights.json"

SRV6_OPS = ("H.Encaps", "uN", "End.DX6", "unknown-rewrite")


def analyze(state: dict, observations: dict, validation: dict,
            raw_dir: Path) -> dict:
    weights = read_json(WEIGHTS_PATH)["complexity_weights"]
    results = {}
    for journey_id, observed in observations["journeys"].items():
        # Expected values (comparison references + programmed policy
        # descriptors) come from validation, not the Phase 1 model directly.
        vj = validation["journeys"][journey_id]
        expected = vj["expected"]
        overhead_bytes, overhead_pct, shifts, complexities = [], [], [], []
        latency = {"srv6": [], "transit": [], "per_node": {}}
        shift_hops = None

        for probe in observed["probes"]:
            for hop in probe["hops"]:
                if hop["operation"] == "H.Encaps":
                    added = hop["len_out"] - hop["len_in"]
                    overhead_bytes.append(added)
                    overhead_pct.append(100 * added / hop["len_in"])
            # inter-hop delay: t_in(next) - t_in(current), attributed to
            # the current router (skip the two end hosts)
            for hop, nxt in zip(probe["hops"], probe["hops"][1:]):
                if hop["operation"] in ("origin", "delivery"):
                    continue
                delay_us = (nxt["t_in"] - hop["t_in"]) * 1e6
                kind = ("srv6" if hop["operation"] in SRV6_OPS
                        else "transit")
                latency[kind].append(delay_us)
                latency["per_node"].setdefault(
                    hop["node"], []).append(delay_us)
            shifts.append(sum(h["operation"] == "uN" for h in probe["hops"]))
            complexities.append(sum(weights.get(h["operation"], 0)
                                    for h in probe["hops"]))

        # per-hop shift record from the first probe with the modal count
        modal_shifts = modal(shifts)
        for probe, count in zip(observed["probes"], shifts):
            if count == modal_shifts:
                shift_hops = [{"node": h["node"],
                               "sid_shift": h["operation"] == "uN"}
                              for h in probe["hops"]
                              if h["operation"] not in ("origin", "delivery")]
                break

        srv6_stats = median_iqr(latency["srv6"])
        transit_stats = median_iqr(latency["transit"])
        ratio = None
        if srv6_stats and transit_stats and transit_stats["median"] > 0:
            ratio = srv6_stats["median"] / transit_stats["median"]

        uncompressed_added = 40 + expected[
            "uncompressed_equivalent_srh_bytes"]
        added_modal = modal(overhead_bytes)
        results[journey_id] = {
            "header_overhead": {
                "added_bytes_modal": added_modal,
                "added_pct": median_iqr(overhead_pct),
                "expected_added_bytes": expected["encap_bytes"],
                "uncompressed_equivalent_added_bytes": uncompressed_added,
                "compression_saving_bytes": (
                    uncompressed_added - added_modal
                    if added_modal is not None else None)},
            "sid_shift_count": {
                "modal": modal_shifts, "per_probe": shifts,
                "per_hop": shift_hops or [],
                "expected": expected["shifts"],
                "match_ratio": vj["summary"]["shift_match"]},
            "execution_complexity": {
                "modal": modal(complexities), "weights": weights},
            "relative_forwarding_latency": {
                "containerlab_approximation": True,
                "definition": ("t_in(next hop) - t_in(current hop), "
                               "attributed to the current router"),
                "note": ("veth capture-point deltas on a shared host "
                         "kernel — not router processing time"),
                "srv6_hops_us": srv6_stats,
                "transit_hops_us": transit_stats,
                "srv6_vs_transit_ratio": ratio,
                "per_node_us": {node: median_iqr(vals) for node, vals
                                in sorted(latency["per_node"].items())}},
            # configuration descriptors of the programmed policy, not a
            # measurement — reported for context, never scored
            "policy_complexity": {
                "source": "configuration (programmed policy)",
                "segments": expected["srh_segments"],
                "micro_sids": expected["micro_sids"],
                "srh_bytes": expected["srh_bytes"],
                "behaviors_programmed": expected["behaviors"]},
        }
    return results
