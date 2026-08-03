"""analysis/behavior.py — Dimension 1: Behavior Characteristics.

Metrics (per journey):
  behavior_count      — SRv6 endpoint operations executed per probe
                        (H.Encaps + uN shifts + decap); modal + per-probe
                        + per-node breakdown (which router ran which op)
  behavior_sequence   — the ordered (node, operation) chain; modal, plus
                        PASS/FAIL against the expected waypoint chain
  behavior_diversity  — how many different SRv6 behaviors appear (unique
                        operation count + per-operation frequency; the
                        distinct/total ratio is kept as a secondary field)
  execution_timeline  — when every operation occurred: the representative
                        (modal-chain) probe's hops in capture order, with
                        hop index and time relative to the first hop
  execution_order     — share of probes whose observed sequence equals the
                        expected waypoint chain (from validation.py)
"""

from collections import Counter
from pathlib import Path

from analysis import modal
from validate import BEHAVIOR_OPS


def analyze(state: dict, observations: dict, validation: dict,
            raw_dir: Path) -> dict:
    results = {}
    for journey_id, observed in observations["journeys"].items():
        # Behavior characterization needs at least one probe. Zero probes
        # means the collect stage captured no traffic for this journey
        # (lab unreachable, ping failed, or empty capture) — surface that
        # explicitly instead of failing later with a cryptic StopIteration.
        if not observed["probes"]:
            raise RuntimeError(
                f"journey {journey_id!r}: no probes collected — nothing to "
                f"characterize. Check the collect stage / "
                f"raw/{journey_id}/collection_manifest.json.")

        # The expected chain comes from validation (the comparison
        # artifact), so behaviour analysis never reads the Phase 1 model.
        expected_behaviors = validation["journeys"][journey_id][
            "expected_behaviors"]
        expected_chain = [tuple(step) for step in expected_behaviors]

        sequences, counts, ratios, chains = [], [], [], []
        for probe in observed["probes"]:
            sequence = [(h["node"], h["operation"]) for h in probe["hops"]
                        if h["operation"] in BEHAVIOR_OPS]
            sequences.append(tuple(sequence))
            counts.append(len(sequence))
            kinds = {op for _, op in sequence}
            ratios.append(len(kinds) / len(sequence) if sequence else 0)
            chains.append(tuple((h["node"], h["operation"])
                                for h in probe["hops"]))

        summary = validation["journeys"][journey_id]["summary"]
        modal_sequence = modal(sequences) or ()
        per_node = Counter(modal_sequence)
        frequency = Counter(op for _, op in modal_sequence)

        # representative probe: the first whose full hop chain is the modal
        # chain — its capture timestamps become the execution timeline
        modal_chain = modal(chains)
        rep = next((p for p, c in zip(observed["probes"], chains)
                    if c == modal_chain), None)
        if rep is None:
            raise RuntimeError(
                f"journey {journey_id!r}: modal chain not found among "
                f"probes (probes={len(observed['probes'])}, "
                f"chains={len(chains)}, modal_chain={modal_chain!r}) — "
                f"this should be unreachable when probes exist and "
                f"indicates a logic error in chain construction.")
        t0 = rep["hops"][0]["t_in"]
        timeline = [{"hop": i,
                     "t_rel_us": round((h["t_in"] - t0) * 1e6, 1),
                     "node": h["node"],
                     "operation": h["operation"],
                     "is_behavior": h["operation"] in BEHAVIOR_OPS}
                    for i, h in enumerate(rep["hops"])]

        results[journey_id] = {
            "behavior_count": {"modal": modal(counts),
                               "per_probe": counts,
                               "per_node": [{"node": node, "operation": op,
                                             "count": count}
                                            for (node, op), count
                                            in per_node.items()],
                               "expected": len(expected_behaviors)},
            "behavior_sequence": {
                "modal": [list(step) for step in modal_sequence],
                "expected": [list(step) for step in expected_chain],
                "sequence_match": ("PASS" if list(modal_sequence)
                                   == expected_chain else "FAIL"),
                "distinct_sequences": len(set(sequences))},
            "behavior_diversity": {
                "unique_behaviors": len(frequency),
                "frequency": dict(frequency),
                "ratio": round(modal(ratios) or 0, 4),
                "distinct_operations": sorted(
                    {op for seq in sequences for _, op in seq})},
            "execution_timeline": {
                "probe_id": rep["probe_id"],
                "hops": timeline},
            "execution_order": {"match_ratio": summary["behavior_match"]},
        }
    return results
