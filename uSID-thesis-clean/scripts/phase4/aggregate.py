"""aggregate.py — Metric Aggregator: metrics.json + weights.json → summary.json.

Produces the two headline indicators — both COMPOSITE INDICATORS PROPOSED
IN THIS THESIS, not standard SRv6 metrics:

  Execution Cost               (higher = more work per delivered packet)
  Overall Network Performance  (higher = better delivery)

Recipe, deliberately transparent: every contributing metric is normalized
to [0,1] against an explicitly stated reference (weights.json names each
one), then combined as an equal-weighted mean. summary.json stores raw
value, reference, normalized value and weight for every component — the
components are the result, the composite is the abstract of it.
"""

from pathlib import Path

# pyrefly: ignore [missing-import]
from common import log, provenance, read_json, write_json

# analysis weights live with Phase 4 (this directory)
WEIGHTS_PATH = Path(__file__).resolve().parent / "weights.json"


def _clamp(value: float) -> float:
    return max(0.0, min(1.0, value))


def _weighted_mean(components: dict) -> float | None:
    usable = [(c["normalized"], c["weight"]) for c in components.values()
              if c["normalized"] is not None]
    if not usable:
        return None
    total = sum(weight for _, weight in usable)
    return sum(value * weight for value, weight in usable) / total


def _execution_cost(m: dict, cfg: dict, hops: int) -> dict:
    """The five normalized cost components for one journey (higher = more
    work): Behavior Count, SID Shift Count, Header Overhead, Relative
    Forwarding Latency, Execution Complexity — each mapped to [0,1]
    against its stated reference, then equal-weight averaged."""
    behavior = m["behavior"]["behavior_count"]["modal"] or 0
    overhead = m["execution"]["header_overhead"]
    shifts = m["execution"]["sid_shift_count"]["modal"] or 0
    complexity = m["execution"]["execution_complexity"]["modal"] or 0
    latency_ratio = m["execution"]["relative_forwarding_latency"][
        "srv6_vs_transit_ratio"]
    cap = cfg["latency_ratio_cap"]

    def component(name, raw, normalized):
        return {"raw": raw, "normalized": normalized,
                "weight": cfg["components"][name]["weight"],
                "reference": cfg["components"][name]["reference"]}

    return {
        "behavior_count_norm": component(
            "behavior_count_norm", behavior,
            _clamp(behavior / hops) if hops else None),
        "sid_shift_norm": component(
            "sid_shift_norm", shifts,
            _clamp(shifts / hops) if hops else None),
        "header_overhead_norm": component(
            "header_overhead_norm",
            overhead["added_bytes_modal"],
            _clamp(overhead["added_bytes_modal"]
                   / overhead["uncompressed_equivalent_added_bytes"])
            if overhead["added_bytes_modal"] is not None else None),
        "latency_norm": component(
            "latency_norm", latency_ratio,
            _clamp(latency_ratio / cap)
            if latency_ratio is not None else None),
        "complexity_norm": component(
            "complexity_norm", complexity,
            _clamp(complexity / (2 * hops)) if hops else None),
    }


def _network_performance(m: dict, cfg: dict) -> dict:
    """Normalized goodness components for one journey (higher = better)."""
    net = m["network"]
    rtt = (net["rtt_ms"] or {}).get("avg")
    mdev = (net["rtt_ms"] or {}).get("mdev")
    baseline = net["baseline"] or {}
    baseline_rtt = (baseline.get("rtt_ms") or {}).get("avg")
    baseline_mdev = (baseline.get("rtt_ms") or {}).get("mdev")
    loss_pct = net["packet_loss"]["loss_pct"]
    observed = net["hop_count"]["observed_modal"]
    igp = net["hop_count"]["igp_shortest"]
    throughput = net["throughput"]

    def component(name, raw, normalized):
        return {"raw": raw, "normalized": normalized,
                "weight": cfg["components"][name]["weight"],
                "reference": cfg["components"][name]["reference"]}

    jitter_score = None
    if baseline_mdev is not None and mdev is not None:
        jitter_score = 1.0 if mdev == 0 else _clamp(baseline_mdev / mdev)

    return {
        "rtt_score": component(
            "rtt_score", rtt,
            _clamp(baseline_rtt / rtt)
            if rtt and baseline_rtt is not None else None),
        "jitter_score": component("jitter_score", mdev, jitter_score),
        "loss_score": component(
            "loss_score", loss_pct,
            _clamp(1 - loss_pct / 100) if loss_pct is not None else None),
        "hop_efficiency": component(
            "hop_efficiency", observed,
            _clamp(igp / observed) if observed and igp else None),
        "determinism": component(
            "determinism", net["determinism"]["modal_share"],
            _clamp(net["determinism"]["modal_share"])),
        "path_stability": component(
            "path_stability", net["path_stability"]["stable_share"],
            _clamp(net["path_stability"]["stable_share"])),
        "forwarding_consistency": component(
            "forwarding_consistency",
            net["forwarding_consistency"]["match_ratio"],
            _clamp(net["forwarding_consistency"]["match_ratio"])),
        "throughput_score": component(
            "throughput_score",
            throughput.get("bits_per_second") if throughput else None,
            _clamp(throughput["bits_per_second"]
                   / cfg["throughput_reference_bps"])
            if throughput and "bits_per_second" in throughput else None),
    }


def aggregate(metrics: dict, out_path: Path) -> dict:
    weights = read_json(WEIGHTS_PATH)
    summary = {
        "provenance": provenance("aggregate.py"),
        "framing": ("Execution Cost is a composite indicator proposed in "
                    "this thesis and is computed as the equal-weighted "
                    "mean of normalized execution metrics (Behavior Count, "
                    "SID Shift Count, Header Overhead, Relative Forwarding "
                    "Latency, Execution Complexity — each normalized to "
                    "[0,1]). Overall Network Performance is likewise a "
                    "composite indicator proposed in this thesis. Neither "
                    "is a standard SRv6 metric; read them together with "
                    "their components, never alone."),
        "weights_used": weights,
        "journeys": {},
    }
    for journey_id, m in metrics["journeys"].items():
        hops = m["network"]["hop_count"]["observed_modal"] or 0
        cost_components = _execution_cost(m, weights["execution_cost"], hops)
        perf_components = _network_performance(
            m, weights["network_performance"])
        summary["journeys"][journey_id] = {
            "execution_cost": {
                "value": _weighted_mean(cost_components),
                "components": cost_components},
            "overall_network_performance": {
                "value": _weighted_mean(perf_components),
                "components": perf_components},
        }
        log.info("aggregate[%s]: execution cost %.3f, network performance "
                 "%.3f", journey_id,
                 summary["journeys"][journey_id]["execution_cost"]["value"],
                 summary["journeys"][journey_id][
                     "overall_network_performance"]["value"])
    write_json(out_path, summary)
    return summary
