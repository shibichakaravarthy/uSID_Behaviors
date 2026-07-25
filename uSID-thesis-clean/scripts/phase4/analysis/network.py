"""analysis/network.py — Dimension 4: Network Characteristics.

How well the network delivers while executing the program:
  hop_count             — observed router hops vs the unconstrained IGP
                          shortest path (from Phase 1 knowledge)
  determinism           — share of probes on the modal path
  path_stability        — probe run split into windows; share of windows
                          whose modal path equals the run modal path
  forwarding_consistency— share of probes on an acceptable expected path
                          (from validation.py)
  rtt / jitter / loss   — ping statistics (jitter reported two ways: ping
                          mdev and RFC3550-style mean absolute difference
                          of consecutive RTTs)
  packet_size_rtt       — RTT and loss per ICMPv6 payload size from the
                          packet-size sweep (ping_tests in the manifest)
  one_way_delay         — origin capture → delivery capture per probe
                          (valid because Containerlab containers share the
                          host clock)
  baseline              — the unsteered IGP reference ping (headend →
                          egress-PE loopback) the steered RTT is scored
                          against
  throughput            — iperf3, when collected
"""

import json
from collections import Counter
from pathlib import Path

from analysis import median_iqr, modal, router_path
from common import read_json

STABILITY_WINDOWS = 3


def _jitter_mean_abs_diff(replies: list[dict]) -> float | None:
    rtts = [r["rtt_ms"] for r in sorted(replies, key=lambda r: r["seq"])]
    if len(rtts) < 2:
        return None
    return sum(abs(b - a) for a, b in zip(rtts, rtts[1:])) / (len(rtts) - 1)


def analyze(state: dict, observations: dict, validation: dict,
            raw_dir: Path) -> dict:
    results = {}
    for journey_id, observed in observations["journeys"].items():
        journey = state["expected_journeys"][journey_id]
        traffic = observed["traffic"]
        manifest = read_json(raw_dir / journey_id /
                             "collection_manifest.json")

        paths = [tuple(router_path(p, traffic)) for p in observed["probes"]]
        modal_path = modal(paths)
        determinism = (paths.count(modal_path) / len(paths)) if paths else 0

        # stability: window the probes in send order
        stable_windows = 0
        if paths:
            size = max(1, len(paths) // STABILITY_WINDOWS)
            windows = [paths[i:i + size]
                       for i in range(0, len(paths), size)][:STABILITY_WINDOWS]
            stable_windows = sum(modal(w) == modal_path for w in windows)
            stability = stable_windows / len(windows)
        else:
            stability = 0

        delays_us = []
        loss_last_seen = Counter()
        for probe in observed["probes"]:
            first, last = probe["hops"][0], probe["hops"][-1]
            if (first["node"] == traffic["src_host"]
                    and last["node"] == traffic["dst_host"]):
                delays_us.append((last["t_in"] - first["t_out"]) * 1e6)
            if not probe["completed"]:
                loss_last_seen[probe["path"][-1] if probe["path"]
                               else "unseen"] += 1

        ping = manifest.get("ping") or {}
        ping_tests = manifest.get("ping_tests", [])
        baseline = manifest.get("baseline")
        throughput = None
        iperf_path = raw_dir / journey_id / "iperf.json"
        if iperf_path.exists():
            try:
                iperf = json.loads(iperf_path.read_text())
                throughput = {
                    "bits_per_second": iperf["end"]["sum_received"][
                        "bits_per_second"]}
            except (ValueError, KeyError):
                throughput = {"error": "unparseable iperf3 output"}

        observed_hops = len(modal_path) if modal_path else None
        igp_hops = journey["igp_shortest"]["hops"]
        results[journey_id] = {
            "hop_count": {
                "observed_modal": observed_hops,
                "igp_shortest": igp_hops,
                "detour_hops": (observed_hops - igp_hops
                                if observed_hops and igp_hops else None)},
            "determinism": {"modal_path": list(modal_path or ()),
                            "modal_share": round(determinism, 4),
                            "distinct_paths": len(set(paths))},
            "path_stability": {"windows": STABILITY_WINDOWS,
                               "stable_share": round(stability, 4)},
            "forwarding_consistency": {
                "match_ratio": validation["journeys"][journey_id][
                    "summary"]["path_match"]},
            "rtt_ms": ping.get("rtt_ms"),
            "rtt_series": ping.get("replies", []),
            "packet_size_rtt": [
                {"packet_size": p["packet_size"],
                 "rtt_ms": p.get("rtt_ms"),
                 "loss_pct": p.get("loss_pct")}
                for p in ping_tests],
            "jitter_ms": {
                "ping_mdev": (ping.get("rtt_ms") or {}).get("mdev"),
                "mean_abs_consecutive_diff": _jitter_mean_abs_diff(
                    ping.get("replies", []))},
            "one_way_delay_us": median_iqr(delays_us),
            "packet_loss": {
                "transmitted": ping.get("transmitted"),
                "received": ping.get("received"),
                "loss_pct": ping.get("loss_pct"),
                "last_seen_at": dict(loss_last_seen)},
            "baseline": ({"from": baseline["from"], "to": baseline["to"],
                          "rtt_ms": baseline.get("rtt_ms"),
                          "loss_pct": baseline.get("loss_pct"),
                          **({"note": baseline["note"]}
                             if "note" in baseline else {})}
                         if baseline else None),
            "throughput": throughput,
        }
    return results
