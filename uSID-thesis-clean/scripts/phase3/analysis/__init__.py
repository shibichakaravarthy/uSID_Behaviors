"""analysis — the four analysis dimensions, one module per dimension.

Each module exposes  analyze(state, observations, validation, raw_dir)
→ {journey_id: metrics dict}  over the same three inputs: the journey
records (facts), the validation records (expected-vs-observed ratios) and
the collection manifests under raw_dir (ping/traceroute/iperf statistics).

run_all() executes the four dimensions, writes one JSON per dimension
(fine-grained traceability artifacts) and the merged metrics.json — the
single input for aggregation and all graph generation.
"""

import statistics
from collections import Counter
from pathlib import Path

from common import provenance, write_json

HOST_OPS = ("origin", "delivery")


def modal(values: list):
    """Most common value (ties broken by first occurrence); None if empty."""
    return Counter(values).most_common(1)[0][0] if values else None


def median_iqr(values: list) -> dict | None:
    """median + interquartile range: the reporting convention for every
    timing metric (single means hide the noise floor)."""
    if not values:
        return None
    ordered = sorted(values)
    q = statistics.quantiles(ordered, n=4) if len(ordered) > 1 else [
        ordered[0]] * 3
    return {"median": statistics.median(ordered),
            "q1": q[0], "q3": q[2], "n": len(ordered),
            "min": ordered[0], "max": ordered[-1]}


def router_path(probe: dict, traffic: dict) -> list[str]:
    """The observed path without the two end hosts."""
    return [n for n in probe["path"]
            if n not in (traffic["src_host"], traffic["dst_host"])]


def run_all(state: dict, observations: dict, validation: dict,
            raw_dir: Path, out_dir: Path) -> dict:
    from analysis import behavior, execution, network, packet

    dimensions = {
        "behavior": behavior.analyze(state, observations, validation, raw_dir),
        "packet": packet.analyze(state, observations, validation, raw_dir),
        "execution": execution.analyze(state, observations, validation, raw_dir),
        "network": network.analyze(state, observations, validation, raw_dir),
    }
    for name, result in dimensions.items():
        write_json(out_dir / f"{name}.json",
                   {"provenance": provenance(f"analysis/{name}.py"),
                    "journeys": result})

    metrics = {"provenance": provenance("analysis/__init__.py"),
               "journeys": {}}
    for journey_id in observations["journeys"]:
        metrics["journeys"][journey_id] = {
            name: result[journey_id] for name, result in dimensions.items()}
    write_json(out_dir / "metrics.json", metrics)
    return metrics
