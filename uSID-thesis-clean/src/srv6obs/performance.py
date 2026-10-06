"""Performance summaries for packet execution timing."""

from __future__ import annotations

import math
from typing import Iterable


def compute_rtt_summary(values: Iterable[float]) -> dict[str, float]:
    values = list(values)
    if not values:
        return {"mean_rtt": 0.0, "sample_stddev": 0.0, "ipdv_mean": 0.0}

    mean = sum(values) / len(values)
    if len(values) == 1:
        stddev = 0.0
    else:
        stddev = math.sqrt(sum((v - mean) ** 2 for v in values) / (len(values) - 1))

    ipdv = []
    for prev, current in zip(values, values[1:]):
        ipdv.append(abs(current - prev))
    ipdv_mean = (sum(ipdv) / len(ipdv)) if ipdv else 0.0

    return {
        "mean_rtt": mean,
        "sample_stddev": stddev,
        "ipdv_mean": ipdv_mean,
    }
