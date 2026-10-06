"""Summary statistics with explicit undefined results.

Every function returns ``None`` where the statistic is mathematically
undefined, and never ``0``. A standard deviation of 0 means "these values were
identical"; ``None`` means "there were not enough values to compute one". A
pipeline that returns 0 for both reports a single run as perfectly repeatable.
"""

from __future__ import annotations

import math
import statistics as _stdlib
from typing import Any, Iterable, Sequence


def _clean(values: Iterable[float]) -> list[float]:
    """Numeric values only; None and non-finite entries are excluded and counted
    by :func:`describe` rather than silently coerced."""
    out = []
    for value in values:
        if value is None or isinstance(value, bool):
            continue
        if isinstance(value, (int, float)) and math.isfinite(value):
            out.append(float(value))
    return out


def mean(values: Iterable[float]) -> float | None:
    data = _clean(values)
    return sum(data) / len(data) if data else None


def sample_stddev(values: Iterable[float]) -> float | None:
    """Undefined for fewer than two observations."""
    data = _clean(values)
    if len(data) < 2:
        return None
    mu = sum(data) / len(data)
    return math.sqrt(sum((v - mu) ** 2 for v in data) / (len(data) - 1))


def coefficient_of_variation(values: Iterable[float]) -> float | None:
    """Undefined for fewer than two observations or a zero mean."""
    sigma = sample_stddev(values)
    mu = mean(values)
    if sigma is None or mu is None or math.isclose(mu, 0.0, abs_tol=1e-12):
        return None
    return sigma / abs(mu)


def median(values: Iterable[float]) -> float | None:
    data = _clean(values)
    return _stdlib.median(data) if data else None


def quartiles(values: Iterable[float]) -> tuple[float, float, float] | None:
    """``(Q1, median, Q3)`` by linear interpolation; ``None`` below two values.

    A single observation has a median but no spread, and reporting Q1 = Q3 =
    the value would draw a box of zero width that a reader would read as
    "measured to be identical" rather than "measured once".
    """
    data = sorted(_clean(values))
    if len(data) < 2:
        return None

    def at(fraction: float) -> float:
        position = fraction * (len(data) - 1)
        low = int(math.floor(position))
        high = min(low + 1, len(data) - 1)
        return data[low] + (position - low) * (data[high] - data[low])

    return at(0.25), at(0.5), at(0.75)


def describe(values: Iterable[float]) -> dict[str, Any]:
    """N, mean, median, stddev, min, max, range, CV — undefined entries as None.

    ``n_excluded`` records how many inputs were not numeric or not finite, so a
    caller can tell a clean sample from a filtered one.
    """
    raw = list(values)
    data = _clean(raw)
    if not data:
        return {"N": 0, "n_excluded": len(raw), "mean": None, "median": None,
                "stddev": None, "min": None, "max": None, "range": None, "CV": None}
    return {
        "N": len(data), "n_excluded": len(raw) - len(data),
        "mean": mean(data), "median": median(data), "stddev": sample_stddev(data),
        "min": min(data), "max": max(data), "range": max(data) - min(data),
        "CV": coefficient_of_variation(data),
    }


def agreement_ratio(values: Sequence[Any]) -> float | None:
    """Fraction of observations equal to the modal value. Undefined when empty.

    Used for run-level consistency: how many runs of a condition produced the
    most common answer. This is a property of the whole sample, not a comparison
    against an arbitrarily chosen reference run.
    """
    if not values:
        return None
    counts: dict[Any, int] = {}
    for value in values:
        counts[value] = counts.get(value, 0) + 1
    return max(counts.values()) / len(values)
