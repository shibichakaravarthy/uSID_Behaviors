"""Simple metrics for the execution-event research model.

Each function is deliberately small and explicit so the metric logic is easy to
review and reproducible from a normalized execution-event dataset.
"""

from __future__ import annotations

import math
from typing import Iterable


def mean(values: Iterable[float]) -> float:
    """Return the arithmetic mean.

    Input: an iterable of numeric observations.
    Output: the mean value, or 0.0 for an empty input.
    """
    data = list(values)
    if not data:
        return 0.0
    return sum(data) / len(data)


def sample_stddev(values: Iterable[float]) -> float:
    """Return the sample standard deviation.

    Input: numeric observations.
    Output: the sample standard deviation, or 0.0 for fewer than two values.
    """
    data = list(values)
    if len(data) < 2:
        return 0.0
    mu = mean(data)
    variance = sum((value - mu) ** 2 for value in data) / (len(data) - 1)
    return math.sqrt(variance)


def coefficient_of_variation(values: Iterable[float]) -> float:
    """Return the coefficient of variation, defined as sigma / mu.

    Input: numeric observations.
    Output: the sample CV, or 0.0 when the mean is zero or there are no values.
    """
    data = list(values)
    if not data:
        return 0.0
    mu = mean(data)
    if math.isclose(mu, 0.0, abs_tol=1e-12):
        return 0.0
    return sample_stddev(data) / abs(mu)


def packet_state_delta(before: dict, after: dict, field_name: str) -> float:
    """Return the change in a single packet state field.

    Input: before/after state dictionaries and a field name.
    Output: after minus before for the field, or 0.0 when the field is absent.
    """
    if field_name not in before and field_name not in after:
        return 0.0
    before_value = before.get(field_name, 0)
    after_value = after.get(field_name, 0)
    return float(after_value) - float(before_value)


def field_change_indicator(before: dict, after: dict, field_name: str) -> int:
    """Return 1 if a field changes between before and after, else 0.

    Input: before/after state dictionaries and a field name.
    Output: 1 or 0.
    """
    if field_name not in before and field_name not in after:
        return 0
    return 1 if before.get(field_name) != after.get(field_name) else 0


def packet_transformation_density(before: dict, after: dict) -> float:
    """Return the fraction of overlapping observed fields whose values differ.

    Input: before/after packet state dictionaries.
    Output: the ratio of changed fields over all observed fields.
    """
    keys = sorted(set(before) | set(after))
    if not keys:
        return 0.0

    changed = 0
    observed = 0
    for key in keys:
        if key not in before or key not in after:
            continue
        observed += 1
        if before[key] != after[key]:
            changed += 1
    if observed == 0:
        return 0.0
    return changed / observed


def state_transition_count(before: dict, after: dict) -> int:
    """Count the number of differing state fields.

    Input: before/after packet state dictionaries.
    Output: integer number of changed fields.
    """
    return sum(field_change_indicator(before, after, key) for key in sorted(set(before) | set(after)))


def transition_consistency(expected: Iterable[int], observed: Iterable[int]) -> float:
    """Return the ratio of matching transitions across two sequences.

    Input: expected and observed transition markers.
    Output: fraction of positions with the same value.
    """
    expected_list = list(expected)
    observed_list = list(observed)
    if not expected_list or not observed_list or len(expected_list) != len(observed_list):
        return 0.0
    matches = sum(1 for left, right in zip(expected_list, observed_list) if left == right)
    return matches / len(expected_list)
