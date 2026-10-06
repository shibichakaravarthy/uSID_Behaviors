"""Execution-event metrics — one definition each.

PTD and STC must share a field set or they describe different things. Both are
defined here over the SAME list of observed, comparable fields, which the
packet-state model supplies. A field that could not be compared (because the
two observations are of different header layers) is excluded from BOTH the
numerator and the denominator, and counted separately.
"""

from __future__ import annotations

from typing import Any, Iterable, Sequence


def packet_transformation_density(changed: Sequence[str],
                                  unchanged: Sequence[str]) -> float | None:
    """PTD = N_changed / N_observed.

    Undefined (``None``) when no field could be compared. Returning 0.0 there
    would assert that nothing changed, which is not what was observed.
    """
    observed = len(changed) + len(unchanged)
    if observed == 0:
        return None
    return len(changed) / observed


def state_transition_count(changed: Sequence[str]) -> int:
    """STC contribution of one event: the number of comparable fields that
    differed. Summed across events for a run-level STC."""
    return len(changed)


def run_state_transition_count(events: Iterable[dict[str, Any]]) -> int:
    return sum(state_transition_count(e.get("changed_fields") or []) for e in events)


def delta(before: Any, after: Any, comparable: bool = True) -> float | None:
    """after - before, or ``None`` where the difference is not defined.

    ``comparable=False`` is passed when the two observations refer to different
    logical headers (an encapsulation or decapsulation happened across this
    node). Their numeric difference exists but means nothing, so it is not
    reported as a delta.
    """
    if not comparable:
        return None
    if isinstance(before, bool) or isinstance(after, bool):
        return None
    if not isinstance(before, (int, float)) or not isinstance(after, (int, float)):
        return None
    return float(after) - float(before)
