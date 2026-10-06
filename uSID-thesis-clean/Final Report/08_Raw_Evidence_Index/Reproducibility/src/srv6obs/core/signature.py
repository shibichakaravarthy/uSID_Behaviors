"""Run-level execution signature.

A run's execution signature is the ordered sequence of (node, observed
transformation) pairs that its packets were seen to undergo. It is a property
of the RUN, taken as the modal sequence across all correctly correlated packets
in it, and reported alongside how many packets agreed.

Taking one arbitrary packet to stand for the run — the first key in insertion
order, as the repeatability analysis previously did — measures whether that one
packet behaved the same way, which is not the same question and can be stable
while the run as a whole is not.

Shared between Experiment 2 (does program structure determine the signature?)
and Experiment 5 (is the signature reproducible across runs?), because in both
it means the same thing.
"""

from __future__ import annotations

import collections
from typing import Any, Sequence

from srv6obs.core import statistics as _statistics


def _packet_sequences(events: Sequence[dict[str, Any]]) -> list[tuple]:
    by_packet: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
    for event in events:
        by_packet[event.get("packet_correlation_id", "")].append(event)
    sequences = []
    for group in by_packet.values():
        ordered = sorted(group, key=lambda e: e.get("execution_order") or 0)
        sequences.append(tuple((e.get("node"), e.get("observed_transition")) for e in ordered))
    return sequences


def execution_signature(events: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """The run's signature, with the evidence for how representative it is.

    ``None`` signature where there are no events — not an empty one, which
    would compare equal to another empty one and read as agreement.
    """
    sequences = _packet_sequences(events)
    if not sequences:
        return {"signature": None, "packets": 0, "distinct_signatures": 0,
                "modal_share": None, "length": None}
    counts = collections.Counter(sequences)
    modal, modal_count = counts.most_common(1)[0]
    return {
        "signature": [{"node": node, "observed_transition": transition}
                      for node, transition in modal],
        "packets": len(sequences),
        "distinct_signatures": len(counts),
        "modal_share": modal_count / len(sequences),
        "modal_count": modal_count,
        "length": len(modal),
    }


def signature_key(signature: dict[str, Any]) -> tuple | None:
    """A hashable form of a run's signature, for cross-run comparison."""
    if not signature or signature.get("signature") is None:
        return None
    return tuple((step["node"], step["observed_transition"])
                 for step in signature["signature"])


def cross_run_consistency(signatures: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """How far the runs of one condition agree on their execution signature.

    Agreement is measured against the whole sample — the share of runs carrying
    the modal signature — rather than against whichever run happened to be
    first. A run whose signature could not be built is counted as
    undetermined and is never silently treated as agreeing.
    """
    keys = [signature_key(s) for s in signatures]
    determined = [k for k in keys if k is not None]
    if not determined:
        return {"runs": len(keys), "runs_with_signature": 0,
                "distinct_signatures": 0, "agreement": None,
                "modal_signature": None, "undetermined_runs": len(keys)}
    counts = collections.Counter(determined)
    modal, modal_count = counts.most_common(1)[0]
    return {
        "runs": len(keys),
        "runs_with_signature": len(determined),
        "undetermined_runs": len(keys) - len(determined),
        "distinct_signatures": len(counts),
        # Share of the runs that HAVE a signature which carry the modal one.
        "agreement": _statistics.agreement_ratio(determined),
        "modal_signature": [{"node": n, "observed_transition": t} for n, t in modal],
        "modal_run_count": modal_count,
        "signature_variants": [
            {"signature": [{"node": n, "observed_transition": t} for n, t in key],
             "runs": count}
            for key, count in counts.most_common()
        ],
    }
