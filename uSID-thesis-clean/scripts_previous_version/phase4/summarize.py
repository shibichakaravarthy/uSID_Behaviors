#!/usr/bin/env python3
"""summarize.py — Phase 4: per-program aggregates derived from the evidence.

    ARCHITECTURAL INVARIANT
    Every record in evidence_summary.json shall be reproducible exclusively
    from evidence.json.

That is a rule about the architecture, not a property of this module. Adding
a summary field that needs the Phase 1 configuration, observations.json, a
collection manifest or a capture violates it — and the violation is a design
error even when the field itself is correct, because it makes the canonical
record incomplete.

The rule is enforced by construction: this module opens exactly one file. It
is verified by regenerating the summary in a directory containing nothing but
evidence.json and diffing the result; see doc/phase4_evidence_extraction_review.md.

The reason is reproducibility. If a defect is found downstream, per-event
evidence survives and these aggregates can be regenerated from it; aggregates
could not be un-aggregated. That asymmetry is why the events are canonical and
this file is not.

The same admission rule applies as in extraction — nothing here compares
against an expectation, classifies an outcome or scores a cost. A modal path
and a distinct-path count are properties of what was observed; whether the
modal path was the intended one is Phase 5's question.

Usage:
    python3 summarize.py
    python3 summarize.py --output-dir DIR
"""

import argparse
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from paths import RESULTS_ROOT   # also wires Phase 3 onto sys.path

from analysis import median_iqr, modal
from common import log, read_json, write_json

PHASE = "Phase 4 — Evidence Extraction"
STABILITY_WINDOWS = 3

# Events at which the packet was seen to complete its journey.
COMPLETION_EVENTS = ("delivery", "decapsulation")


def by_probe(events: list) -> dict:
    """Events grouped by probe, each in observation order."""
    probes: dict[str, list] = {}
    for event in events:
        probes.setdefault(event["probe_id"], []).append(event)
    for chain in probes.values():
        chain.sort(key=lambda e: e["sequence"])
    return probes


def path_set(probes: dict) -> dict:
    """Distinct observed paths and how consistently they were taken.

    Node order comes from each probe's event sequence, so the path is a
    property of the evidence rather than a separately recorded field.
    """
    paths = [tuple(event["node"] for event in chain)
             for chain in probes.values()]
    if not paths:
        return {"modal_path": [], "modal_share": 0.0, "distinct_paths": 0,
                "paths": [], "stability": None}

    counts = Counter(paths)
    modal_path = modal(paths)

    # Stability: split the probes in observation order into windows and ask
    # how many windows took the same modal path as the run as a whole.
    size = max(1, len(paths) // STABILITY_WINDOWS)
    windows = [paths[i:i + size]
               for i in range(0, len(paths), size)][:STABILITY_WINDOWS]
    stable = sum(modal(window) == modal_path for window in windows)

    return {
        "modal_path": list(modal_path),
        "modal_share": round(counts[modal_path] / len(paths), 4),
        "distinct_paths": len(counts),
        "paths": [{"path": list(path), "probes": count}
                  for path, count in counts.most_common()],
        "stability": {"windows": len(windows),
                      "stable_windows": stable,
                      "stable_share": round(stable / len(windows), 4)},
    }


def transition_chain(probes: dict) -> dict:
    """The ordered event chain each probe produced."""
    chains = [tuple(event["event"] for event in chain)
              for chain in probes.values()]
    modal_chain = modal(chains) or ()
    return {"modal": list(modal_chain),
            "distinct_chains": len(set(chains)),
            "chains": [{"chain": list(chain), "probes": count}
                       for chain, count in Counter(chains).most_common()]}


def header_evolution(probes: dict, modal_path: list) -> list:
    """Per-hop header state along one probe that took the modal path.

    A representative rather than an average: header state is categorical, so
    a median of it would not describe any packet that actually existed.
    """
    for chain in probes.values():
        if [event["node"] for event in chain] != modal_path:
            continue
        evolution = []
        for event in chain:
            after = event["observed"]["after"]
            srh = after.get("srh") or {}
            evolution.append({
                "node": event["node"],
                "event": event["event"],
                "destination": after.get("destination"),
                "encapsulated": after.get("encapsulated"),
                "active_sid": after.get("active_sid"),
                "remaining_usids": after.get("remaining_usids"),
                "segments_left": srh.get("segments_left"),
            })
        return evolution
    return []


def measured_overhead(events: list) -> dict | None:
    """Bytes added where encapsulation was observed."""
    added = [event["observed"]["delta"].get("bytes")
             for event in events if event["event"] == "encapsulation"
             and event["observed"]["delta"].get("bytes") is not None]
    if not added:
        return None
    return {"added_bytes": median_iqr(added), "modal_added_bytes": modal(added)}


def timing(probes: dict) -> dict:
    """One-way and inter-hop timings, in microseconds.

    Containerlab containers share the host clock, so these deltas are
    comparable across capture points. They remain capture-point deltas, not
    router processing time — the caveat travels with the number.
    """
    one_way, inter_hop = [], []
    for chain in probes.values():
        first, last = chain[0], chain[-1]
        if first["timing"]["t_out"] and last["timing"]["t_in"]:
            one_way.append((last["timing"]["t_in"]
                            - first["timing"]["t_out"]) * 1e6)
        for event, following in zip(chain, chain[1:]):
            if event["timing"]["t_in"] and following["timing"]["t_in"]:
                inter_hop.append((following["timing"]["t_in"]
                                  - event["timing"]["t_in"]) * 1e6)
    return {
        "one_way_us": median_iqr(one_way),
        "inter_hop_us": median_iqr(inter_hop),
        "note": ("capture-point deltas on a shared host clock "
                 "(Containerlab); not router processing time"),
    }


def completion(probes: dict) -> dict:
    """How many probes were observed through to a completing event."""
    complete, last_seen = 0, Counter()
    for chain in probes.values():
        if any(event["event"] in COMPLETION_EVENTS for event in chain):
            complete += 1
        else:
            last_seen[chain[-1]["node"] if chain else "unseen"] += 1
    return {"probes": len(probes), "complete": complete,
            "incomplete": len(probes) - complete,
            "last_seen_at": dict(last_seen)}


def summarize_program(events: list) -> dict:
    probes = by_probe(events)
    paths = path_set(probes)
    return {
        "probes": len(probes),
        "events": len(events),
        "event_counts": dict(Counter(event["event"] for event in events)),
        "completion": completion(probes),
        "path_set": paths,
        "transition_chain": transition_chain(probes),
        "header_evolution": header_evolution(probes, paths["modal_path"]),
        "measured_overhead": measured_overhead(events),
        "timing": timing(probes),
    }


def summarize(evidence: dict) -> dict:
    programs: dict[str, list] = {}
    for event in evidence["events"]:
        programs.setdefault(event["program_id"], []).append(event)

    summary = {}
    for program_id, events in sorted(programs.items()):
        summary[program_id] = summarize_program(events)
        log.info("summarize[%s]: %d events over %d probes, %d distinct path(s)",
                 program_id, len(events), summary[program_id]["probes"],
                 summary[program_id]["path_set"]["distinct_paths"])

    return {
        "phase": PHASE,
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "derived_from": "evidence.json",
        "note": ("every value here is derived from evidence.json alone and "
                 "can be regenerated from it"),
        "programs": summary,
    }


def main():
    parser = argparse.ArgumentParser(
        description="Phase 4: derive per-program aggregates from the "
                    "canonical per-event evidence.")
    parser.add_argument("--output-dir", default=None,
                        help="where Phase 4 writes (default: phase4/results/)")
    args = parser.parse_args()

    run_dir = Path(args.output_dir) if args.output_dir else RESULTS_ROOT
    evidence_path = run_dir / "evidence" / "evidence.json"
    if not evidence_path.exists():
        raise SystemExit(f"no evidence at {evidence_path} — run "
                         "extract.py first")

    summary = summarize(read_json(evidence_path))
    out = run_dir / "evidence" / "evidence_summary.json"
    write_json(out, summary)

    print(f"evidence summarized: {out}")
    for program_id, record in summary["programs"].items():
        paths = record["path_set"]
        print(f"  {program_id}: {record['probes']} probes, "
              f"{record['events']} events, "
              f"{record['completion']['complete']} complete, "
              f"{paths['distinct_paths']} distinct path(s), "
              f"modal share {paths['modal_share']:.1%}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
