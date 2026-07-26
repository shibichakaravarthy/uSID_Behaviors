#!/usr/bin/env python3
"""extract.py — Phase 4, Evidence Extraction: observations → evidence records.

Phase 4 answers one question:

    What objective evidence can be extracted from the observations?

Phase 3 records sightings — that a node saw one destination on ingress and
another on egress. This module derives *events*: that a SID transition
occurred at that node, advancing the active micro-SID from one value to the
next. That transformation is the whole of the phase.

The governing rule, applied to every field written here:

    If producing the record requires knowledge of what should have happened,
    it is not evidence extraction.

So an evidence record carries no expectation, no comparison, no verdict and
no score. It states what was observed to occur and where that observation
came from. Verification against expectation is Phase 5; explaining why a
behaviour occurred is Phase 6; scoring its cost is Phase 7.

Canonical output: one record per *event*. A probe is the execution context in
which events occur, not the unit of evidence — a single probe yields an
emission, an encapsulation, one SID transition per uN, forwarding at each
transit hop, a decapsulation and a delivery.

Everything else — paths, chains, overhead, timing — is derived from these
records by summarize.py and is reproducible from evidence.json alone. Should
a defect ever be found downstream, the events survive to be re-aggregated;
aggregates could not be un-aggregated.

Additive by design: this module writes evidence.json and changes nothing in
the existing validate/analyze/aggregate/report pipeline.

Usage:
    python3 extract.py                    # extract from the latest collection
    python3 extract.py --output-dir DIR
"""

import argparse
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from paths import EVIDENCE_ROOT, RESULTS_ROOT   # also wires Phase 3 onto sys.path

# pyrefly: ignore [missing-import]
import usid_math
# pyrefly: ignore [missing-import]
from common import log, read_json, write_json

PHASE = "Phase 4 — Evidence Extraction"
QUESTION = "What objective evidence can be extracted from the observations?"

# Phase 3 classifies each hop from wire facts alone; that classification is
# an observation, so Phase 4 consumes it rather than re-deriving it. The
# event name is Phase 4's vocabulary for the same fact.
EVENT_FOR_OPERATION = {
    "origin": "emission",
    "H.Encaps": "encapsulation",
    "uN": "sid_transition",
    "transit": "forwarding",
    "End.DX6": "decapsulation",
    "delivery": "delivery",
    "unknown-rewrite": "header_rewrite",
}


def _srh(srh) -> dict | None:
    """SRH fields as observed, or None where no routing header was present."""
    if not srh:
        return None
    return {"segments": srh.get("segments", []),
            "segments_left": srh.get("segments_left")}


def _container(destination: str | None, encapsulated: bool) -> dict:
    """Active micro-SID and remaining container, read from the observed DA.

    Derived from the address on the wire, never from the programmed policy —
    which is what makes it evidence rather than a restatement of the
    configuration. Only meaningful while the packet is encapsulated; an
    un-encapsulated destination is an ordinary address, not a container.
    """
    if not encapsulated or not destination:
        return {}
    remaining = [usid_math.usid_hex(value)
                 for value in usid_math.usid_list(destination)]
    return {"active_sid": remaining[0] if remaining else None,
            "remaining_usids": remaining}


def _state(destination, encapsulated, srh, length, hop_limit) -> dict:
    """One side of an event: the packet as observed at that point."""
    return {"destination": destination,
            "encapsulated": bool(encapsulated),
            "srh": _srh(srh),
            "bytes": length,
            "hop_limit": hop_limit,
            **_container(destination, encapsulated)}


def _delta(before: dict, after: dict) -> dict:
    """Measured change across the node. Arithmetic on observed values only."""
    delta = {}
    for field in ("bytes", "hop_limit"):
        if before.get(field) is not None and after.get(field) is not None:
            delta[field] = after[field] - before[field]
    delta["destination_changed"] = before["destination"] != after["destination"]
    return delta


def _derived_from(program_id, probe_index, hop_index, hop) -> dict:
    """Where this record came from, so a later claim can cite it."""
    captures = []
    for iface in (hop.get("iface_in"), hop.get("iface_out")):
        if iface:
            name = f"raw/{program_id}/pcaps/{hop['node']}_{iface}.pcap"
            if name not in captures:
                captures.append(name)
    return {
        "observations": (f"journeys.{program_id}.probes[{probe_index}]"
                         f".hops[{hop_index}]"),
        "captures": captures,
    }


def extract_hop(program_id, probe, probe_index, hop, hop_index,
                sequence) -> dict:
    """One hop of one probe, as an evidence record."""
    operation = hop.get("operation")
    event = EVENT_FOR_OPERATION.get(operation, "unclassified")

    before = _state(hop["da_in"], hop["encap_in"], hop["srh_in"],
                    hop["len_in"], hop["hl_in"])
    after = _state(hop["da_out"], hop["encap_out"], hop["srh_out"],
                   hop["len_out"], hop["hl_out"])

    return {
        "evidence_id": f"{program_id}/{probe['probe_id']}/"
                       f"{sequence:02d}/{event}",
        "program_id": program_id,
        "probe_id": probe["probe_id"],
        "sequence": sequence,
        "node": hop["node"],
        "event": event,
        "observed": {"before": before, "after": after,
                     "delta": _delta(before, after)},
        "interfaces": {"in": hop.get("iface_in"), "out": hop.get("iface_out")},
        "timing": {"t_in": hop.get("t_in"), "t_out": hop.get("t_out")},
        "derived_from": _derived_from(program_id, probe_index, hop_index, hop),
    }


def extract(observations: dict) -> list:
    """Every event observed across every program, in observation order."""
    events = []
    for program_id, observed in observations.get("journeys", {}).items():
        before = len(events)
        for probe_index, probe in enumerate(observed.get("probes", [])):
            for hop_index, hop in enumerate(probe.get("hops", [])):
                events.append(extract_hop(program_id, probe, probe_index,
                                          hop, hop_index, hop_index))
        log.info("extract[%s]: %d events from %d probes", program_id,
                 len(events) - before, len(observed.get("probes", [])))
    return events


def build_evidence(observations: dict, source: Path) -> dict:
    events = extract(observations)
    counts: dict[str, int] = {}
    for event in events:
        counts[event["event"]] = counts.get(event["event"], 0) + 1
    return {
        "phase": PHASE,
        "question": QUESTION,
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "source": {"observations": str(source),
                   "programs": sorted(observations.get("journeys", {}))},
        "event_counts": counts,
        "events": events,
    }


def main():
    parser = argparse.ArgumentParser(
        description="Phase 4, Evidence Extraction: derive per-event evidence "
                    "records from Phase 3's observations.")
    parser.add_argument("--output-dir", default=None,
                        help="where Phase 4 writes (default: phase4/results/)")
    parser.add_argument("--evidence-dir", default=None,
                        help="Phase 3 collection to read "
                             "(default: phase3/results/)")
    args = parser.parse_args()

    run_dir = Path(args.output_dir) if args.output_dir else RESULTS_ROOT
    evidence_dir = (Path(args.evidence_dir) if args.evidence_dir
                    else EVIDENCE_ROOT)
    observations_path = evidence_dir / "observations" / "observations.json"
    if not observations_path.exists():
        raise SystemExit(f"no observations at {observations_path} — run "
                         "scripts/phase3/run.py first")

    evidence = build_evidence(read_json(observations_path), observations_path)
    out = run_dir / "evidence" / "evidence.json"
    write_json(out, evidence)

    print(f"evidence extracted: {out}")
    print(f"  programs: {', '.join(evidence['source']['programs'])}")
    print(f"  events  : {len(evidence['events'])}")
    for event, count in sorted(evidence["event_counts"].items()):
        print(f"      {event:<16} {count}")
    print("  next: python3 summarize.py")
    return 0


if __name__ == "__main__":
    sys.exit(main())
