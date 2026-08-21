#!/usr/bin/env python3
"""Rebuild the packet-level execution record of a run from its own evidence.

Reads only artefacts a run already contains - the two Stage 2 JSON Lines
evidence files and the Stage 1 plan - and writes the derived observation,
journey, event and comparison layers beside them. No laboratory is required, so
this runs over archived runs as readily as over a fresh one.

    ./scripts/reconstruct.py runs/2026-08-09_063-usid
    ./scripts/reconstruct.py runs/2026-08-09_063-usid --packet-report

Everything written lands under `<run>/derived/`, which is regenerable by
definition: raw evidence is read and never modified, and deleting the derived
directory loses nothing that this command cannot rebuild.

    derived/observations.jsonl   one row per packet per capture point
    derived/journeys.jsonl       one row per packet, with its ordered path
    derived/executions.jsonl     one row per node execution, with the field table
    derived/traversals.jsonl     one row per link crossing, with the invariant
    derived/observability.json   the per-attribute observability matrix
    derived/summary.json         counts, verdicts and correlation quality
"""

import argparse
import ipaddress
import json
import sys
from pathlib import Path

_SCRIPTS_ROOT = Path(__file__).resolve().parent
if str(_SCRIPTS_ROOT) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_ROOT))

from common import sids  # noqa: E402
from models.observation import load_observations  # noqa: E402
from correlation.packet_join import (  # noqa: E402
    correlate, build_events, annotate_instructions, correlation_report,
)
from analysis.compare import (  # noqa: E402
    compare_journey, observability, verdict_of,
)

try:
    import yaml
except ImportError:                                   # pragma: no cover
    yaml = None


class Declaration:
    """What the plan says the network was programmed to do.

    Nothing here is read from an observation. The behaviour that applies to an
    execution is resolved by matching the address the packet carried into the
    node against the declared local SIDs, using the same longest-prefix index
    the observation and verification stages already share. Resolving it that way
    rather than from a fixed node-to-behaviour table is what keeps the
    reconstruction policy-generic: a node declaring several local SIDs is
    handled, and a new policy needs no new analysis code.
    """

    def __init__(self, plan):
        self.plan = plan or {}
        environment = self.plan.get("environment") or {}
        self.mode = (environment.get("mode") or {}).get("name")
        self.block = ((environment.get("routing") or {}).get("locator_block"))
        self.localsids = (environment.get("srv6") or {}).get("localsids") or {}
        self.index = sids.build_index(self.localsids) if self.localsids else []

        # A headend is named by the policy, not by a local SID: encapsulation is
        # what the node does to packets it steers, so no SID covers it. The
        # steering prefix matters as much as the node, because this laboratory
        # deliberately leaves some destinations off every policy as a native
        # forwarding control - and a headend that encapsulated those would have
        # destroyed the control. Recording what each headend steers is what lets
        # a native packet crossing a headend be read as the control it is rather
        # than as a failed encapsulation.
        self.headends = {}
        for experiment in (self.plan.get("experiments") or []):
            policy = experiment.get("policy") or {}
            headend = policy.get("headend")
            steers = policy.get("steers")
            if not headend:
                continue
            prefixes = self.headends.setdefault(headend, [])
            for prefix in ([steers] if isinstance(steers, str) else (steers or [])):
                if prefix:
                    prefixes.append(prefix)

    def _steered(self, node, destination):
        """Whether this headend was declared to steer this destination."""
        for prefix in self.headends.get(node, []):
            try:
                network = ipaddress.IPv6Network(str(prefix).strip(), strict=False)
                if ipaddress.IPv6Address(str(destination).strip()) in network:
                    return True
            except (ValueError, TypeError):
                continue
        return False

    def resolve(self, node, observation):
        """The declared behaviour for one execution, or None if undeclared.

        A packet arriving at a node with no routing header has not yet entered
        the SR domain, so at a declared headend that is an encapsulation. Past
        that, the behaviour is whichever declared local SID covers the address
        the packet carried in.
        """
        if observation is None:
            return None

        destination = observation.get("ipv6_destination")
        matched = sids.match(self.index, destination) if self.index else None
        if matched is not None:
            owner, entry = matched
            if owner == node:
                return sids.behaviour_of(entry)

        # No local SID of this node claims the address. A still-native packet at
        # a declared headend is an encapsulation only if the policy actually
        # steers that destination; otherwise the node is forwarding it natively,
        # which is a declared control rather than an undeclared behaviour.
        if (not observation.get("srh_present")
                and self._steered(node, destination)):
            return sids.DEFAULT_HEADEND_BEHAVIOUR
        return None


def read_plan(run_dir):
    """The declared programme, as a Declaration.

    An absent or unreadable plan yields an empty declaration rather than an
    error, so a run whose plan was lost still produces its observation and
    journey layers - with every comparison correctly undetermined for want of an
    expectation, which is the honest outcome rather than a silent one.
    """
    plan_path = Path(run_dir) / "observation_plan.yaml"
    if yaml is None or not plan_path.exists():
        return Declaration({})
    try:
        with open(plan_path, "r", encoding="utf-8") as handle:
            return Declaration(yaml.safe_load(handle) or {})
    except (OSError, yaml.YAMLError):
        return Declaration({})


def infer_block(observations):
    """A locator block guessed from the observed carriers, when none is declared.

    Only used as a fallback, and reported as such by the caller. The common /32
    block of the addresses that look like carriers is a reasonable guess in a
    single-domain laboratory, but it is a guess, so anything derived from it
    stays INFERRED rather than being promoted.
    """
    prefixes = {}
    for observation in observations:
        destination = observation.get("ipv6_destination")
        if not destination or ":" not in destination:
            continue
        head = ":".join(destination.split(":")[:2])
        prefixes[head] = prefixes.get(head, 0) + 1
    if not prefixes:
        return None
    best = max(prefixes, key=prefixes.get)
    return f"{best}::/32"


def write_jsonl(path, records):
    """One JSON object per line, sorted keys, newline terminated."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        for record in records:
            handle.write(json.dumps(record, sort_keys=True, default=str))
            handle.write("\n")
    return len(records)


def write_json(path, payload):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, sort_keys=True, default=str)
        handle.write("\n")


def render_execution(comparison, execution):
    """One node execution as before / execution / after / difference.

    Unchanged fields are printed. An unchanged Segments Left across a compressed
    hop is the positive observation that distinguishes NEXT-CSID from an
    uncompressed encoding, and a report that hid it would be hiding the finding.
    """
    lines = []
    node = comparison["node"]
    lines.append(f"NODE {node}    packet {comparison['packet_id']}")
    lines.append("-" * 78)

    ingress = execution.ingress
    egress = execution.egress

    def block(title, observation, interface_label, interface):
        lines.append(title)
        if observation is None:
            lines.append("  (not captured on this side of the node)")
            lines.append("")
            return
        lines.append(f"  {'timestamp':<22}{observation.get('timestamp')}")
        lines.append(f"  {interface_label:<22}{interface}")
        for name in ("ipv6_source", "ipv6_destination", "hop_limit",
                     "packet_length", "payload_length", "srh_present",
                     "segments_left", "last_entry", "segment_list",
                     "active_instruction"):
            value = observation.get(name)
            evidence = observation.evidence_of(name)
            lines.append(f"  {name:<22}{str(value):<44}[{evidence}]")
        lines.append("")

    block("BEFORE STATE", ingress, "ingress interface",
          execution.interface_in())

    lines.append("EXECUTION")
    lines.append(f"  {'expected behaviour':<22}{comparison['behaviour']}")
    lines.append(f"  {'specification':<22}{comparison['reference']}")
    lines.append("")

    block("AFTER STATE", egress, "egress interface", execution.interface_out())

    lines.append("STATE TRANSITION")
    header = f"  {'field':<20}{'before':<26}{'after':<26}status"
    lines.append(header)
    for name, difference in execution.differences.items():
        lines.append(f"  {name:<20}{str(difference['before'])[:24]:<26}"
                     f"{str(difference['after'])[:24]:<26}{difference['status']}")
    lines.append("")

    lines.append("EXPECTED vs OBSERVED")
    lines.append(f"  {'field':<20}{'expected after':<26}{'observed after':<26}outcome")
    for record in comparison["fields"]:
        lines.append(f"  {record['field']:<20}"
                     f"{str(record['expected_after'])[:24]:<26}"
                     f"{str(record['observed_after'])[:24]:<26}"
                     f"{record['outcome']}")
    lines.append("")
    lines.append(f"  counts {comparison['counts']}")
    lines.append(f"  verdict (derived from the field table above): "
                 f"{comparison['verdict']}")
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("run", help="a run directory under runs/")
    parser.add_argument("--packet-report", action="store_true",
                        help="print the before/execution/after record for one packet")
    parser.add_argument("--packet", default=None,
                        help="which packet to report on (default: the longest journey)")
    arguments = parser.parse_args()

    run_dir = Path(arguments.run)
    if not run_dir.exists():
        parser.error(f"no such run directory: {run_dir}")

    run_id = run_dir.name
    observations = load_observations(run_dir, run_id=run_id)
    if not observations:
        parser.error(f"{run_dir} carries no packet evidence to reconstruct from")

    declaration = read_plan(run_dir)
    block, mode = declaration.block, declaration.mode
    block_source = "declared in the observation plan"
    if not block:
        block = infer_block(observations)
        block_source = "inferred from observed carriers (no declaration found)"

    journeys = correlate(observations, run_id=run_id)
    for journey in journeys:
        annotate_instructions(journey, block)
        build_events(journey, resolve_behaviour=declaration.resolve, block=block)

    all_comparisons = []
    execution_by_key = {}
    for journey in journeys:
        comparisons = compare_journey(journey)
        for comparison, execution in zip(comparisons, journey.executions):
            execution_by_key[(comparison["packet_id"], comparison["node"])] = execution
        all_comparisons.extend(comparisons)

    derived = run_dir / "derived"
    write_jsonl(derived / "observations.jsonl",
                [o.as_record() for o in observations])
    write_jsonl(derived / "journeys.jsonl", [{
        "packet_id": journey.packet_id,
        "flow_source": journey.flow_key[0],
        "flow_label": journey.flow_key[1],
        "confidence": journey.confidence,
        "observations": len(journey.observations),
        "path": journey.path(),
        "hop_limit_first": journey.hop_limit_span()[0],
        "hop_limit_last": journey.hop_limit_span()[1],
        "executions": len(journey.executions),
        "traversals": len(journey.traversals),
    } for journey in journeys])
    write_jsonl(derived / "executions.jsonl", all_comparisons)
    write_jsonl(derived / "traversals.jsonl", [{
        "packet_id": traversal.packet_id,
        "from_point": traversal.from_point,
        "to_point": traversal.to_point,
        "preserved": traversal.preserved,
        "changed_fields": traversal.changed_fields,
    } for journey in journeys for traversal in journey.traversals])

    matrix = observability(all_comparisons)
    write_json(derived / "observability.json", matrix)

    worst, verdict_counts = verdict_of(all_comparisons)
    traversals = [t for journey in journeys for t in journey.traversals]

    # Split the link invariant by correlation confidence. A packet that appears
    # to change on the wire is either a real anomaly or a mis-joined journey,
    # and the two are told apart by whether the join was trustworthy in the
    # first place - so reporting one number over both would hide which.
    by_confidence = {}
    confidence_of = {j.packet_id: j.confidence for j in journeys}
    for traversal in traversals:
        level = confidence_of.get(traversal.packet_id, "UNKNOWN")
        bucket = by_confidence.setdefault(level, {"total": 0, "preserved": 0})
        bucket["total"] += 1
        if traversal.preserved:
            bucket["preserved"] += 1

    summary = {
        "run_id": run_id,
        "mode": mode,
        "locator_block": block,
        "locator_block_source": block_source,
        "observations": len(observations),
        "journeys": len(journeys),
        "node_executions": len(all_comparisons),
        "link_traversals": len(traversals),
        "link_invariant_held": sum(1 for t in traversals if t.preserved),
        "link_invariant_by_confidence": by_confidence,
        "correlation": correlation_report(journeys),
        "verdict_counts": verdict_counts,
        "verdict": worst,
        "declared_localsid_nodes": sorted(declaration.localsids),
        "declared_headends": {k: v for k, v in declaration.headends.items()},
    }
    write_json(derived / "summary.json", summary)

    print(f"run              {run_id}   mode {mode}")
    print(f"locator block    {block}  ({block_source})")
    print(f"observations     {len(observations)}")
    print(f"journeys         {len(journeys)}  "
          f"correlation {summary['correlation']['confidence']}")
    print(f"node executions  {len(all_comparisons)}")
    print(f"link traversals  {summary['link_invariant_held']}/"
          f"{len(traversals)} preserved the packet unchanged")
    for level in sorted(by_confidence):
        bucket = by_confidence[level]
        print(f"   {level:<12} {bucket['preserved']}/{bucket['total']}")
    print(f"verdicts         {verdict_counts}  -> {worst}")
    print(f"written to       {derived}/")

    if arguments.packet_report:
        candidates = [j for j in journeys if j.executions]
        if arguments.packet:
            candidates = [j for j in candidates if j.packet_id == arguments.packet]
        if not candidates:
            print("\nno packet journey matched")
            return 0
        chosen = max(candidates, key=lambda j: len(j.observations))
        print("\n" + "=" * 78)
        print(f"PACKET {chosen.packet_id}")
        print(f"path: {' -> '.join(chosen.path())}")
        print("=" * 78 + "\n")
        for comparison in compare_journey(chosen):
            execution = execution_by_key[(comparison["packet_id"], comparison["node"])]
            print(render_execution(comparison, execution))
            print()

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
