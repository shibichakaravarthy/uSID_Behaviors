#!/usr/bin/env python3
"""Following one packet across the nodes that processed it.

Stage 2 records what each capture point saw. It does not record that the packet
seen leaving R1 is the same packet that arrives at R2, and without that link the
strongest available claim is a population one: twenty packets left carrying one
destination address and twenty arrived carrying another. That is weaker than the
research question needs, which is that *this* packet was transformed by *that*
node in the way the specification requires.

Two event types come out of this module, and keeping them apart is what makes
the claim precise:

    NODE EXECUTION   ingress observation -> egress observation at one node.
                     The packet state may change; the behaviour is what changed it.

    LINK TRAVERSAL   egress at node A -> ingress at node B.
                     The packet state must NOT change. Nothing on a virtual link
                     is entitled to rewrite a header, so any difference here is
                     either a capture defect or an unexpected intermediary. This
                     costs nothing to check and is a free negative control.

Correlation method
------------------
The flow label is set by the source and must not be altered in transit, so
(source, flow label) identifies a flow across every capture point. Within one
flow the packets are separated by ordinal position: the k-th packet observed at
one point is the k-th packet observed at every other point, because the path is
deterministic and the capture points are ordered by their own timestamps.

That ordinal assumption is checked rather than trusted. When every capture point
in a flow reports the same number of packets it holds, and the correlation is
recorded as HIGH. When the counts disagree - a loss, a duplicate, a capture that
started late - the affected flow is marked DEGRADED and its packets are still
correlated, but the confidence travels with them so no later stage can quietly
rest a claim on a join that was known to be uncertain.
"""

import sys
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

_SCRIPTS_ROOT = Path(__file__).resolve().parents[1]
if str(_SCRIPTS_ROOT) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_ROOT))

from models.observation import (  # noqa: E402
    CORRELATED, DIRECT, MISSING, NOT_APPLICABLE,
)
from models import transition  # noqa: E402

HIGH = "HIGH"
DEGRADED = "DEGRADED"

ORDINAL = "flow-ordinal"


@dataclass
class NodeExecution:
    """One packet crossing one node: what entered, what left, and the difference."""

    packet_id: str
    node: str
    ingress: object
    egress: object
    behaviour: str = None
    differences: dict = field(default_factory=dict)

    def interface_in(self):
        return self.ingress.interface if self.ingress else None

    def interface_out(self):
        return self.egress.interface if self.egress else None


@dataclass
class LinkTraversal:
    """One packet crossing one link: it should arrive as it left."""

    packet_id: str
    from_point: str
    to_point: str
    preserved: bool
    changed_fields: list = field(default_factory=list)


@dataclass
class PacketJourney:
    """Every observation of one packet, in the order it was observed."""

    packet_id: str
    flow_key: tuple
    observations: list = field(default_factory=list)
    executions: list = field(default_factory=list)
    traversals: list = field(default_factory=list)
    confidence: str = HIGH

    def path(self):
        """The nodes this packet was observed at, in order, without repeats."""
        nodes = []
        for observation in self.observations:
            if not nodes or nodes[-1] != observation.node:
                nodes.append(observation.node)
        return nodes

    def hop_limit_span(self):
        """First and last observed hop limit, for corroborating the hop count.

        The hop limit decrements once per forwarding node, so the difference
        between the first and last sighting is a hop count derived from a field
        entirely independent of the destination-address progression.
        """
        values = [o.get("hop_limit") for o in self.observations
                  if o.is_known("hop_limit")]
        if not values:
            return (None, None)
        return (values[0], values[-1])


# Fields a link traversal must preserve. The hop limit is excluded because it is
# decremented by the receiving node's forwarding, not by the wire, and whether
# that decrement lands before or after the ingress capture is an implementation
# detail of the capture point rather than a property of the link.
LINK_INVARIANT_FIELDS = (
    "ipv6_source", "ipv6_destination", "segments_left", "last_entry",
    "segment_list", "srh_present", "payload_length",
)


def _flow_key(observation):
    """What identifies the flow this observation belongs to."""
    return (observation.get("ipv6_source"), observation.get("flow_label"))


def group_into_flows(observations):
    """Observations bucketed by flow, each bucket ordered by capture point.

    Returns a mapping from flow key to a mapping from capture point to that
    point's observations in timestamp order.
    """
    flows = defaultdict(lambda: defaultdict(list))
    for observation in observations:
        flows[_flow_key(observation)][observation.capture_point].append(observation)

    for points in flows.values():
        for sightings in points.values():
            sightings.sort(key=lambda item: (item.get("timestamp") or "",
                                             item.packet_number or 0))
    return flows


def correlate(observations, run_id=None):
    """Join observations into per-packet journeys.

    Every observation is assigned a packet identity, a correlation method and a
    confidence. Nothing is discarded: an observation that could not be joined to
    a full journey still appears, in a journey of its own, so that a packet seen
    at only one point is visible as exactly that rather than vanishing.
    """
    flows = group_into_flows(observations)
    journeys = []

    for flow_key, points in sorted(flows.items(), key=lambda item: str(item[0])):
        counts = {point: len(sightings) for point, sightings in points.items()}
        depth = max(counts.values()) if counts else 0

        # Every point seeing the same number of packets is what licenses the
        # ordinal join. Disagreement does not stop the join, it downgrades it.
        consistent = len(set(counts.values())) <= 1
        confidence = HIGH if consistent else DEGRADED

        source, label = flow_key
        for index in range(depth):
            packet_id = f"{run_id or 'run'}/{source}/{label}/{index + 1}"
            sightings = []
            for point in points:
                if index < len(points[point]):
                    sightings.append(points[point][index])

            for observation in sightings:
                observation.packet_id = packet_id
                observation.correlation_method = ORDINAL
                observation.correlation_confidence = confidence

            sightings.sort(key=lambda item: (item.get("timestamp") or "",
                                             item.capture_point))
            journeys.append(PacketJourney(
                packet_id=packet_id,
                flow_key=flow_key,
                observations=sightings,
                confidence=confidence,
            ))

    return journeys


def build_events(journey, resolve_behaviour=None, block=None):
    """Split one journey into node executions and link traversals.

    Consecutive observations at the same node form a node execution; consecutive
    observations at different nodes form a link traversal. A node seen only once
    still produces an execution, with the missing side recorded as absent rather
    than assumed - which is how a capture that covered only one side of a node
    becomes an undetermined result instead of a silent one.

    Args:
        resolve_behaviour: called with (node, ingress observation) and returning
            the declared behaviour, or None when the declaration does not cover
            that address. Passing a resolver rather than a node-to-behaviour map
            matters because a node may declare several local SIDs, and which one
            applies depends on the address the packet actually carried - so the
            behaviour is resolved per execution, not per node.
    """
    observations = journey.observations

    # Collapse consecutive observations into per-node groups, preserving order.
    groups = []
    for observation in observations:
        if groups and groups[-1][0] == observation.node:
            groups[-1][1].append(observation)
        else:
            groups.append((observation.node, [observation]))

    for node, sightings in groups:
        ingress = sightings[0] if sightings else None
        egress = sightings[-1] if len(sightings) > 1 else None
        behaviour = None
        if resolve_behaviour is not None:
            behaviour = resolve_behaviour(node, ingress)

        execution = NodeExecution(
            packet_id=journey.packet_id,
            node=node,
            ingress=ingress,
            egress=egress,
            behaviour=behaviour,
        )
        execution.differences = diff_states(ingress, egress)
        journey.executions.append(execution)

    for index in range(len(groups) - 1):
        _, left = groups[index]
        _, right = groups[index + 1]
        departure = left[-1]
        arrival = right[0]
        changed = []
        for name in LINK_INVARIANT_FIELDS:
            if not (departure.is_known(name) and arrival.is_known(name)):
                continue
            if departure.get(name) != arrival.get(name):
                changed.append(name)
        journey.traversals.append(LinkTraversal(
            packet_id=journey.packet_id,
            from_point=departure.capture_point,
            to_point=arrival.capture_point,
            preserved=not changed,
            changed_fields=changed,
        ))

    return journey


# Fields reported in a state difference, in the order a reader wants them.
DIFF_FIELDS = (
    "ipv6_destination", "segments_left", "last_entry", "segment_list",
    "srh_present", "hop_limit", "packet_length", "payload_length", "ipv6_source",
)


def diff_states(before, after):
    """Which fields changed across a node, and which are simply not known.

    Every field in DIFF_FIELDS is reported, including the ones that did not
    change. An unchanged Segments Left across a uN hop is not noise to be
    filtered out - it is the positive observation that distinguishes compressed
    forwarding from uncompressed, and hiding it would discard the finding.
    """
    differences = {}
    for name in DIFF_FIELDS:
        if before is None or after is None:
            differences[name] = {
                "before": before.get(name) if before else None,
                "after": after.get(name) if after else None,
                "status": "NOT_OBSERVED",
            }
            continue

        before_known = before.is_known(name)
        after_known = after.is_known(name)

        if not before_known and not after_known:
            # Both sides agreeing that the field cannot exist is a definite
            # statement, not a gap: report it as inapplicable.
            both_absent = (before.evidence_of(name) == NOT_APPLICABLE
                           and after.evidence_of(name) == NOT_APPLICABLE)
            status = "NOT_APPLICABLE" if both_absent else "NOT_OBSERVED"
        elif not before_known or not after_known:
            status = "NOT_OBSERVED"
        elif before.get(name) == after.get(name):
            status = "UNCHANGED"
        else:
            status = "CHANGED"

        differences[name] = {
            "before": before.get(name) if before else None,
            "after": after.get(name) if after else None,
            "status": status,
            "evidence_before": before.evidence_of(name) if before else MISSING,
            "evidence_after": after.evidence_of(name) if after else MISSING,
        }
    return differences


def annotate_instructions(journey, block=None):
    """Attach the active instruction to every observation in a journey.

    Recorded on the observation rather than computed at render time so that the
    evidence class of the instruction travels with it: under a compressed
    encoding it is INFERRED from the declared geometry, under an uncompressed one
    it is DIRECT from the segment list, and a reader must be able to tell which.
    """
    for observation in journey.observations:
        value, evidence_class, kind = transition.active_instruction(observation, block)
        observation.set("active_instruction", value, evidence_class)
        observation.set("instruction_kind", kind,
                        DIRECT if kind else observation.evidence_of("active_instruction"))
    return journey


def correlation_report(journeys):
    """How well the join worked, as data rather than as a claim.

    Reports the number of journeys at each confidence level and the distribution
    of journey lengths, so that a reader can see whether the correlation was
    uniform before reading anything derived from it.
    """
    lengths = defaultdict(int)
    confidence = defaultdict(int)
    for journey in journeys:
        lengths[len(journey.observations)] += 1
        confidence[journey.confidence] += 1
    return {
        "journeys": len(journeys),
        "method": ORDINAL,
        "confidence": dict(confidence),
        "observation_count_distribution": dict(sorted(lengths.items())),
    }
