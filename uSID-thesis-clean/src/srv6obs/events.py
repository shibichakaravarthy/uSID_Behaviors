"""Stage 11: execution-event reconstruction (docs/NEW_METHODOLOGY.md, step 11).

Reads `derived/observations.jsonl` and assembles the analytical unit of the
active methodology, the execution event:

    E_i = (N_i, B_i, X_i^before, X_i^after, F_i)

- ``N_i`` is the node where the behaviour executed;
- ``B_i`` is the behaviour the declared program addresses to that node;
- ``X_i^before`` / ``X_i^after`` are the observed packet states either side of it;
- ``F_i`` is the forwarding transition — the link the packet arrived on, the
  link it left on, and the node-state entry that supports the attribution.

An event is emitted where two consecutive observations **bracket exactly one
node**, established two ways:

``same_node``
    the packet was seen entering a node and then leaving it. The Ethernet
    addresses say which, so this needs no topology inference at all and no
    appeal to capture timestamps for the before/after ordering — ingress is
    before, egress is after, by definition. It is the strongest bracket
    available and it is what makes a hairpinning node interpretable.

``bracketed``
    two captures on two *different* links whose only shared node is that one.

Two captures on the same link in the same direction bracket nothing — both ends
of a wire see the same frames, so a difference between them is not a
transition. Where no bracket holds, the pair is recorded with no executing node
rather than attributed by assumption.

``B_i`` is a *label* read from the declared program's node/behaviour list, and
it is attached **only to packets travelling in the direction that program
governs**. A policy programs one direction; the return path is steered by
whatever is installed for it, which is not this program. Labelling a
return-direction transition with a forward-direction instruction is how an
observed encapsulation at the egress PE came to be reported as evidence for
End.DX6. It is never evidence that the behaviour ran, and no predicted value is
copied into any observed field. What ran is what ``X^before -> X^after`` shows.

Packet state is layer-aware: a node that encapsulates or decapsulates presents
different headers either side of itself, and fields across that boundary are
marked incomparable rather than differenced.

This module does NOT decide PASS/FAIL. It records what changed, where, in which
direction, under which declared instruction where one applies, and how strongly
the observation supports it.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
from pathlib import Path
from typing import Any

import yaml

from srv6obs import identity
from srv6obs.core import direction as _direction
from srv6obs.core import evidence as _evidence
from srv6obs.core import metrics as _metrics
from srv6obs.core.csid import annotate_packet_state, policy_model
from srv6obs.core.packet_state import compare, packet_state, transition_note
from srv6obs.dataset import build_execution_event_rows
from srv6obs.policy import load_policy
from srv6obs.represent import load_allocation


# ---------------------------------------------------------------------------
# X: observed packet state
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# N: which node lies between two observations
# ---------------------------------------------------------------------------

def link_of(point: dict[str, Any], observation_points: dict[str, Any]) -> frozenset[str] | None:
    """The physical link an observation point sits on, as an unordered node pair.

    A capture on *node*'s *interface* sees the wire between *node* and whatever
    the declared topology says that interface connects to. Both endpoints of a
    link see the same frames, so it is the link — not the capturing node — that
    places an observation in the path.
    """
    node, interface = point.get("node"), point.get("interface")
    interfaces = observation_points.get(node, {}).get("interfaces", [])
    match = next((i for i in interfaces if i["name"] == interface), None)
    if match is None:
        return None
    return frozenset((node, match["connects_to"]))


def bracket(first: dict[str, Any], second: dict[str, Any],
            observation_points: dict[str, Any]) -> tuple[str | None, str]:
    """Which node processed the packet between two consecutive observations.

    Tries the strongest basis first. If the packet was seen ENTERING a node and
    then LEAVING it, that node processed it — established from the frames' own
    Ethernet addresses, with no appeal to declared topology and none to capture
    timestamps for the ordering. Otherwise falls back to the topology rule.
    """
    node_a = first["observation_point"].get("node")
    node_b = second["observation_point"].get("node")
    if (node_a == node_b
            and first.get("observation_direction") == _direction.INGRESS
            and second.get("observation_direction") == _direction.EGRESS):
        return node_a, "same_node"
    return intervening_node(first["observation_point"], second["observation_point"],
                            observation_points)


def intervening_node(point_a: dict[str, Any], point_b: dict[str, Any],
                     observation_points: dict[str, Any]) -> tuple[str | None, str]:
    """Which node, if exactly one, lies between two consecutive observations.

    Returns ``(node, basis)``:

    - ``(X, "bracketed")``    — the two links share exactly node ``X``, so ``X``
      is the only node that could have moved the packet between them.
    - ``(None, "same_link")`` — both captures sit on the same wire. Nothing
      processed the packet between them, so this pair is not a transition at
      all. Capturing at ``R7:eth4`` and at ``R6:eth3`` is one link observed
      twice, not a bracket around R6.
    - ``(None, "not_bracketed")`` — the links share no node (more than one node
      intervened), or a point is absent from the declared topology.

    The rule uses declared topology only. It establishes which node lies between
    the two wires, not the direction the packet crossed them; ordering comes
    from the capture timestamps, and that limitation is recorded on every event.
    """
    link_a = link_of(point_a, observation_points)
    link_b = link_of(point_b, observation_points)
    if link_a is None or link_b is None:
        return None, "not_bracketed"
    if link_a == link_b:
        return None, "same_link"
    shared = link_a & link_b
    if len(shared) == 1:
        return next(iter(shared)), "bracketed"
    return None, "not_bracketed"


# ---------------------------------------------------------------------------
# F: the forwarding transition
# ---------------------------------------------------------------------------

_ROUTE_PREFIX = re.compile(r"^([0-9a-fA-F:]+(?:/\d{1,3})?)\s")


def forwarding_entry(node_dir: Path, destination: str) -> dict[str, Any] | None:
    """The forwarding entry a packet addressed to *destination* matches here.

    A real longest-prefix match over the node's archived routing table, not a
    text search: an SRv6 destination is matched by the locator prefix covering
    it, which never appears verbatim in the table.

    This is static state. It shows which forwarding decision a packet of this
    form would match at this node, never that this packet matched it.
    """
    table = node_dir / "ip_route_show_table_all.txt"
    if not table.is_file():
        return None
    try:
        address = ipaddress.IPv6Address(destination)
    except (ValueError, TypeError):
        return None
    best: tuple[int, str] | None = None
    for line in table.read_text().splitlines():
        stripped = line.strip()
        match = _ROUTE_PREFIX.match(stripped)
        if not match:
            continue
        candidate = match.group(1)
        if "/" not in candidate:
            candidate += "/128"
        try:
            network = ipaddress.IPv6Network(candidate, strict=False)
        except ValueError:
            continue
        if address in network and (best is None or network.prefixlen > best[0]):
            best = (network.prefixlen, stripped)
    if best is None:
        return None
    prefix_length, entry = best
    behaviour = re.search(r"action (\S+)", entry)
    egress = re.search(r"\bdev (\S+)", entry)
    via = re.search(r"\bvia (\S+)", entry)
    return {
        "matched_prefix_length": prefix_length,
        "entry": entry,
        "behaviour_association": behaviour.group(1) if behaviour else None,
        "egress_interface": egress.group(1) if egress else None,
        "next_hop": via.group(1) if via else None,
        "source_file": table.name,
    }


def forwarding_transition(node: str, before: dict[str, Any], after: dict[str, Any],
                          point_a: dict[str, Any], point_b: dict[str, Any],
                          node_state_dir: Path) -> dict[str, Any]:
    """``F_i``: how the packet's forwarding state evolved across *node*.

    The forwarding decision the node made was made on the address the packet
    carried when it ARRIVED, so the arriving destination is what is looked up.
    Matching the departing address instead would find the entry the *next* node
    uses, and would never find the local SID whose behaviour association is the
    evidence being sought.
    """
    transport_before = before.get("transport") or {}
    transport_after = after.get("transport") or {}
    arriving = transport_before.get("destination_address")
    entry = forwarding_entry(node_state_dir / "pre" / node, arriving) if arriving else None
    same_layer = before.get("encapsulation_depth") == after.get("encapsulation_depth")
    hop_before, hop_after = transport_before.get("hop_limit"), transport_after.get("hop_limit")
    return {
        "arrived_on_link": sorted(point_a.get("link") or []),
        "departed_on_link": sorted(point_b.get("link") or []),
        "arriving_destination": arriving,
        "departing_destination": transport_after.get("destination_address"),
        "destination_rewritten": (
            arriving != transport_after.get("destination_address") if same_layer else None
        ),
        # Only meaningful within one encapsulation: across an encap or decap the
        # two hop limits belong to different headers.
        "hop_limit_decremented": (
            (hop_before is not None and hop_after is not None and hop_after == hop_before - 1)
            if same_layer else None
        ),
        "layer_transition": transition_note(before, after),
        "matched_forwarding_entry": entry,
        "limitation": (
            "the matched entry is static node state: it shows which forwarding decision a packet "
            "of this form would match at this node, not that this packet matched it. Installation "
            "is not execution — what executed is what X_before -> X_after shows."
        ),
    }


# ---------------------------------------------------------------------------
# The stage
# ---------------------------------------------------------------------------

def _declared_behaviours(run_dir: Path) -> dict[str, dict[str, Any]]:
    """The node -> declared instruction map, used only to label ``B_i``.

    Read from the run's own frozen policy so an archived run reconstructs under
    the program it declared, not whatever the working tree says today.
    """
    frozen = sorted((run_dir / "inputs" / "policies").glob("*.yaml"))
    if not frozen:
        return {}
    document = yaml.safe_load(frozen[0].read_text())
    labels: dict[str, dict[str, Any]] = {}
    # The headend is declared by the policy in its own right. Its instruction is
    # H.Encaps by definition of the policy model: it is the node that pushes the
    # program onto the packet. Leaving it unlabelled left the one transition the
    # steering decision is most visible at with no instruction to grade against.
    headend = document.get("headend")
    if headend:
        labels[headend] = {"behaviour": "H.Encaps", "arguments": {}, "declared_order": 0}
    for order, item in enumerate(document.get("behaviours", []), start=1):
        labels[item["node"]] = {
            "behaviour": item["behaviour"],
            "arguments": item.get("arguments", {}),
            "declared_order": order,
        }
    return labels


def _declared_endpoints(run_dir: Path) -> tuple[str | None, str | None]:
    """The source and destination the run's own frozen policy declares."""
    frozen = sorted((run_dir / "inputs" / "policies").glob("*.yaml"))
    if not frozen:
        return None, None
    document = yaml.safe_load(frozen[0].read_text()) or {}
    return document.get("source_address"), document.get("destination_address")


# ---------------------------------------------------------------------------
# The order one packet's observations are read in
# ---------------------------------------------------------------------------

def causal_order(observations: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One packet's observations, in the order the packet actually produced them.

    A capture timestamp alone is not that order. Under a domain-wide scope both
    ends of every wire are captured, so ONE frame is written twice — once as it
    leaves a node, once as it arrives at the next — microseconds apart and, at
    microsecond resolution, sometimes at the identical timestamp. A plain
    ``sorted`` on the timestamp then breaks the tie arbitrarily (by whichever
    capture file happened to be read first), which can separate a node's
    ingress observation from its egress observation and leave a third
    observation between them. The pair that brackets that node is then never
    formed, and a behaviour that demonstrably executed is silently absent from
    the reconstruction rather than reported as unobserved.

    Two evidence-only keys fix that, and neither consults the topology, the
    declared program or the expected path:

    1. **The frame, not the observation, is the unit.** Two observations
       carrying the same ``frame_sha256`` are the same bytes on one wire, so
       they are kept adjacent and placed at the earliest time either end saw
       them. This is the same identity ``journey._wire_crossings`` uses, for
       the same reason: a forwarding node necessarily alters the frame — at
       minimum the hop limit — so two byte-identical frames cannot be two
       different hops.
    2. **A frame is emitted before it is received.** Within one frame, the
       EGRESS observation precedes the INGRESS one, established from the
       frames' own Ethernet addresses (``observation_direction``) and not from
       which timestamp is smaller.

    Where neither key applies — a frame seen at one end only — the ordering is
    the capture timestamp exactly as before.
    """
    first_seen: dict[Any, float] = {}
    for observation in observations:
        key = (observation.get("evidence_ref") or {}).get("frame_sha256")
        stamp = observation["capture_timestamp_epoch"]
        if key is None:
            continue
        if key not in first_seen or stamp < first_seen[key]:
            first_seen[key] = stamp

    def sort_key(observation: dict[str, Any]) -> tuple:
        stamp = observation["capture_timestamp_epoch"]
        frame = (observation.get("evidence_ref") or {}).get("frame_sha256")
        return (
            first_seen.get(frame, stamp),
            0 if observation.get("observation_direction") == _direction.EGRESS else 1,
            stamp,
        )

    return sorted(observations, key=sort_key)


def reconstruct_events(run_dir: Path) -> dict[str, Any]:
    """Read `derived/observations.jsonl`, write `derived/execution_events.jsonl`."""
    run_dir = run_dir.resolve()
    derived_dir = run_dir / "derived"
    observations = [
        json.loads(line)
        for line in (derived_dir / "observations.jsonl").read_text().splitlines()
        if line.strip()
    ]
    run_document = yaml.safe_load((run_dir / "run.yaml").read_text())
    # ID_exp_event, taken from ID_exp_run. One source, read once.
    experiment = identity.of_run(run_dir)
    experiment_declared = identity.declared(experiment)
    observation_points = yaml.safe_load(
        (run_dir / "inputs" / "catalogue" / "observation_points.yaml").read_text()
    )["points"]
    topology_roles = run_document.get("node_roles", {})
    sr_capable = set(run_document.get("sr_capable_nodes", []))
    declared = _declared_behaviours(run_dir)
    node_state_dir = run_dir / "raw" / "node_state"
    usid_model = None
    if run_document.get("representation") == "usid":
        policy_path = (run_dir / "inputs" / "policies" /
                       f"{run_document['policy_id']}.yaml")
        allocation_path = run_dir / "inputs" / "catalogue" / "sid_allocation.yaml"
        frozen_allocation = load_allocation(allocation_path)
        # The frozen acquisition predates the explicit per-behaviour geometry
        # metadata.  Keep its policy as the declaration made before traffic,
        # but use the current authoritative allocation to interpret widths when
        # that metadata is absent.  This changes derived interpretation only.
        if not frozen_allocation.get("sid_geometry"):
            allocation_path = (Path(__file__).resolve().parents[2] /
                               "catalogue" / "sid_allocation.yaml")
            frozen_allocation = load_allocation(allocation_path)
        usid_model = policy_model(
            load_policy(policy_path).program(), frozen_allocation)

    by_packet: dict[str, list[dict[str, Any]]] = {}
    ambiguous: set[str] = set()
    unkeyed = 0
    for observation in observations:
        packet = observation["packet_id"]
        if packet is None:
            unkeyed += 1
            continue
        by_packet.setdefault(packet, []).append(observation)
        if observation["correlation"] == "ambiguous":
            ambiguous.add(packet)

    events: list[dict[str, Any]] = []
    rows: list[dict[str, Any]] = []
    pairs_same_link = 0
    pairs_not_bracketed = 0
    policy_source, policy_destination = _declared_endpoints(run_dir)

    for packet, group in sorted(by_packet.items()):
        if packet in ambiguous:
            # Correlation could not be established with certainty for this key,
            # so no state and no transition is reconstructed from it.
            continue
        traffic_direction = _direction.traffic_direction(
            packet, policy_source, policy_destination)
        ordered = causal_order(group)
        order_index = 0
        for first, second in zip(ordered, ordered[1:]):
            point_a, point_b = first["observation_point"], second["observation_point"]
            node, basis = bracket(first, second, observation_points)
            if basis == "same_link":
                pairs_same_link += 1
                continue
            if basis not in ("bracketed", "same_node"):
                pairs_not_bracketed += 1
                continue

            before = packet_state(first)
            after = packet_state(second)
            if usid_model is not None:
                # DA groups are direct packet observations. Logical instruction
                # boundaries are attached separately as a configuration-aided
                # derivation from this run's frozen policy and SID geometry.
                annotate_packet_state(before, usid_model)
                annotate_packet_state(after, usid_model)
            comparison = compare(before, after)
            changed, unchanged = comparison["changed"], comparison["unchanged"]

            # B_i is attached only where the declared program governs this
            # direction. Everything else is recorded as an observed transition
            # with no instruction label, which is what it is.
            label = declared.get(node) if traffic_direction == _direction.FORWARD else None
            order_index += 1

            point_a_link = dict(point_a, link=list(link_of(point_a, observation_points) or []))
            point_b_link = dict(point_b, link=list(link_of(point_b, observation_points) or []))
            forwarding = forwarding_transition(
                node, before, after, point_a_link, point_b_link, node_state_dir
            )

            observed_transition = _evidence.classify_transition(before, after)
            grade = _evidence.grade(
                declared_behaviour=label["behaviour"] if label else None,
                traffic_direction=traffic_direction,
                observed_transition=observed_transition,
                before=before, after=after,
                bracket_basis=basis, correlation="unique",
                forwarding_entry=forwarding.get("matched_forwarding_entry"),
            )

            event_id = f"{run_document['run_id']}-{node}-{packet}-{order_index}"
            events.append({
                "schema": "execution-event-v3",
                "run_id": run_document["run_id"],
                # E_{i,k} carries the experiment it belongs to. Taken from the
                # run's declaration, so a derived row can never be relabelled
                # into an experiment its packets were not sent under.
                "experiment": experiment,
                "experiment_declared": experiment_declared,
                "policy_id": run_document["policy_id"],
                "representation": run_document["representation"],
                "event_id": event_id,
                "packet_correlation_id": packet,
                # Which way this packet is travelling, and so whether the
                # declared program governs it at all.
                "traffic_direction": traffic_direction,
                # N_i
                "node": node,
                "node_role": topology_roles.get(node, "unknown"),
                "sr_capable": node in sr_capable,
                "bracket_basis": basis,
                # B_i — a label from the declared program, never evidence, and
                # None where the program does not govern this direction.
                "declared_behaviour": label["behaviour"] if label else None,
                "declared_arguments": label["arguments"] if label else {},
                "declared_order": label["declared_order"] if label else None,
                "behaviour_is_declared": label is not None,
                # X_before, X_after — layer-aware
                "state_before": before,
                "state_after": after,
                "observed_at_before": {
                    "node": point_a["node"], "interface": point_a["interface"],
                    "direction": first.get("observation_direction"),
                },
                "observed_at_after": {
                    "node": point_b["node"], "interface": point_b["interface"],
                    "direction": second.get("observation_direction"),
                },
                "changed_fields": changed,
                "unchanged_fields": unchanged,
                # Excluded from BOTH sides of PTD: these could not be compared,
                # which is not the same as having been compared and found equal.
                "incomparable_fields": comparison["incomparable"],
                "packet_transformation_density": _metrics.packet_transformation_density(
                    changed, unchanged),
                # What the evidence shows, independent of the declared program
                "observed_transition": observed_transition,
                # How strongly it supports the declared instruction, where one applies
                "evidence_status": grade["status"],
                "evidence_reason": grade["reason"],
                # F_i
                "forwarding_transition": forwarding,
                "evidence": [first["evidence_ref"], second["evidence_ref"]],
                "limitation": (
                    "before/after ordering for a same_node bracket comes from the frames' own "
                    "Ethernet addresses; for a topology bracket it comes from the capture "
                    "timestamps, with the two ends of one wire held together by frame identity "
                    "and ordered egress-before-ingress (srv6obs.events.causal_order), and the "
                    "bracket establishes which node lies between two observed wires, not the "
                    "direction the packet crossed them."
                ),
            })

            rows.extend(build_execution_event_rows(
                experiment=experiment,
                policy_id=run_document["policy_id"],
                representation=run_document["representation"],
                run_id=run_document["run_id"],
                node=node,
                packet_correlation_id=packet,
                expected_behavior=label["behaviour"] if label else None,
                before=before,
                after=after,
                event_id=event_id,
                container=f"clab-{run_document['lab_name']}-{node}",
                node_role=topology_roles.get(node, "unknown"),
                sr_capable=node in sr_capable,
                execution_order=order_index,
                ingress_interface=point_a["interface"],
                egress_interface=point_b["interface"],
                bracket_status=basis,
                correlation_status="unique",
                traffic_direction=traffic_direction,
                observed_transition=observed_transition,
                evidence_status=grade["status"],
                changed_fields=changed,
                unchanged_fields=unchanged,
                incomparable_fields=comparison["incomparable"],
                attribution_note=(
                    None if label else
                    "the declared program addresses no instruction to this node in this "
                    "traffic direction; the transition is recorded as observed only"
                ),
            ))

    events_path = derived_dir / "execution_events.jsonl"
    with events_path.open("w") as handle:
        for event in events:
            handle.write(json.dumps(event, sort_keys=False) + "\n")

    dataset_path = derived_dir / "execution_event_rows.jsonl"
    with dataset_path.open("w") as handle:
        for row in rows:
            handle.write(json.dumps(row, sort_keys=False) + "\n")

    per_node: dict[str, int] = {}
    per_direction: dict[str, int] = {}
    per_status: dict[str, int] = {}
    per_transition: dict[str, int] = {}
    for event in events:
        per_node[event["node"]] = per_node.get(event["node"], 0) + 1
        for key, bucket in (("traffic_direction", per_direction),
                            ("evidence_status", per_status),
                            ("observed_transition", per_transition)):
            bucket[event[key]] = bucket.get(event[key], 0) + 1

    summary = {
        "schema": "execution-event-summary-v3",
        "experiment": experiment,
        "experiment_declared": experiment_declared,
        "events_by_traffic_direction": dict(sorted(per_direction.items())),
        "events_by_evidence_status": dict(sorted(per_status.items())),
        "events_by_observed_transition": dict(sorted(per_transition.items())),
        "run_id": run_document["run_id"],
        "policy_id": run_document["policy_id"],
        "representation": run_document["representation"],
        "packets_correlated": len(by_packet) - len(ambiguous),
        "packets_ambiguous": len(ambiguous),
        "frames_without_correlation_key": unkeyed,
        "execution_events": len(events),
        "events_per_node": dict(sorted(per_node.items())),
        "pairs_rejected_same_link": pairs_same_link,
        "pairs_rejected_not_bracketed": pairs_not_bracketed,
        "events_path": str(events_path.relative_to(run_dir)),
        "dataset_path": str(dataset_path.relative_to(run_dir)),
    }
    (derived_dir / "execution_event_summary.json").write_text(
        json.dumps(summary, indent=2) + "\n"
    )
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_dir", type=Path,
                        help="a run directory with derived/observations.jsonl already written")
    arguments = parser.parse_args()
    print(json.dumps(reconstruct_events(arguments.run_dir), indent=2))


if __name__ == "__main__":
    main()
