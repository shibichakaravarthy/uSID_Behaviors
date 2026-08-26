"""Stage 11: execution-event reconstruction (docs/NEW_METHODOLOGY.md, step 11).

Reads `derived/observations.jsonl` and assembles the analytical unit of the
active methodology, the execution event:

    E_i = (N_i, B_i, X_i^before, X_i^after, F_i)

- ``N_i`` is the node where the behaviour executed;
- ``B_i`` is the behaviour the declared program addresses to that node;
- ``X_i^before`` / ``X_i^after`` are the observed packet states either side of it;
- ``F_i`` is the forwarding transition — the link the packet arrived on, the
  link it left on, and the node-state entry that supports the attribution.

An event is only emitted where two consecutive observations **bracket exactly
one node**: two captures on two *different* links whose only shared node is
that one. Two captures on the same link bracket nothing — both ends of a wire
see the same frames, so a difference between them is not a transition. Where
the bracket does not hold, the pair is recorded with no executing node rather
than attributed by assumption.

``B_i`` is a *label* read from the declared program's node/behaviour list. It
names which instruction the program addressed to that node; it is never
evidence that the behaviour ran, and no predicted value is copied into any
observed field. What ran is what ``X^before -> X^after`` shows.

This module does NOT classify an observation as direct/indirect/unestablishable
and does not decide PASS/FAIL. It records what changed, where, and under which
declared instruction — the metrics stage quantifies it from there.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
from pathlib import Path
from typing import Any

import yaml

from srv6obs.dataset import build_execution_event_rows

#: The packet-state fields compared either side of a node. These are the
#: observed header fields the extractor records; nothing derived and nothing
#: predicted appears here.
STATE_FIELDS = (
    "destination_address",
    "source_address",
    "hop_limit",
    "payload_length",
    "next_header",
    "packet_length",
    "srh_present",
    "srh_size",
    "routing_type",
    "segments_left",
    "last_entry",
    "segment_list",
    "usid_carrier",
    "active_microsid",
    "remaining_microsids",
    "microsid_position",
)


# ---------------------------------------------------------------------------
# X: observed packet state
# ---------------------------------------------------------------------------

def packet_state(observation: dict[str, Any]) -> dict[str, Any]:
    """Flatten one observation into the packet state ``X`` at that point.

    Every value is read from the frame as captured. A field the frame does not
    carry is ``None``, which is distinct from a field carrying zero: an absent
    SRH has ``segments_left = None``, not 0.
    """
    state = observation["state"]
    ipv6 = state.get("ipv6") or {}
    srh = state.get("srh") or {}
    carrier = ((state.get("usid_carrier_state") or {}).get("destination")) or {}
    active_groups = carrier.get("active_groups")

    payload_length = ipv6.get("payload_length")
    return {
        "destination_address": ipv6.get("destination"),
        "source_address": ipv6.get("source"),
        "hop_limit": ipv6.get("hop_limit"),
        "payload_length": payload_length,
        "next_header": ipv6.get("next_header"),
        # L_pkt is the IPv6 packet: the 40-byte fixed header plus the payload
        # length the header itself declares. The captured frame length is kept
        # separately because it also counts the Ethernet header and any
        # link-layer padding, which are not part of the packet.
        "packet_length": (40 + int(payload_length)) if payload_length is not None else None,
        "frame_length": state.get("frame_length_on_wire") or state.get("frame_length_captured"),
        "srh_present": bool(state.get("srh_present")),
        "srh_size": srh.get("size_bytes") if state.get("srh_present") else 0,
        "routing_type": srh.get("routing_type"),
        "segments_left": srh.get("segments_left"),
        "last_entry": srh.get("last_entry"),
        "segment_list": srh.get("segment_list"),
        "srh_tlvs": srh.get("tag"),
        "usid_carrier": carrier.get("raw_groups"),
        "usid_block": carrier.get("locator_block"),
        "active_microsid": active_groups[0] if active_groups else None,
        "remaining_microsids": len(active_groups) if active_groups is not None else None,
        # How far the carrier has been consumed: under NEXT-CSID a node shifts
        # the carrier left, so the count of still-active groups falls by one per
        # executed micro-SID. Position is measured from the full group count.
        "microsid_position": (
            len(carrier["raw_groups"]) - len(active_groups)
            if carrier.get("raw_groups") is not None and active_groups is not None
            else None
        ),
    }


def changed_fields(before: dict[str, Any], after: dict[str, Any]) -> tuple[list[str], list[str]]:
    """Which observed state fields differ across the node, and which do not."""
    changed, unchanged = [], []
    for field in STATE_FIELDS:
        (changed if before.get(field) != after.get(field) else unchanged).append(field)
    return changed, unchanged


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
    arriving = before.get("destination_address")
    entry = forwarding_entry(node_state_dir / "pre" / node, arriving) if arriving else None
    return {
        "arrived_on_link": sorted(point_a.get("link") or []),
        "departed_on_link": sorted(point_b.get("link") or []),
        "arriving_destination": arriving,
        "departing_destination": after.get("destination_address"),
        "destination_rewritten": before.get("destination_address") != after.get("destination_address"),
        "hop_limit_decremented": (
            before.get("hop_limit") is not None and after.get("hop_limit") is not None
            and after["hop_limit"] == before["hop_limit"] - 1
        ),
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
    for order, item in enumerate(document.get("behaviours", []), start=1):
        labels[item["node"]] = {
            "behaviour": item["behaviour"],
            "arguments": item.get("arguments", {}),
            "declared_order": order,
        }
    return labels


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
    observation_points = yaml.safe_load(
        (run_dir / "inputs" / "catalogue" / "observation_points.yaml").read_text()
    )["points"]
    topology_roles = run_document.get("node_roles", {})
    sr_capable = set(run_document.get("sr_capable_nodes", []))
    declared = _declared_behaviours(run_dir)
    node_state_dir = run_dir / "raw" / "node_state"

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

    for packet, group in sorted(by_packet.items()):
        if packet in ambiguous:
            # Correlation could not be established with certainty for this key,
            # so no state and no transition is reconstructed from it.
            continue
        ordered = sorted(group, key=lambda o: o["capture_timestamp_epoch"])
        order_index = 0
        for first, second in zip(ordered, ordered[1:]):
            point_a, point_b = first["observation_point"], second["observation_point"]
            node, basis = intervening_node(point_a, point_b, observation_points)
            if basis == "same_link":
                pairs_same_link += 1
                continue
            if basis != "bracketed":
                pairs_not_bracketed += 1
                continue

            before = packet_state(first)
            after = packet_state(second)
            changed, unchanged = changed_fields(before, after)
            label = declared.get(node)
            order_index += 1

            point_a_link = dict(point_a, link=list(link_of(point_a, observation_points) or []))
            point_b_link = dict(point_b, link=list(link_of(point_b, observation_points) or []))
            forwarding = forwarding_transition(
                node, before, after, point_a_link, point_b_link, node_state_dir
            )

            event_id = f"{run_document['run_id']}-{node}-{packet}"
            events.append({
                "schema": "execution-event-v1",
                "run_id": run_document["run_id"],
                "policy_id": run_document["policy_id"],
                "representation": run_document["representation"],
                "event_id": event_id,
                "packet_correlation_id": packet,
                # N_i
                "node": node,
                "node_role": topology_roles.get(node, "unknown"),
                "sr_capable": node in sr_capable,
                "bracket_basis": basis,
                # B_i — a label from the declared program, never evidence
                "declared_behaviour": label["behaviour"] if label else "transit",
                "declared_arguments": label["arguments"] if label else {},
                "declared_order": label["declared_order"] if label else None,
                "behaviour_is_declared": label is not None,
                # X_before, X_after
                "state_before": before,
                "state_after": after,
                "observed_at_before": {"node": point_a["node"], "interface": point_a["interface"]},
                "observed_at_after": {"node": point_b["node"], "interface": point_b["interface"]},
                "changed_fields": changed,
                "unchanged_fields": unchanged,
                # F_i
                "forwarding_transition": forwarding,
                "evidence": [first["evidence_ref"], second["evidence_ref"]],
                "limitation": (
                    "bracketing uses declared topology only: it establishes which node lies "
                    "between two observed wires, not the direction the packet crossed them. "
                    "Ordering comes from the capture timestamps alone."
                ),
            })

            rows.extend(build_execution_event_rows(
                policy_id=run_document["policy_id"],
                representation=run_document["representation"],
                run_id=run_document["run_id"],
                node=node,
                packet_correlation_id=packet,
                expected_behavior=label["behaviour"] if label else "transit",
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
                attribution_note=(
                    None if label else
                    "no instruction is addressed to this node by the declared program; the packet "
                    "transited it under ordinary IPv6 forwarding"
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
    for event in events:
        per_node[event["node"]] = per_node.get(event["node"], 0) + 1

    summary = {
        "schema": "execution-event-summary-v1",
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
