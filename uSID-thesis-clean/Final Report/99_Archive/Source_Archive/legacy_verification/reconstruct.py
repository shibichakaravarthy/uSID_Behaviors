"""Stage 9: observed trace reconstruction from correlated evidence (Thesis §4.7).

Assembles ``T_obs`` from `derived/observations.jsonl` plus `raw/node_state/`,
following the four-step procedure of §4.7:

1. Correlated records are ordered by capture timestamp and by the
   topological position of their observation points.
2. Each record is associated with the node where it was captured — a
   location fact, read from `inputs/observation_plan.yaml`/the frame's own
   `observation_point`, never an inferred executing node.
3. A state change observed *between two consecutive records* can then be
   associated with the intervening node — this requires captures bracketing
   that node (Table 4.2: "Arrival and departure | Correlated captures at
   Nj, Nj+1"). The bracket is decided on the *links* the two captures sit on,
   not on the capturing nodes: two different links sharing exactly one node
   bracket that node, and two captures on the same link bracket nothing at
   all. Where a run places only one observation point, no node is ever
   bracketed, so no transition in it can attribute an executing node: it is
   recorded as unestablished, not guessed.
4. Node-state evidence (`raw/node_state/`) is used only to *support* such an
   attribution when step 3 did produce a candidate node — never to
   establish one by itself (§4.1 commitment 1).

This module does NOT:
- open `expected/` (RULES 14-15) — `inputs/program.yaml` supplies the
  instruction/node skeleton used only to label trace positions, and no
  value from it is copied into an observed field;
- treat `raw/traffic/` delivery outcomes as evidence of any transition;
- fabricate an executing node where step 3's bracketing condition is not met;
- decide PASS/FAIL or compute D/I/U/coverage (stages 10-11) — it records,
  per element, how the value was obtained (``observed``, ``supported`` by
  node state, or ``unestablished`` with a reason), which is what those
  stages read.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
from pathlib import Path
from typing import Any

import yaml

from archive.legacy_loader import load_logical_program

STATE_FIELDS = ("ipv6_destination", "segments_left", "srh", "carrier_state", "hop_limit", "packet_length")


def _observed(value: Any, evidence_ref: dict[str, Any]) -> dict[str, Any]:
    return {"status": "observed", "value": value, "provenance": evidence_ref}


def _not_applicable() -> dict[str, Any]:
    return {"status": "not_applicable"}


def _unestablished(reason: str) -> dict[str, Any]:
    return {"status": "unestablished", "reason": reason}


def _observation_provenance(observation: dict[str, Any]) -> dict[str, Any] | None:
    """The capture file and frame one observation record came from.

    Read from the record's own fields where present, otherwise from the first
    element that carries provenance — every element of one observation comes
    from the same frame, so any of them names it.
    """
    capture = (observation.get("observation_point") or {}).get("capture_file")
    frame = observation.get("frame_number")
    digest = observation.get("frame_sha256")
    if capture and frame is not None:
        return {"capture_file": capture, "frame_number": frame, "frame_sha256": digest}
    for element in (_element_state(observation) or {}).values():
        if isinstance(element, dict) and element.get("provenance"):
            return element["provenance"]
    return None


def _element_state(observation: dict[str, Any]) -> dict[str, Any]:
    """Wrap one correlated observation's raw fields as Tobs elements, in the
    same field set Texp uses, each carrying its own establishment status."""
    state = observation["state"]
    evidence_ref = observation["evidence_ref"]
    ipv6 = state.get("ipv6")
    srh = state.get("srh")
    usid = state.get("usid_carrier_state") or {}

    if ipv6 is None:
        ipv6_destination = _unestablished("frame carries no IPv6 header")
        hop_limit = _unestablished("frame carries no IPv6 header")
    else:
        ipv6_destination = _observed(ipv6["destination"], evidence_ref)
        hop_limit = _observed(ipv6["hop_limit"], evidence_ref)

    if state.get("srh_present"):
        segments_left = _observed(srh["segments_left"], evidence_ref)
        srh_field = _observed(
            {"present": True, "segment_list": srh["segment_list"],
             "header_ext_len_units": srh["header_ext_len_units"]},
            evidence_ref,
        )
    else:
        segments_left = _not_applicable()
        srh_field = _observed({"present": False}, evidence_ref)

    destination_carrier = usid.get("destination")
    carrier_state = _observed(destination_carrier, evidence_ref) if destination_carrier else _not_applicable()

    # L_pkt (Table 4.6) is the IPv6 packet: the 40-byte fixed header plus the
    # payload length the header itself declares. The captured frame length is
    # kept beside it because it includes the Ethernet header and any link-layer
    # padding, which are not part of the packet Eq. 4.5/4.6 predict.
    if ipv6 is None or ipv6.get("payload_length") is None:
        packet_length = _unestablished("frame carries no IPv6 header to measure")
    else:
        packet_length = _observed(40 + int(ipv6["payload_length"]), evidence_ref)
    frame_length = _observed(
        state.get("frame_length_on_wire") or state.get("frame_length_captured"), evidence_ref
    )

    return {
        "ipv6_destination": ipv6_destination,
        "segments_left": segments_left,
        "srh": srh_field,
        "carrier_state": carrier_state,
        "hop_limit": hop_limit,
        "packet_length": packet_length,
        "frame_length": frame_length,
    }


def _diff_fields(a: dict[str, Any], b: dict[str, Any]) -> tuple[list[str], list[str], list[str]]:
    """Which of the shared elements changed value, which stayed the same.
    An element unestablished on either side is neither — it is reported
    separately, not silently folded into "unchanged"."""
    changed, unchanged, indeterminate = [], [], []
    for field in STATE_FIELDS:
        av, bv = a[field], b[field]
        if av["status"] != "observed" or bv["status"] != "observed":
            indeterminate.append(field)
        elif av["value"] != bv["value"]:
            changed.append(field)
        else:
            unchanged.append(field)
    return changed, unchanged, indeterminate


def link_of(point: dict[str, Any], observation_points: dict[str, Any]) -> frozenset[str] | None:
    """The physical link an observation point sits on, as an unordered node pair.

    A capture on *node*'s *interface* sees the wire between *node* and
    whatever the declared topology says that interface connects to. Both
    endpoints of a link see the same frames, so it is the link — not the
    capturing node — that places an observation in the path.
    """
    node, iface = point.get("node"), point.get("interface")
    interfaces = observation_points.get(node, {}).get("interfaces", [])
    match = next((i for i in interfaces if i["name"] == iface), None)
    if match is None:
        return None
    return frozenset((node, match["connects_to"]))


def intervening_node(point_a: dict[str, Any], point_b: dict[str, Any],
                      observation_points: dict[str, Any]) -> tuple[str | None, str]:
    """Which node, if exactly one, lies between two consecutive observations.

    Table 4.2's bracket — "arrival and departure ... correlated captures at
    Nj, Nj+1" — holds when the two observations sit on two *different* links
    that share exactly one node: the packet was on one wire and then on the
    other, and only the node common to both could have moved it between them.
    This holds whether the two captures are taken at the same node on two of
    its interfaces or at the two neighbours either side of it, because both
    ends of a link observe the same wire.

    Returns ``(node, basis)``:

    - ``(X, "bracketed")`` — the two links share exactly node ``X``.
    - ``(None, "same_link")`` — both captures sit on the *same* wire. Nothing
      processed the packet between them, so a difference here is not a
      transition and must not be attributed to any node. Capturing at
      ``R7:eth4`` and at ``R6:eth3`` is one link observed twice, not a
      bracket around R6.
    - ``(None, "not_bracketed")`` — the links share no node (more than one
      node intervened), or a point is absent from the declared topology.

    The rule uses declared topology only. It establishes which node lies
    between the two wires, not the direction in which the packet crossed
    them; ordering comes from the capture timestamps, and that limitation is
    recorded on every transition rather than assumed away.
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


_ROUTE_PREFIX = re.compile(r"^([0-9a-fA-F:]+(?:/\d{1,3})?)\s")


def _forwarding_entry(node_dir: Path, destination: str) -> dict[str, Any] | None:
    """The forwarding entry a packet addressed to *destination* would match here.

    Table 4.2: `ip -6 route` establishes "which forwarding decision a packet of
    this form matches at this node", with the explicit limitation that it is
    "static state; does not show that this packet matched it". This is a real
    longest-prefix match over the node's archived routing table, not a text
    search: an SRv6 destination is matched by the locator prefix covering it,
    which never appears verbatim in the table.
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
        "source_file": str(table.name),
    }


def supporting_node_state(node: str, observed_value: Any, node_state_dir: Path) -> dict[str, Any] | None:
    """The node-state evidence that *supports* — never establishes — an attribution.

    Two independent things are looked for in *node*'s pre-capture state: the
    forwarding entry a packet addressed to the observed destination would match
    here (Table 4.2's FIB entry / next hop / egress interface), and any command
    output naming that destination verbatim (a local SID installed for it).

    §4.1 commitment 1 and §4.8 rule 1 both apply without exception: installed
    state shows that a behaviour was installed, never that it ran. Nothing here
    is ever promoted to establishing evidence, and every record says so.
    """
    if observed_value is None:
        return None
    node_dir = node_state_dir / "pre" / node
    if not node_dir.is_dir():
        return None

    verbatim = [
        path.name for path in sorted(node_dir.glob("*.txt"))
        if str(observed_value) in path.read_text()
    ]
    forwarding = _forwarding_entry(node_dir, str(observed_value))
    if not verbatim and forwarding is None:
        return None
    return {
        "node": node,
        "observed_destination": str(observed_value),
        "forwarding_entry": forwarding,
        "command_outputs_naming_it_verbatim": verbatim,
        "limitation": (
            "static state: it shows which forwarding decision a packet of this form would match "
            "at this node, not that this packet matched it (Table 4.2). Installation is not "
            "execution."
        ),
    }


def _build_packet_trace(packet_id: str, observations: list[dict[str, Any]],
                         observation_points: dict[str, Any], node_state_dir: Path) -> dict[str, Any]:
    ordered = sorted(observations, key=lambda o: o["capture_timestamp_epoch"])
    states = []
    for obs in ordered:
        states.append({
            "observation_point": {
                "node": obs["observation_point"]["node"],
                "interface": obs["observation_point"]["interface"],
            },
            "capture_timestamp": obs["capture_timestamp"],
            "elements": _element_state(obs),
        })

    transitions = []
    for a, b in zip(ordered, ordered[1:]):
        changed, unchanged, indeterminate = _diff_fields(
            _element_state(a), _element_state(b)
        )
        candidate, basis = intervening_node(
            a["observation_point"], b["observation_point"], observation_points
        )
        if basis == "bracketed":
            # The forwarding decision this node made was made on the address the
            # packet carried when it ARRIVED — the upstream observation. Matching
            # the downstream address instead would look up the entry the *next*
            # node uses and would never find the local SID whose behaviour
            # association is the evidence Table 4.2 actually names.
            arriving = _element_state(a)["ipv6_destination"]
            arriving_destination = arriving.get("value") if arriving["status"] == "observed" else None
            support = supporting_node_state(candidate, arriving_destination, node_state_dir)
            executing_node = {
                "status": "supported" if support else "bracketed",
                "basis": basis,
                "candidate_node": candidate,
                "supporting_evidence": support,
                "reason": (
                    "the two captures sit on two different links whose only shared node is this one, "
                    "so it is the only node that could have moved the packet between them"
                    + (
                        "; a node-state entry matching the observed destination supports, but does not "
                        "by itself establish, execution here"
                        if support else
                        "; no node-state entry matched the observed destination, and node state alone "
                        "could not establish execution in any case"
                    )
                ),
            }
        elif basis == "same_link":
            executing_node = {
                "status": "not_applicable",
                "basis": basis,
                "candidate_node": None,
                "supporting_evidence": None,
                "reason": (
                    "both captures sit on the same link, so no node processed the packet between them; "
                    "this pair is not a transition and nothing may be attributed from it"
                ),
            }
        else:
            executing_node = {
                "status": "unestablished",
                "basis": basis,
                "candidate_node": None,
                "supporting_evidence": None,
                "reason": (
                    "these two observation points do not bracket exactly one node in the declared topology "
                    "(Table 4.2 requires captures either side of Nj); more than one node, or none, lies "
                    "between them, so no execution can be attributed"
                ),
            }
        transitions.append({
            "is_transition": basis != "same_link",
            "bracket_basis": basis,
            # The two bracketing observations are the evidence for the
            # attribution, so each carries the frame it came from. Without this
            # the executing node — the single most consequential derived claim
            # in the trace — would be the one value an auditor could not follow
            # back to raw evidence (§4.7 evidence chain, and no orphaned values).
            "between": [
                {"node": a["observation_point"]["node"],
                 "interface": a["observation_point"]["interface"],
                 "provenance": _observation_provenance(a)},
                {"node": b["observation_point"]["node"],
                 "interface": b["observation_point"]["interface"],
                 "provenance": _observation_provenance(b)},
            ],
            "changed_fields": changed,
            "unchanged_fields": unchanged,
            "indeterminate_fields": indeterminate,
            "executing_node": executing_node,
        })

    return {
        "packet_id": packet_id,
        "observation_count": len(ordered),
        "states": states,
        "transitions": transitions,
    }


def reconstruct_run(run_dir: Path) -> dict[str, Any]:
    """Read `derived/observations.jsonl`, write `derived/Tobs.json`."""
    run_dir = run_dir.resolve()
    derived_dir = run_dir / "derived"
    observations = [
        json.loads(line)
        for line in (derived_dir / "observations.jsonl").read_text().splitlines()
        if line.strip()
    ]
    run_yaml = yaml.safe_load((run_dir / "run.yaml").read_text())
    observation_plan = yaml.safe_load((run_dir / "inputs" / "observation_plan.yaml").read_text())
    observation_points_doc = yaml.safe_load(
        (run_dir / "inputs" / "catalogue" / "observation_points.yaml").read_text()
    )
    observation_points = observation_points_doc["points"]
    node_state_dir = run_dir / "raw" / "node_state"

    # Structural skeleton only — the declared node/instruction sequence, read
    # from inputs/program.yaml, never from expected/Texp.json. No value is
    # copied from it into any observed element.
    program_path = run_dir / "inputs" / "experiments" / "programs"
    program_files = list(program_path.glob("*.yaml")) if program_path.is_dir() else []
    program = load_logical_program(program_files[0]) if program_files else None

    by_packet: dict[str, list[dict[str, Any]]] = {}
    ambiguous_packets: set[str] = set()
    non_traffic_frames = []
    for obs in observations:
        pid = obs["packet_id"]
        if pid is None:
            non_traffic_frames.append(obs["evidence_ref"])
            continue
        by_packet.setdefault(pid, []).append(obs)
        if obs["correlation"] == "ambiguous":
            ambiguous_packets.add(pid)

    packets = []
    for pid, obs_list in by_packet.items():
        if pid in ambiguous_packets:
            packets.append({
                "packet_id": pid,
                "correlation": "ambiguous",
                "observation_count": len(obs_list),
                "states": [],
                "transitions": [],
                "note": "correlation could not be established with certainty for this key; no state or transition is reconstructed from it (§4.7)",
            })
            continue
        trace = _build_packet_trace(pid, obs_list, observation_points, node_state_dir)
        trace["correlation"] = "unique"
        packets.append(trace)

    tobs = {
        "schema": "observed-trace-v1",
        "run_id": run_yaml["run_id"],
        "representation": run_yaml.get("representation"),
        "observation_condition": observation_plan.get("condition"),
        "program": program.identifier if program else None,
        "generated_from": [
            "derived/observations.jsonl",
            "raw/node_state/ (support only, never sole establishment)",
            "inputs/program.yaml (structural skeleton only)",
            "inputs/catalogue/observation_points.yaml (declared topology adjacency)",
        ],
        "declared_observation_points": observation_plan.get("points", []),
        "packets": packets,
        "non_traffic_frames": non_traffic_frames,
        "notes": [
            "observation_condition is 'multi': transitions are attributed only where two consecutive "
            "observation points bracket exactly one node in the declared topology.",
            "Delivery outcome in raw/traffic/ is not read here and is not evidence for any element above.",
            "Bracketing uses declared topology only. It establishes which node lies between two "
            "observed wires, not the direction the packet crossed them; ordering comes from the "
            "capture timestamps alone.",
        ],
    }

    (derived_dir / "Tobs.json").write_text(json.dumps(tobs, indent=2) + "\n")
    return {
        "tobs_path": str(derived_dir / "Tobs.json"),
        "packets_reconstructed": len(packets),
        "ambiguous_packets": len(ambiguous_packets),
        "non_traffic_frames": len(non_traffic_frames),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_dir", type=Path, help="a run directory with derived/observations.jsonl already written")
    args = parser.parse_args()
    summary = reconstruct_run(args.run_dir)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
