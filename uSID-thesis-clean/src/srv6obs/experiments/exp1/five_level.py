"""Experiment 1 — the five-level operational observation dataset.

Experiment 1 observes SRv6 network-program execution through five complementary
operational evidence levels.  The unit of analysis is one correlated execution
event::

    E_{i,k} = (I_i, N_i, B_i, X_before, X_after, F_{i,k}, O_{i,k})
    O_{i,k} = (O_CP, O_N, O_DP, O_P, O_NW)

Every valid declared execution event yields exactly ONE canonical row linking
all five levels.  These are five evidence *views* of the same packet execution
event, never five independent analyses.

What each level answers, and what it is not allowed to establish:

``O_CP``  What programmed state was externally available at this node?
          Operational context.  Configuration never proves packet execution.
``O_N``   Where was the packet transformation localized?  The same PacketID,
          bracketed across one node's ingress and egress wires.
``O_DP``  What forwarding context existed for the observed transition?
          Corroboration, not packet-specific proof: there is no per-packet
          counter, and none is fabricated.
``O_P``   What externally observable packet state changed, X_before -> X_after?
``O_NW``  What happened next to the SAME correlated packet?  Derived from an
          actual later observation, never from the current transition label.

Identity: every row carries the experiment its packets were transmitted under,
read from the run's own declaration (:mod:`srv6obs.identity`).  A row is never
relabelled into an experiment it was not generated for.
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from pathlib import Path
from typing import Any, Iterable, Iterator

import yaml

from srv6obs import identity
from srv6obs.core import evidence as _evidence

ROOT = Path(__file__).resolve().parents[4]

#: The five levels, in the order every table, figure and sheet presents them.
LEVELS = ("CP", "N", "DP", "P", "NW")

LEVEL_TITLES = {
    "CP": "O_CP — control plane",
    "N": "O_N — node",
    "DP": "O_DP — data plane",
    "P": "O_P — packet",
    "NW": "O_NW — network effect",
}

#: Availability codes (§6).  ``NA`` is scientifically not applicable and is
#: never silently read as 0.
AVAILABLE, MISSING, NOT_APPLICABLE = 1, 0, "NA"

#: Program order for every presentation.
BEHAVIOUR_ORDER = ("H.Encaps", "End", "End.X", "End.DX6", "End.DT6")
REPRESENTATIONS = ("classic", "usid")

#: O_P field comparability classes (§3).
COMPARABLE_CHANGED = "COMPARABLE_CHANGED"
COMPARABLE_UNCHANGED = "COMPARABLE_UNCHANGED"
HEADER_CREATED = "NOT_COMPARABLE_HEADER_CREATED"
HEADER_REMOVED = "NOT_COMPARABLE_HEADER_REMOVED"
NOT_OBSERVABLE = "NOT_OBSERVABLE"
NOT_APPLICABLE_FIELD = "NOT_APPLICABLE"

#: Fields that only one representation can carry.  Under the other encoding
#: there is nothing that could have been observed, so the comparison is
#: ``NOT_APPLICABLE`` -- a property of the representation -- rather than
#: ``NOT_OBSERVABLE``, which would imply an observation was attempted and
#: failed.  Neither is ever read as a 0% change rate.
#:
#: The SRH fields are deliberately NOT listed here: a uSID packet may legally
#: carry an SRH, so an absent SRH under uSID is a measured finding and stays
#: ``NOT_OBSERVABLE``.
REPRESENTATION_ONLY_FIELDS = {
    "usid_carrier": "usid",
    "active_microsid": "usid",
    "microsid_position": "usid",
    "remaining_microsids": "usid",
}

#: A declared instruction node can be crossed twice by the same packet: once
#: exercising the instruction, and once as a plain transit hop (a hairpin through
#: a service node, for example).  Both are real correlated execution events and
#: both are retained; only the first is evidence ABOUT the instruction, so the
#: two are separated rather than averaged together.
EXERCISED = "EXERCISED_INSTRUCTION"
TRANSIT_AT_DECLARED_NODE = "TRANSIT_AT_DECLARED_NODE"

#: O_NW effect classes (§3).
PROGRAM_ADVANCE = "PROGRAM_ADVANCE"
TRANSIT_CONTINUATION = "TRANSIT_CONTINUATION"
ADJACENCY_FORWARD = "ADJACENCY_FORWARD"
SERVICE_ADVANCE = "SERVICE_ADVANCE"
DOMAIN_EXIT = "DOMAIN_EXIT"
VRF_DELIVERY = "VRF_DELIVERY"
NO_LATER_OBSERVATION = "NO_LATER_OBSERVATION"

#: The O_P fields compared for every event, in presentation order.  Each entry
#: is ``(column, state part, field)``; the state part is the layer-aware packet
#: state that :mod:`srv6obs.core.packet_state` produced.
PACKET_FIELDS: tuple[tuple[str, str, str], ...] = (
    ("ipv6_source", "transport", "source_address"),
    ("ipv6_destination", "transport", "destination_address"),
    ("hop_limit", "transport", "hop_limit"),
    ("traffic_class", "transport", "traffic_class"),
    ("flow_label", "transport", "flow_label"),
    ("packet_length", "transport", "packet_length"),
    ("payload_length", "transport", "payload_length"),
    ("next_header", "transport", "next_header"),
    ("srh_present", "srh", "present"),
    ("srh_size", "srh", "size_bytes"),
    ("segments_left", "srh", "segments_left"),
    ("last_entry", "srh", "last_entry"),
    ("segment_list", "srh", "segment_list"),
    ("usid_carrier", "usid", "carrier"),
    ("active_microsid", "usid", "active_microsid"),
    ("microsid_position", "usid", "microsid_position"),
    ("remaining_microsids", "usid", "remaining_microsids"),
)

# The two explicitly different field universes used inside O_P/T_F.  The
# common universe contains only variables with the same semantic definition in
# both packet representations.  Representation-specific PTD additionally
# includes the SRH program state and, for uSID, the decoded carrier state.  The
# four uSID variables are deterministic semantic views of the Destination
# Address rather than four independent wire fields; PTD_rep is therefore a
# density over the declared representation state model, not a byte-level
# independence claim.  PTD_common is the constrained scalar cross-encoding
# comparison.
COMMON_FIELD_COLUMNS = frozenset({
    "ipv6_source", "ipv6_destination", "hop_limit", "traffic_class",
    "flow_label", "packet_length", "payload_length", "next_header",
    "srh_present",
})
SRH_FIELD_COLUMNS = frozenset({
    "srh_size", "segments_left", "last_entry", "segment_list",
})
USID_FIELD_COLUMNS = frozenset({
    "usid_carrier", "active_microsid", "microsid_position",
    "remaining_microsids",
})
REPRESENTATION_FIELD_COLUMNS = {
    "classic": COMMON_FIELD_COLUMNS | SRH_FIELD_COLUMNS,
    "usid": COMMON_FIELD_COLUMNS | SRH_FIELD_COLUMNS | USID_FIELD_COLUMNS,
}

# Structural variables are deliberately separate from PACKET_FIELDS.  They
# describe a protocol-layer boundary and never enter PTD_rep/PTD_common.
STRUCTURAL_PROPERTIES = (
    "encap_depth", "outer_srv6_ipv6_present", "srh_presence",
    "packet_length", "srh_length", "outer_header_type",
)

INNER_FIELDS: tuple[tuple[str, str], ...] = (
    ("ipv6_source", "source_address"),
    ("ipv6_destination", "destination_address"),
    ("hop_limit", "hop_limit"),
    ("payload_length", "payload_length"),
    ("packet_length", "packet_length"),
    ("next_header", "next_header"),
)

#: The subset Figure 3 draws, with the labels a thesis reader can name.
FIGURE3_FIELDS = (
    ("ipv6_destination", "DA"),
    ("hop_limit", "Hop Limit"),
    ("packet_length", "Packet length"),
    ("srh_present", "SRH presence"),
    ("srh_size", "SRH size"),
    ("segments_left", "Segments Left"),
    ("segment_list", "Segment List"),
    ("usid_carrier", "uSID carrier"),
    ("active_microsid", "Active micro-SID"),
    ("microsid_position", "Micro-SID position"),
    ("remaining_microsids", "Remaining micro-SIDs"),
)


class FiveLevelError(RuntimeError):
    """The five-level dataset cannot be built from the admitted corpus."""


# ---------------------------------------------------------------------------
# Reading a run
# ---------------------------------------------------------------------------

def jsonl(path: Path) -> Iterator[dict[str, Any]]:
    if not path.is_file():
        return
    with path.open() as handle:
        for line in handle:
            if line.strip():
                yield json.loads(line)


def _run_document(run_dir: Path) -> dict[str, Any]:
    return yaml.safe_load((run_dir / "run.yaml").read_text()) or {}


def run_key(run_dir: Path, document: dict[str, Any]) -> str:
    """``<experiment>:<run directory>:<run_id>`` — unique, and self-describing.

    The experiment is part of the key because two runs of the same policy under
    different experiments are different experimental subjects.
    """
    relative = run_dir.resolve().relative_to(ROOT)
    return f"{identity.of_run(run_dir)}:{relative}:{document.get('run_id', run_dir.name)}"


def packet_index(run_dir: Path) -> dict[str, dict[str, Any]]:
    """``correlation id -> the generator's PacketID and probe facts``.

    An execution event is keyed by the ICMPv6 correlation id.  The PacketID
    listed in the pre-transmission manifest reaches it only through the
    observation records, which carry the fingerprint decoded from the payload.
    Every level is then joined on that one PacketID (§3).
    """
    index: dict[str, dict[str, Any]] = {}
    for record in jsonl(run_dir / "derived" / "observations.jsonl"):
        key = record.get("packet_id")
        probe = record.get("probe") or {}
        if not key or key in index or probe.get("fingerprint_status") != "present":
            continue
        index[key] = {
            "packet_id": probe.get("packet_id"),
            "logical_probe_id": probe.get("logical_probe_id"),
            "probe_sequence": probe.get("packet_sequence"),
            "probe_experiment": probe.get("experiment"),
            "payload_intact": probe.get("payload_intact"),
        }
    return index


def frame_index(run_dir: Path) -> dict[tuple[str, int], dict[str, Any]]:
    """``(capture file, frame number) -> the parsed frame``."""
    return {
        ((record.get("observation_point") or {}).get("capture_file"),
         record.get("frame_number")): record
        for record in jsonl(run_dir / "derived" / "frames.jsonl")
    }


# ---------------------------------------------------------------------------
# O_CP — control-plane observation
# ---------------------------------------------------------------------------

_SEG6LOCAL = re.compile(r"^(?P<sid>\S+)\s+.*encap seg6local action (?P<action>\S+)")
_SEG6_ENCAP = re.compile(r"^(?P<prefix>\S+)\s+.*encap seg6 mode (?P<mode>\S+)")

#: The archived commands O_CP is read from, per node and phase.  Named so a
#: row can state its own raw source rather than implying one.
_STATE_FILES = ("ip_route_show_table_all.txt", "ip_link_show.txt", "ip_rule_show.txt",
                "vtysh_show_segment-routing_srv6_locator.txt",
                "vtysh_show_isis_neighbor.txt")


def _state_sources(run_dir: Path, node: str, phase: str) -> list[Path]:
    base = run_dir / "raw" / "node_state" / phase / node
    return [base / name for name in _STATE_FILES if (base / name).is_file()]


def control_plane(run_dir: Path, node: str, behaviour: str) -> dict[str, Any]:
    """What programmed state was externally available at this node.

    Read from the archived pre-state command output.  This is operational
    context: it says which forwarding decision a packet of this shape would
    match here.  It never says that this packet executed anything.
    """
    row: dict[str, Any] = {
        "cp_local_sid": "", "cp_installed_action": "", "cp_locator": "",
        "cp_route_context": "", "cp_table_or_vrf": "", "cp_next_hop": "",
        "cp_output_interface": "", "cp_entry_matched": False,
        "cp_pre_source": "", "cp_post_source": "",
        "cp_interpretation": "programmed state available at this node; operational "
                             "context only, never proof that this packet executed",
    }
    for phase in ("pre", "post"):
        sources = _state_sources(run_dir, node, phase)
        row[f"cp_{phase}_source"] = ";".join(
            str(p.relative_to(run_dir)) for p in sources)

    routes = run_dir / "raw" / "node_state" / "pre" / node / "ip_route_show_table_all.txt"
    if routes.is_file():
        for line in routes.read_text(errors="replace").splitlines():
            local = _SEG6LOCAL.match(line.strip())
            if local and (not behaviour or local.group("action") == behaviour):
                row.update(cp_local_sid=local.group("sid"),
                           cp_installed_action=local.group("action"),
                           cp_route_context=line.strip(), cp_entry_matched=True)
                break
            encap = _SEG6_ENCAP.match(line.strip()) if behaviour == "H.Encaps" else None
            if encap:
                row.update(cp_local_sid=encap.group("prefix"),
                           cp_installed_action=f"H.Encaps (seg6 mode {encap.group('mode')})",
                           cp_route_context=line.strip(), cp_entry_matched=True)
                break
        if row["cp_route_context"]:
            route = row["cp_route_context"]
            next_hop = re.search(r"\bnh6\s+(\S+)", route) or \
                re.search(r"\bvia\s+(\S+)", route)
            device = re.search(r"\bdev\s+(\S+)", route)
            row["cp_next_hop"] = next_hop.group(1) if next_hop else ""
            row["cp_output_interface"] = device.group(1) if device else ""
            # End.DT6 delivers into a VRF table rather than the main table, and
            # that table number is part of the programmed instruction. Recorded
            # as a VRF, never flattened to "main".
            table = re.search(r"\btable\s+(\S+)", route)
            vrf = re.search(r"\bvrftable\s+(\S+)", route)
            if vrf:
                row["cp_table_or_vrf"] = f"vrf {vrf.group(1)}"
            elif table:
                row["cp_table_or_vrf"] = table.group(1)
            else:
                row["cp_table_or_vrf"] = "main"

    # The locator comes from FRR's own locator table, not from a route line.
    locator = run_dir / "raw" / "node_state" / "pre" / node / \
        "vtysh_show_segment-routing_srv6_locator.txt"
    if locator.is_file():
        for line in locator.read_text(errors="replace").splitlines():
            prefix = re.search(r"(\S+::/\d+)", line)
            if prefix:
                row["cp_locator"] = prefix.group(1)
                break
    return row


def q_control_plane(row: dict[str, Any]) -> int | str:
    """1 when pre and post programmed state were archived AND an entry matched."""
    if not (row["cp_pre_source"] and row["cp_post_source"]):
        return MISSING
    return AVAILABLE if row["cp_entry_matched"] else MISSING


# ---------------------------------------------------------------------------
# O_N — node-level observation
# ---------------------------------------------------------------------------

def node_level(event: dict[str, Any], frames: dict[tuple[str, int], dict[str, Any]],
               ) -> dict[str, Any]:
    """Where the transformation was localized: one node, two wires, one PacketID."""
    evidence = event.get("evidence") or []
    before = evidence[0] if evidence else {}
    after = evidence[1] if len(evidence) > 1 else {}
    before_frame = frames.get((before.get("capture_file"), before.get("frame_number")), {})
    after_frame = frames.get((after.get("capture_file"), after.get("frame_number")), {})
    return {
        "node_observed": event.get("node"),
        "ingress_interface": (event.get("observed_at_before") or {}).get("interface", ""),
        "ingress_capture": before.get("capture_file", ""),
        "ingress_frame": before.get("frame_number", ""),
        "ingress_frame_sha256": before.get("frame_sha256", ""),
        "ingress_timestamp": before_frame.get("frame_timestamp", ""),
        "egress_interface": (event.get("observed_at_after") or {}).get("interface", ""),
        "egress_capture": after.get("capture_file", ""),
        "egress_frame": after.get("frame_number", ""),
        "egress_frame_sha256": after.get("frame_sha256", ""),
        "egress_timestamp": after_frame.get("frame_timestamp", ""),
        "node_bracket_basis": event.get("bracket_basis", ""),
        "node_interpretation": "the externally visible transformation is bracketed "
                            "across this node",
    }


def q_node(row: dict[str, Any]) -> int | str:
    """1 when the bracket is complete and ordered; 0 when any part is missing."""
    required = (row["ingress_interface"], row["egress_interface"],
                row["ingress_capture"], row["egress_capture"],
                row["ingress_frame_sha256"], row["egress_frame_sha256"])
    if not all(required):
        return MISSING
    if row["ingress_frame"] == "" or row["egress_frame"] == "":
        return MISSING
    before, after = row["ingress_timestamp"], row["egress_timestamp"]
    if before and after and not before < after:
        return MISSING
    return AVAILABLE


# ---------------------------------------------------------------------------
# O_DP — data-plane observation
# ---------------------------------------------------------------------------

def data_plane(event: dict[str, Any], control: dict[str, Any],
               forwarding_state_archived: bool) -> dict[str, Any]:
    """Forwarding context for the observed transition.

    There is no per-packet forwarding counter in this laboratory, so none is
    reported.  ``dp_packet_specific_counter_available`` is stated on every row
    so a reader never has to assume it.
    """
    transition = event.get("forwarding_transition") or {}
    matched = transition.get("matched_forwarding_entry") or {}
    return {
        "dp_active_sid": control["cp_local_sid"],
        "dp_matched_forwarding_entry": matched.get("entry", ""),
        "dp_matched_prefix_length": matched.get("matched_prefix_length", ""),
        "dp_forwarding_action": matched.get("behaviour_association")
        or control["cp_installed_action"],
        "dp_next_hop": matched.get("next_hop") or control["cp_next_hop"],
        "dp_output_interface": matched.get("egress_interface") or control["cp_output_interface"],
        "dp_table_or_vrf": control["cp_table_or_vrf"],
        "dp_evidence_type": "INSTALLED_FORWARDING_STATE" if matched else (
            "NO_MATCHING_ENTRY" if forwarding_state_archived else "NOT_ARCHIVED"),
        "dp_source": matched.get("source_file", ""),
        "dp_arrived_on_link": " - ".join(transition.get("arrived_on_link") or []),
        "dp_departed_on_link": " - ".join(transition.get("departed_on_link") or []),
        "dp_packet_specific_counter_available": False,
        "dp_limitation": transition.get("limitation", ""),
        "dp_interpretation": "forwarding context corroborates the event; it is not "
                             "packet-specific proof",
    }


def q_data_plane(row: dict[str, Any]) -> int | str:
    """NA when no forwarding state was archived for this node at all."""
    if row["dp_evidence_type"] == "NOT_ARCHIVED":
        return NOT_APPLICABLE
    return AVAILABLE if row["dp_matched_forwarding_entry"] else MISSING


# ---------------------------------------------------------------------------
# O_P — packet-level observation
# ---------------------------------------------------------------------------

def _field(state: dict[str, Any], part: str, name: str) -> Any:
    return (state.get(part) or {}).get(name)


def _metric_counts(row: dict[str, Any], columns: Iterable[str]) -> tuple[int, int, list[str]]:
    comparable = [column for column in columns
                  if row.get(f"{column}_class") in
                  (COMPARABLE_CHANGED, COMPARABLE_UNCHANGED)]
    changed = [column for column in comparable
               if row.get(f"{column}_class") == COMPARABLE_CHANGED]
    return len(comparable), len(changed), sorted(changed)


def _structural_packet_metrics(before: dict[str, Any],
                               after: dict[str, Any]) -> dict[str, Any]:
    """Measured T_S state and metrics for one packet bracket.

    The observed wire-frame length remains a signed structural delta.  SRH
    length is comparable only when an SRH exists on both sides; absence is not
    silently converted into a zero-byte header.
    """
    depth_before = before.get("encapsulation_depth")
    depth_after = after.get("encapsulation_depth")
    srh_before = (before.get("srh") or {}).get("present")
    srh_after = (after.get("srh") or {}).get("present")
    values: dict[str, tuple[Any, Any]] = {
        "encap_depth": (depth_before, depth_after),
        "outer_srv6_ipv6_present": (
            None if depth_before is None else depth_before > 0,
            None if depth_after is None else depth_after > 0),
        "srh_presence": (srh_before, srh_after),
        "packet_length": (before.get("frame_length"), after.get("frame_length")),
        "srh_length": (
            (before.get("srh") or {}).get("size_bytes") if srh_before is True else None,
            (after.get("srh") or {}).get("size_bytes") if srh_after is True else None),
        "outer_header_type": (
            None if depth_before is None else
            ("SRV6_OUTER_IPV6" if depth_before > 0 else "NATIVE_IPV6"),
            None if depth_after is None else
            ("SRV6_OUTER_IPV6" if depth_after > 0 else "NATIVE_IPV6")),
    }
    result: dict[str, Any] = {}
    comparable: list[str] = []
    changed: list[str] = []
    for name in STRUCTURAL_PROPERTIES:
        left, right = values[name]
        result[f"struct_{name}_before"] = left
        result[f"struct_{name}_after"] = right
        if left is None or right is None:
            result[f"struct_{name}_class"] = NOT_OBSERVABLE
            continue
        comparable.append(name)
        if left != right:
            changed.append(name)
            result[f"struct_{name}_class"] = COMPARABLE_CHANGED
        else:
            result[f"struct_{name}_class"] = COMPARABLE_UNCHANGED

    n_comparable, n_changed = len(comparable), len(changed)
    result.update({
        "structural_n_comparable": n_comparable,
        "structural_n_changed": n_changed,
        "structural_changed_property_set": ";".join(changed),
        "stc_structural": n_changed if n_comparable else "",
        "structural_density": n_changed / n_comparable if n_comparable else "",
        "encap_depth_before": depth_before,
        "encap_depth_after": depth_after,
        "delta_encap_depth": (
            depth_after - depth_before
            if isinstance(depth_before, int) and isinstance(depth_after, int) else ""),
        "packet_length_before": before.get("frame_length"),
        "packet_length_after": after.get("frame_length"),
        "delta_packet_length": (
            after["frame_length"] - before["frame_length"]
            if isinstance(before.get("frame_length"), (int, float))
            and isinstance(after.get("frame_length"), (int, float)) else ""),
        "srh_presence_before": srh_before,
        "srh_presence_after": srh_after,
        "srh_length_before": values["srh_length"][0],
        "srh_length_after": values["srh_length"][1],
        "delta_srh_length": (
            values["srh_length"][1] - values["srh_length"][0]
            if all(isinstance(v, (int, float)) for v in values["srh_length"])
            else ""),
    })
    if srh_before is None or srh_after is None:
        result["srh_transition"] = NOT_OBSERVABLE
    elif not srh_before and srh_after:
        result["srh_transition"] = "CREATED"
    elif srh_before and not srh_after:
        result["srh_transition"] = "REMOVED"
    elif srh_before and srh_after:
        result["srh_transition"] = "PRESERVED"
    else:
        result["srh_transition"] = "ABSENT"
    return result


def _inner_preservation(before: dict[str, Any], after: dict[str, Any],
                        boundary: bool) -> dict[str, Any]:
    """Compare the same correlated innermost IPv6 packet across a boundary."""
    if not boundary:
        result = {
            "inner_preservation_established": NOT_APPLICABLE_FIELD,
            "inner_n_comparable": "", "inner_n_changed": "", "inner_ptd": "",
            "inner_changed_field_set": "",
        }
        for column, _ in INNER_FIELDS:
            result[f"inner_before_{column}"] = ""
            result[f"inner_after_{column}"] = ""
            result[f"inner_{column}_class"] = NOT_APPLICABLE_FIELD
        return result
    left = before.get("payload") or {}
    right = after.get("payload") or {}
    comparable: list[str] = []
    changed: list[str] = []
    for column, key in INNER_FIELDS:
        a, b = left.get(key), right.get(key)
        if a is None or b is None:
            continue
        comparable.append(column)
        if a != b:
            changed.append(column)
    n_comparable = len(comparable)
    result = {
        "inner_preservation_established": bool(n_comparable),
        "inner_n_comparable": n_comparable,
        "inner_n_changed": len(changed),
        "inner_ptd": len(changed) / n_comparable if n_comparable else "",
        "inner_changed_field_set": ";".join(changed),
    }
    for column, key in INNER_FIELDS:
        a, b = left.get(key), right.get(key)
        result[f"inner_before_{column}"] = a
        result[f"inner_after_{column}"] = b
        result[f"inner_{column}_class"] = (
            NOT_OBSERVABLE if a is None or b is None else
            COMPARABLE_CHANGED if a != b else COMPARABLE_UNCHANGED)
    return result


def packet_level(event: dict[str, Any], representation: str) -> dict[str, Any]:
    """X_before vs X_after, field by field, with an explicit comparability class.

    ``missing`` is never read as zero, and an absent SRH never becomes
    ``Segments Left = 0``: a field neither side carries is ``NOT_OBSERVABLE``
    and takes no part in any denominator.
    """
    before = event.get("state_before") or {}
    after = event.get("state_after") or {}
    depth_before = before.get("encapsulation_depth")
    depth_after = after.get("encapsulation_depth")
    same_layer = depth_before == depth_after
    boundary = (HEADER_CREATED if (depth_before or 0) < (depth_after or 0)
                else HEADER_REMOVED)

    row: dict[str, Any] = {
        "p_layer_comparable": same_layer,
        "p_encapsulation_depth_before": depth_before,
        "p_encapsulation_depth_after": depth_after,
        "p_header_boundary": "" if same_layer else boundary,
        "p_interpretation": "externally observable packet state either side of the "
                            "node bracket",
    }
    comparable = changed = 0
    changed_names: list[str] = []
    for column, part, name in PACKET_FIELDS:
        a, b = _field(before, part, name), _field(after, part, name)
        row[f"before_{column}"] = json.dumps(a) if isinstance(a, list) else a
        row[f"after_{column}"] = json.dumps(b) if isinstance(b, list) else b
        if REPRESENTATION_ONLY_FIELDS.get(column, representation) != representation:
            # This encoding has no such field to carry; nothing was missed.
            state = NOT_APPLICABLE_FIELD
        elif column == "srh_size" and not (
                (before.get("srh") or {}).get("present") and
                (after.get("srh") or {}).get("present")):
            # An absent SRH has no semantic length. packet_state historically
            # stores a convenience 0, but that representation-size convention
            # must not enter a field metric as an observed zero-byte header.
            state = NOT_OBSERVABLE
        elif a is None and b is None:
            state = NOT_OBSERVABLE
        elif not same_layer:
            state = boundary
        else:
            state = COMPARABLE_CHANGED if a != b else COMPARABLE_UNCHANGED
            comparable += 1
            if a != b:
                changed += 1
                changed_names.append(column)
        row[f"{column}_class"] = state
    row["p_comparable_fields"] = comparable
    row["p_changed_fields"] = changed
    row["p_changed_field_set"] = ";".join(changed_names)

    # Recompute the superseded scalar exactly for the correction audit.  The
    # old implementation excluded decoded uSID state and treated the internal
    # convenience srh.size_bytes=0 as an observed unchanged field when no SRH
    # existed.  These columns are historical diagnostics only; no final figure
    # or scientific result uses them.
    legacy_comparable = legacy_changed = 0
    if same_layer:
        for column, part, name in PACKET_FIELDS:
            if column in USID_FIELD_COLUMNS:
                continue
            a, b = _field(before, part, name), _field(after, part, name)
            if a is None and b is None:
                continue
            legacy_comparable += 1
            legacy_changed += int(a != b)
    row["legacy_field_n_comparable"] = legacy_comparable
    row["legacy_field_n_changed"] = legacy_changed
    row["legacy_stc"] = legacy_changed
    row["legacy_ptd"] = (legacy_changed / legacy_comparable
                         if legacy_comparable else "")
    universe = REPRESENTATION_FIELD_COLUMNS.get(representation, COMMON_FIELD_COLUMNS)
    field_n, field_changed, field_names = _metric_counts(row, universe)
    common_n, common_changed, common_names = _metric_counts(row, COMMON_FIELD_COLUMNS)
    row.update({
        "field_n_comparable": field_n,
        "field_n_changed": field_changed,
        "field_changed_field_set": ";".join(field_names),
        "stc_field": field_changed if field_n else "",
        "ptd_rep": field_changed / field_n if field_n else "",
        "common_n_comparable": common_n,
        "common_n_changed": common_changed,
        "common_changed_field_set": ";".join(common_names),
        "ptd_common": common_changed / common_n if common_n else "",
    })
    # Backward-compatible aliases now point to the explicitly named field
    # metric. Crucially, a boundary is blank/N/A in the event dataset itself;
    # it is no longer a hidden numeric STC=0.
    row["p_metric_comparable_fields"] = field_n
    row["p_metric_changed_fields"] = field_changed
    row["p_metric_changed_field_set"] = ";".join(field_names)
    row["STC"] = row["stc_field"]
    row["PTD"] = row["ptd_rep"]

    structural = _structural_packet_metrics(before, after)
    row.update(structural)
    boundary_event = depth_before != depth_after
    row.update(_inner_preservation(before, after, boundary_event))

    row["carrier_before"] = row.get("before_usid_carrier")
    row["carrier_after"] = row.get("after_usid_carrier")
    carrier_observed = (row["carrier_before"] not in ("", None)
                        and row["carrier_after"] not in ("", None))
    row["carrier_advanced"] = (
        row["carrier_before"] != row["carrier_after"] if carrier_observed else "")
    row["active_microsid_before"] = row.get("before_active_microsid")
    row["active_microsid_after"] = row.get("after_active_microsid")
    row["microsid_position_before"] = row.get("before_microsid_position")
    row["microsid_position_after"] = row.get("after_microsid_position")
    row["remaining_microsids_before"] = row.get("before_remaining_microsids")
    row["remaining_microsids_after"] = row.get("after_remaining_microsids")
    # Directly decoded 16-bit storage quantities and separately derived
    # policy-aware logical quantities.  The legacy names above are retained for
    # schema compatibility but must never be read as logical instruction counts.
    row["active_carrier_group_16bit_before"] = row.get(
        "before_active_carrier_group_16bit", row.get("before_active_microsid"))
    row["active_carrier_group_16bit_after"] = row.get(
        "after_active_carrier_group_16bit", row.get("after_active_microsid"))
    row["carrier_groups_16bit_remaining_before"] = row.get(
        "before_carrier_groups_16bit_remaining", row.get("before_remaining_microsids"))
    row["carrier_groups_16bit_remaining_after"] = row.get(
        "after_carrier_groups_16bit_remaining", row.get("after_remaining_microsids"))
    for name in (
            "logical_instruction", "logical_instruction_index",
            "logical_instructions_remaining",
            "logical_program_instructions_remaining",
            "active_da_carrier_bits_used", "active_da_carrier_bits_remaining",
            "carrier_index"):
        row[f"{name}_before"] = row.get(f"before_{name}")
        row[f"{name}_after"] = row.get(f"after_{name}")
    sl_changed = row.get("segments_left_class") == COMPARABLE_CHANGED
    row["carrier_boundary"] = (
        bool(row["carrier_advanced"] and sl_changed) if carrier_observed else "")

    delta_depth = structural["delta_encap_depth"]
    if isinstance(delta_depth, (int, float)) and delta_depth > 0:
        row["transformation_class"] = "STRUCTURAL_ENCAPSULATION"
    elif isinstance(delta_depth, (int, float)) and delta_depth < 0:
        row["transformation_class"] = "STRUCTURAL_DECAPSULATION"
    elif field_n and structural["structural_n_changed"]:
        row["transformation_class"] = "FIELD_AND_STRUCTURAL"
    elif field_n:
        row["transformation_class"] = "FIELD_TRANSFORMATION"
    elif structural["structural_n_comparable"]:
        row["transformation_class"] = "NO_COMPARABLE_PACKET_STATE"
    else:
        row["transformation_class"] = "NOT_OBSERVABLE"
    return row


def q_packet(row: dict[str, Any], node_row: dict[str, Any]) -> int | str:
    """1 when both packet states were parsed from both bracketing frames."""
    if not (node_row["ingress_capture"] and node_row["egress_capture"]):
        return MISSING
    if row["p_encapsulation_depth_before"] is None or row["p_encapsulation_depth_after"] is None:
        return MISSING
    classified = sum(1 for column, _, _ in PACKET_FIELDS
                     if row[f"{column}_class"] not in (NOT_OBSERVABLE,
                                                       NOT_APPLICABLE_FIELD))
    return AVAILABLE if classified else MISSING


# ---------------------------------------------------------------------------
# O_NW — network-effect observation
# ---------------------------------------------------------------------------

def _effect_class(successor: dict[str, Any] | None, terminal: bool) -> str:
    if successor is None:
        return NO_LATER_OBSERVATION
    if successor["is_declared_instruction"]:
        behaviour = successor["behaviour"]
        if behaviour in ("End.DT6",):
            return VRF_DELIVERY
        if behaviour in ("End.DX6",):
            return DOMAIN_EXIT
        if behaviour in ("End.X",):
            return ADJACENCY_FORWARD
        return PROGRAM_ADVANCE
    if successor["node_role"] == "service":
        return SERVICE_ADVANCE
    return DOMAIN_EXIT if terminal else TRANSIT_CONTINUATION


def network_effect(row: dict[str, Any], later: list[dict[str, Any]],
                   terminal: bool) -> dict[str, Any]:
    """What happened next to the SAME correlated packet.

    Derived only from an actual subsequent observation of that PacketID.  The
    current event's transition label plays no part: a transition label is a
    statement about this node, not about the next one.
    """
    successor = next((entry for entry in later if entry["node"] != row["node"]), None)
    return {
        "nw_next_node": successor["node"] if successor else "",
        "nw_next_interface": successor["interface"] if successor else "",
        "nw_next_program_step": successor["program_step"] if successor else "",
        "nw_next_behaviour": successor["behaviour"] if successor else "",
        "nw_next_timestamp": successor["timestamp"] if successor else "",
        "nw_observed_path_suffix": " -> ".join(
            dict.fromkeys(entry["node"] for entry in later)),
        "nw_domain_exit_observed": bool(successor) and not any(
            entry["sr_capable"] for entry in later),
        "nw_network_effect_class": _effect_class(successor, terminal),
        "nw_successor_basis": "SUBSEQUENT_CORRELATED_OBSERVATION" if successor
        else "NO_SUBSEQUENT_CORRELATED_OBSERVATION",
        "nw_terminal_program_step": terminal,
        "nw_interpretation": "the same correlated packet was observed again "
                             "downstream" if successor else
                             "no later correlated observation of this packet exists",
    }


def q_network(row: dict[str, Any]) -> int | str:
    """NA at a terminal program step with no observation point beyond it.

    A terminal instruction is the end of the declared program; expecting a
    further in-domain observation there is not a scientific expectation, so its
    absence is ``NA`` rather than missing evidence.
    """
    if row["nw_next_node"]:
        return AVAILABLE
    return NOT_APPLICABLE if row["nw_terminal_program_step"] else MISSING


# ---------------------------------------------------------------------------
# Five-level completeness
# ---------------------------------------------------------------------------

#: The per-level pair of flags every row carries.  ``<level>_applicable`` says
#: whether the level could be established for this event at all; only then does
#: ``<level>_evidence_available`` say whether it was.  The two are kept apart so
#: a reader can never collapse "not applicable" into "missing" or into 0.
LEVEL_FLAG_PREFIX = {"CP": "cp", "N": "node", "DP": "dp", "P": "p", "NW": "nw"}


def availability_flags(row: dict[str, Any]) -> dict[str, Any]:
    """``<prefix>_applicable`` / ``<prefix>_evidence_available`` for all five levels."""
    flags: dict[str, Any] = {}
    for level, prefix in LEVEL_FLAG_PREFIX.items():
        code = row[f"q_{level}"]
        flags[f"{prefix}_applicable"] = code != NOT_APPLICABLE
        flags[f"{prefix}_evidence_available"] = (code == AVAILABLE)
    return flags


def completeness(row: dict[str, Any]) -> float | str:
    """Five-Level Evidence Completeness.

    FLC = satisfied applicable levels / applicable levels.  It measures how much
    of the intended evidence was actually obtained.  It is NOT an execution
    probability, a correctness score, a confidence, or a PASS/FAIL.  ``NA``
    levels leave the denominator, they never enter it as zero.
    """
    applicable = [row[f"q_{level}"] for level in LEVELS
                  if row[f"q_{level}"] != NOT_APPLICABLE]
    if not applicable:
        return ""
    return sum(applicable) / len(applicable)


# ---------------------------------------------------------------------------
# The master dataset
# ---------------------------------------------------------------------------

def _terminal_step(policy_steps: dict[str, int], behaviour_step: int | None) -> bool:
    return behaviour_step is not None and behaviour_step == max(policy_steps.values(),
                                                               default=-1)


def build_events(run_dirs: Iterable[Path], *, experiment: str,
                 ) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """The master ``operational_events`` rows, the packet journeys, and lineage.

    One row per declared execution event, carrying all five observation levels.
    Runs whose declared experiment is not *experiment* are refused rather than
    relabelled.
    """
    events: list[dict[str, Any]] = []
    journeys: list[dict[str, Any]] = []
    lineage: list[dict[str, Any]] = []
    seen_keys: set[str] = set()

    for run_dir in run_dirs:
        run_dir = Path(run_dir).resolve()
        document = _run_document(run_dir)
        run_experiment = identity.of_run(run_dir)
        if not identity.equivalent(run_experiment, experiment):
            raise FiveLevelError(
                f"{run_dir}: declares experiment {run_experiment!r}, not {experiment!r}. "
                "A derived dataset never relabels the experiment its packets were "
                "transmitted under.")
        key = run_key(run_dir, document)
        if key in seen_keys:
            raise FiveLevelError(f"duplicate run_key: {key}")
        seen_keys.add(key)

        packets = packet_index(run_dir)
        frames = frame_index(run_dir)
        source = run_dir / "derived" / "execution_events.jsonl"
        if not source.is_file():
            raise FiveLevelError(f"missing reconstructed events: {source}")
        raw_events = [e for e in jsonl(source) if e.get("traffic_direction") == "forward"]

        steps = {e["declared_behaviour"]: e["declared_order"] for e in raw_events
                 if e.get("behaviour_is_declared")}
        instruction_at = {e["node"]: e["declared_behaviour"] for e in raw_events
                          if e.get("behaviour_is_declared")}
        node_roles = document.get("node_roles") or {}
        archived_nodes = {p.name for p in (run_dir / "raw" / "node_state" / "pre").iterdir()
                          if p.is_dir()} if (run_dir / "raw" / "node_state" / "pre").is_dir() else set()

        lineage.append({
            "output": "01_operational_events.csv",
            "run_key": key,
            "experiment": run_experiment,
            "source_dataset": str((source).relative_to(ROOT)),
            "joined_with": "derived/observations.jsonl (PacketID); derived/frames.jsonl "
                           "(timestamps); raw/node_state/** (O_CP, O_DP)",
            "filter": "forward direction; declared instruction nodes",
            "grouping": "one row per correlated execution event",
            "source_event_count": len(raw_events),
            "raw_evidence_root": str((run_dir / "raw").relative_to(ROOT)),
        })

        # O_NW reads its successor from ACTUAL later packet observations, so the
        # journey is built from the correlated observation records -- every wire
        # this PacketID was seen crossing -- not from the execution events. A
        # successor may therefore be a plain transit crossing at a node that
        # executes no declared instruction.
        sr_capable = set(document.get("sr_capable_nodes") or [])
        for record in jsonl(run_dir / "derived" / "observations.jsonl"):
            probe = record.get("probe") or {}
            if record.get("traffic_direction") != "forward":
                continue
            if probe.get("fingerprint_status") != "present":
                continue
            point = record.get("observation_point") or {}
            node = point.get("node")
            journeys.append({
                "experiment_id": run_experiment,
                "run_key": key,
                "policy_id": record.get("policy_id"),
                "representation": record.get("representation"),
                "packet_id": probe.get("packet_id", ""),
                "correlation_id": record.get("packet_id", ""),
                "node": node,
                "interface": point.get("interface", ""),
                "interface_role": record.get("interface_role", ""),
                "observation_direction": record.get("observation_direction", ""),
                "capture_file": point.get("capture_file", ""),
                "sr_capable": node in sr_capable,
                "behaviour": instruction_at.get(node, ""),
                "program_step": steps.get(instruction_at.get(node, ""), ""),
                "is_declared_instruction": node in instruction_at,
                "node_role": node_roles.get(node, "unknown"),
                "step_type": "DECLARED_INSTRUCTION_NODE" if node in instruction_at
                else "TRANSIT_CROSSING",
                "timestamp": record.get("capture_timestamp", ""),
            })

        for event in raw_events:
            if not event.get("behaviour_is_declared"):
                continue
            correlation = event.get("packet_correlation_id", "")
            probe = packets.get(correlation, {})
            packet_id = probe.get("packet_id", "")
            behaviour = event.get("declared_behaviour") or ""
            node = event.get("node")

            control = control_plane(run_dir, node, behaviour)
            node_row = node_level(event, frames)
            dp_row = data_plane(event, control, node in archived_nodes)
            packet_row = packet_level(event, event.get("representation") or "")

            row: dict[str, Any] = {
                # --- identity (§5) -------------------------------------
                "experiment_id": run_experiment,
                "experiment_declared": identity.declared(run_experiment),
                "policy_id": event.get("policy_id"),
                "representation": event.get("representation"),
                "run_key": key,
                "run_id": event.get("run_id"),
                "packet_id": packet_id,
                "logical_probe_id": probe.get("logical_probe_id", ""),
                # The transmission sequence number this probe carried, from the
                # pre-transmission manifest -- the packet's place in the run.
                "sequence_id": probe.get("probe_sequence", ""),
                "correlation_id": correlation,
                "event_key": f"{key}|{packet_id}|{event.get('event_id')}",
                "event_id": event.get("event_id"),
                "program_step": event.get("declared_order"),
                "node": node,
                "node_role": event.get("node_role", ""),
                "behaviour": behaviour,
                # I_i: the declared instruction this event is an execution of,
                # named by its place in the program, its behaviour and its node.
                "instruction": f"I{event.get('declared_order')}:{behaviour}@{node}",
                "observed_transition": event.get("observed_transition"),
                "evidence_status": event.get("evidence_status"),
                # Which of the two crossings this is. A transit crossing of a
                # declared node is retained and reported, but never averaged
                # into the instruction's own execution signature.
                "event_class": (TRANSIT_AT_DECLARED_NODE
                                if event.get("evidence_status") == _evidence.NOT_APPLICABLE
                                else EXERCISED),
                "evidence_reason": event.get("evidence_reason", ""),
                **control, **node_row, **dp_row, **packet_row,
            }
            row["q_CP"] = q_control_plane(control)
            row["q_N"] = q_node(node_row)
            row["q_DP"] = q_data_plane(dp_row)
            row["q_P"] = q_packet(packet_row, node_row)
            # The bracket is valid when one identified packet was seen entering
            # and leaving this node, in that order, with both frames pinned.
            row["node_bracket_valid"] = row["q_N"] == AVAILABLE
            row["_terminal"] = _terminal_step(steps, event.get("declared_order"))
            events.append(row)

    _attach_network_effect(events, journeys)
    return events, journeys, lineage


def _attach_network_effect(events: list[dict[str, Any]],
                           journeys: list[dict[str, Any]]) -> None:
    """O_NW for every event, from the actual later observations of its PacketID.

    The successor is the first correlated observation of the SAME PacketID, at a
    different node, with a capture timestamp strictly after the frame that
    closed this event's node bracket. Nothing here consults the event's own
    transition label.
    """
    by_packet: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for step in journeys:
        by_packet[(step["run_key"], step["packet_id"])].append(step)
    for steps in by_packet.values():
        steps.sort(key=lambda s: (s["timestamp"] or "9999", s["node"], s["interface"]))

    for row in events:
        steps = by_packet[(row["run_key"], row["packet_id"])]
        after = row["egress_timestamp"]
        later = [s for s in steps
                 if s["timestamp"] and after and s["timestamp"] > after] if after else []
        row.update(network_effect(row, later, row.pop("_terminal")))
        row["q_NW"] = q_network(row)
        row.update(availability_flags(row))
        row["FLC"] = completeness(row)
        row["FLC_definition"] = ("Five-Level Evidence Completeness: satisfied applicable "
                                 "levels / applicable levels. Not a probability, not "
                                 "correctness, not confidence, not PASS/FAIL.")
