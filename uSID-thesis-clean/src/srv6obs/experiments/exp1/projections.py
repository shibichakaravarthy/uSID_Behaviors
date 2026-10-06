"""Projections and aggregates of the Experiment 1 master dataset.

Every table here is derived from ``01_operational_events.csv`` and nothing else.
The master dataset is the single canonical computation: a projection selects
columns from it, an aggregate groups them.  No projection re-opens a capture,
re-grades an event or recomputes a metric.

Aggregation rules that hold throughout:

- A ratio with an empty denominator is ``None`` and is written as an empty cell,
  never as 0.
- ``NA`` never enters a denominator.  A level that is not applicable is not a
  level that failed.
- A packet field that no side of a comparison carried is ``NOT OBSERVABLE``; a
  field either side of a header boundary is ``NOT COMPARABLE``.  Neither is a
  0% change rate.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any, Iterable

from srv6obs.experiments.exp1.five_level import (
    BEHAVIOUR_ORDER, COMPARABLE_CHANGED, COMPARABLE_UNCHANGED, EXERCISED,
    FIGURE3_FIELDS, HEADER_CREATED, HEADER_REMOVED, LEVELS, NOT_APPLICABLE,
    NOT_APPLICABLE_FIELD, NOT_OBSERVABLE, PACKET_FIELDS, REPRESENTATIONS,
    TRANSIT_AT_DECLARED_NODE,
)


def exercised(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Only the crossings that exercised the declared instruction.

    A declared instruction node crossed a second time as a plain transit hop is
    a real event and stays in the master dataset, but it is not evidence about
    the instruction and never enters an instruction's aggregate.
    """
    return [row for row in events if row["event_class"] == EXERCISED]


def transit_summary(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The transit crossings of declared nodes, reported separately, never hidden."""
    groups: dict[tuple[str, str, str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in events:
        if row["event_class"] != TRANSIT_AT_DECLARED_NODE:
            continue
        groups[(row["policy_id"], row["representation"], row["behaviour"],
                row["node"])].append(row)
    return [{
        "policy_id": policy, "representation": representation,
        "declared_behaviour_at_node": behaviour, "node": node,
        "N_transit_crossings": len(members),
        "observed_transition": _modal(r["observed_transition"] for r in members),
        "interpretation":
            "the same packet crossed this declared-instruction node a second time "
            "without exercising the instruction; retained as evidence of the observed "
            "path, excluded from the instruction's execution signature",
    } for (policy, representation, behaviour, node), members in sorted(groups.items())]

#: Evidence-coverage cell states for the behaviour x level matrix (§8).
OBSERVED, PARTIAL, MISSING_STATE, NA_STATE = "OBSERVED", "PARTIAL", "MISSING", "N/A"

#: Figure-3 cell states (§9).
NOT_COMPARABLE = "NOT COMPARABLE"


def _prefixed(row: dict[str, Any], *prefixes: str, keep: Iterable[str] = ()) -> dict[str, Any]:
    keys = [k for k in row if k.startswith(prefixes)]
    return {k: row[k] for k in list(keep) + keys if k in row}


#: The identity every projection carries, so a sheet is never orphaned from the
#: experiment and packet it describes.
IDENTITY = ("experiment_id", "policy_id", "representation", "run_key", "packet_id",
            "event_key", "program_step", "node", "behaviour")


def control_plane_view(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [{**{k: r[k] for k in IDENTITY}, **_prefixed(r, "cp_"), "q_CP": r["q_CP"]}
            for r in events]


#: O_N carries the specification's own column names rather than a level prefix,
#: so the node view names its columns explicitly.
NODE_COLUMNS = (
    "node_observed", "ingress_interface", "ingress_capture", "ingress_frame",
    "ingress_frame_sha256", "ingress_timestamp", "egress_interface", "egress_capture",
    "egress_frame", "egress_frame_sha256", "egress_timestamp", "node_bracket_basis",
    "node_bracket_valid", "node_evidence_available", "node_applicable",
    "node_interpretation",
)


def node_view(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [{**{k: r[k] for k in IDENTITY},
             **{k: r.get(k, "") for k in NODE_COLUMNS}, "q_N": r["q_N"]}
            for r in events]


def data_plane_view(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [{**{k: r[k] for k in IDENTITY}, **_prefixed(r, "dp_"), "q_DP": r["q_DP"]}
            for r in events]


def packet_view(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    columns = ["p_layer_comparable", "p_header_boundary", "p_comparable_fields",
               "p_changed_fields", "p_changed_field_set", "p_metric_comparable_fields",
               "p_metric_changed_fields", "p_metric_changed_field_set", "STC", "PTD",
               "transformation_class", "field_n_comparable", "field_n_changed",
               "field_changed_field_set", "stc_field", "ptd_rep",
               "common_n_comparable", "common_n_changed", "common_changed_field_set",
               "ptd_common", "structural_n_comparable", "structural_n_changed",
               "structural_changed_property_set", "stc_structural",
               "structural_density", "encap_depth_before", "encap_depth_after",
               "delta_encap_depth", "packet_length_before", "packet_length_after",
               "delta_packet_length", "srh_presence_before", "srh_presence_after",
               "srh_transition", "srh_length_before", "srh_length_after",
               "delta_srh_length", "carrier_before", "carrier_after",
               "carrier_advanced", "carrier_boundary", "active_microsid_before",
               "active_microsid_after", "microsid_position_before",
               "microsid_position_after", "remaining_microsids_before",
               "remaining_microsids_after",
               "active_carrier_group_16bit_before",
               "active_carrier_group_16bit_after",
               "carrier_groups_16bit_remaining_before",
               "carrier_groups_16bit_remaining_after",
               "logical_instruction_before", "logical_instruction_after",
               "logical_instruction_index_before", "logical_instruction_index_after",
               "logical_instructions_remaining_before",
               "logical_instructions_remaining_after",
               "logical_program_instructions_remaining_before",
               "logical_program_instructions_remaining_after",
               "active_da_carrier_bits_used_before",
               "active_da_carrier_bits_used_after",
               "active_da_carrier_bits_remaining_before",
               "active_da_carrier_bits_remaining_after",
               "carrier_index_before", "carrier_index_after",
               "inner_preservation_established",
               "inner_n_comparable", "inner_n_changed", "inner_changed_field_set",
               "inner_ptd"]
    structural_columns = [key for key in events[0] if key.startswith("struct_")] if events else []
    field_columns = [c for column, _, _ in PACKET_FIELDS
                     for c in (f"before_{column}", f"after_{column}", f"{column}_class")]
    return [{**{k: r[k] for k in IDENTITY},
             **{k: r.get(k, "") for k in columns + structural_columns + field_columns},
             "q_P": r["q_P"]} for r in events]


def network_view(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [{**{k: r[k] for k in IDENTITY}, **_prefixed(r, "nw_"), "q_NW": r["q_NW"]}
            for r in events]


# ---------------------------------------------------------------------------
# Evidence coverage (§6, §8)
# ---------------------------------------------------------------------------

def _coverage(values: list[Any]) -> tuple[str, float | None, int, int]:
    """``(state, coverage, satisfied, applicable)`` for one level of one group."""
    applicable = [v for v in values if v != NOT_APPLICABLE]
    if not applicable:
        return NA_STATE, None, 0, 0
    satisfied = sum(int(v) for v in applicable)
    ratio = satisfied / len(applicable)
    state = OBSERVED if ratio == 1 else (MISSING_STATE if ratio == 0 else PARTIAL)
    return state, ratio, satisfied, len(applicable)


def evidence_coverage(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Per behaviour x representation x level: the state and the N/eligible N."""
    groups: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in exercised(events):
        groups[(row["behaviour"], row["representation"])].append(row)

    rows = []
    for behaviour in BEHAVIOUR_ORDER:
        for representation in REPRESENTATIONS:
            members = groups.get((behaviour, representation), [])
            record: dict[str, Any] = {
                "behaviour": behaviour, "representation": representation,
                "N_events": len(members),
                # Stated so an empty cell is never mistaken for a level that is
                # scientifically inapplicable.
                "applicability": "observed" if members else
                "no admitted run exercises this instruction under this representation",
                "nodes": ";".join(sorted({r["node"] for r in members})),
            }
            if not members:
                for level in LEVELS:
                    record[f"O_{level}_state"] = NA_STATE
                    record[f"O_{level}_coverage"] = None
                    record[f"O_{level}_satisfied"] = 0
                    record[f"O_{level}_applicable"] = 0
                record["FLC_mean"] = None
                rows.append(record)
                continue
            for level in LEVELS:
                state, ratio, satisfied, applicable = _coverage(
                    [r[f"q_{level}"] for r in members])
                record[f"O_{level}_state"] = state
                record[f"O_{level}_coverage"] = ratio
                record[f"O_{level}_satisfied"] = satisfied
                record[f"O_{level}_applicable"] = applicable
            flc = [r["FLC"] for r in members if r["FLC"] != ""]
            record["FLC_mean"] = sum(flc) / len(flc) if flc else None
            rows.append(record)
    return rows


# ---------------------------------------------------------------------------
# Packet-level transformation (§9)
# ---------------------------------------------------------------------------

def field_transformation(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Per field x behaviour x representation: the comparable change rate.

    ``NOT COMPARABLE`` and ``NOT OBSERVABLE`` are separate outcomes from a 0%
    change rate, and neither is drawn on the percentage scale.
    """
    groups: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in exercised(events):
        groups[(row["behaviour"], row["representation"])].append(row)

    rows = []
    for column, label in FIGURE3_FIELDS:
        for behaviour in BEHAVIOUR_ORDER:
            for representation in REPRESENTATIONS:
                members = groups.get((behaviour, representation), [])
                classes = Counter(r[f"{column}_class"] for r in members)
                comparable = classes[COMPARABLE_CHANGED] + classes[COMPARABLE_UNCHANGED]
                boundary = classes[HEADER_CREATED] + classes[HEADER_REMOVED]
                if not members:
                    state, rate = NA_STATE, None
                elif comparable:
                    state, rate = "COMPARABLE", classes[COMPARABLE_CHANGED] / comparable
                elif boundary:
                    state, rate = NOT_COMPARABLE, None
                elif classes[NOT_APPLICABLE_FIELD]:
                    state, rate = NA_STATE, None
                else:
                    state, rate = NOT_OBSERVABLE.replace("_", " "), None
                rows.append({
                    "field": label, "field_column": column,
                    "behaviour": behaviour, "representation": representation,
                    "state": state,
                    "N_events": len(members),
                    "changed_comparable_executions": classes[COMPARABLE_CHANGED],
                    "unchanged_comparable_executions": classes[COMPARABLE_UNCHANGED],
                    "comparable_executions": comparable,
                    "not_comparable_executions": boundary,
                    "not_observable_executions": classes[NOT_OBSERVABLE],
                    "not_applicable_executions": classes[NOT_APPLICABLE_FIELD],
                    "change_rate": rate,
                    "change_percent": None if rate is None else rate * 100,
                })
    return rows


# ---------------------------------------------------------------------------
# Behaviour execution signatures (§4, §12)
# ---------------------------------------------------------------------------

def _modal(values: Iterable[Any]) -> Any:
    counts = Counter(v for v in values if v not in ("", None))
    return counts.most_common(1)[0][0] if counts else ""


def _transition_phrase(members: list[dict[str, Any]]) -> str:
    """The O_P signature in words: which comparable fields changed, and how."""
    if not members:
        return ""
    sample = members[0]
    if not sample["p_layer_comparable"]:
        boundary = ("outer header created" if sample["p_header_boundary"] == HEADER_CREATED
                    else "outer header removed")
        return (f"{boundary}; the headers either side are different headers and are "
                "not compared field by field")
        # No percentage denominator is offered for an incomparable boundary.
    names = {
        "ipv6_destination": "DA rewrite", "hop_limit": "HL decrement",
        "segments_left": "SL decrement", "packet_length": "length change",
        "srh_size": "SRH resize", "srh_present": "SRH presence change",
        "usid_carrier": "carrier advance", "active_microsid": "active micro-SID advance",
        "microsid_position": "micro-SID position advance",
        "remaining_microsids": "remaining micro-SIDs decrease",
        "segment_list": "segment list change",
    }
    changed = Counter()
    for row in members:
        for column in row["p_changed_field_set"].split(";"):
            if column:
                changed[column] += 1
    total = len(members)
    parts = [names.get(column, column) for column, count in changed.most_common()
             if count == total]
    partial = [f"{names.get(column, column)} ({count}/{total})"
               for column, count in changed.most_common() if count != total]
    return " + ".join(parts + partial) if (parts or partial) else "no comparable field changed"


def behaviour_signatures(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One five-level result row per behaviour x representation x node (§12)."""
    groups: dict[tuple[str, str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in exercised(events):
        groups[(row["behaviour"], row["representation"], row["node"])].append(row)

    order = {behaviour: index for index, behaviour in enumerate(BEHAVIOUR_ORDER)}
    rows = []
    for (behaviour, representation, node), members in sorted(
            groups.items(), key=lambda kv: (order.get(kv[0][0], 99), kv[0][1], kv[0][2])):
        flc = [r["FLC"] for r in members if r["FLC"] != ""]
        ptd = [r["PTD"] for r in members if isinstance(r["PTD"], float)]
        cp = _modal(r["cp_installed_action"] for r in members)
        cp_interface = _modal(r["cp_output_interface"] for r in members)
        cp_next_hop = _modal(r["cp_next_hop"] for r in members)
        ingress = _modal(r["ingress_interface"] for r in members)
        egress = _modal(r["egress_interface"] for r in members)
        next_node = _modal(r["nw_next_node"] for r in members)
        effect = _modal(r["nw_network_effect_class"] for r in members)
        rows.append({
            "behaviour": behaviour, "representation": representation, "node": node,
            "policy_ids": ";".join(sorted({r["policy_id"] for r in members})),
            "N_events": len(members),
            "O_CP_observation": (
                f"{cp or 'no matching entry'} SID installed"
                + (f", output {cp_interface}" if cp_interface else "")
                + (f", next hop {cp_next_hop}" if cp_next_hop else "")),
            "O_N_observation": f"ingress {ingress} -> {node} -> egress {egress}"
            if ingress and egress else "bracket incomplete",
            "O_DP_observation": _modal(r["dp_evidence_type"] for r in members)
            + " (no packet-specific counter exists)",
            "O_P_transformation": _transition_phrase(members),
            "O_NW_effect": (f"same packet subsequently observed at {next_node} ({effect})"
                            if next_node else
                            f"{effect}: terminal declared step, no in-domain observation point beyond it"),
            "observed_transition": _modal(r["observed_transition"] for r in members),
            "mean_PTD": sum(ptd) / len(ptd) if ptd else None,
            "mean_STC": sum(r["STC"] for r in members) / len(members) if members else None,
            "FLC": sum(flc) / len(flc) if flc else None,
            **{f"O_{level}_coverage": _coverage(
                [r[f"q_{level}"] for r in members])[1] for level in LEVELS},
            "primary_execution_signature": _execution_signature(behaviour, representation,
                                                                members),
        })
    return rows


def _execution_signature(behaviour: str, representation: str,
                         members: list[dict[str, Any]]) -> str:
    """The one-line observable signature of this instruction under this encoding."""
    packet = _transition_phrase(members)
    effect = _modal(r["nw_network_effect_class"] for r in members)
    return f"{behaviour} [{representation}]: {packet}; network effect {effect}"


# ---------------------------------------------------------------------------
# Classic vs uSID (§13)
# ---------------------------------------------------------------------------

def classic_vs_usid(signatures: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One row per behaviour, comparing the two encodings inside the framework."""
    by_behaviour: dict[str, dict[str, list[dict[str, Any]]]] = defaultdict(
        lambda: defaultdict(list))
    for row in signatures:
        by_behaviour[row["behaviour"]][row["representation"]].append(row)

    rows = []
    for behaviour in BEHAVIOUR_ORDER:
        sides = by_behaviour.get(behaviour)
        if not sides:
            continue
        classic = sides.get("classic", [])
        usid = sides.get("usid", [])

        def summarise(entries: list[dict[str, Any]], column: str) -> str:
            values = list(dict.fromkeys(e[column] for e in entries))
            return " | ".join(values) if values else "not observed under this encoding"

        rows.append({
            "behaviour": behaviour,
            "classic_nodes": ";".join(e["node"] for e in classic),
            "usid_nodes": ";".join(e["node"] for e in usid),
            "classic_N": sum(e["N_events"] for e in classic),
            "usid_N": sum(e["N_events"] for e in usid),
            "classic_O_P_signature": summarise(classic, "O_P_transformation"),
            "classic_O_NW_effect": summarise(classic, "O_NW_effect"),
            "usid_O_P_signature": summarise(usid, "O_P_transformation"),
            "usid_O_NW_effect": summarise(usid, "O_NW_effect"),
            "main_observable_difference": _difference(behaviour, classic, usid),
        })
    return rows


def _difference(behaviour: str, classic: list[dict[str, Any]],
                usid: list[dict[str, Any]]) -> str:
    """How the network program is *represented and advanced*, not how big it is."""
    if not classic or not usid:
        return ("the instruction is observed under only one encoding in this corpus; "
                "no paired comparison is available")
    classic_signature = _modal(e["O_P_transformation"] for e in classic)
    usid_signature = _modal(e["O_P_transformation"] for e in usid)
    if classic_signature == usid_signature:
        return ("the same externally visible packet-state transformation under both "
                "encodings; the program is advanced by the same observable mechanism")
    carrier = "carrier" in usid_signature or "micro-SID" in usid_signature
    segment = "SL" in classic_signature or "segment" in classic_signature.lower()
    if carrier and segment:
        return ("classic advances the program by consuming a segment-list entry "
                "(Segments Left decrement) while uSID advances it by shifting the "
                "micro-SID carrier in the destination address")
    return f"classic: {classic_signature}; uSID: {usid_signature}"


# ---------------------------------------------------------------------------
# Program trace (§10)
# ---------------------------------------------------------------------------

def program_trace(events: list[dict[str, Any]], policy_id: str) -> list[dict[str, Any]]:
    """The observed program order for one policy, per representation.

    Built from the actual observed order of the declared instruction nodes, not
    from the declared program listing.
    """
    rows = []
    for representation in REPRESENTATIONS:
        members = [r for r in exercised(events)
                   if r["policy_id"] == policy_id and r["representation"] == representation]
        by_step: dict[Any, list[dict[str, Any]]] = defaultdict(list)
        for row in members:
            by_step[(row["program_step"], row["node"], row["behaviour"])].append(row)
        for (step, node, behaviour), group in sorted(
                by_step.items(), key=lambda kv: (kv[0][0] if kv[0][0] is not None else 99,)):
            rows.append({
                "policy_id": policy_id,
                "representation": representation,
                "program_step": step,
                "node": node,
                "behaviour": behaviour,
                "N_events": len(group),
                "DA_before": _modal(r["before_ipv6_destination"] for r in group),
                "DA_after": _modal(r["after_ipv6_destination"] for r in group),
                "segments_left_before": _modal(r["before_segments_left"] for r in group),
                "segments_left_after": _modal(r["after_segments_left"] for r in group),
                "usid_carrier_before": _modal(r["before_usid_carrier"] for r in group),
                "usid_carrier_after": _modal(r["after_usid_carrier"] for r in group),
                "active_microsid_before": _modal(r["before_active_microsid"] for r in group),
                "active_microsid_after": _modal(r["after_active_microsid"] for r in group),
                "microsid_position_before": _modal(r["before_microsid_position"] for r in group),
                "microsid_position_after": _modal(r["after_microsid_position"] for r in group),
                "remaining_microsids_before": _modal(
                    r["before_remaining_microsids"] for r in group),
                "remaining_microsids_after": _modal(
                    r["after_remaining_microsids"] for r in group),
                "next_observed_node": _modal(r["nw_next_node"] for r in group),
            })
    return rows
