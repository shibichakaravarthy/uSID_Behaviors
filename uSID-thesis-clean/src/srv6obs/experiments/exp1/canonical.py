"""The canonical Experiment 1 result tables.

Every scientific number in the final package is computed exactly once, here,
from the master five-level event dataset.  Figures never compute a result: they
read a figure-data file that was cut from one of these tables, so a number on a
page can always be traced back through a table to the events that produced it.

    raw evidence -> execution event -> canonical table -> figure data -> figure

The tables:

``five_level_summary``      Table A, evidence coverage per program position.
``packet_transformation``   Table B, the O_P signature of each behaviour.
``classic_vs_usid``         Table C, equivalent logical instructions compared.
``policy_comparison``       P01/P02/P03 structure and observed signatures.
``evidence_integrity``      Table D, the self-validation record.
``program_state_trace``     the observed advance of the packet-carried program.
``ptd_stc_summary``         the distribution of PTD and STC.
``packet_transformation_metrics`` field/common/structural metrics by condition.

Rules that hold in every aggregate below:

- ``NA`` never enters a denominator, and an empty denominator yields ``None``,
  written as an empty cell.  Neither is ever 0.
- ``NOT_COMPARABLE`` and ``NOT_OBSERVABLE`` are counted and reported, but never
  as an unchanged field and never as a 0% change rate.
- Only crossings that exercised the declared instruction enter an instruction's
  aggregate; a transit crossing of the same node is reported separately.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any, Iterable

from srv6obs.core import statistics as stats
from srv6obs.experiments.exp1.five_level import (
    BEHAVIOUR_ORDER, COMPARABLE_CHANGED, COMPARABLE_UNCHANGED, HEADER_CREATED,
    HEADER_REMOVED, LEVELS, NOT_APPLICABLE, NOT_APPLICABLE_FIELD, NOT_OBSERVABLE,
    PACKET_FIELDS, REPRESENTATIONS,
)
from srv6obs.experiments.exp1.projections import exercised

#: The field labels a thesis reader can name, in the order every table and
#: figure presents them.  The column is the machine name in the master dataset.
FIELD_LABELS: tuple[tuple[str, str], ...] = (
    ("ipv6_source", "IPv6 Source Address"),
    ("ipv6_destination", "IPv6 Destination Address"),
    ("hop_limit", "Hop Limit"),
    ("traffic_class", "Traffic Class"),
    ("flow_label", "Flow Label"),
    ("packet_length", "Packet Length"),
    ("payload_length", "Payload Length"),
    ("next_header", "Next Header"),
    ("srh_present", "SRH Presence"),
    ("srh_size", "SRH Size"),
    ("segments_left", "Segments Left"),
    ("last_entry", "Last Entry"),
    ("segment_list", "Segment List"),
    ("usid_carrier", "uSID Carrier"),
    ("active_microsid", "Leading 16-bit Carrier Group"),
    ("microsid_position", "16-bit Carrier-Group Index"),
    ("remaining_microsids", "Non-zero 16-bit Carrier Groups Remaining"),
)

#: The rows of Figure 3, in the order it draws them.  ``Payload State`` is the
#: transport-layer payload length, named for the reader rather than for the
#: parser.
FIGURE3_ROWS: tuple[tuple[str, str], ...] = (
    ("ipv6_destination", "IPv6 Destination Address"),
    ("hop_limit", "Hop Limit"),
    ("packet_length", "Packet Length"),
    ("srh_present", "SRH Presence"),
    ("srh_size", "SRH Size"),
    ("segments_left", "Segments Left"),
    ("last_entry", "Last Entry"),
    ("segment_list", "Segment List"),
    ("usid_carrier", "uSID Carrier"),
    ("active_microsid", "Leading 16-bit Carrier Group"),
    ("microsid_position", "16-bit Carrier-Group Index"),
    ("remaining_microsids", "Non-zero 16-bit Carrier Groups Remaining"),
    ("payload_length", "Payload State"),
)

#: Cell states shared by the coverage matrix and the transformation matrix.
OBSERVED, PARTIAL, MISSING_STATE, NA_STATE = "OBSERVED", "PARTIAL", "MISSING", "N/A"
NOT_COMPARABLE_STATE = "NOT COMPARABLE"
NOT_OBSERVABLE_STATE = "NOT OBSERVABLE"

REPRESENTATION_LABEL = {"classic": "Classic", "usid": "uSID"}


def _modal(values: Iterable[Any]) -> Any:
    counts = Counter(v for v in values if v not in ("", None))
    return counts.most_common(1)[0][0] if counts else ""


def _successor_distribution(values: Iterable[Any]) -> str:
    """The full successor distribution, never a silently-modal single label.

    O_NW is derived from the NEXT observation of the same packet, so it is a
    property of the successor, not of the behaviour on this row. Collapsing it
    to its mode invites "End.X -> ADJACENCY_FORWARD" to be read as an intrinsic
    signature; worse, the mode is not always a majority and can be an outright
    tie, which a single label breaks silently. Report every class with its
    share, and mark a tie explicitly.
    """
    counts = Counter(v for v in values if v not in ("", None))
    if not counts:
        return ""
    total = sum(counts.values())
    ordered = counts.most_common()
    top = ordered[0][1]
    tied = [name for name, n in ordered if n == top]
    body = "; ".join(f"{name} {n}/{total}" for name, n in ordered)
    if len(tied) > 1:
        return f"TIE ({', '.join(tied)}) — {body}"
    return body


def _ratio(numerator: int, denominator: int) -> float | None:
    """A ratio with an empty denominator is undefined, never 0."""
    return numerator / denominator if denominator else None


def _order(behaviour: str) -> int:
    return BEHAVIOUR_ORDER.index(behaviour) if behaviour in BEHAVIOUR_ORDER else 99


# ---------------------------------------------------------------------------
# Carrier position — the semantic occurrence a uSID signature must not lose
# ---------------------------------------------------------------------------

def carrier_position(row: dict[str, Any]) -> str:
    """Where in the micro-SID carrier this execution was acting.

    Two executions of the same uSID behaviour are not the same observation if
    one advanced within a carrier and the other crossed to the next carrier:
    the first shifts the destination address, the second consumes a segment
    list entry.  Pooling them would average two different mechanisms into one
    meaningless signature, so the position is part of the group key.

    Classic SRv6 has no carrier, so the key is empty there and the grouping
    collapses to behaviour x step x node, which is what Classic needs.
    """
    if row["representation"] != "usid":
        return ""
    before = row.get("before_microsid_position")
    after = row.get("after_microsid_position")
    if before in ("", None) and after in ("", None):
        return "no carrier observed"
    if before == after:
        return f"position {before} (unchanged)"
    return f"position {before}->{after}"


# ---------------------------------------------------------------------------
# Table A — five-level observation summary
# ---------------------------------------------------------------------------

#: The grain of Table A.  A behaviour executed at two different program steps,
#: or at two different nodes, is two different observations of the instruction
#: and is never merged into one row.
SUMMARY_KEYS = ("policy_id", "representation", "program_step", "behaviour", "node")

FLC_DEFINITION = (
    "Five-Level Evidence Completeness = established applicable levels / applicable "
    "levels. It is a measure of how much of the intended evidence was obtained. "
    "It is NOT a probability, a correctness score, an execution confidence or a "
    "PASS/FAIL."
)


def five_level_summary(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Table A — eligible, established and coverage per level, per program position."""
    groups: dict[tuple, list[dict[str, Any]]] = defaultdict(list)
    for row in exercised(events):
        groups[tuple(row[key] for key in SUMMARY_KEYS)].append(row)

    rows = []
    for key, members in sorted(
            groups.items(), key=lambda kv: (kv[0][0], kv[0][1], _order(kv[0][3]),
                                            kv[0][2] if kv[0][2] is not None else 99)):
        record: dict[str, Any] = dict(zip(SUMMARY_KEYS, key))
        record["representation_label"] = REPRESENTATION_LABEL.get(
            record["representation"], record["representation"])
        record["N_events"] = len(members)
        record["run_keys"] = ";".join(sorted({r["run_key"] for r in members}))
        for level in LEVELS:
            codes = [r[f"q_{level}"] for r in members]
            applicable = [c for c in codes if c != NOT_APPLICABLE]
            established = sum(int(c) for c in applicable)
            record[f"O_{level}_eligible"] = len(applicable)
            record[f"O_{level}_established"] = established
            record[f"O_{level}_not_applicable"] = len(codes) - len(applicable)
            coverage = _ratio(established, len(applicable))
            record[f"O_{level}_coverage"] = coverage
            record[f"O_{level}_state"] = (
                NA_STATE if coverage is None else
                OBSERVED if coverage == 1 else
                MISSING_STATE if coverage == 0 else PARTIAL)
        flc = [r["FLC"] for r in members if isinstance(r["FLC"], float)]
        record["FLC"] = stats.mean(flc)
        record["FLC_definition"] = FLC_DEFINITION
        rows.append(record)
    return rows


# ---------------------------------------------------------------------------
# Table B — packet transformation signatures
# ---------------------------------------------------------------------------

#: The grain of Table B.  Carrier position is part of it for the reason given in
#: :func:`carrier_position`.
SIGNATURE_KEYS = ("behaviour", "representation", "policy_id", "program_step", "node",
                  "carrier_position")


def _field_counts(members: list[dict[str, Any]], column: str) -> dict[str, Any]:
    classes = Counter(r[f"{column}_class"] for r in members)
    changed = classes[COMPARABLE_CHANGED]
    unchanged = classes[COMPARABLE_UNCHANGED]
    comparable = changed + unchanged
    boundary = classes[HEADER_CREATED] + classes[HEADER_REMOVED]
    if comparable:
        state = "COMPARABLE"
    elif boundary:
        state = NOT_COMPARABLE_STATE
    elif classes[NOT_APPLICABLE_FIELD]:
        state = NA_STATE
    else:
        state = NOT_OBSERVABLE_STATE
    rate = _ratio(changed, comparable)
    return {
        "comparable_N": comparable,
        "changed_N": changed,
        "unchanged_N": unchanged,
        "not_comparable_N": boundary,
        "not_observable_N": classes[NOT_OBSERVABLE],
        "not_applicable_N": classes[NOT_APPLICABLE_FIELD],
        "changed_percent": None if rate is None else rate * 100,
        "state": state,
    }


def _distribution(values: list[float], name: str) -> dict[str, Any]:
    described = stats.describe(values)
    quarts = stats.quartiles(values)
    return {
        f"{name}_N": described["N"],
        f"mean_{name}": described["mean"],
        f"median_{name}": described["median"],
        f"{name}_stddev": described["stddev"],
        f"{name}_min": described["min"],
        f"{name}_max": described["max"],
        f"{name}_Q1": None if quarts is None else quarts[0],
        f"{name}_Q3": None if quarts is None else quarts[2],
    }


def packet_transformation(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Table B — the observable O_P signature of every exercised instruction.

    One row per behaviour x representation x policy x program step x node x
    carrier position.  Each field contributes its comparable N, changed N,
    unchanged N and changed %; the row also carries the PTD and STC
    distributions and the dominant observed transition.
    """
    groups: dict[tuple, list[dict[str, Any]]] = defaultdict(list)
    for row in exercised(events):
        key = (row["behaviour"], row["representation"], row["policy_id"],
               row["program_step"], row["node"], carrier_position(row))
        groups[key].append(row)

    rows = []
    for key, members in sorted(
            groups.items(), key=lambda kv: (_order(kv[0][0]), kv[0][1], kv[0][2],
                                            kv[0][3] if kv[0][3] is not None else 99,
                                            kv[0][5])):
        record: dict[str, Any] = dict(zip(SIGNATURE_KEYS, key))
        record["representation_label"] = REPRESENTATION_LABEL.get(
            record["representation"], record["representation"])
        record["N_events"] = len(members)
        record["run_keys"] = ";".join(sorted({r["run_key"] for r in members}))
        record["dominant_observed_transition"] = _modal(
            r["observed_transition"] for r in members)
        record["header_boundary"] = _modal(r["p_header_boundary"] for r in members)

        ptd = [r["PTD"] for r in members if isinstance(r["PTD"], float)]
        stc = [r["STC"] for r in members if isinstance(r["STC"], (int, float))]
        record.update(_distribution(ptd, "PTD"))
        record.update(_distribution(stc, "STC"))
        # PTD is undefined across a header boundary, where no field is
        # comparable. Stated rather than filled with a zero.
        record["PTD_undefined_events"] = len(members) - len(ptd)

        for column, label in FIELD_LABELS:
            counts = _field_counts(members, column)
            for suffix, value in counts.items():
                record[f"{column}__{suffix}"] = value
        rows.append(record)
    return rows


def transformation_matrix(signatures: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Figure 3's long-form source: field x behaviour x representation.

    Built by summing Table B's counts across program step, node and carrier
    position.  Only counts are added; no rate is averaged, so the change rate
    below is the pooled numerator over the pooled denominator and can be
    reconstructed from Table B by hand.
    """
    groups: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in signatures:
        groups[(row["behaviour"], row["representation"])].append(row)

    rows = []
    for column, label in FIGURE3_ROWS:
        for behaviour in BEHAVIOUR_ORDER:
            for representation in REPRESENTATIONS:
                members = groups.get((behaviour, representation), [])
                if not members:
                    continue
                changed = sum(r[f"{column}__changed_N"] for r in members)
                unchanged = sum(r[f"{column}__unchanged_N"] for r in members)
                comparable = changed + unchanged
                boundary = sum(r[f"{column}__not_comparable_N"] for r in members)
                unobservable = sum(r[f"{column}__not_observable_N"] for r in members)
                inapplicable = sum(r[f"{column}__not_applicable_N"] for r in members)
                if comparable:
                    state = "COMPARABLE"
                elif boundary:
                    state = NOT_COMPARABLE_STATE
                elif inapplicable:
                    state = NA_STATE
                else:
                    state = NOT_OBSERVABLE_STATE
                rate = _ratio(changed, comparable)
                rows.append({
                    "field": label,
                    "field_column": column,
                    "behaviour": behaviour,
                    "representation": representation,
                    # Short semantic label: the behaviour with C for Classic and
                    # U for uSID. Long labels collide in a matrix this wide, and
                    # the caption expands the suffix.
                    "column_label":
                        f"{behaviour}-{'C' if representation == 'classic' else 'U'}",
                    "column_full_name":
                        f"{behaviour} {REPRESENTATION_LABEL[representation]}",
                    "N_events": sum(r["N_events"] for r in members),
                    "comparable_N": comparable,
                    "changed_N": changed,
                    "unchanged_N": unchanged,
                    "not_comparable_N": boundary,
                    "not_observable_N": unobservable,
                    "not_applicable_N": inapplicable,
                    "change_rate": rate,
                    "change_percent": None if rate is None else rate * 100,
                    "state": state,
                })
    return rows


# ---------------------------------------------------------------------------
# O_P signature phrasing
# ---------------------------------------------------------------------------

#: How a changed field is named in a one-line signature.
CHANGE_NAMES = {
    "ipv6_destination": "DA rewrite",
    "ipv6_source": "SA rewrite",
    "hop_limit": "HL decrement",
    "segments_left": "SL decrement",
    "packet_length": "length change",
    "payload_length": "payload length change",
    "next_header": "Next Header change",
    "srh_size": "SRH resize",
    "srh_present": "SRH presence change",
    "last_entry": "Last Entry change",
    "segment_list": "segment list change",
    "usid_carrier": "carrier advance",
    "active_microsid": "active micro-SID advance",
    "microsid_position": "micro-SID position advance",
    "remaining_microsids": "remaining micro-SIDs decrease",
    "traffic_class": "Traffic Class change",
    "flow_label": "Flow Label change",
}


def signature_phrase(members: list[dict[str, Any]]) -> str:
    """The measured O_P signature in words, with partial rates made explicit."""
    if not members:
        return "not exercised in this corpus"
    boundary = _modal(r["p_header_boundary"] for r in members)
    if boundary:
        return ("outer header created; the inner and outer headers are different "
                "headers and are not compared field by field"
                if boundary == HEADER_CREATED else
                "outer header removed; the two headers are not compared field by field")
    total = len(members)
    changed: Counter = Counter()
    for row in members:
        for column in row["p_changed_field_set"].split(";"):
            if column:
                changed[column] += 1
    always = [CHANGE_NAMES.get(c, c) for c, n in changed.most_common() if n == total]
    sometimes = [f"{CHANGE_NAMES.get(c, c)} ({n}/{total})"
                 for c, n in changed.most_common() if n != total]
    parts = always + sometimes
    return " + ".join(parts) if parts else "no comparable field changed"


# ---------------------------------------------------------------------------
# Table C — Classic vs uSID
# ---------------------------------------------------------------------------

def classic_vs_usid(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Table C — equivalent logical instructions, compared across encodings.

    Two executions are the same *logical* instruction when they are the same
    behaviour at the same program step of the same policy.  The node is
    reported for each side rather than required to match: the logical program
    is what is held constant, and it is the same program under both encodings.
    """
    groups: dict[tuple[str, Any, str], dict[str, list[dict[str, Any]]]] = defaultdict(
        lambda: defaultdict(list))
    for row in exercised(events):
        groups[(row["policy_id"], row["program_step"],
                row["behaviour"])][row["representation"]].append(row)

    rows = []
    for (policy, step, behaviour), sides in sorted(
            groups.items(), key=lambda kv: (kv[0][0],
                                            kv[0][1] if kv[0][1] is not None else 99)):
        classic = sides.get("classic", [])
        usid = sides.get("usid", [])

        record: dict[str, Any] = {
            "policy_id": policy,
            "logical_program_step": step,
            "behaviour": behaviour,
            "classic_node": ";".join(sorted({r["node"] for r in classic})),
            "usid_node": ";".join(sorted({r["node"] for r in usid})),
            "classic_N": len(classic),
            "usid_N": len(usid),
            "classic_O_P_signature": signature_phrase(classic),
            "usid_O_P_signature": signature_phrase(usid),
        }
        for name, members in (("classic", classic), ("usid", usid)):
            ptd = [r["PTD"] for r in members if isinstance(r["PTD"], float)]
            stc = [r["STC"] for r in members if isinstance(r["STC"], (int, float))]
            record[f"{name}_mean_PTD"] = stats.mean(ptd)
            record[f"{name}_median_PTD"] = stats.median(ptd)
            record[f"{name}_mean_STC"] = stats.mean(stc)
            record[f"{name}_median_STC"] = stats.median(stc)
            record[f"{name}_O_NW_effect"] = _modal(
                r["nw_network_effect_class"] for r in members)
            record[f"{name}_carrier_positions"] = ";".join(sorted(
                {carrier_position(r) for r in members if carrier_position(r)}))
        record["main_observable_difference"] = _difference(classic, usid, record)
        rows.append(record)
    return rows


def _difference(classic: list[dict[str, Any]], usid: list[dict[str, Any]],
                record: dict[str, Any]) -> str:
    """How the program is *represented and advanced*, not which side is better."""
    if not classic or not usid:
        return ("observed under only one encoding in the admitted corpus; no paired "
                "comparison is available for this logical instruction")
    classic_signature = record["classic_O_P_signature"]
    usid_signature = record["usid_O_P_signature"]
    if classic_signature == usid_signature:
        return ("the same externally visible packet-state transformation under both "
                "encodings")

    def changed(members: list[dict[str, Any]], column: str) -> bool:
        return any(column in r["p_changed_field_set"].split(";") for r in members)

    classic_sl = changed(classic, "segments_left")
    usid_sl = changed(usid, "segments_left")
    usid_da = changed(usid, "ipv6_destination")
    if classic_sl and not usid_sl and usid_da:
        return ("Classic advances the program by consuming a segment-list entry "
                "(Segments Left decrement); uSID advances it inside the destination "
                "address by the active SID's configured LNFL, with no Segments Left "
                "change at this step")
    return f"Classic: {classic_signature}; uSID: {usid_signature}"


# ---------------------------------------------------------------------------
# Program-state trace
# ---------------------------------------------------------------------------

def program_state_trace(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The observed advance of the packet-carried program, per policy and encoding.

    The x position is the OBSERVED logical program step, taken from the order in
    which the declared instruction nodes were actually crossed.  It is not a
    capture frame number and not a path copied from the policy file.

    Segments Left is reported as observed.  Where the packet carried no SRH the
    value is left empty and the state column says so; it is never plotted as 0.
    """
    rows = []
    for policy in sorted({r["policy_id"] for r in exercised(events)}):
        for representation in REPRESENTATIONS:
            members = [r for r in exercised(events)
                       if r["policy_id"] == policy
                       and r["representation"] == representation]
            by_step: dict[tuple, list[dict[str, Any]]] = defaultdict(list)
            for row in members:
                by_step[(row["program_step"], row["node"], row["behaviour"])].append(row)
            for (step, node, behaviour), group in sorted(
                    by_step.items(),
                    key=lambda kv: kv[0][0] if kv[0][0] is not None else 99):
                sl_before = _modal(r["before_segments_left"] for r in group)
                sl_after = _modal(r["after_segments_left"] for r in group)
                position_before = _modal(r["before_microsid_position"] for r in group)
                position_after = _modal(r["after_microsid_position"] for r in group)
                carrier_before = _modal(r["before_usid_carrier"] for r in group)
                carrier_after = _modal(r["after_usid_carrier"] for r in group)
                rows.append({
                    "policy_id": policy,
                    "representation": representation,
                    "representation_label": REPRESENTATION_LABEL[representation],
                    "observed_program_step": step,
                    "node": node,
                    "behaviour": behaviour,
                    "step_label": f"{step}. {behaviour}\n{node}",
                    "N_events": len(group),
                    "run_keys": ";".join(sorted({r["run_key"] for r in group})),
                    "DA_before": _modal(r["before_ipv6_destination"] for r in group),
                    "DA_after": _modal(r["after_ipv6_destination"] for r in group),
                    "hop_limit_before": _modal(r["before_hop_limit"] for r in group),
                    "hop_limit_after": _modal(r["after_hop_limit"] for r in group),
                    "segments_left_before": sl_before,
                    "segments_left_after": sl_after,
                    "segments_left_state": ("OBSERVED" if sl_after not in ("", None)
                                            else "NO SRH OBSERVED"),
                    "usid_carrier_before": carrier_before,
                    "usid_carrier_after": carrier_after,
                    "active_microsid_before": _modal(
                        r["before_active_microsid"] for r in group),
                    "active_microsid_after": _modal(
                        r["after_active_microsid"] for r in group),
                    "microsid_position_before": position_before,
                    "microsid_position_after": position_after,
                    "microsid_position_state": (
                        "OBSERVED" if position_after not in ("", None)
                        else ("NOT APPLICABLE" if representation == "classic"
                              else "NO CARRIER OBSERVED")),
                    "remaining_microsids_before": _modal(
                        r["before_remaining_microsids"] for r in group),
                    "remaining_microsids_after": _modal(
                        r["after_remaining_microsids"] for r in group),
                    "carrier_groups_16bit_remaining_before": _modal(
                        r.get("carrier_groups_16bit_remaining_before") for r in group),
                    "carrier_groups_16bit_remaining_after": _modal(
                        r.get("carrier_groups_16bit_remaining_after") for r in group),
                    "logical_instruction_before": _modal(
                        r.get("logical_instruction_before") for r in group),
                    "logical_instruction_after": _modal(
                        r.get("logical_instruction_after") for r in group),
                    "logical_instruction_index_before": _modal(
                        r.get("logical_instruction_index_before") for r in group),
                    "logical_instruction_index_after": _modal(
                        r.get("logical_instruction_index_after") for r in group),
                    "logical_program_instructions_remaining_before": _modal(
                        r.get("logical_program_instructions_remaining_before")
                        for r in group),
                    "logical_program_instructions_remaining_after": _modal(
                        r.get("logical_program_instructions_remaining_after")
                        for r in group),
                    "logical_state_derivation": (
                        "DERIVED from wire-measured DA plus frozen policy and authoritative "
                        "per-behaviour SID geometry" if representation == "usid" else
                        "NOT APPLICABLE — Classic uses full SID/SRH state"),
                    "logical_state_state": (
                        "DERIVED" if representation == "usid" and
                        _modal(r.get("logical_program_instructions_remaining_after")
                               for r in group) not in ("", None)
                        else ("NOT APPLICABLE" if representation == "classic"
                              else "NO SRv6 DA OBSERVED")),
                    "carrier_boundary": _carrier_boundary(group),
                    "next_observed_node": _modal(r["nw_next_node"] for r in group),
                    "mean_PTD": stats.mean(
                        [r["PTD"] for r in group if isinstance(r["PTD"], float)]),
                    "mean_STC": stats.mean([r["STC"] for r in group]),
                })
    return rows


# ---------------------------------------------------------------------------
# Cross-policy comparison
# ---------------------------------------------------------------------------

def policy_comparison(events: list[dict[str, Any]],
                      trace: list[dict[str, Any]],
                      policy_documents: dict[str, dict[str, Any]],
                      ) -> list[dict[str, Any]]:
    """One evidence-backed comparison row per policy and representation.

    This table deliberately keeps policy and representation as separate axes.
    Event counts are evidence volumes, not independent samples, and the table
    makes no performance ranking.  Expected intent and terminal semantics come
    from the frozen policy definition; observed sequences and transformations
    come only from exercised events in the admitted corpus.
    """
    rows: list[dict[str, Any]] = []
    observed = exercised(events)
    for policy in sorted({row["policy_id"] for row in observed}):
        document = policy_documents.get(policy, {})
        declared = list(document.get("behaviours") or [])
        declared_behaviours = [str(item.get("behaviour", "")) for item in declared]
        declared_nodes = [str(item.get("node", "")) for item in declared]
        terminal = declared[-1] if declared else {}
        arguments = terminal.get("arguments") or {}
        if "nexthop" in arguments:
            terminal_forwarding = f"fixed IPv6 cross-connect to {arguments['nexthop']}"
        elif "vrf_table" in arguments:
            terminal_forwarding = f"inner-destination lookup in VRF table {arguments['vrf_table']}"
        else:
            terminal_forwarding = "declared policy terminal forwarding"

        for representation in REPRESENTATIONS:
            members = [row for row in observed
                       if row["policy_id"] == policy
                       and row["representation"] == representation]
            if not members:
                continue
            steps = sorted(
                [row for row in trace
                 if row["policy_id"] == policy
                 and row["representation"] == representation],
                key=lambda row: row["observed_program_step"])
            by_step: dict[Any, list[dict[str, Any]]] = defaultdict(list)
            for row in members:
                by_step[row["program_step"]].append(row)

            sequence = " -> ".join(
                f"{row['observed_program_step']}:{row['behaviour']}@{row['node']}"
                for row in steps)
            transformations = " | ".join(
                f"{step}:{signature_phrase(by_step.get(step, []))}"
                for step in sorted(by_step, key=lambda value: value if value is not None else 99))
            carrier_counts = Counter(row.get("carrier_boundary", "") for row in steps)
            sl_decrements = sum(
                row.get("segments_left_before") not in ("", None)
                and row.get("segments_left_after") not in ("", None)
                and row["segments_left_before"] != row["segments_left_after"]
                for row in steps)
            applicable_levels = [
                row[f"q_{level}"] for row in members for level in LEVELS
                if row[f"q_{level}"] != NOT_APPLICABLE]
            established_levels = sum(int(value) for value in applicable_levels)
            valid_ptd = [row["PTD"] for row in members
                         if isinstance(row.get("PTD"), float)]
            rows.append({
                "policy_id": policy,
                "application_intent": document.get("application", ""),
                "policy_description": document.get("description", ""),
                "representation": representation,
                "representation_label": REPRESENTATION_LABEL[representation],
                "declared_instruction_count": len(declared),
                "declared_behaviour_sequence": " -> ".join(declared_behaviours),
                "declared_node_sequence": " -> ".join(declared_nodes),
                "observed_step_count": len(steps),
                "observed_execution_sequence": sequence,
                "observed_transformation_sequence": transformations,
                "terminal_behaviour": terminal.get("behaviour", ""),
                "terminal_forwarding_semantics": terminal_forwarding,
                "N_runs": len({row["run_key"] for row in members}),
                "N_distinct_packets": len({(row["run_key"], row["packet_id"])
                                            for row in members}),
                "N_execution_events": len(members),
                "evidence_levels_established": established_levels,
                "evidence_levels_eligible": len(applicable_levels),
                "evidence_coverage": _ratio(established_levels,
                                             len(applicable_levels)),
                "median_PTD_within_representation": stats.median(valid_ptd),
                "segments_left_decrement_steps": sl_decrements,
                "intra_carrier_advance_steps": carrier_counts["intra-carrier advance"],
                "carrier_boundary_steps": carrier_counts["CARRIER BOUNDARY"],
                "no_srh_or_carrier_observed_steps": sum(
                    row.get("segments_left_state") == "NO SRH OBSERVED"
                    or row.get("microsid_position_state") == "NO CARRIER OBSERVED"
                    for row in steps),
                "run_keys": ";".join(sorted({row["run_key"] for row in members})),
                "comparison_scope": (
                    "structural packet-state and evidence comparison; not throughput, "
                    "latency, policy quality, or an inferential ranking"),
            })
    return rows


def _carrier_boundary(group: list[dict[str, Any]]) -> str:
    """Whether this step advanced inside a carrier or crossed to the next one.

    The carrier value in the destination address shifts at EVERY uSID hop, so a
    changed carrier is not a boundary: it is the ordinary intra-carrier advance.
    A boundary is where the packet exhausts one carrier and loads the next,
    which is externally visible as a segment-list entry being consumed — a
    Segments Left decrement — at the same step.

    Steps that create or remove the SRH are neither: there is no previous or no
    subsequent carrier to cross to.
    """
    if group[0]["representation"] != "usid":
        return ""
    before_sl = _modal(r["before_segments_left"] for r in group)
    after_sl = _modal(r["after_segments_left"] for r in group)
    before_carrier = _modal(r["before_usid_carrier"] for r in group)
    after_carrier = _modal(r["after_usid_carrier"] for r in group)
    if before_carrier in ("", None) or after_carrier in ("", None):
        return "SRH created or removed"
    if before_sl in ("", None) or after_sl in ("", None):
        return "no Segments Left observed"
    if before_sl != after_sl:
        return "CARRIER BOUNDARY"
    return "intra-carrier advance"


# ---------------------------------------------------------------------------
# PTD / STC summary
# ---------------------------------------------------------------------------

def ptd_stc_summary(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The PTD and STC distributions per behaviour and representation.

    PTD and STC are properties of O_P alone.  They quantify how much of the
    comparable packet state changed; they are not evidence scores and not
    performance.  Each row states the event-level N behind its distribution, so
    a reader can see that a spread of zero is a measured agreement across many
    probes and not a single observation.
    """
    groups: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in exercised(events):
        groups[(row["behaviour"], row["representation"])].append(row)

    rows = []
    for behaviour in BEHAVIOUR_ORDER:
        for representation in REPRESENTATIONS:
            members = groups.get((behaviour, representation), [])
            if not members:
                continue
            ptd = [r["ptd_rep"] for r in members if isinstance(r["ptd_rep"], float)]
            ptd_common = [r["ptd_common"] for r in members
                          if isinstance(r["ptd_common"], float)]
            stc = [r["stc_field"] for r in members
                   if isinstance(r["stc_field"], (int, float))]
            structural_density = [r["structural_density"] for r in members
                                  if isinstance(r["structural_density"], float)]
            structural_stc = [r["stc_structural"] for r in members
                              if isinstance(r["stc_structural"], (int, float))]
            record: dict[str, Any] = {
                "behaviour": behaviour,
                "representation": representation,
                "representation_label": REPRESENTATION_LABEL[representation],
                # "End.DX6-U" reads as a distinct uSID *behaviour*, which is
                # exactly the confusion the uDX6/uDT6 correction removed: the
                # terminal behaviour is the ordinary RFC 8986 one, executed
                # inside a uSID-encoded policy. Name the policy context, not a
                # variant of the behaviour.
                "label": (f"{behaviour} (Classic policy)" if representation == "classic"
                          else f"{behaviour} (uSID policy)"),
                "label_compact": f"{behaviour}-{'C' if representation == 'classic' else 'U'}",
                "N_events": len(members),
                "policy_ids": ";".join(sorted({r["policy_id"] for r in members})),
                "nodes": ";".join(sorted({r["node"] for r in members})),
                "run_keys": ";".join(sorted({r["run_key"] for r in members})),
                "PTD_defined_events": len(ptd),
                "PTD_undefined_events": len(members) - len(ptd),
                "PTD_undefined_reason": (
                    "PTD is undefined where no field is comparable, which is the case "
                    "across an encapsulation boundary" if len(ptd) < len(members)
                    else ""),
                "mean_comparable_fields": stats.mean(
                    [r["field_n_comparable"] for r in members]),
                "mean_common_comparable_fields": stats.mean(
                    [r["common_n_comparable"] for r in members]),
            }
            record.update(_distribution(ptd, "PTD"))
            record.update(_distribution(stc, "STC"))
            record.update(_distribution(ptd, "PTD_rep"))
            record.update(_distribution(ptd_common, "PTD_common"))
            record.update(_distribution(structural_stc, "STC_structural"))
            record.update(_distribution(structural_density, "STD"))
            comparable = record["mean_comparable_fields"] or 0
            # Where no field is comparable, STC is a count over an empty set. The
            # formula still yields 0, and that 0 is kept in the event dataset, but
            # it must never be presented beside a measured count as though this
            # instruction transformed less: the state is declared instead.
            record["comparability_state"] = (
                "COMPARABLE" if comparable > 0 else "NOT COMPARABLE")
            record["comparability_note"] = (
                "" if comparable > 0 else
                "no field is comparable across this instruction's header boundary; "
                "PTD is undefined and STC is a count over an empty comparable set, "
                "not a measurement that nothing changed")
            # Which side of the boundary this is, read from the observed
            # transition rather than assumed from the behaviour's name. A
            # figure that prints "N/C" without saying whether a header was
            # created or removed leaves the reader to guess the direction of
            # the largest change in the whole dataset.
            transition = _modal(r.get("observed_transition") for r in members)
            record["observed_transition"] = transition
            record["non_comparable_direction"] = (
                "" if comparable > 0 else
                "header created" if transition == "ENCAPSULATION" else
                "header removed" if transition == "DECAPSULATION" else
                "header boundary")
            record["PTD_denominator_fields"] = comparable
            record["PTD_denominator_note"] = (
                "PTD is a proportion of the fields comparable UNDER THIS ENCODING. "
                "The two encodings do not share a denominator: uSID additionally "
                "carries a DA carrier and decoded 16-bit storage-group views, which "
                "Classic cannot carry at all. These are not logical-instruction counts. PTD is "
                "therefore comparable within a representation and not across them; "
                "the cross-encoding comparison that is meaningful is which fields "
                "changed, not the ratio."
                if comparable > 0 else "")
            record["O_P_signature"] = signature_phrase(members)
            rows.append(record)
    return rows


# ---------------------------------------------------------------------------
# Master T_F / T_S metrics and examiner-facing classification
# ---------------------------------------------------------------------------

def _observed_value(values: Iterable[Any], *, undefined: str = "UNDEFINED") -> Any:
    """One measured value, a measured range, or an explicit undefined state."""
    present = [value for value in values if value not in ("", None)]
    if not present:
        return undefined
    unique = []
    for value in present:
        if value not in unique:
            unique.append(value)
    if len(unique) == 1:
        return unique[0]
    if all(isinstance(value, (int, float)) for value in unique):
        return f"{min(unique)}..{max(unique)}"
    return ";".join(str(value) for value in unique)


def packet_transformation_metrics(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Master O_P metric table, grouped by configured semantic condition.

    This is the primary quantitative table.  Grouping by policy, program step,
    node and carrier context prevents carrier boundaries and SRH/no-SRH states
    from masquerading as random execution variability.
    """
    groups: dict[tuple[Any, ...], list[dict[str, Any]]] = defaultdict(list)
    for row in exercised(events):
        key = (row["policy_id"], row["representation"], row["program_step"],
               row["behaviour"], row["node"], carrier_position(row),
               row["transformation_class"])
        groups[key].append(row)

    result = []
    for key, members in sorted(groups.items(), key=lambda item: (
            item[0][0], item[0][1],
            item[0][2] if item[0][2] is not None else 99, item[0][4], item[0][5])):
        policy, representation, step, behaviour, node, context, tclass = key
        field_stc = [r["stc_field"] for r in members
                     if isinstance(r["stc_field"], (int, float))]
        ptd_rep = [r["ptd_rep"] for r in members if isinstance(r["ptd_rep"], float)]
        ptd_common = [r["ptd_common"] for r in members
                      if isinstance(r["ptd_common"], float)]
        structural_stc = [r["stc_structural"] for r in members
                          if isinstance(r["stc_structural"], (int, float))]
        structural_density = [r["structural_density"] for r in members
                              if isinstance(r["structural_density"], float)]
        inner_ptd = [r["inner_ptd"] for r in members
                     if isinstance(r["inner_ptd"], float)]
        result.append({
            "Policy": policy,
            "Representation": representation,
            "ProgramStep": step,
            "Behaviour": behaviour,
            "Node": node,
            "SemanticContext": context,
            "TransformationClass": tclass,
            "NEvents": len(members),
            "RunKeys": ";".join(sorted({r["run_key"] for r in members})),
            "Median_STC_Field": stats.median(field_stc),
            "Median_PTD_Rep": stats.median(ptd_rep),
            "Median_PTD_Common": stats.median(ptd_common),
            "FieldMetricStatus": "DEFINED" if field_stc else "NOT APPLICABLE",
            "FieldComparableN": _observed_value(r["field_n_comparable"] for r in members),
            "FieldChangedN": _observed_value(r["field_n_changed"] for r in members),
            "CommonComparableN": _observed_value(r["common_n_comparable"] for r in members),
            "CommonChangedN": _observed_value(r["common_n_changed"] for r in members),
            "Median_STC_Structural": stats.median(structural_stc),
            "Median_STD": stats.median(structural_density),
            "StructuralMetricStatus": "DEFINED" if structural_stc else "UNDEFINED",
            "StructuralComparableN": _observed_value(
                r["structural_n_comparable"] for r in members),
            "StructuralChangedN": _observed_value(
                r["structural_n_changed"] for r in members),
            "DeltaEncapDepth": _observed_value(r["delta_encap_depth"] for r in members),
            "DeltaPacketLength": _observed_value(r["delta_packet_length"] for r in members),
            "SRHTransition": _observed_value(
                (r["srh_transition"] for r in members),
                undefined=NOT_OBSERVABLE_STATE),
            "DeltaSRHLength": _observed_value(r["delta_srh_length"] for r in members),
            "CarrierAdvance": _observed_value(
                (r["carrier_advanced"] for r in members),
                undefined=NOT_APPLICABLE_FIELD),
            "CarrierBoundary": _observed_value(
                (r["carrier_boundary"] for r in members),
                undefined=NOT_APPLICABLE_FIELD),
            "InnerPreservationStatus": (
                "ESTABLISHED" if inner_ptd else
                "NOT APPLICABLE" if all(
                    r["inner_preservation_established"] == NOT_APPLICABLE_FIELD
                    for r in members) else "NOT ESTABLISHED"),
            "Median_Inner_PTD": stats.median(inner_ptd),
            "PrimaryObservableSignature": signature_phrase(members),
        })
    return result


def quantitative_treatment(metrics: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Thesis classification of which metric family measured each behaviour."""
    by_behaviour: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in metrics:
        by_behaviour[row["Behaviour"]].append(row)
    rows = []
    for behaviour in BEHAVIOUR_ORDER:
        members = by_behaviour.get(behaviour, [])
        if not members:
            continue
        classes = sorted({row["TransformationClass"] for row in members})
        field = any(row["FieldMetricStatus"] == "DEFINED" for row in members)
        structural = any(row["TransformationClass"].startswith("STRUCTURAL_")
                         or row["TransformationClass"] == "FIELD_AND_STRUCTURAL"
                         for row in members)
        inner = any(row["InnerPreservationStatus"] == "ESTABLISHED" for row in members)
        measures = []
        if field:
            measures.extend(("STC_F", "PTD_rep", "PTD_common"))
        if structural:
            measures.extend(("STC_S", "STD", "DeltaD_encap", "DeltaL_pkt",
                             "SRH transition"))
        if inner:
            measures.append("inner-packet PTD")
        rows.append({
            "Behaviour": behaviour,
            "Transformation Type": ";".join(classes),
            "Same-Layer Fields Comparable?": "Yes" if field else "No",
            "PTD_F Applicable?": "Yes" if field else "No — undefined",
            "STC_F Applicable?": "Yes" if field else "No — N/A",
            "Structural Metrics Applicable?": "Yes" if structural else "Limited/No",
            "Inner-Packet Preservation Applicable?": "Yes" if inner else "No",
            "Main Quantitative Measures": ";".join(measures),
            "Scientific Interpretation": (
                "in-place transformation of the same semantic header"
                if field and not structural else
                "protocol layer created or removed; field PTD/STC is not assigned"),
        })
    return rows


def metric_verification_samples(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Deterministic real-event samples spanning every required metric context."""
    candidates = exercised(events)
    selectors = (
        ("Classic End", lambda r: r["representation"] == "classic" and r["behaviour"] == "End"),
        ("Classic End.X", lambda r: r["representation"] == "classic" and r["behaviour"] == "End.X"),
        ("uSID End intra-carrier", lambda r: r["representation"] == "usid"
         and r["behaviour"] == "End" and r["carrier_advanced"] is True
         and r["carrier_boundary"] is False),
        ("uSID End.X intra-carrier", lambda r: r["representation"] == "usid"
         and r["behaviour"] == "End.X" and r["carrier_advanced"] is True
         and r["carrier_boundary"] is False),
        ("uSID carrier boundary", lambda r: r["representation"] == "usid"
         and r["carrier_boundary"] is True),
        ("H.Encaps Classic", lambda r: r["representation"] == "classic"
         and r["behaviour"] == "H.Encaps"),
        ("H.Encaps uSID", lambda r: r["representation"] == "usid"
         and r["behaviour"] == "H.Encaps"),
        ("End.DX6", lambda r: r["behaviour"] == "End.DX6"),
        ("End.DT6", lambda r: r["behaviour"] == "End.DT6"),
    )
    rows = []
    ordered = sorted(candidates, key=lambda r: (r["run_key"], r["sequence_id"],
                                                r["program_step"], r["node"]))
    for context, predicate in selectors:
        row = next((candidate for candidate in ordered if predicate(candidate)), None)
        if row is None:
            continue
        rows.append({
            "Context": context, "PacketID": row["packet_id"],
            "Policy": row["policy_id"], "Representation": row["representation"],
            "ProgramStep": row["program_step"], "Behaviour": row["behaviour"],
            "Node": row["node"], "BeforeCapture": row["ingress_capture"],
            "BeforeFrame": row["ingress_frame"], "BeforeSHA256": row["ingress_frame_sha256"],
            "AfterCapture": row["egress_capture"], "AfterFrame": row["egress_frame"],
            "AfterSHA256": row["egress_frame_sha256"],
            "FieldChangedSet": row["field_changed_field_set"],
            "FieldComparableN": row["field_n_comparable"],
            "FieldChangedN": row["field_n_changed"], "STC_F": row["stc_field"],
            "PTD_rep": row["ptd_rep"], "CommonComparableN": row["common_n_comparable"],
            "CommonChangedN": row["common_n_changed"], "PTD_common": row["ptd_common"],
            "StructuralChangedSet": row["structural_changed_property_set"],
            "StructuralComparableN": row["structural_n_comparable"],
            "StructuralChangedN": row["structural_n_changed"],
            "STC_S": row["stc_structural"], "STD": row["structural_density"],
            "DeltaEncapDepth": row["delta_encap_depth"],
            "DeltaPacketLength": row["delta_packet_length"],
            "SRHTransition": row["srh_transition"],
            "InnerPreservation": row["inner_preservation_established"],
            "InnerPTD": row["inner_ptd"], "RunKey": row["run_key"],
        })
    return rows


def metric_change_audit(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Superseded scalar versus repaired T_F result, recomputed event by event."""
    groups: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in exercised(events):
        groups[(row["behaviour"], row["representation"])].append(row)
    rows = []
    for behaviour in BEHAVIOUR_ORDER:
        for representation in REPRESENTATIONS:
            members = groups.get((behaviour, representation), [])
            if not members:
                continue
            legacy_ptd = [r["legacy_ptd"] for r in members
                          if isinstance(r["legacy_ptd"], float)]
            repaired_ptd = [r["ptd_rep"] for r in members
                            if isinstance(r["ptd_rep"], float)]
            legacy_stc = [r["legacy_stc"] for r in members]
            repaired_stc = [r["stc_field"] for r in members
                            if isinstance(r["stc_field"], (int, float))]
            boundary = any(r["delta_encap_depth"] not in ("", 0, None) for r in members)
            rows.append({
                "Behaviour": behaviour, "Representation": representation,
                "NEvents": len(members),
                "OldMedianPTD": stats.median(legacy_ptd),
                "CorrectedMedianPTDRep": stats.median(repaired_ptd),
                "OldMedianSTC": stats.median(legacy_stc),
                "CorrectedMedianSTCField": stats.median(repaired_stc),
                "CorrectedMedianPTDCommon": stats.median(
                    [r["ptd_common"] for r in members
                     if isinstance(r["ptd_common"], float)]),
                "Correction": (
                    "old boundary STC=0 removed; PTD_rep and STC_F are N/A; "
                    "structural metrics now apply" if boundary else
                    "PTD_rep now uses the declared representation state universe; "
                    "PTD_common added for cross-representation comparison"),
                "RunKeys": ";".join(sorted({r["run_key"] for r in members})),
            })
    return rows


# ---------------------------------------------------------------------------
# Table D — evidence integrity
# ---------------------------------------------------------------------------

def evidence_integrity(checks: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Table D — every validation criterion with its own counts and denominator.

    Deliberately not reduced to PASS/FAIL: the eligible, established, missing
    and not-applicable counts are what a reader needs in order to judge how far
    each figure can be trusted.
    """
    return [{
        "validation_name": check["check"],
        "observation_level": check["observation_level"],
        "definition": check["definition"],
        "eligible_N": check["eligible"],
        "established_N": check["satisfied"],
        "missing_N": check["eligible"] - check["satisfied"],
        "not_applicable_N": check.get("not_applicable", 0),
        "coverage_percent": (None if check["coverage"] is None
                             else check["coverage"] * 100),
        "source_dataset": check["source"],
        "required_for_final_claim": check["required_for_final_claim"],
        "interpretation": check["interpretation"],
    } for check in checks]


# ---------------------------------------------------------------------------
# The thesis-ready tables
# ---------------------------------------------------------------------------

def _level_phrase_cp(members: list[dict[str, Any]]) -> str:
    action = _modal(r["cp_installed_action"] for r in members)
    interface = _modal(r["cp_output_interface"] for r in members)
    next_hop = _modal(r["cp_next_hop"] for r in members)
    table = _modal(r["cp_table_or_vrf"] for r in members)
    if not action:
        return "no matching installed entry at this node"
    parts = [f"{action} SID installed"]
    if next_hop:
        parts.append(f"adjacency {next_hop}")
    if interface:
        parts.append(f"out {interface}")
    if table and table != "main":
        parts.append(table)
    return ", ".join(parts)


def _level_phrase_node(members: list[dict[str, Any]]) -> str:
    ingress = _modal(r["ingress_interface"] for r in members)
    egress = _modal(r["egress_interface"] for r in members)
    node = _modal(r["node"] for r in members)
    valid = sum(1 for r in members if r["node_bracket_valid"])
    if not (ingress and egress):
        return "bracket incomplete"
    return (f"ingress/egress bracket established, {ingress} -> {node} -> {egress} "
            f"({valid}/{len(members)} events)")


def _level_phrase_dp(members: list[dict[str, Any]]) -> str:
    kind = _modal(r["dp_evidence_type"] for r in members)
    action = _modal(r["dp_forwarding_action"] for r in members)
    phrase = {
        "INSTALLED_FORWARDING_STATE": "matching forwarding context",
        "NO_MATCHING_ENTRY": "no matching forwarding entry",
        "NOT_ARCHIVED": "forwarding state not archived for this node",
    }.get(kind, kind)
    return f"{phrase}{f' ({action})' if action else ''}; no per-packet counter exists"


def _level_phrase_nw(members: list[dict[str, Any]]) -> str:
    node = _modal(r["nw_next_node"] for r in members)
    effect = _modal(r["nw_network_effect_class"] for r in members)
    observed = sum(1 for r in members if r["nw_next_node"])
    if not node:
        return f"{effect}: no in-domain observation point beyond this step"
    return (f"same probe subsequently observed at {node} ({effect}), "
            f"{observed}/{len(members)} events")


def _rounded(value: Any, places: int = 3) -> Any:
    """A statistic at reading precision; a state string passes through.

    The canonical tables keep full precision; a thesis table is read, so it
    rounds. Rounding happens once, here, and never inside a figure.
    """
    return round(value, places) if isinstance(value, float) else value


def thesis_table_one(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Table 1 — five-level operational observation of behaviour execution.

    One row per behaviour x representation x node x program step, with a
    concise scientific summary at each level rather than a Yes/No.
    """
    groups: dict[tuple, list[dict[str, Any]]] = defaultdict(list)
    for row in exercised(events):
        groups[(row["behaviour"], row["representation"], row["node"],
                row["program_step"], row["policy_id"])].append(row)

    rows = []
    for key, members in sorted(
            groups.items(), key=lambda kv: (_order(kv[0][0]), kv[0][1], kv[0][4],
                                            kv[0][3] if kv[0][3] is not None else 99)):
        behaviour, representation, node, step, policy = key
        ptd = [r["PTD"] for r in members if isinstance(r["PTD"], float)]
        stc = [r["STC"] for r in members]
        # Where no field is comparable, a median STC of 0 would read as "this
        # instruction changed nothing", which is the opposite of the truth for
        # an instruction that creates or removes a header.
        comparable = any(r["p_comparable_fields"] for r in members)
        rows.append({
            "Behaviour": behaviour,
            "Representation": REPRESENTATION_LABEL.get(representation, representation),
            "Policy": policy,
            "Node / Step": f"{node} / step {step}",
            "N": len(members),
            "O_CP": _level_phrase_cp(members),
            "O_N": _level_phrase_node(members),
            "O_DP": _level_phrase_dp(members),
            "O_P": signature_phrase(members),
            "O_NW": _level_phrase_nw(members),
            "PTD (median)": _rounded(stats.median(ptd)) if comparable
            else NOT_COMPARABLE_STATE,
            "STC (median)": _rounded(stats.median(stc)) if comparable
            else NOT_COMPARABLE_STATE,
            "Comparability": "COMPARABLE" if comparable else NOT_COMPARABLE_STATE,
            "Primary Observable Signature":
                f"{behaviour} [{REPRESENTATION_LABEL.get(representation, representation)}]: "
                f"{signature_phrase(members)}",
            "run_keys": ";".join(sorted({r["run_key"] for r in members})),
        })
    return rows


def thesis_table_two(comparison: list[dict[str, Any]],
                     ptd_stc: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Table 2 — Classic and uSID observable execution signatures, per behaviour.

    Rolled up from the per-instruction comparison so the thesis table stays
    readable, with the number of paired logical instructions stated so a reader
    can see how much of the behaviour the comparison covers.
    """
    metrics = {(row["behaviour"], row["representation"]): row for row in ptd_stc}
    by_behaviour: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in comparison:
        by_behaviour[row["behaviour"]].append(row)

    rows = []
    for behaviour in BEHAVIOUR_ORDER:
        members = by_behaviour.get(behaviour, [])
        if not members:
            continue
        classic = metrics.get((behaviour, "classic"))
        usid = metrics.get((behaviour, "usid"))
        paired = [row for row in members if row["classic_N"] and row["usid_N"]]

        def metric(side: dict[str, Any] | None, column: str) -> Any:
            """The statistic, or the reason there is none — never a bare 0."""
            if side is None:
                return "not exercised under this encoding"
            if side.get("comparability_state") == NOT_COMPARABLE_STATE:
                return NOT_COMPARABLE_STATE
            return _rounded(side[column])
        difference = (_modal(row["main_observable_difference"] for row in paired)
                      if paired else
                      "not observed under both encodings; no paired comparison")
        rows.append({
            "Behaviour": behaviour,
            "Paired logical instructions": f"{len(paired)}/{len(members)}",
            "Classic N": sum(row["classic_N"] for row in members),
            "Classic O_P Signature": classic["O_P_signature"] if classic
            else "not exercised under Classic",
            "Classic PTD (median)": metric(classic, "median_PTD"),
            "Classic STC (median)": metric(classic, "median_STC"),
            "Classic O_NW (successor distribution)":
                _successor_distribution(row["classic_O_NW_effect"] for row in members),
            "uSID N": sum(row["usid_N"] for row in members),
            "uSID O_P Signature": usid["O_P_signature"] if usid
            else "not exercised under uSID",
            "uSID PTD (median)": metric(usid, "median_PTD"),
            "uSID STC (median)": metric(usid, "median_STC"),
            "uSID O_NW (successor distribution)":
                _successor_distribution(row["usid_O_NW_effect"] for row in members),
            "Main Observable Difference": difference,
        })
    return rows


def thesis_table_three(integrity: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Table 3 — the self-validation record, with counts rather than verdicts."""
    return [{
        "Check": row["validation_name"],
        "Level": row["observation_level"],
        "Eligible N": row["eligible_N"],
        "Established N": row["established_N"],
        "Missing N": row["missing_N"],
        "Coverage": (None if row["coverage_percent"] is None
                     else f"{row['coverage_percent']:.1f}%"),
        "Evidence Source": row["source_dataset"],
        "Interpretation": row["interpretation"],
    } for row in integrity]
