"""The exact data each Experiment 1 figure draws.

A figure-data file is the last stage before a picture, and it exists so that a
figure cannot quietly become its own analysis.  Each function below cuts one
figure's data out of a canonical table by selecting, summing counts, or
reshaping — never by re-reading a capture, re-grading an event or recomputing a
metric.  The plotting module then reads only these files.

    canonical table -> figure-data CSV -> figure

Every value a figure prints is therefore present in its figure-data file, and
every value in a figure-data file is present in, or a sum of counts from, a
canonical table.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from srv6obs.experiments.exp1.canonical import (
    FLC_DEFINITION, MISSING_STATE, NA_STATE, OBSERVED, PARTIAL,
    REPRESENTATION_LABEL, carrier_position,
)
from srv6obs.experiments.exp1.five_level import BEHAVIOUR_ORDER, LEVELS, REPRESENTATIONS


def _ratio(numerator: int, denominator: int) -> float | None:
    return numerator / denominator if denominator else None


def _order(behaviour: str) -> int:
    return BEHAVIOUR_ORDER.index(behaviour) if behaviour in BEHAVIOUR_ORDER else 99


# ---------------------------------------------------------------------------
# Figure 1 — one real measured five-level execution event
# ---------------------------------------------------------------------------

def select_event(events: list[dict[str, Any]]) -> dict[str, Any] | None:
    """One real, fully evidenced measured event; a Classic End.X is preferred.

    Nothing is constructed here.  The returned row is a measurement and the
    figure prints the values that row stores.  A Classic End.X is preferred
    because it is the clearest case: an adjacency instruction whose destination
    rewrite, Segments Left decrement and Hop Limit decrement are all visible in
    one bracket, and whose successor is a different node.
    """
    def complete(row: dict[str, Any]) -> bool:
        established = sum(row[f"q_{level}"] == 1 for level in LEVELS)
        applicable = sum(row[f"q_{level}"] != "NA" for level in LEVELS)
        return established == applicable and established >= 4

    for behaviour, representation in (("End.X", "classic"), ("End", "classic"),
                                      ("End.X", "usid"), ("End", "usid")):
        for row in events:
            if (row["behaviour"] == behaviour
                    and row["representation"] == representation
                    and row["event_class"] == "EXERCISED_INSTRUCTION"
                    and complete(row) and row["nw_next_node"]):
                return row
    return next((row for row in events if complete(row)), None)


def _show(value: Any) -> str:
    return "not observed" if value in ("", None) else str(value)


def figure_one(event: dict[str, Any]) -> list[dict[str, Any]]:
    """The selected event, one row per printed item, tagged by its level."""
    if not event:
        return []

    identity = [
        ("identity", "experiment", event["experiment_id"]),
        ("identity", "policy", event["policy_id"]),
        ("identity", "representation", REPRESENTATION_LABEL.get(
            event["representation"], event["representation"])),
        ("identity", "instruction", event["instruction"]),
        ("identity", "node", event["node"]),
        ("identity", "behaviour", event["behaviour"]),
        ("identity", "program step", event["program_step"]),
        ("identity", "PacketID", event["packet_id"]),
        ("identity", "run key", event["run_key"]),
        ("identity", "event key", event["event_key"]),
    ]
    control = [
        ("O_CP", "installed action", _show(event["cp_installed_action"])),
        ("O_CP", "local SID", _show(event["cp_local_sid"])),
        ("O_CP", "next hop", _show(event["cp_next_hop"])),
        ("O_CP", "out interface", _show(event["cp_output_interface"])),
        ("O_CP", "table / VRF", _show(event["cp_table_or_vrf"])),
        ("O_CP", "read from", "archived node state"),
    ]
    def _frame(capture: Any, number: Any) -> str:
        """``<capture file name> #<frame>`` — the directory is in the CSV."""
        return f"{str(capture).rsplit('/', 1)[-1]} #{number}"

    # Frame numbers index one capture file each and are NOT comparable across
    # files: frame #7 of one interface's capture did not necessarily precede
    # frame #9 of another's. Temporal order comes from the timestamps, which are
    # printed beside the frame numbers for exactly that reason.
    node = [
        ("O_N", "ingress", _show(event["ingress_interface"])),
        ("O_N", "egress", _show(event["egress_interface"])),
        ("O_N", "ingress frame", _frame(event["ingress_capture"],
                                        event["ingress_frame"])),
        ("O_N", "ingress time", _show(event["ingress_timestamp"])),
        ("O_N", "egress frame", _frame(event["egress_capture"],
                                       event["egress_frame"])),
        ("O_N", "egress time", _show(event["egress_timestamp"])),
        ("O_N", "ingress SHA", str(event["ingress_frame_sha256"])[:12] + "..."),
        ("O_N", "egress SHA", str(event["egress_frame_sha256"])[:12] + "..."),
        ("O_N", "bracket valid", str(event["node_bracket_valid"])),
    ]
    data_plane = [
        ("O_DP", "evidence", _show(event["dp_evidence_type"])),
        ("O_DP", "matched prefix",
         _show(event["dp_matched_forwarding_entry"]).split()[0]
         if event["dp_matched_forwarding_entry"] else "not observed"),
        ("O_DP", "action", _show(event["dp_forwarding_action"])),
        ("O_DP", "next hop", _show(event["dp_next_hop"])),
        ("O_DP", "out interface", _show(event["dp_output_interface"])),
        ("O_DP", "per-packet counter", "none exists"),
    ]
    packet = [
        ("O_P", "DA", f"{_show(event['before_ipv6_destination'])} -> "
                      f"{_show(event['after_ipv6_destination'])}"),
        ("O_P", "Segments Left", f"{_show(event['before_segments_left'])} -> "
                                 f"{_show(event['after_segments_left'])}"),
        ("O_P", "Hop Limit", f"{_show(event['before_hop_limit'])} -> "
                             f"{_show(event['after_hop_limit'])}"),
        ("O_P", "packet length", f"{_show(event['before_packet_length'])} -> "
                                 f"{_show(event['after_packet_length'])}"),
        ("O_P", "comparable fields", str(event["p_comparable_fields"])),
        ("O_P", "STC", str(event["STC"])),
        ("O_P", "PTD", f"{event['PTD']:.3f}" if isinstance(event["PTD"], float)
         else "undefined"),
    ]
    if event["representation"] == "usid":
        packet.insert(2, ("O_P", "micro-SID position",
                          f"{_show(event['before_microsid_position'])} -> "
                          f"{_show(event['after_microsid_position'])}"))
    network = [
        ("O_NW", "next node", _show(event["nw_next_node"])),
        ("O_NW", "next interface", _show(event["nw_next_interface"])),
        ("O_NW", "next behaviour", _show(event["nw_next_behaviour"])),
        ("O_NW", "subsequent network-effect class",
         _show(event["nw_network_effect_class"])),
        ("O_NW", "basis", _show(event["nw_successor_basis"])),
        ("O_NW", "observed path suffix", _show(event["nw_observed_path_suffix"])),
        ("O_NW", "next observation time", _show(event["nw_next_timestamp"])),
    ]

    rows = []
    for level, item, value in (identity + control + node + data_plane
                               + packet + network):
        rows.append({
            "event_key": event["event_key"],
            "packet_id": event["packet_id"],
            "run_key": event["run_key"],
            "level": level,
            "item": item,
            "value": value,
        })
    return rows


# ---------------------------------------------------------------------------
# Figure 2 — the five-level observability matrix
# ---------------------------------------------------------------------------

def figure_two(summary: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Behaviour x representation x level, summed from Table A.

    Counts are summed and the coverage is then formed from the pooled
    numerator over the pooled denominator.  No per-row coverage is averaged,
    so the cell value can be reconstructed from Table A by hand.
    """
    groups: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in summary:
        groups[(row["behaviour"], row["representation"])].append(row)

    rows = []
    for behaviour in BEHAVIOUR_ORDER:
        for representation in REPRESENTATIONS:
            members = groups.get((behaviour, representation), [])
            if not members:
                continue
            events = sum(r["N_events"] for r in members)
            for level in LEVELS:
                eligible = sum(r[f"O_{level}_eligible"] for r in members)
                established = sum(r[f"O_{level}_established"] for r in members)
                coverage = _ratio(established, eligible)
                rows.append({
                    "behaviour": behaviour,
                    "representation": representation,
                    "row_label": f"{behaviour}-"
                                 f"{'C' if representation == 'classic' else 'U'}",
                    "N_events": events,
                    "level": f"O_{level}",
                    "eligible_N": eligible,
                    "established_N": established,
                    "not_applicable_N": sum(r[f"O_{level}_not_applicable"]
                                            for r in members),
                    "coverage_percent": (None if coverage is None
                                         else coverage * 100),
                    "state": (NA_STATE if coverage is None else
                              OBSERVED if coverage == 1 else
                              MISSING_STATE if coverage == 0 else PARTIAL),
                    "policy_ids": ";".join(sorted({r["policy_id"] for r in members})),
                    "nodes": ";".join(sorted({r["node"] for r in members})),
                    "FLC_definition": FLC_DEFINITION,
                })
    return rows


# ---------------------------------------------------------------------------
# Figure 3 — the packet transformation matrix
# ---------------------------------------------------------------------------

def figure_three(matrix: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Figure 3 draws the transformation matrix exactly as the canonical table
    computed it; only the column order is fixed here."""
    order = {f"{behaviour}-{'C' if representation == 'classic' else 'U'}": index
             for index, (behaviour, representation) in enumerate(
                 (b, r) for b in BEHAVIOUR_ORDER for r in REPRESENTATIONS)}
    return sorted(matrix, key=lambda row: order.get(row["column_label"], 99))


# ---------------------------------------------------------------------------
# Figure 4 — program-state evolution
# ---------------------------------------------------------------------------

def select_policy(trace: list[dict[str, Any]]) -> str | None:
    """The policy with the most instructions observed under BOTH encodings.

    Figure 4 compares the same logical program under the two representations,
    so a policy that only one encoding exercised cannot serve.
    """
    steps: dict[str, dict[str, set]] = defaultdict(lambda: defaultdict(set))
    for row in trace:
        steps[row["policy_id"]][row["representation"]].add(row["observed_program_step"])
    paired = {policy: sides for policy, sides in steps.items()
              if sides.get("classic") and sides.get("usid")}
    if not paired:
        return None
    return max(paired, key=lambda p: (min(len(paired[p]["classic"]),
                                          len(paired[p]["usid"])), p))


def figure_four(trace: list[dict[str, Any]], policy: str) -> list[dict[str, Any]]:
    """One policy's observed program-state trace, both encodings."""
    return [row for row in trace if row["policy_id"] == policy]


# ---------------------------------------------------------------------------
# Figure 5 — PTD and STC
# ---------------------------------------------------------------------------

def figure_five(metrics: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Only defined same-layer T_F conditions, with no pooled contexts."""
    return sorted(
        [row for row in metrics if row["FieldMetricStatus"] == "DEFINED"],
        key=lambda row: (row["Policy"], row["ProgramStep"], row["Representation"]))


def figure_seven(metrics: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Measured encapsulation/decapsulation T_S conditions only."""
    return sorted(
        [row for row in metrics
         if str(row["TransformationClass"]).startswith("STRUCTURAL_")],
        key=lambda row: (row["Policy"], row["ProgramStep"], row["Representation"]))


# ---------------------------------------------------------------------------
# Figure 6 — all-policy execution-program comparison
# ---------------------------------------------------------------------------

def figure_six(trace: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """All observed program steps for P01, P02 and P03 under both encodings.

    No aggregation is introduced here.  The rows are the canonical modal
    state trace already backed by the event counts and contributing run keys.
    """
    return sorted(trace, key=lambda row: (
        row["policy_id"], row["representation"],
        row["observed_program_step"]))
