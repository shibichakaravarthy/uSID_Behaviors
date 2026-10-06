"""The table behind each figure, written before the figure is drawn.

A figure must never contain a number that cannot be reproduced from a file, so
each of these builders produces the exact rows the corresponding plot reads —
no filtering, no rescaling and no rounding happens inside the plotting code.
Every builder also carries the identifiers that let a row be traced back to a
frame, so "trace every plotted number to the master dataset" is a lookup rather
than an argument.
"""

from __future__ import annotations

import collections
from typing import Any

from srv6obs.experiments.exp3.dataset import POLICIES, REPRESENTATIONS


def figure_01(structure: list[dict[str, Any]],
              comparison: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Bytes per condition: the two length quantities the figure plots, apart."""
    reduction = {row["policy_id"]: row for row in comparison}
    out = []
    for row in structure:
        pair = reduction[row["policy_id"]]
        out.append({
            "policy_id": row["policy_id"],
            "representation": row["representation"],
            "logical_instructions_N": row["logical_instructions_N"],
            "observations_N": row["observations_N"],
            "sr_program_bytes": row["sr_program_bytes"],
            "srh_bytes": row["srh_bytes"],
            "outer_destination_address_bytes": row["sr_program_bytes"] - row["srh_bytes"],
            "generic_encapsulation_bytes": row["generic_encapsulation_bytes"],
            "overhead_bytes": row["overhead_bytes"],
            "overhead_bytes_stddev": row["overhead_bytes_stddev"],
            "ipv6_packet_bytes": row["ipv6_packet_bytes"],
            "frame_length_bytes": row["frame_length_bytes"],
            "baseline_bytes": row["baseline_bytes"],
            "sr_program_reduction_percent":
                pair["sr_program_reduction_percent"]
                if row["representation"] == "usid" else None,
            "overhead_reduction_percent":
                pair["overhead_reduction_percent"]
                if row["representation"] == "usid" else None,
            "all_observations_identical": row["all_observations_identical"],
        })
    return out


def figure_02(rows: list[dict[str, Any]],
              signatures: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Execution-state progression, one row per (policy, representation, step).

    ``active_segment_index`` is the position in the logical program that the
    active segment resolves to. Both arms trace the same sequence — that
    coincidence is the observational counterpart of the equivalence check — so
    the two tracks are drawn with a small offset to keep both visible. The
    offset is a drawing parameter and is stored here rather than invented in the
    plotting code.
    """
    grouped: dict[tuple, list[dict[str, Any]]] = collections.defaultdict(list)
    for row in rows:
        grouped[(row["policy_id"], row["representation"], row["logical_step"])].append(row)

    boundaries = _carrier_boundaries(rows)
    out = []
    for policy in POLICIES:
        for representation in REPRESENTATIONS:
            steps = sorted({key[2] for key in grouped
                            if key[0] == policy and key[1] == representation})
            for step in steps:
                if step == 0:
                    continue                      # H.Encaps precedes instruction 1
                group = grouped[(policy, representation, step)]
                exemplar = group[0]
                offset = -0.09 if representation == "classic" else 0.09
                out.append({
                    "policy_id": policy,
                    "representation": representation,
                    "logical_step": step,
                    "node": exemplar["node"],
                    "behaviour": exemplar["behaviour"],
                    "executions_N": len(group),
                    "segments_left_before": exemplar["sl_before"],
                    "segments_left_after": exemplar["sl_after"],
                    "delta_segments_left": exemplar["delta_sl"],
                    "segments_left_present_in_packet": exemplar["sl_after"] is not None,
                    "active_segment": exemplar["active_sid"],
                    "active_carrier_group_16bit":
                        exemplar["active_carrier_group_16bit"],
                    "active_logical_instruction":
                        exemplar["active_logical_instruction"],
                    "active_logical_instruction_index":
                        exemplar["active_logical_instruction_index"],
                    "destination_address_before": exemplar["da_before"],
                    "destination_address_after": exemplar["da_after"],
                    "carrier_before": exemplar["carrier_before"],
                    "carrier_after": exemplar["carrier_after"],
                    "active_segment_index": step + offset,
                    "active_segment_label": exemplar["node"],
                    "carrier_boundary": (policy, representation, step) in boundaries,
                    "observed_transformation": exemplar["observed_transformation"],
                    "evidence": f"{exemplar['run_directory']}/"
                                f"{exemplar['capture_file_before']}"
                                f"#frame={exemplar['frame_number_before']}",
                })
    return out


def _carrier_boundaries(rows: list[dict[str, Any]]) -> set[tuple]:
    """A NEXT-CSID carrier boundary IS a Segments Left decrement.

    Not "the carrier changed" — the carrier changes at every intra-carrier
    advance too. The boundary is the step at which the exhausted carrier is
    replaced from the SRH, and the only field that marks it is Segments Left.
    """
    out = set()
    for row in rows:
        if row["representation"] != "usid":
            continue
        if row["delta_sl"] is not None and row["delta_sl"] < 0:
            out.add((row["policy_id"], row["representation"], row["logical_step"]))
    return out


def figure_03(coverage: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Observability coverage per policy and representation, with denominators."""
    return [
        {
            "policy_id": row["policy_id"],
            "representation": row["representation"],
            "logical_instructions_N": row["logical_instructions_N"],
            "state_questions_N": row["state_questions_N"],
            "instruction_question_pairs_N": row["instruction_question_pairs_N"],
            "not_applicable_pairs_N": row["not_applicable_pairs_N"],
            "applicable_pairs_N": row["applicable_pairs_N"],
            "packet_local_established_N": row["packet_local_established_N"],
            "packet_local_coverage_percent": row["packet_local_coverage_percent"],
            "distributed_established_N": row["distributed_established_N"],
            "distributed_coverage_percent": row["distributed_coverage_percent"],
            "delta_instrumentation_percent": row["delta_instrumentation_percent"],
        }
        for row in coverage if row["policy_id"] != "all"
    ]


def figure_04(structure: list[dict[str, Any]],
              coverage: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The synthesis point set: measured bytes against measured coverage."""
    bytes_by = {(row["policy_id"], row["representation"]): row for row in structure}
    out = []
    for row in coverage:
        if row["policy_id"] == "all":
            continue
        size = bytes_by[(row["policy_id"], row["representation"])]
        out.append({
            "policy_id": row["policy_id"],
            "representation": row["representation"],
            "logical_instructions_N": row["logical_instructions_N"],
            "sr_program_bytes": size["sr_program_bytes"],
            "srh_bytes": size["srh_bytes"],
            "overhead_bytes": size["overhead_bytes"],
            "applicable_pairs_N": row["applicable_pairs_N"],
            "packet_local_established_N": row["packet_local_established_N"],
            "packet_local_coverage_percent": row["packet_local_coverage_percent"],
            "distributed_established_N": row["distributed_established_N"],
            "distributed_coverage_percent": row["distributed_coverage_percent"],
            "byte_observations_N": size["observations_N"],
        })
    return out
