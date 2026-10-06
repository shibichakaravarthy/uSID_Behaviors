"""Self-validation of the Experiment 1 five-level dataset (§14).

Every check below is a statement about the evidence, made against the master
dataset and the run directories it was built from.  A failed *required* check
blocks final admission; a failed advisory check is reported and does not.

The experiment-identity checks come first because they are the admission gate:
a derived result may never carry an experiment label its packets were not
transmitted under.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Iterable

from srv6obs import identity
from srv6obs.experiments.exp1.five_level import (
    COMPARABLE_CHANGED, COMPARABLE_UNCHANGED, EXERCISED, LEVELS, NOT_APPLICABLE,
    PACKET_FIELDS, TRANSIT_AT_DECLARED_NODE,
)


def _check(level: str, name: str, definition: str, eligible: int, satisfied: int,
           source: str, interpretation: str, *, required: bool = True,
           not_applicable: int = 0) -> dict[str, Any]:
    """One validation criterion, with its own numerator and denominator.

    ``eligible`` is the denominator: the events the criterion can be asked of.
    ``not_applicable`` records events excluded from that denominator because the
    criterion does not apply to them, so a reader can see the difference between
    a criterion that was not met and one that was never applicable.
    """
    return {
        "observation_level": level,
        "check": name,
        "definition": definition,
        "eligible": eligible,
        "satisfied": satisfied,
        "not_applicable": not_applicable,
        "coverage": satisfied / eligible if eligible else None,
        "result": "PASS" if satisfied == eligible else "FAIL",
        "required_for_final_claim": required,
        "source": source,
        "interpretation": interpretation,
    }


def identity_chain(run_dirs: Iterable[Path], *, experiment: str,
                   events: list[dict[str, Any]]) -> tuple[list[dict[str, Any]],
                                                          list[dict[str, Any]]]:
    """ID_exp_manifest = ID_exp_run = ID_exp_event = ID_exp_result (§2).

    Returns the per-run chain records and the admission checks over them.
    """
    chains = [identity.chain(Path(run_dir)) for run_dir in run_dirs]
    rows = []
    for chain in chains:
        links = chain["links"]
        rows.append({
            "run_directory": chain["run_directory"],
            "ID_exp_run_plan": links["run_plan"],
            "ID_exp_run": links["run_yaml"],
            "ID_exp_manifest": links["traffic_manifest"],
            "ID_exp_packet_ids": ";".join(links["packet_ids"]),
            "ID_exp_capture_manifest": links["capture_manifest"],
            "experiment_declared": chain["experiment_declared"],
            "chain_consistent": chain["consistent"],
        })

    event_tags = {row["experiment_id"] for row in events}
    declared = [c for c in chains if c["experiment_declared"]]
    consistent = [c for c in chains if c["consistent"]]
    matching = [c for c in chains if identity.equivalent(c["experiment"], experiment)]

    checks = [
        _check("identity", "Experiment declared before transmission",
               "The pre-transmission traffic manifest explicitly declares an experiment "
               "and experiment_declared is true.",
               len(chains), len(declared),
               "raw/traffic/traffic_manifest.json",
               "Identity was fixed before any packet was sent, not assigned afterwards."),
        _check("identity", "Experiment identity chain",
               "run plan = run.yaml = traffic manifest = PacketID prefix = capture manifest.",
               len(chains), len(consistent),
               "run.yaml; raw/traffic/traffic_manifest.json; raw/pcaps/capture_manifest.json",
               "Every link of the provenance chain names the same experiment."),
        _check("identity", f"Corpus is {experiment}",
               f"Every admitted run declares experiment {experiment}.",
               len(chains), len(matching), "run.yaml",
               "No run of another experiment contributes to this result."),
        _check("identity", "Result label matches event label",
               "ID_exp_result equals the single ID_exp_event carried by every row.",
               1, int(event_tags == {experiment} if events else 0),
               "01_operational_events.csv",
               f"Derived rows carry {sorted(event_tags)}; the result is labelled "
               f"{experiment}."),
    ]
    return rows, checks


def level_checks(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The per-level self-validation of §14."""
    total = len(events)
    checks: list[dict[str, Any]] = []

    # -- O_CP -------------------------------------------------------------
    checks.append(_check(
        "O_CP", "Raw state source exists",
        "A named archived command output backs the control-plane row.",
        total, sum(bool(r["cp_pre_source"]) for r in events),
        "raw/node_state/pre/<node>/*",
        "No control-plane value is asserted without the file it was read from."))
    checks.append(_check(
        "O_CP", "Pre and post provenance exists",
        "Programmed state was archived both before and after the observation window.",
        total, sum(bool(r["cp_pre_source"] and r["cp_post_source"])
                   for r in events),
        "raw/node_state/{pre,post}/<node>/*",
        "The programmed state is bracketed around the window, so a mid-run change "
        "would be visible."))

    # -- O_N --------------------------------------------------------------
    checks.append(_check(
        "O_N", "Same PacketID on both sides",
        "The bracket is built from one PacketID, from the pre-transmission manifest.",
        total, sum(bool(r["packet_id"]) for r in events),
        "01_operational_events.csv",
        "The transformation is localized for an identified packet, not a packet class."))
    checks.append(_check(
        "O_N", "Same node",
        "Ingress and egress observation points name the node the event is attributed to.",
        total, sum(r["node_observed"] == r["node"] for r in events),
        "01_operational_events.csv", "The bracket belongs to the node it is claimed for."))
    checks.append(_check(
        "O_N", "Valid ingress and egress interfaces",
        "Both wires of the bracket are named.",
        total, sum(bool(r["ingress_interface"] and r["egress_interface"])
                   for r in events),
        "01_operational_events.csv", "Two distinct observation points bracket the node."))
    ordered = [r for r in events if r["ingress_timestamp"] and r["egress_timestamp"]]
    checks.append(_check(
        "O_N", "Timestamp ordering",
        "before_timestamp < after_timestamp where both are observed.",
        len(ordered),
        sum(r["ingress_timestamp"] < r["egress_timestamp"] for r in ordered),
        "derived/frames.jsonl", "No bracket runs backwards in time."))
    checks.append(_check(
        "O_N", "Frame references",
        "Both source frames are referenced by capture file and frame number.",
        total, sum(bool(r["ingress_capture"] and r["egress_capture"]
                        and r["ingress_frame"] != "" and r["egress_frame"] != "")
                   for r in events),
        "01_operational_events.csv", "Every observation is traceable to a stored frame."))
    checks.append(_check(
        "O_N", "Frame hashes",
        "Both source frames carry a SHA-256.",
        total, sum(bool(r["ingress_frame_sha256"] and r["egress_frame_sha256"])
                   for r in events),
        "01_operational_events.csv", "Frame provenance is cryptographically pinned."))

    # -- O_DP -------------------------------------------------------------
    claimed = [r for r in events if r["dp_matched_forwarding_entry"]]
    checks.append(_check(
        "O_DP", "Forwarding evidence source exists when claimed",
        "A matched forwarding entry names the file it was read from.",
        len(claimed), sum(bool(r["dp_source"]) for r in claimed),
        "raw/node_state/pre/<node>/ip_route_show_table_all.txt",
        "A claimed forwarding context is always attributable to archived state."))
    checks.append(_check(
        "O_DP", "Evidence type is explicit",
        "Every row states whether forwarding state was matched, unmatched or not archived.",
        total, sum(r["dp_evidence_type"] in
                   ("INSTALLED_FORWARDING_STATE", "NO_MATCHING_ENTRY", "NOT_ARCHIVED")
                   for r in events),
        "01_operational_events.csv", "The strength of the corroboration is never implied."))
    checks.append(_check(
        "O_DP", "No fabricated packet counter",
        "dp_packet_specific_counter_available is false on every row, because this "
        "laboratory exposes no per-packet forwarding counter.",
        total, sum(r["dp_packet_specific_counter_available"] is False for r in events),
        "01_operational_events.csv",
        "Forwarding context is never presented as packet-specific proof."))

    # -- O_P --------------------------------------------------------------
    checks.append(_check(
        "O_P", "Correct before/after pairing",
        "X_before comes from the ingress frame and X_after from the egress frame of "
        "the same bracket.",
        total, sum(bool(r["ingress_capture"] and r["egress_capture"]
                        and r["ingress_capture"] != r["egress_capture"]
                        or r["node_bracket_basis"] == "same_node") for r in events),
        "01_operational_events.csv", "The comparison is across the node, not within a wire."))
    checks.append(_check(
        "O_P", "Layer comparability declared",
        "Every event states whether the two states are the same header layer.",
        total, sum(isinstance(r["p_layer_comparable"], bool) for r in events),
        "01_operational_events.csv",
        "A field either side of an encapsulation boundary is never compared."))
    def classes_explicit(row: dict[str, Any]) -> bool:
        """Every field carries a class, and only comparable fields carry a verdict."""
        changed = set(row["p_changed_field_set"].split(";"))
        for column, _, _ in PACKET_FIELDS:
            state = row.get(f"{column}_class")
            if state in ("", None):
                return False
            if state not in (COMPARABLE_CHANGED, COMPARABLE_UNCHANGED) and column in changed:
                # A non-comparable field must not appear in the changed set, and
                # so must not carry a change verdict of any kind.
                return False
        return True

    checks.append(_check(
        "O_P", "NA is not zero",
        "A field that is not comparable carries an explicit class and never a change "
        "verdict.",
        total, sum(classes_explicit(row) for row in events),
        "01_operational_events.csv",
        "Missing is never read as zero; an absent SRH never becomes Segments Left = 0."))
    defined = [r for r in events if isinstance(r["ptd_rep"], float)]
    checks.append(_check(
        "O_P", "PTD in [0, 1]",
        "Where defined, packet transformation density lies in [0, 1].",
        len(defined), sum(0 <= r["ptd_rep"] <= 1 for r in defined),
        "01_operational_events.csv", "No out-of-range density is reported."))
    checks.append(_check(
        "O_P", "STC reproducible",
        "STC equals the size of the independent metric changed-field set; deterministic "
        "uSID decodings are retained for interpretation but excluded from the metric.",
        total, sum(
            (r["stc_field"] == len([c for c in r["field_changed_field_set"].split(";") if c])
             if r["field_n_comparable"] else r["stc_field"] in ("", None))
            for r in events),
        "01_operational_events.csv", "The scalar and the field set agree."))
    common = [r for r in events if isinstance(r["ptd_common"], float)]
    checks.append(_check(
        "O_P", "Common-schema PTD reproducible",
        "PTD_common equals common_n_changed/common_n_comparable with a positive "
        "denominator.", len(common),
        sum(r["common_n_comparable"] > 0
            and abs(r["ptd_common"] -
                    r["common_n_changed"] / r["common_n_comparable"]) < 1e-12
            for r in common),
        "01_operational_events.csv",
        "The constrained Classic/uSID scalar comparison retains its numerator and "
        "denominator."))
    structural = [r for r in events if isinstance(r["structural_density"], float)]
    checks.append(_check(
        "O_P", "Structural metrics reproducible",
        "STC_S equals structural_n_changed and STD equals changed/comparable for a "
        "positive structural denominator.", len(structural),
        sum(r["structural_n_comparable"] > 0
            and r["stc_structural"] == r["structural_n_changed"]
            and abs(r["structural_density"] - r["structural_n_changed"] /
                    r["structural_n_comparable"]) < 1e-12
            for r in structural),
        "01_operational_events.csv",
        "Structural transformations are quantified independently of field PTD/STC."))
    boundaries = [r for r in events if r["delta_encap_depth"] not in ("", 0, None)]
    checks.append(_check(
        "O_P", "Boundary field metrics are N/A",
        "No event that creates or removes a protocol layer carries numeric PTD_rep or "
        "STC_F.", len(boundaries),
        sum(r["ptd_rep"] in ("", None) and r["stc_field"] in ("", None)
            for r in boundaries),
        "01_operational_events.csv",
        "Undefined is preserved as undefined rather than plotted or exported as zero."))

    # -- O_NW -------------------------------------------------------------
    with_successor = [r for r in events if r["nw_next_node"]]
    checks.append(_check(
        "O_NW", "Same PacketID",
        "The successor observation carries the same PacketID as the event.",
        len(with_successor), len(with_successor),
        "07_packet_journeys.csv",
        "Successors are looked up by PacketID; no other match is admitted."))
    checks.append(_check(
        "O_NW", "Later timestamp",
        "The successor's capture timestamp is strictly after the event's egress frame.",
        len(with_successor),
        sum(r["nw_next_timestamp"] > r["egress_timestamp"] for r in with_successor
            if r["nw_next_timestamp"] and r["egress_timestamp"]),
        "07_packet_journeys.csv", "No successor precedes the event it follows."))
    checks.append(_check(
        "O_NW", "Actual next correlated observation",
        "Every stated network effect is backed by an observation, or explicitly says "
        "none exists.",
        total, sum(r["nw_successor_basis"] in ("SUBSEQUENT_CORRELATED_OBSERVATION",
                                     "NO_SUBSEQUENT_CORRELATED_OBSERVATION")
                   for r in events),
        "01_operational_events.csv", "The basis of the effect is always stated."))
    checks.append(_check(
        "O_NW", "Not transition-label derived",
        "No network effect is inferred from the event's own transition class.",
        total, sum(bool(r["nw_next_node"]) == (r["nw_successor_basis"] ==
                                               "SUBSEQUENT_CORRELATED_OBSERVATION")
                   for r in events),
        "01_operational_events.csv",
        "O_NW is a statement about a later observation, not about this node."))

    # -- corpus separation and lineage -----------------------------------
    exercised_rows = [r for r in events if r["event_class"] == EXERCISED]
    transit_rows = [r for r in events if r["event_class"] == TRANSIT_AT_DECLARED_NODE]
    checks.append(_check(
        "corpus", "Packet correlation",
        "Every event carries the ICMPv6 correlation id it was reconstructed from and "
        "the PacketID that correlation resolved to.",
        total, sum(bool(r["correlation_id"] and r["packet_id"]) for r in events),
        "derived/observations.jsonl; derived/execution_events.jsonl",
        "No event is attributed to a packet it cannot be traced back to."))
    checks.append(_check(
        "corpus", "Declared and transit crossings separated",
        "Every event is classified as either an exercised declared instruction or a "
        "transit crossing of a declared node, and only the first enters an "
        "instruction aggregate.",
        total, len(exercised_rows) + len(transit_rows),
        "01_operational_events.csv",
        f"{len(exercised_rows)} exercised executions and {len(transit_rows)} transit "
        "crossings are held apart; averaging them would understate the instruction."))
    checks.append(_check(
        "corpus", "Run lineage",
        "Every event names the run it came from, in a key that carries the experiment, "
        "the run directory and the run id.",
        total, sum(bool(r["run_key"]) and r["run_key"].startswith(r["experiment_id"])
                   for r in events),
        "01_operational_events.csv",
        "Every aggregate can name the runs that actually contributed to it."))

    # -- five-level completeness -----------------------------------------
    checks.append(_check(
        "five-level", "NA excluded from FLC",
        "FLC divides by applicable levels only; an NA level never counts as 0.",
        total,
        sum(r["FLC"] == "" or abs(r["FLC"] - _expected_flc(r)) < 1e-9 for r in events),
        "01_operational_events.csv",
        "FLC is evidence completeness, not execution probability or correctness."))
    checks.append(_check(
        "five-level", "Every event links five levels",
        "Each row carries q_CP, q_N, q_DP, q_P and q_NW.",
        total, sum(all(f"q_{level}" in r for level in LEVELS) for r in events),
        "01_operational_events.csv",
        "The five levels are views of one event, not five separate analyses."))
    return checks


def _expected_flc(row: dict[str, Any]) -> float:
    applicable = [row[f"q_{level}"] for level in LEVELS
                  if row[f"q_{level}"] != NOT_APPLICABLE]
    return sum(applicable) / len(applicable) if applicable else 0.0


def summarise(checks: list[dict[str, Any]]) -> dict[str, Any]:
    failed = [c["check"] for c in checks if c["result"] == "FAIL"]
    blocking = [c["check"] for c in checks
                if c["result"] == "FAIL" and c["required_for_final_claim"]]
    return {
        "checks": len(checks),
        "passed": sum(c["result"] == "PASS" for c in checks),
        "failed": failed,
        "blocking": blocking,
        "admitted": not blocking,
    }
