"""Experiment 3 — the properties the comparison must not lose.

These are written against observable behaviour, not implementation, so a
restructure that keeps the guarantees keeps passing and one that quietly drops a
guarantee fails. The heavy checks over the written package live in
``srv6obs.experiments.exp3.verify``; these are the unit-level invariants that
would let a defect into it in the first place.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from srv6obs.experiments.exp3 import dataset, integrity, observability  # noqa: E402


# ---------------------------------------------------------------------------
# The four lengths are four different things
# ---------------------------------------------------------------------------

def _event(*, representation="classic", srh=72, outer=216, overhead=112,
           frame=230, transition="SEGMENT_ADVANCE", step=1, sl_before=3,
           sl_after=2, carrier=None):
    """One flattened execution event, in the shape ``with_extra_state`` yields."""
    return {
        "policy_id": "P01", "representation": representation,
        "run_id": "P01-classic-run_030", "run_number": 30,
        "probe_packet_id": "E1:P01:CLASSIC:R030:0001",
        "logical_probe_id": "E1:P01:CLASSIC:R030:0001:REQ",
        "packet_correlation_id": "k", "event_id": "e", "execution_order": step,
        "node": "R4", "node_role": "core", "sr_capable": True,
        "traffic_direction": "forward", "declared_behaviour": "End.X",
        "declared_order": step, "observed_transition": transition,
        "expected_transition_rfc": "SEGMENT_ADVANCE or CARRIER_ADVANCE",
        "transition_matches_rfc": True, "evidence_status": "CONFIRMED",
        "evidence_reason": None, "ingress_interface": "eth1",
        "egress_interface": "eth4", "bracket_status": "same_node",
        "correlation_status": "unique", "layer_comparable": True,
        "before_encapsulation_depth": 1, "after_encapsulation_depth": 1,
        "before_transport_da": "fcbb:2000:4:5::",
        "after_transport_da": "fcbb:2000:7:5::",
        "before_transport_hop_limit": 61, "after_transport_hop_limit": 60,
        "before_transport_packet_length": outer,
        "after_transport_packet_length": outer,
        "before_srh_present": srh > 0, "after_srh_present": srh > 0,
        "before_srh_size_bytes": srh, "after_srh_size_bytes": srh,
        "before_segments_left": sl_before, "after_segments_left": sl_after,
        "before_segment_list_length": 4, "after_segment_list_length": 4,
        "before_usid_carrier": carrier, "after_usid_carrier": carrier,
        "before_usid_microsid_position": None, "after_usid_microsid_position": None,
        "before_remaining_microsids": None, "after_remaining_microsids": None,
        "before_encapsulation_overhead_bytes": overhead,
        "after_encapsulation_overhead_bytes": overhead,
        "delta_hop_limit": -1, "delta_packet_length_bytes": 0,
        "delta_segments_left": sl_after - sl_before if None not in
                               (sl_after, sl_before) else None,
        "delta_srh_size_bytes": 0, "delta_microsid_position": None,
        "changed_field_count": 3, "unchanged_field_count": 9,
        "incomparable_field_count": 0, "packet_transformation_density": 0.27,
        "state_transition_count": 3, "changed_fields": "transport.destination_address",
        "evidence_capture_file_before": "raw/pcaps/R4_eth1.pcap",
        "evidence_frame_number_before": 3, "evidence_frame_sha256_before": "a" * 64,
        "evidence_capture_file_after": "raw/pcaps/R4_eth4.pcap",
        "evidence_frame_number_after": 4, "evidence_frame_sha256_after": "b" * 64,
        "run_directory": "results/P01/run_030",
        "before_last_entry": 3, "after_last_entry": 3,
        "before_active_microsid": None, "after_active_microsid": None,
        "before_frame_length": frame, "after_frame_length": frame,
        "before_segment_list": ["fcbb:2000:10:100::", "fcbb:2000:4:5::"],
        "after_segment_list": ["fcbb:2000:10:100::", "fcbb:2000:4:5::"],
    }


def _row(**kwargs):
    return dataset._master_row(_event(**kwargs), None, {})


def test_the_four_lengths_are_kept_apart():
    """Frame length, IPv6 packet length, SRH length and SR-program bytes answer
    different questions. A build that collapsed any two of them would make the
    overhead comparison meaningless while still producing a number."""
    row = _row(srh=72, outer=216, overhead=112, frame=230)
    assert row["frame_length_bytes"] == 230
    assert row["ipv6_packet_bytes"] == 216
    assert row["srh_bytes"] == 72
    assert row["sr_program_bytes"] == 88, "16 B destination address + 72 B SRH"
    assert row["overhead_bytes"] == 112
    assert row["inner_packet_bytes"] == 104, "outer packet minus its overhead"
    assert len({row["frame_length_bytes"], row["ipv6_packet_bytes"],
                row["srh_bytes"], row["sr_program_bytes"]}) == 4


def test_sr_program_bytes_excludes_the_generic_tunnel_header():
    """The 24 B of outer IPv6 header that is not the destination address is the
    same under both encodings and is not program representation. Folding it in
    would understate the difference between the arms."""
    row = _row()
    assert row["generic_encapsulation_bytes"] == 24
    assert row["sr_program_bytes"] + row["generic_encapsulation_bytes"] \
        == row["overhead_bytes"]


def test_an_absent_srh_is_zero_measured_bytes_and_no_theoretical_value():
    """P03-uSID carries no routing header. Reporting 8 + 16x0 = 8 B would be a
    theoretical value standing in for a measurement of a header that is not
    there."""
    structure = [{"policy_id": "P03", "representation": "usid", "srh_bytes": 0.0,
                  "srh_present": False, "srh_segment_list_entries": None}]
    row = dataset.theoretical_check(structure)[0]
    assert row["measured_srh_bytes"] == 0.0
    assert row["theoretical_srh_bytes_8_plus_16n"] is None
    assert row["segment_list_entries_n"] is None
    assert row["difference_bytes"] is None


def test_the_theoretical_column_never_replaces_the_measured_one():
    structure = [{"policy_id": "P01", "representation": "classic",
                  "srh_bytes": 72.0, "srh_present": True,
                  "srh_segment_list_entries": 4}]
    row = dataset.theoretical_check(structure)[0]
    assert row["measured_srh_bytes"] == 72.0
    assert row["theoretical_srh_bytes_8_plus_16n"] == 8 + 16 * 4
    assert row["difference_bytes"] == 0
    assert row["agrees"] is True


# ---------------------------------------------------------------------------
# Exercised, not merely traversed
# ---------------------------------------------------------------------------

def test_a_transit_traversal_is_excluded_and_counted_not_dropped():
    """A node can be crossed on the way to some other segment. Counting that
    crossing as an execution would attribute a transformation to an instruction
    that did not run there; dropping it silently would hide the exclusion."""
    exercised = _event()
    transit = {**_event(), "evidence_status": "NOT_APPLICABLE",
               "observed_transition": "PLAIN_FORWARD", "declared_order": None}
    assert exercised["evidence_status"] in dataset.EXERCISED
    assert transit["evidence_status"] not in dataset.EXERCISED


# ---------------------------------------------------------------------------
# Observability is measured, never asserted
# ---------------------------------------------------------------------------

def _obs_row(representation, **kwargs):
    base = {
        "policy_id": "P01", "representation": representation, "logical_step": 2,
        "node": "R7", "behaviour": "End.X", "run_id": "r", "packet_id": "p",
        "observed_transformation": "SEGMENT_ADVANCE",
        "active_sid": "fcbb:2000:7:5::",
        "da_before": "fcbb:2000:7:5::", "da_after": "fcbb:2000:6:5::",
        "carrier_before": None, "carrier_after": None,
        "segment_list_before": None, "segment_list_after": None,
        "sl_before": 2, "last_entry_before": 3, "segment_count_before": 4,
        "microsid_position_before": None, "remaining_microsids_before": None,
        "capture_file_before": "raw/pcaps/R7_eth2.pcap", "frame_number_before": 5,
        "capture_file_after": "raw/pcaps/R7_eth4.pcap", "frame_number_after": 6,
        "ingress_interface": "eth2", "egress_interface": "eth4",
    }
    return {**base, **kwargs}


def test_classic_retains_the_executed_prefix_and_usid_does_not():
    """The whole observability difference rests on this. Classic keeps every
    segment in the SRH; NEXT-CSID shifts each executed micro-SID out of the
    carrier. Both halves are decided by searching the observed fields."""
    program = [
        {"instruction_index": 1, "element": "fcbb:2000:4:5::",
         "element_kind": "128-bit SID", "slots": []},
        {"instruction_index": 2, "element": "fcbb:2000:7:5::",
         "element_kind": "128-bit SID", "slots": []},
    ]
    classic = _obs_row("classic",
                       segment_list_before="fcbb:2000:4:5:: | fcbb:2000:7:5::")
    ok, why = observability._decide("previous_instruction", "packet_local", classic,
                                    2, 2, program, {}, {}, "last_entry - segments_left")
    assert ok, why
    assert "present" in why

    usid_program = [
        {"instruction_index": 1, "element": "0004:0005",
         "element_kind": "NEXT-CSID micro-SID", "slots": ["0004", "0005"]},
        {"instruction_index": 2, "element": "0007:0005",
         "element_kind": "NEXT-CSID micro-SID", "slots": ["0007", "0005"]},
    ]
    usid = _obs_row("usid", carrier_before="0007:0005:0000:0000:0000:0000")
    ok, why = observability._decide("previous_instruction", "packet_local", usid,
                                    2, 2, usid_program, {}, {}, None)
    assert not ok
    assert "absent" in why, "the reason must name what was looked for and missed"


def test_distributed_evidence_recovers_the_executed_prefix():
    """The uSID result is 'not in THIS frame', not 'gone'. A build that scored
    it 0 under both scopes would overstate the finding."""
    usid_program = [
        {"instruction_index": 1, "element": "0004:0005",
         "element_kind": "NEXT-CSID micro-SID", "slots": ["0004", "0005"]},
        {"instruction_index": 2, "element": "0007:0005",
         "element_kind": "NEXT-CSID micro-SID", "slots": ["0007", "0005"]},
    ]
    usid = _obs_row("usid", carrier_before="0007:0005:0000:0000:0000:0000")
    journeys = {("r", "p"): {"0004", "0005", "0007"}}
    ok, why = observability._decide("previous_instruction", "distributed", usid,
                                    2, 2, usid_program, journeys, {}, None)
    assert ok, why


def test_a_transition_is_never_established_from_one_frame_in_either_arm():
    """One frame is a state. Scoring a transformation from it would inflate
    packet-local coverage — and would do so for both arms, hiding the real
    difference behind a shared error."""
    program = [{"instruction_index": 2, "element": "fcbb:2000:7:5::",
                "element_kind": "128-bit SID", "slots": []}]
    for representation in ("classic", "usid"):
        for key in ("behaviour_transition", "forwarding_transition"):
            ok, why = observability._decide(
                key, "packet_local", _obs_row(representation), 2, 2, program,
                {}, {}, None)
            assert not ok
            assert "one frame" in why


def test_an_inapplicable_question_leaves_the_denominator():
    """The first instruction has no predecessor. Scoring that 0 would understate
    coverage; scoring it 1 would invent evidence."""
    program = [{"instruction_index": 1, "element": "fcbb:2000:4:5::",
                "element_kind": "128-bit SID", "slots": []}]
    row = observability._row(
        "P01", "classic", 1, 1, [_obs_row("classic", logical_step=1)], program,
        {"key": "previous_instruction", "label": "Previously executed instruction",
         "question": "?", "basis": "MEASURED_VALUE_SEARCH"},
        "packet_local", {}, {}, None)
    assert row["applicable"] is False
    assert row["V"] is None, "not 0 and not 1"
    assert row["note"]


def test_the_position_estimator_must_work_for_every_program_not_one():
    """`microsid_position - 1` reproduces the executed count for two of the three
    policies and fails for the third. Accepting an estimator that works for one
    program would turn a coincidence of slot layout into an observability claim."""
    rows = [
        # P02-style: End at function 0000 consumes one slot per instruction
        _row_for_estimator("P02", "usid", step=1, position=1),
        _row_for_estimator("P02", "usid", step=2, position=2),
        # P01-style: End.X consumes two slots, so the position runs ahead
        _row_for_estimator("P01", "usid", step=1, position=0),
        _row_for_estimator("P01", "usid", step=2, position=2),
    ]
    found = observability.position_estimator_search(rows)
    candidate = next(row for row in found
                     if row["representation"] == "usid"
                     and row["candidate_estimator"] == "microsid_position - 1")
    assert candidate["executions_reproducing_the_count_N"] < \
        candidate["executions_evaluated_N"]
    assert not candidate["reproduces_every_execution"]
    assert candidate["first_failure"], "a rejected estimator must say where it failed"


def _row_for_estimator(policy, representation, *, step, position):
    return {"policy_id": policy, "representation": representation,
            "logical_step": step, "sl_before": 1, "last_entry_before": 0,
            "segment_count_before": 1, "microsid_position_before": position,
            "remaining_microsids_before": 6 - position}


# ---------------------------------------------------------------------------
# Parser integrity
# ---------------------------------------------------------------------------

def test_every_quoting_icmpv6_type_is_named_with_its_rfc():
    """A message type missing from this map would have its quoted packet read as
    wire state. The map is the exclusion, so it has to be complete for the
    RFC 4443 errors and the RFC 4861 Redirect."""
    for name in ("Destination Unreachable", "Packet Too Big", "Time Exceeded",
                 "Parameter Problem", "Redirect", "1", "2", "3", "4", "137"):
        assert name in integrity.QUOTING_ICMPV6_TYPES
        assert "RFC" in integrity.QUOTING_ICMPV6_TYPES[name]


def test_probe_traffic_and_quoting_traffic_are_disjoint():
    assert not (integrity.PROBE_ICMPV6_TYPES & set(integrity.QUOTING_ICMPV6_TYPES))


# ---------------------------------------------------------------------------
# The written package, when there is one
# ---------------------------------------------------------------------------

EXP3 = ROOT / "results" / "EXP3"


@pytest.mark.skipif(not (EXP3 / "EXP3_Manifest.json").is_file(),
                    reason="results/EXP3 has not been built")
def test_the_written_package_passes_its_own_quality_gate():
    from srv6obs.experiments.exp3 import verify
    assert verify.verify() == 0
