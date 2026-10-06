"""Regression tests for the methodology corrections (R-01 … R-09).

Each test names the research property it protects. These guard semantics, not
implementation: what must stay true is that direction is established from
evidence, that headers of different layers are never differenced, that a
declared instruction is only credited where it was actually exercised, and that
a repeatability figure describes a run rather than one of its packets.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from srv6obs.core import direction as D
from srv6obs.core import evidence as E
from srv6obs.core.packet_state import compare, layer_comparable, packet_state, transition_note
from srv6obs.core.signature import cross_run_consistency, execution_signature


# --- R-01: direction is read from evidence, not assumed ---------------------

def test_observation_direction_comes_from_the_frames_own_mac_addresses():
    """A packet seen twice on one wire is one packet entering and leaving, and
    the Ethernet addresses say which. Treating it as ambiguous discarded the
    entire programmed direction of 65 of 114 runs."""
    macs = {("R6", "eth4"): "aa:c1:ab:76:8b:e8"}
    inbound = {"src_mac": "aa:c1:ab:07:99:33", "dst_mac": "aa:c1:ab:76:8b:e8"}
    outbound = {"src_mac": "aa:c1:ab:76:8b:e8", "dst_mac": "aa:c1:ab:07:99:33"}
    assert D.observation_direction(inbound, "R6", "eth4", macs) == D.INGRESS
    assert D.observation_direction(outbound, "R6", "eth4", macs) == D.EGRESS


def test_observation_direction_is_indeterminate_rather_than_guessed():
    assert D.observation_direction(None, "R6", "eth4", {}) == D.INDETERMINATE
    assert D.observation_direction({"src_mac": "a", "dst_mac": "b"}, "R6", "eth4",
                                   {}) == D.INDETERMINATE
    # Neither endpoint is the capturing interface: recorded, not forced.
    assert D.observation_direction({"src_mac": "aa", "dst_mac": "bb"}, "R6", "eth4",
                                   {("R6", "eth4"): "cc"}) == D.PASSING


def test_traffic_direction_is_read_from_the_packets_own_endpoints():
    source, destination = "fc00:1000:1101::10", "fc00:1000:1213::10"
    assert D.traffic_direction(f"Echo Request|1|1|{source}|{destination}",
                               source, destination) == D.FORWARD
    assert D.traffic_direction(f"Echo Reply|1|1|{destination}|{source}",
                               source, destination) == D.RETURN
    # Neither endpoint pair matches: unknown, never guessed from a node name.
    assert D.traffic_direction("Echo Request|1|1|fc00:9::9|fc00:8::8",
                               source, destination) == D.UNKNOWN
    assert D.traffic_direction(None, source, destination) == D.UNKNOWN


# --- R-03: layers are never differenced across an encapsulation boundary ----

def _observation(*, depth: int, outer_hop: int, inner_hop: int = 63,
                 srh: bool = True, outer_len: int = 176) -> dict:
    """One observation. At depth 0 the outer header IS the original packet, so
    the two views coincide; at depth 1 the original packet is the inner one."""
    layers = ([{"source": "fc00:1000:1101::10", "destination": "fc00:1000:1213::10",
                "hop_limit": inner_hop, "payload_length": 64, "next_header": 58}]
              if depth else [])
    outer = ({"source": "fcbb:2000:11::", "destination": "fcbb:2000:4:5::",
              "hop_limit": outer_hop, "payload_length": outer_len, "next_header": 43}
             if depth else
             {"source": "fc00:1000:1101::10", "destination": "fc00:1000:1213::10",
              "hop_limit": outer_hop, "payload_length": outer_len, "next_header": 58})
    return {"state": {
        "ipv6": outer,
        "srh_present": srh,
        "srh": {"size_bytes": 72, "routing_type": 4, "segments_left": 3,
                "last_entry": 3, "segment_list": [], "tag": 0} if srh else None,
        "encapsulation": {"present": bool(layers), "layers": layers},
        "usid_carrier_state": None, "frame_length_on_wire": 230,
    }}


def test_hop_limit_is_not_differenced_across_a_decapsulation():
    """Observed at edge1 on the return path, the outer hop limit appears to RISE
    from 57 to 62. Nothing rose; the inner header was exposed."""
    before = packet_state(_observation(depth=1, outer_hop=57))
    after = packet_state(_observation(depth=0, outer_hop=62, srh=False, outer_len=64))
    assert layer_comparable(before, after) is False
    result = compare(before, after)
    assert "transport.hop_limit" in result["incomparable"]
    assert "transport.hop_limit" not in result["changed"]
    assert "transport.hop_limit" not in result["unchanged"]
    assert "decapsulation observed" in transition_note(before, after)


def test_incomparable_fields_leave_both_sides_of_ptd():
    """A field that could not be compared must not inflate the denominator any
    more than it inflates the numerator."""
    before = packet_state(_observation(depth=0, outer_hop=63, srh=False, outer_len=64))
    after = packet_state(_observation(depth=1, outer_hop=62))
    result = compare(before, after)
    for field in result["incomparable"]:
        assert field not in result["changed"]
        assert field not in result["unchanged"]


def test_the_innermost_header_is_comparable_across_an_encapsulation():
    """H.Encaps wraps the original packet and does not alter it, so the payload
    view must show no change at all."""
    before = packet_state(_observation(depth=0, outer_hop=63, srh=False, outer_len=64))
    after = packet_state(_observation(depth=1, outer_hop=62, inner_hop=63))
    result = compare(before, after)
    assert result["changed"] == [], "encapsulation must not appear as a payload change"
    assert "payload.hop_limit" in result["unchanged"]
    assert "payload.destination_address" in result["unchanged"]


def test_encapsulation_overhead_is_measured_at_one_observation():
    state = packet_state(_observation(depth=1, outer_hop=62))
    # 40 + 176 outer, against 40 + 64 inner.
    assert state["encapsulation_overhead_bytes"] == 216 - 104
    native = packet_state(_observation(depth=0, outer_hop=63, srh=False, outer_len=64))
    assert native["encapsulation_overhead_bytes"] is None


# --- R-02 / R-09: instructions are credited only where exercised ------------

def _grade(**overrides):
    arguments = dict(
        declared_behaviour="End.X", traffic_direction=D.FORWARD,
        observed_transition=E.SEGMENT_ADVANCE, before={"a": 1}, after={"a": 2},
        bracket_basis="bracketed", correlation="unique",
        forwarding_entry={"behaviour_association": "End.X"},
    )
    arguments.update(overrides)
    return E.grade(**arguments)


def test_a_return_direction_transition_is_never_credited_to_a_forward_instruction():
    """Labelling the egress PE's return-path encapsulation with the forward
    path's End.DX6 is how a decapsulation instruction came to be 'evidenced' by
    an encapsulation."""
    result = _grade(traffic_direction=D.RETURN, observed_transition=E.ENCAPSULATION)
    assert result["status"] == E.NOT_APPLICABLE
    assert "does not program" in result["reason"]


def test_a_transit_traversal_is_not_evidence_for_or_against_the_instruction():
    """A node can be crossed twice by one program. Only the traversal that hits
    its local SID exercises the instruction."""
    result = _grade(observed_transition=E.PLAIN_FORWARD, forwarding_entry={
        "behaviour_association": None, "entry": "fcbb:2000:1::/48 via ... proto isis"})
    assert result["status"] == E.NOT_APPLICABLE
    assert "not addressed to a local SID" in result["reason"]


def test_a_mismatched_local_sid_is_contradicted_not_passed():
    result = _grade(forwarding_entry={"behaviour_association": "End"})
    assert result["status"] == E.CONTRADICTED
    assert "installed as End" in result["reason"]


def test_a_transformation_the_behaviour_cannot_produce_is_contradicted():
    result = _grade(declared_behaviour="End.DX6", observed_transition=E.ENCAPSULATION,
                    forwarding_entry={"behaviour_association": "End.DX6"})
    assert result["status"] == E.CONTRADICTED


def test_ambiguity_and_missing_brackets_are_never_graded_as_evidence():
    assert _grade(correlation="ambiguous")["status"] == E.AMBIGUOUS
    assert _grade(bracket_basis="not_bracketed")["status"] == E.INSUFFICIENT_EVIDENCE


def test_a_confirmed_grade_requires_the_packet_to_have_matched_the_local_sid():
    assert _grade()["status"] == E.CONFIRMED
    assert "local SID installed as End.X" in _grade()["reason"]


def test_there_is_no_pass_or_fail_verdict():
    """The methodology abandoned PASS/FAIL; a verdict that returns PASS for any
    changed field is unfalsifiable."""
    statuses = {E.CONFIRMED, E.SUPPORTED, E.PARTIAL, E.AMBIGUOUS,
                E.INSUFFICIENT_EVIDENCE, E.CONTRADICTED, E.NOT_APPLICABLE}
    assert "PASS" not in statuses and "FAIL" not in statuses
    for scenario in ({}, {"traffic_direction": D.RETURN}, {"correlation": "ambiguous"},
                     {"observed_transition": E.UNCLASSIFIED}):
        assert _grade(**scenario)["status"] in statuses


# --- R-06: repeatability describes the run, not one of its packets ----------

def _events(*sequences):
    events = []
    for index, sequence in enumerate(sequences):
        for order, (node, transition) in enumerate(sequence, start=1):
            events.append({"packet_correlation_id": f"p{index}", "execution_order": order,
                           "node": node, "observed_transition": transition})
    return events


def test_the_signature_is_the_modal_sequence_not_the_first_packets():
    """One packet standing for the whole run can be stable while the run is not."""
    odd = [("edge1", "ENCAPSULATION")]
    usual = [("edge1", "ENCAPSULATION"), ("R4", "SEGMENT_ADVANCE")]
    signature = execution_signature(_events(odd, usual, usual, usual))
    assert [(s["node"], s["observed_transition"]) for s in signature["signature"]] == usual
    assert signature["packets"] == 4
    assert signature["distinct_signatures"] == 2
    assert signature["modal_share"] == 0.75


def test_a_run_with_no_events_has_no_signature_rather_than_an_empty_one():
    """Two empty signatures would compare equal and read as agreement."""
    signature = execution_signature([])
    assert signature["signature"] is None
    assert signature["modal_share"] is None
    assert cross_run_consistency([signature])["agreement"] is None


def test_cross_run_agreement_is_measured_against_the_sample_not_a_reference_run():
    usual = execution_signature(_events([("R4", "SEGMENT_ADVANCE")]))
    odd = execution_signature(_events([("R4", "PLAIN_FORWARD")]))
    # The outlier is first; agreement must still be 3/4, not 1/4.
    result = cross_run_consistency([odd, usual, usual, usual])
    assert result["agreement"] == 0.75
    assert result["distinct_signatures"] == 2


def test_runs_without_a_signature_are_counted_not_treated_as_agreeing():
    usual = execution_signature(_events([("R4", "SEGMENT_ADVANCE")]))
    result = cross_run_consistency([usual, usual, execution_signature([])])
    assert result["undetermined_runs"] == 1
    assert result["runs_with_signature"] == 2
    assert result["agreement"] == 1.0
