"""Stage 14 check: expected-vs-observed verification.

Two families of test here, and the difference matters.

The **unit** tests build a synthetic expected state and a synthetic observed
event and assert what the comparison must say about them — including the cases
the repository's real evidence does not contain (a wrong destination, a wrong
Segments Left transition, a reordered node), because a verifier that has never
been shown a mismatch is not known to be able to report one.

The **archive** tests run against the real run corpus under ``results/P01``,
``results/P02`` and ``results/P03`` and assert the properties the pipeline must hold whatever the evidence says: every
declared condition is processed, no observed value is manufactured from the
expected trace, no expected value is manufactured from a capture, and analysing
one condition does not overwrite another's result.
"""

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from srv6obs import verify
from srv6obs.verify import (MATCH, MISMATCH, MISSING_EVIDENCE, NOT_APPLICABLE,
                            NOT_ESTABLISHED, align_by_node, carrier_groups,
                            compare_step, microsid_position,
                            observed_execution_trace, verify_run)
from srv6obs.experiments.exp1.verification import (declared_conditions,
                                                   discover_conditions)

#: The run corpus. It lives at ``results/<policy>/run_NNN``;
#: ``discover_conditions`` reads each run's own ``run.yaml`` rather than parsing
#: a directory name, so it is indifferent to the layout. One run per condition
#: is enough for the properties asserted here, and taking one keeps the scratch
#: copy in test_20 small.
CORPUS = [ROOT / "results" / name for name in ("P01", "P02", "P03")]


def corpus_conditions():
    """The first run of each (policy, representation) condition with evidence."""
    seen, conditions = set(), []
    for root in CORPUS:
        if not root.is_dir():
            continue
        for condition in discover_conditions(root):
            key = (condition["policy_id"], condition["representation"])
            if key in seen or None in key:
                continue
            seen.add(key)
            conditions.append(condition)
    return conditions


HAVE_CORPUS = bool(corpus_conditions())


# ---------------------------------------------------------------------------
# Builders — synthetic traces, so a defect can be injected deliberately
# ---------------------------------------------------------------------------

def expected_state(step=2, node="R4", behaviour="End.X",
                   destination="fcbb:2000:0007:0005:0:0:0:0", segments_left=2,
                   srh=None, carrier=None, hop_rule="DECREMENT",
                   length_rule="UNCHANGED"):
    """One state of T_exp, in the shape :mod:`srv6obs.expect` publishes."""
    if srh is None:
        srh = {"status": "declared", "present": True,
               "segment_list_packet_order": ["fcbb:2000:0010:0100:0:0:0:0",
                                             "fcbb:2000:0006:0005:0:0:0:0",
                                             "fcbb:2000:0007:0005:0:0:0:0",
                                             "fcbb:2000:0004:0005:0:0:0:0"]}
    return {
        "step": step, "_rank": step - 1,
        "instruction": {"node": node, "behaviour": behaviour},
        "node": node,
        "ipv6_destination": {"status": "declared", "value": destination},
        "segments_left": ({"status": "declared", "value": segments_left}
                          if segments_left is not None
                          else {"status": "not_applicable"}),
        "srh": srh,
        "carrier_state": carrier or {"status": "not_applicable"},
        "hop_limit": {"status": "predicted", "rule": hop_rule},
        "packet_length": {"status": "predicted", "rule": length_rule},
        "forwarding_state": {"status": "predicted", "rule": behaviour},
    }


def _header(destination, hop_limit, packet_length):
    return {"destination_address": destination, "source_address": "fc00:1000:f2a1::1",
            "hop_limit": hop_limit, "payload_length": packet_length - 40,
            "packet_length": packet_length, "next_header": 43}


def state(destination, hop_limit, packet_length, *, depth=1, srh_present=True,
          srh_size=72, segments_left=2,
          segment_list=("fcbb:2000:10:100::", "fcbb:2000:6:5::",
                        "fcbb:2000:7:5::", "fcbb:2000:4:5::"),
          carrier=None, inner_hop_limit=63, inner_length=104):
    """One observed packet state, in the shape :mod:`srv6obs.core.packet_state`
    produces."""
    groups = list(carrier) if carrier else None
    pending = [g for g in (groups or []) if g != "0000"]
    return {
        "encapsulation_depth": depth,
        "transport": _header(destination, hop_limit, packet_length),
        "payload": _header("fc00:1000:1213::10", inner_hop_limit, inner_length),
        "srh": {"present": srh_present,
                "size_bytes": srh_size if srh_present else 0,
                "routing_type": 4 if srh_present else None,
                "segments_left": segments_left,
                "last_entry": (len(segment_list) - 1) if segment_list else None,
                "segment_list": list(segment_list) if segment_list else None,
                "tag": 0},
        "usid": {"carrier": groups, "block": "fcbb:3000::/32",
                 "active_microsid": pending[0] if pending else None,
                 "remaining_microsids": len(pending) if groups else None,
                 "microsid_position": (len(groups) - len(pending)) if groups else None},
        "encapsulation_overhead_bytes": packet_length - inner_length if depth else None,
        "frame_length": packet_length + 14,
    }


def event(before, after, *, node="R4", transition="SEGMENT_ADVANCE",
          grade="CONFIRMED", observed_step=2, rank=1):
    """One observed execution event, in the shape :mod:`srv6obs.events` writes."""
    return {
        "node": node, "state_before": before, "state_after": after,
        "observed_transition": transition, "evidence_status": grade,
        "evidence_reason": "synthetic fixture",
        "traffic_direction": "forward",
        "packet_correlation_id": "probe-1",
        "event_id": f"fixture-{node}",
        "bracket_basis": "bracketed",
        "_observed_step": observed_step, "_rank": rank,
        "observed_at_before": {"node": node, "interface": "eth1", "direction": "ingress"},
        "observed_at_after": {"node": node, "interface": "eth4", "direction": "egress"},
        "evidence": [{"capture_file": "raw/pcaps/a.pcap", "frame_number": 7,
                      "frame_sha256": "a" * 64},
                     {"capture_file": "raw/pcaps/b.pcap", "frame_number": 9,
                      "frame_sha256": "b" * 64}],
    }


def outcome(results, field):
    return next(r["outcome"] for r in results if r["field"] == field)


def value(results, field, side):
    return next(r[f"{side}_value"] for r in results if r["field"] == field)


# ---------------------------------------------------------------------------
# 1-6, 10-15 — the comparison itself
# ---------------------------------------------------------------------------

class ClassicComparisonTest(unittest.TestCase):
    """Classic SRv6 analysed as Classic (case 7)."""

    def _matching(self):
        before = state("fcbb:2000:4:5::", 62, 216, segments_left=3)
        after = state("fcbb:2000:7:5::", 61, 216, segments_left=2)
        return compare_step(expected_state(), event(before, after), "classic")

    def test_1_exact_match(self):
        results = self._matching()
        for field in ("node", "execution_order", "ipv6_destination", "segments_left",
                      "active_instruction", "srh_present", "srh_segment_list",
                      "packet_length_transition", "hop_limit_transition_outer",
                      "packet_transformation"):
            self.assertEqual(outcome(results, field), MATCH, field)
        self.assertNotIn(MISMATCH, [r["outcome"] for r in results])

    def test_2_wrong_destination_address(self):
        before = state("fcbb:2000:4:5::", 62, 216, segments_left=3)
        # The node rewrote the destination to a segment the program never
        # declared. Both values exist and they differ: a real contradiction.
        after = state("fcbb:2000:9:5::", 61, 216, segments_left=2,
                      segment_list=("fcbb:2000:10:100::", "fcbb:2000:6:5::",
                                    "fcbb:2000:9:5::", "fcbb:2000:4:5::"))
        results = compare_step(expected_state(), event(before, after), "classic")
        self.assertEqual(outcome(results, "ipv6_destination"), MISMATCH)
        self.assertEqual(value(results, "ipv6_destination", "expected"), "fcbb:2000:7:5::")
        self.assertEqual(value(results, "ipv6_destination", "observed"), "fcbb:2000:9:5::")
        # The independent read of the active segment from the SRH disagrees too.
        self.assertEqual(outcome(results, "active_instruction"), MISMATCH)
        # A wrong destination is not a wrong Segments Left.
        self.assertEqual(outcome(results, "segments_left"), MATCH)

    def test_3_wrong_segments_left_transition(self):
        before = state("fcbb:2000:4:5::", 62, 216, segments_left=3)
        # Segments Left did not decrement across the node.
        after = state("fcbb:2000:7:5::", 61, 216, segments_left=3)
        results = compare_step(expected_state(), event(before, after, transition="UNCLASSIFIED"),
                               "classic")
        self.assertEqual(outcome(results, "segments_left"), MISMATCH)
        self.assertEqual(value(results, "segments_left", "expected"), 2)
        self.assertEqual(value(results, "segments_left", "observed"), 3)
        # An SL that did not move also means the SRH's active segment is not the
        # one the program predicts at this step.
        self.assertEqual(outcome(results, "active_instruction"), MISMATCH)

    def test_6_missing_packet_field(self):
        """A field the capture did not carry is missing evidence, not a mismatch."""
        before = state("fcbb:2000:4:5::", 62, 216, segments_left=3)
        after = state("fcbb:2000:7:5::", 61, 216, segments_left=None)
        results = compare_step(expected_state(), event(before, after), "classic")
        self.assertEqual(outcome(results, "segments_left"), MISSING_EVIDENCE)
        self.assertNotEqual(outcome(results, "segments_left"), MISMATCH)
        # And the fields that WERE carried are still decided.
        self.assertEqual(outcome(results, "ipv6_destination"), MATCH)

    def test_10_outer_inner_hop_limit_at_decapsulation(self):
        """55 -> 62 across a decapsulation is a layer change, not an increase."""
        before = state("fcbb:2000:10:100::", 55, 216, depth=1, segments_left=0)
        after = state("fc00:1000:1213::10", 62, 104, depth=0, srh_present=False,
                      srh_size=0, segments_left=None, segment_list=None,
                      inner_hop_limit=62, inner_length=104)
        expected = expected_state(
            step=5, node="edge4", behaviour="End.DX6",
            destination=None, segments_left=None,
            srh={"status": "declared", "present": False},
            hop_rule="UNCONSTRAINED", length_rule="SHRINKS")
        expected["ipv6_destination"] = {"status": "unconstrained",
                                        "reason": "header removed by this behaviour"}
        results = compare_step(expected, event(before, after, node="edge4",
                                               transition="DECAPSULATION",
                                               observed_step=5, rank=4), "classic")
        # The outer hop limit is NOT reported as a transition of one field.
        hop = next(r for r in results if r["field"] == "hop_limit_transition_outer")
        self.assertEqual(hop["outcome"], NOT_APPLICABLE)
        self.assertNotEqual(hop["outcome"], MISMATCH)
        # The inner header is recorded, and carries no fabricated expectation.
        # It reads 63 -> 62 here: the egress node decapsulated AND then
        # forwarded the exposed packet, decrementing the header that is now
        # outermost. That is a real observation about a different header, which
        # is exactly why it is never merged into the outer series — and why the
        # verifier records it rather than testing it against an invented rule.
        inner = next(r for r in results if r["field"] == "hop_limit_inner")
        self.assertIsNone(inner["expected_value"])
        self.assertEqual(inner["observed_value"], "63 -> 62")
        self.assertEqual(inner["outcome"], NOT_APPLICABLE)
        self.assertEqual(inner["layer"], "payload")
        # The structural claim SHRINKS is still tested, and holds.
        self.assertEqual(outcome(results, "packet_length_transition"), MATCH)
        self.assertEqual(outcome(results, "packet_transformation"), MATCH)

    def test_11_srh_insertion_0_to_72(self):
        before = state("fc00:1000:1213::10", 63, 104, depth=0, srh_present=False,
                       srh_size=0, segments_left=None, segment_list=None)
        after = state("fcbb:2000:4:5::", 62, 216, depth=1, srh_size=72, segments_left=3)
        expected = expected_state(step=1, node="edge1", behaviour="H.Encaps",
                                  destination="fcbb:2000:0004:0005:0:0:0:0",
                                  segments_left=3, hop_rule="UNCONSTRAINED",
                                  length_rule="GROWS")
        results = compare_step(expected, event(before, after, node="edge1",
                                               transition="ENCAPSULATION",
                                               observed_step=1, rank=0), "classic")
        self.assertEqual(before["srh"]["size_bytes"], 0)
        self.assertEqual(after["srh"]["size_bytes"], 72)
        self.assertEqual(outcome(results, "srh_present"), MATCH)
        self.assertEqual(outcome(results, "srh_segment_list"), MATCH)

    def test_13_packet_length_104_to_216(self):
        before = state("fc00:1000:1213::10", 63, 104, depth=0, srh_present=False,
                       srh_size=0, segments_left=None, segment_list=None)
        after = state("fcbb:2000:4:5::", 62, 216, depth=1, segments_left=3)
        expected = expected_state(step=1, node="edge1", behaviour="H.Encaps",
                                  destination="fcbb:2000:0004:0005:0:0:0:0",
                                  segments_left=3, hop_rule="UNCONSTRAINED",
                                  length_rule="GROWS")
        results = compare_step(expected, event(before, after, node="edge1",
                                               transition="ENCAPSULATION",
                                               observed_step=1, rank=0), "classic")
        row = next(r for r in results if r["field"] == "packet_length_transition")
        self.assertEqual(row["outcome"], MATCH)
        self.assertEqual(row["observed_value"], "104 -> 216")
        self.assertEqual(row["expected_value"], "GROWS")

    def test_12_and_14_srh_removal_and_length_216_to_104(self):
        before = state("fcbb:2000:10:100::", 55, 216, depth=1, segments_left=0)
        after = state("fc00:1000:1213::10", 62, 104, depth=0, srh_present=False,
                      srh_size=0, segments_left=None, segment_list=None,
                      inner_hop_limit=62, inner_length=104)
        expected = expected_state(step=5, node="edge4", behaviour="End.DX6",
                                  segments_left=None,
                                  srh={"status": "declared", "present": False},
                                  hop_rule="UNCONSTRAINED", length_rule="SHRINKS")
        expected["ipv6_destination"] = {"status": "unconstrained", "reason": "removed"}
        results = compare_step(expected, event(before, after, node="edge4",
                                               transition="DECAPSULATION",
                                               observed_step=5, rank=4), "classic")
        self.assertEqual(before["srh"]["size_bytes"], 72)
        self.assertEqual(after["srh"]["size_bytes"], 0)
        self.assertEqual(outcome(results, "srh_present"), MATCH)
        row = next(r for r in results if r["field"] == "packet_length_transition")
        self.assertEqual(row["outcome"], MATCH)
        self.assertEqual(row["observed_value"], "216 -> 104")

    def test_15_declared_behaviour_differs_from_observed_attribution(self):
        """Behaviour attribution is never claimed as a match from packet evidence."""
        before = state("fcbb:2000:4:5::", 62, 216, segments_left=3)
        after = state("fcbb:2000:7:5::", 61, 216, segments_left=2)
        installed = {"installed_behaviour": "End", "installed_catalogue_entry": "End"}
        results = compare_step(expected_state(behaviour="End.X"),
                               event(before, after), "classic", installed=installed)
        row = next(r for r in results if r["field"] == "behaviour")
        self.assertEqual(row["outcome"], NOT_ESTABLISHED)
        self.assertEqual(row["expected_value"], "End.X")
        # Declared, installed and observed remain three separate labels.
        self.assertEqual(row["observed_value"]["installed_behaviour"], "End")
        self.assertEqual(row["observed_value"]["observed_transition"], "SEGMENT_ADVANCE")
        self.assertIn("installed 'End'", row["note"])
        self.assertIn("Declared 'End.X'", row["note"])

    def test_15b_contradicted_local_sid_is_a_mismatch(self):
        """Where the evidence positively contradicts the declaration, it is one."""
        before = state("fcbb:2000:4:5::", 62, 216, segments_left=3)
        after = state("fcbb:2000:7:5::", 61, 216, segments_left=2)
        contradicted = event(before, after, grade="CONTRADICTED")
        contradicted["evidence_reason"] = "the local SID is installed as End, not End.X"
        results = compare_step(expected_state(), contradicted, "classic")
        self.assertEqual(outcome(results, "behaviour"), MISMATCH)


class UsidComparisonTest(unittest.TestCase):
    """uSID trace analysed as uSID (case 8), with carrier progression (case 9)."""

    CARRIER_BEFORE = ("0007", "0008", "0077", "0000", "0000", "0000")
    CARRIER_AFTER = ("0008", "0077", "0000", "0000", "0000", "0000")

    def _expected(self, destination="fcbb:3000:0008:0077::"):
        return expected_state(
            step=5, node="R8", behaviour="End", destination=destination,
            segments_left=1,
            srh={"status": "declared", "present": True,
                 "carriers_beyond_active": ["fcbb:3000:0010:0100::"]},
            carrier={"status": "declared",
                     "value": {"active_carrier": 0, "lblen": 32, "nflen": 16}})

    def _observed(self, destination="fcbb:3000:8:77::"):
        before = state("fcbb:3000:7:8:77::", 57, 168, srh_size=24, segments_left=1,
                       segment_list=("fcbb:3000:10:100::",),
                       carrier=self.CARRIER_BEFORE)
        after = state(destination, 56, 168, srh_size=24, segments_left=1,
                      segment_list=("fcbb:3000:10:100::",),
                      carrier=self.CARRIER_AFTER)
        return event(before, after, node="R8", transition="CARRIER_ADVANCE",
                     observed_step=5, rank=4)

    def test_8_usid_trace_analysed_as_usid(self):
        results = compare_step(self._expected(), self._observed(), "usid")
        self.assertEqual(outcome(results, "ipv6_destination"), MATCH)
        self.assertEqual(outcome(results, "usid_carrier_state"), MATCH)
        self.assertEqual(outcome(results, "usid_active_microsid"), MATCH)
        self.assertEqual(outcome(results, "usid_microsid_position"), MATCH)
        self.assertEqual(outcome(results, "packet_transformation"), MATCH)
        # A CARRIER_ADVANCE with Segments Left unchanged is correct under
        # NEXT-CSID: logical progression and SL progression are not one-to-one.
        self.assertEqual(outcome(results, "segments_left"), MATCH)
        self.assertEqual(value(results, "segments_left", "observed"), 1)
        # Classic's SRH-indexed active segment is not read for a uSID trace.
        self.assertEqual(outcome(results, "active_instruction"), NOT_APPLICABLE)

    def test_9_usid_carrier_progression(self):
        results = compare_step(self._expected(), self._observed(), "usid")
        self.assertEqual(value(results, "usid_active_microsid", "expected"), "0008")
        self.assertEqual(value(results, "usid_carrier_state", "expected"),
                         list(self.CARRIER_AFTER))
        # The position advanced by one micro-instruction while SL did not move.
        self.assertEqual(value(results, "usid_microsid_position", "expected"), 4)
        self.assertEqual(value(results, "usid_microsid_position", "observed"), 4)

    def test_9b_wrong_carrier_progression_is_a_mismatch(self):
        """A carrier that advanced to the wrong micro-SID is a contradiction."""
        results = compare_step(self._expected(), self._observed("fcbb:3000:77::"), "usid")
        self.assertEqual(outcome(results, "ipv6_destination"), MISMATCH)

    def test_7_classic_fields_not_applied_to_usid(self):
        classic_results = compare_step(expected_state(), event(
            state("fcbb:2000:4:5::", 62, 216, segments_left=3),
            state("fcbb:2000:7:5::", 61, 216, segments_left=2)), "classic")
        for field in ("usid_carrier_state", "usid_active_microsid",
                      "usid_microsid_position"):
            self.assertEqual(outcome(classic_results, field), NOT_APPLICABLE, field)

    def test_carrier_decomposition_matches_the_observed_definition(self):
        groups = carrier_groups("fcbb:3000:0007:0008:0077::", 32)
        self.assertEqual(groups, ["0007", "0008", "0077", "0000", "0000", "0000"])
        self.assertEqual(microsid_position(groups), 3)
        self.assertIsNone(carrier_groups("not-an-address", 32))


class AlignmentTest(unittest.TestCase):
    """Cases 4 and 5 — node order, and an absent observation point."""

    def test_5_missing_observation_point_leaves_a_gap(self):
        pairs = align_by_node(["edge1", "R1", "ids1", "edge4"],
                              ["edge1", "ids1", "edge4"])
        self.assertEqual(pairs, [(0, 0), (1, None), (2, 1), (3, 2)])

    def test_5b_missing_step_yields_missing_evidence_not_mismatch(self):
        results = compare_step(expected_state(), None, "classic",
                               missing_reason="R4 was never bracketed")
        self.assertNotIn(MISMATCH, [r["outcome"] for r in results])
        self.assertNotIn(MATCH, [r["outcome"] for r in results])
        # Fields the representation does not have stay NOT APPLICABLE even
        # here: an unobserved step is not an absence of evidence for something
        # there was never anything to observe.
        for field in ("usid_carrier_state", "usid_active_microsid",
                      "usid_microsid_position"):
            self.assertEqual(outcome(results, field), NOT_APPLICABLE, field)
        for field in ("node", "ipv6_destination", "segments_left", "srh_present",
                      "packet_transformation", "behaviour"):
            self.assertEqual(outcome(results, field), MISSING_EVIDENCE, field)
            self.assertIn("never bracketed",
                          next(r["note"] for r in results if r["field"] == field))

    def test_5d_missing_step_under_usid_marks_the_classic_field_inapplicable(self):
        results = compare_step(expected_state(), None, "usid",
                               missing_reason="R1 was never bracketed")
        self.assertEqual(outcome(results, "active_instruction"), NOT_APPLICABLE)
        self.assertEqual(outcome(results, "usid_carrier_state"), MISSING_EVIDENCE)

    @unittest.skipUnless(HAVE_CORPUS, "no run corpus in this tree")
    def test_5c_missing_step_does_not_shift_order_into_mismatches(self):
        """One unobserved step must not be reported as five order contradictions."""
        record = _load_record("P02", "classic")
        order = [r for r in record["field_comparisons"]
                 if r["field"] == "execution_order" and r["expected_step"] != 2]
        self.assertTrue(order)
        self.assertTrue(all(r["outcome"] == MATCH for r in order),
                        "later steps shifted by the unobserved R1 were reported as "
                        "order mismatches")

    def test_4_wrong_node_order(self):
        """A node executing out of the program's order is reported as such.

        The program declares R6 then R7; the packet was observed executing at
        R7 then R6. An order-preserving alignment cannot pair both, so one
        expected step is left with no counterpart (missing evidence for that
        instruction at that point) and one observed step is left unexplained by
        the program. Both halves are recorded — the unexplained observation
        lands in ``unexpected_observed_steps``, never discarded.
        """
        pairs = align_by_node(["edge1", "R6", "R7", "edge4"],
                              ["edge1", "R7", "R6", "edge4"])
        self.assertEqual(pairs, [(0, 0), (1, None), (2, 1), (None, 2), (3, 3)])
        aligned = [(e, o) for e, o in pairs if e is not None and o is not None]
        self.assertEqual([e for e, _ in aligned], [0, 2, 3])
        # expected R6 has no counterpart; observed R6 has no expected step.
        self.assertIn((1, None), pairs)
        self.assertIn((None, 2), pairs)

    @unittest.skipUnless(HAVE_CORPUS, "no run corpus in this tree")
    def test_4c_reordered_observation_is_recorded_not_discarded(self):
        """An execution the program does not place is kept, with its provenance."""
        record = _load_record("P01", "classic")
        self.assertIn("unexpected_observed_steps", record)
        self.assertIsInstance(record["unexpected_observed_steps"], list)
        self.assertEqual(record["summary"]["unexpected_observed_steps"],
                         len(record["unexpected_observed_steps"]))

    def test_4b_reordered_step_is_reported_as_an_order_mismatch(self):
        before = state("fcbb:2000:4:5::", 62, 216, segments_left=3)
        after = state("fcbb:2000:7:5::", 61, 216, segments_left=2)
        results = compare_step(expected_state(), event(before, after), "classic",
                               order_agrees=False)
        row = next(r for r in results if r["field"] == "execution_order")
        self.assertEqual(row["outcome"], MISMATCH)
        self.assertIn("relative order", row["note"])

    def test_transit_observations_are_not_execution_steps(self):
        """A node the packet merely crossed is not paired with an instruction."""
        events = [
            {"traffic_direction": "forward", "observed_transition": "ENCAPSULATION"},
            {"traffic_direction": "forward", "observed_transition": "PLAIN_FORWARD"},
            {"traffic_direction": "forward", "observed_transition": "NO_OBSERVED_CHANGE"},
            {"traffic_direction": "forward", "observed_transition": "CARRIER_ADVANCE"},
            {"traffic_direction": "return", "observed_transition": "DECAPSULATION"},
        ]
        kept = observed_execution_trace(events)
        self.assertEqual([e["observed_transition"] for e in kept],
                         ["ENCAPSULATION", "CARRIER_ADVANCE"])


class NoPredictionTest(unittest.TestCase):
    def test_unconstrained_expected_field_is_never_reported_as_agreement(self):
        before = state("fcbb:2000:10:100::", 55, 216, segments_left=0)
        after = state("fc00:1000:1213::10", 62, 104, depth=0, srh_present=False,
                      srh_size=0, segments_left=None, segment_list=None)
        expected = expected_state(step=5, node="edge4", behaviour="End.DX6",
                                  segments_left=None,
                                  srh={"status": "declared", "present": False},
                                  hop_rule="UNCONSTRAINED", length_rule="SHRINKS")
        expected["ipv6_destination"] = {"status": "unconstrained",
                                        "reason": "header removed by this behaviour"}
        results = compare_step(expected, event(before, after, node="edge4",
                                               transition="DECAPSULATION",
                                               observed_step=5, rank=4), "classic")
        row = next(r for r in results if r["field"] == "ipv6_destination")
        self.assertEqual(row["outcome"], NOT_APPLICABLE)
        self.assertIsNone(row["expected_value"])
        self.assertIn("header removed", row["note"])


# ---------------------------------------------------------------------------
# 16-20 — properties of the pipeline over the archived evidence
# ---------------------------------------------------------------------------

_RECORDS: dict[tuple[str, str], dict] = {}


def _load_record(policy_id, representation):
    key = (policy_id, representation)
    if key not in _RECORDS:
        condition = next(c for c in corpus_conditions()
                         if (c["policy_id"], c["representation"]) == key)
        _RECORDS[key] = verify_run(condition["run_dir"])
    return _RECORDS[key]


@unittest.skipUnless(HAVE_CORPUS, "no run corpus in this tree")
class ArchivedEvidenceTest(unittest.TestCase):

    def test_16_every_declared_condition_is_discovered_and_processed(self):
        declared = set(declared_conditions(ROOT))
        discovered = {(c["policy_id"], c["representation"])
                      for c in corpus_conditions()}
        self.assertEqual(len(declared), 6,
                         f"expected six declared conditions, found {sorted(declared)}")
        self.assertEqual(declared, discovered,
                         f"declared but not processed: {sorted(declared - discovered)}; "
                         f"processed but not declared: {sorted(discovered - declared)}")

    def test_17_no_condition_is_silently_omitted(self):
        for policy_id, representation in sorted(declared_conditions(ROOT)):
            record = _load_record(policy_id, representation)
            self.assertEqual(record["policy_id"], policy_id)
            self.assertEqual(record["representation"], representation)
            self.assertGreater(record["summary"]["trace_coverage"]["N_expected"], 0,
                               f"{policy_id}/{representation} produced no expected "
                               "transitions to verify")
            self.assertTrue(record["field_comparisons"],
                            f"{policy_id}/{representation} produced no comparisons")

    def test_18_no_observed_value_is_generated_from_the_expected_trace(self):
        """Every observed value traces back to a frame in a named capture file.

        A value invented from the expected side would have no frame behind it.
        """
        for policy_id, representation in sorted(declared_conditions(ROOT)):
            record = _load_record(policy_id, representation)
            for step in record["step_records"]:
                if not step["step_correlated"]:
                    # An uncorrelated step carries NO observed value at all, in
                    # any field. This is the case a lazy verifier fills in.
                    fields = [r for r in record["field_comparisons"]
                              if r["packet_correlation_id"] == step["packet_correlation_id"]
                              and r["expected_step"] == step["expected_step"]]
                    self.assertTrue(fields)
                    for row in fields:
                        self.assertIsNone(row["observed_value"],
                                          f"{policy_id}/{representation} step "
                                          f"{step['expected_step']} has no observation, "
                                          f"yet {row['field']} carries an observed value")
                        self.assertIn(row["outcome"],
                                      (MISSING_EVIDENCE, NOT_APPLICABLE),
                                      f"{row['field']} at an unobserved step")
                    continue
                endpoints = step["provenance"]["endpoints"]
                self.assertEqual(len(endpoints), 2)
                for endpoint in endpoints:
                    self.assertTrue(str(endpoint["capture_file"]).endswith(".pcap"))
                    self.assertIsInstance(endpoint["frame_number"], int)
                    self.assertEqual(len(endpoint["frame_sha256"]), 64)
                    self.assertIsNotNone(endpoint["capture_timestamp"])

    def test_19_no_expected_value_is_generated_from_a_capture(self):
        """The expected trace is byte-identical before and after verification.

        ``srv6obs.expect`` writes it from the declared program alone, and the
        verifier must not adjust it to fit what was observed.
        """
        for policy_id, representation in sorted(declared_conditions(ROOT)):
            condition = next(c for c in corpus_conditions()
                             if (c["policy_id"], c["representation"])
                             == (policy_id, representation))
            path = condition["run_dir"] / "expected" / "expected_execution.json"
            before = path.read_bytes()
            verify_run(condition["run_dir"])
            self.assertEqual(path.read_bytes(), before,
                             f"{policy_id}/{representation}: the expected trace was "
                             "rewritten by the verification stage")

    def test_19b_expected_values_come_only_from_the_expected_trace(self):
        """Every expected destination appears in T_exp, and none is a capture value."""
        for policy_id, representation in sorted(declared_conditions(ROOT)):
            record = _load_record(policy_id, representation)
            declared = {verify.canonical_address(s["ipv6_destination"].get("value"))
                        for s in verify.load_expected_trace(
                            Path(record["run_dir"]))["states"]}
            for row in record["field_comparisons"]:
                if row["field"] == "ipv6_destination" and row["expected_value"]:
                    self.assertIn(row["expected_value"], declared,
                                  f"{policy_id}/{representation}: expected destination "
                                  f"{row['expected_value']} is not in the expected trace")

    def test_20_verifying_one_condition_does_not_overwrite_another(self):
        """Each run's verification record is written inside that run's own tree."""
        conditions = corpus_conditions()
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch) / "corpus"
            for condition in conditions:
                target = root / condition["policy_id"] / condition["representation"] \
                    / condition["run_dir"].name
                target.parent.mkdir(parents=True, exist_ok=True)
                for part in ("expected", "derived", "run.yaml", "deployment_manifest.json"):
                    source = condition["run_dir"] / part
                    if source.is_dir():
                        shutil.copytree(source, target / part)
                    elif source.is_file():
                        target.mkdir(parents=True, exist_ok=True)
                        shutil.copy2(source, target / part)

            from srv6obs.experiments.exp1.verification import build_verification_dataset
            build_verification_dataset(root)

            written = sorted(root.rglob("derived/verification.json"))
            self.assertEqual(len(written), len(conditions),
                             "one verification record per condition was expected")
            identities = set()
            for path in written:
                record = json.loads(path.read_text())
                identities.add((record["policy_id"], record["representation"]))
                # The record sits under the run it describes, so nothing can
                # land on another condition's path.
                self.assertIn(record["policy_id"], str(path))
                self.assertIn(record["representation"], str(path))
            # One identity per DISTINCT condition, not per run: a condition may
            # legitimately have been run more than once, and each repetition
            # writes its own record under its own run directory.
            self.assertEqual(
                identities,
                {(c["policy_id"], c["representation"]) for c in conditions})

    def test_missing_evidence_is_never_counted_as_a_mismatch(self):
        for policy_id, representation in sorted(declared_conditions(ROOT)):
            record = _load_record(policy_id, representation)
            for step in record["step_records"]:
                if step["step_correlated"]:
                    continue
                self.assertEqual(step["field_outcomes"][MISMATCH], 0)
                self.assertIsNotNone(step["missing_reason"])

    def test_c_trace_uses_the_existing_equation(self):
        for policy_id, representation in sorted(declared_conditions(ROOT)):
            coverage = _load_record(policy_id, representation)["summary"]["trace_coverage"]
            self.assertEqual(coverage["equation"], "4.12")
            self.assertAlmostEqual(coverage["C_trace"],
                                   coverage["N_observed"] / coverage["N_expected"])
            self.assertLessEqual(coverage["N_observed"], coverage["N_expected"])


if __name__ == "__main__":
    unittest.main()
