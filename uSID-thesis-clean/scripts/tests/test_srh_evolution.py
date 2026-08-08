#!/usr/bin/env python3
"""Tests for the srh_evolution verification rule.

The rule passes against the evidence in the repository, which on its own proves
nothing: a rule that cannot fail is not a verification. Each test below takes
the real Stage 1 plan and the real Stage 2 evidence, changes one observed field
to something the encoding forbids, and asserts that the rule reports it. The
mutations are the mistakes a broken deployment or a misread capture would
actually produce.

Run:  python3 scripts/tests/test_srh_evolution.py
"""

import copy
import sys
import unittest
from pathlib import Path

_SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_SCRIPTS))
sys.path.insert(0, str(_SCRIPTS / "stage3"))

import verifier  # noqa: E402
from evidence_loader import load_evidence  # noqa: E402
from plan_loader import load_plan  # noqa: E402

PLAN = _SCRIPTS / "stage1" / "observation_plan.yaml"
EVIDENCE = _SCRIPTS / "stage2" / "evidence" / "evidence_package.yaml"

EXPERIMENT = "OBS-001"


@unittest.skipUnless(PLAN.exists() and EVIDENCE.exists(),
                     "needs the recorded plan and evidence package")
class SrhEvolution(unittest.TestCase):

    def setUp(self):
        # Reloaded per test so a mutation cannot leak into the next one.
        self.plan = load_plan(PLAN)
        self.evidence = load_evidence(EVIDENCE)
        self.experiment = self.plan.experiment(EXPERIMENT)
        self.journey = self.evidence.journey(EXPERIMENT)
        self.assertIsNotNone(self.experiment)
        self.assertIsNotNone(self.journey)

    def run_rule(self):
        return verifier.verify_srh_evolution(self.experiment, self.journey, self.evidence)

    def header_at(self, point, address):
        """The recorded header for one destination at one capture point."""
        capture = self.evidence.captures[point]
        for entry in capture.srh["headers"]:
            if entry.get("destination_address") == address:
                return entry
        self.fail("no header for " + address + " at " + point)

    # -- the baseline ------------------------------------------------------

    def test_unmodified_evidence_passes(self):
        result = self.run_rule()
        self.assertEqual(result.status, verifier.PASS, result.reason)
        self.assertEqual(result.details["contradictions"], [])

        # And it decided something: four hops past the headend, all read.
        hops = result.details["hops"]
        self.assertEqual(len(hops), 4)
        for hop in hops:
            self.assertEqual(hop["status"], verifier.PASS)

    def test_the_usid_invariant_is_actually_recorded(self):
        # The thesis claim: across a NEXT-CSID hop the destination address
        # advances while Segments Left does not move. Assert the rule records
        # both halves, so the report is evidence for the claim.
        hops = self.run_rule().details["hops"]
        transit = [h for h in hops if h["encoding"] == "NEXT-CSID"]
        self.assertEqual(len(transit), 3)
        for hop in transit:
            self.assertEqual(hop["segments_left_in"], hop["segments_left_out"])
            self.assertEqual(hop["segment_list_in"], hop["segment_list_out"])

    # -- NEXT-CSID contract ------------------------------------------------

    def test_fails_when_a_usid_hop_moves_segments_left(self):
        # A uN/uA node that consumed a segment would have processed the segment
        # list instead of shifting the carrier - the exact confusion between the
        # two encodings that this rule exists to catch.
        #
        # The lab's policy carries a single segment, so a Segments Left of 1
        # would also be structurally malformed and would be caught by the weaker
        # check first. Give both sides a well-formed two-segment list, so the
        # only thing wrong is the change itself.
        two_segments = ["fcbb:3000:1:7:8:10:100:0", "fcbb:3000:1:7:8:10:100:0"]
        for point, address, left in (
            ("R1:eth1", "fcbb:3000:1:7:8:10:100:0", 1),
            ("R1:eth4", "fcbb:3000:7:8:10:100::", 0),
        ):
            header = self.header_at(point, address)
            header["segment_list"] = list(two_segments)
            header["last_entry"] = 1
            header["segments_left"] = left

        result = self.run_rule()
        self.assertEqual(result.status, verifier.FAIL)
        self.assertIn("changed Segments Left 1 -> 0", result.reason)
        self.assertIn("must leave Segments Left unchanged", result.reason)
        self.assertIn("R1", result.reason)

    def test_a_structurally_malformed_header_is_reported_before_the_contract(self):
        # Segments Left of 1 on a single-segment list is malformed whatever the
        # encoding intended, and that is the more basic finding to report.
        header = self.header_at("R1:eth4", "fcbb:3000:7:8:10:100::")
        header["segments_left"] = 1

        result = self.run_rule()
        self.assertEqual(result.status, verifier.FAIL)
        self.assertIn("indexes past", result.reason)

    def test_fails_when_a_hop_rewrites_the_segment_list(self):
        header = self.header_at("R1:eth4", "fcbb:3000:7:8:10:100::")
        header["segment_list"] = ["fcbb:3000:dead:beef::"]

        result = self.run_rule()
        self.assertEqual(result.status, verifier.FAIL)
        self.assertIn("altered the segment list", result.reason)

    def test_fails_when_the_carrier_loses_its_header_mid_program(self):
        # A carrier-forwarding behaviour does not decapsulate. Losing the SRH
        # here would mean something else acted on the packet.
        header = self.header_at("R7:eth5", "fcbb:3000:8:10:100::")
        header["srh_present"] = False

        result = self.run_rule()
        self.assertEqual(result.status, verifier.FAIL)
        self.assertIn("no routing header", result.reason)
        self.assertIn("R7", result.reason)

    # -- decapsulation contract --------------------------------------------

    def test_fails_when_a_header_survives_decapsulation(self):
        # End.DX6 removes the outer IPv6 header and all its extension headers.
        # A routing header on the exposed inner packet contradicts that.
        header = self.header_at("edge4:eth2", "fc00:1000:1213::10")
        header["srh_present"] = True
        header["routing_type"] = 4
        header["segments_left"] = 0
        header["last_entry"] = 0
        header["segment_list"] = ["fcbb:3000:10:100::"]

        result = self.run_rule()
        self.assertEqual(result.status, verifier.FAIL)
        self.assertIn("left a routing header on the exposed inner packet", result.reason)
        self.assertIn("edge4", result.reason)

    # -- structural contract (RFC 8754) ------------------------------------

    def test_fails_on_a_last_entry_that_does_not_index_the_list(self):
        header = self.header_at("R1:eth1", "fcbb:3000:1:7:8:10:100:0")
        header["last_entry"] = 3          # a 1-segment list must declare 0

        result = self.run_rule()
        self.assertEqual(result.status, verifier.FAIL)
        self.assertIn("Last Entry", result.reason)

    def test_fails_on_segments_left_indexing_past_the_list(self):
        header = self.header_at("R1:eth1", "fcbb:3000:1:7:8:10:100:0")
        header["segments_left"] = 5

        result = self.run_rule()
        self.assertEqual(result.status, verifier.FAIL)
        self.assertIn("indexes past", result.reason)

    def test_fails_on_a_routing_header_that_is_not_an_srh(self):
        header = self.header_at("R1:eth1", "fcbb:3000:1:7:8:10:100:0")
        header["routing_type"] = 2        # Type 2, not the Type 4 SRH

        result = self.run_rule()
        self.assertEqual(result.status, verifier.FAIL)
        self.assertIn("routing type 2", result.reason)

    # -- absence is INCOMPLETE, never FAIL ---------------------------------

    def test_missing_evidence_is_incomplete_not_a_failure(self):
        # Stage 3's central distinction: evidence that contradicts the plan is a
        # FAIL, evidence that was never collected is INCOMPLETE. Dropping one
        # side of a hop must not manufacture a failure.
        capture = self.evidence.captures["R1:eth4"]
        capture.srh = copy.deepcopy(capture.srh)
        capture.srh["headers"] = []

        result = self.run_rule()
        self.assertEqual(result.status, verifier.INCOMPLETE)
        self.assertIn("could not be read", result.reason)

    def test_a_hop_with_no_header_evidence_at_all_is_incomplete(self):
        for point in ("R7:eth1", "R7:eth5"):
            capture = self.evidence.captures[point]
            capture.srh = copy.deepcopy(capture.srh)
            capture.srh["headers"] = []

        result = self.run_rule()
        self.assertEqual(result.status, verifier.INCOMPLETE)
        self.assertNotIn("FAIL", result.reason)


@unittest.skipUnless(PLAN.exists(), "needs the recorded plan")
class UncompressedContract(unittest.TestCase):
    """The uncompressed-SRv6 branch of the rule.

    The lab currently runs uSID only, so this branch has no recorded evidence to
    exercise it. It is pinned here against a hand-built hop so that the SRv6 arm
    is verified by code that was tested before it is first run, rather than
    debugged against its own first result.
    """

    def setUp(self):
        sys.path.insert(0, str(_SCRIPTS / "stage3"))
        from plan_loader import ExpectedHop, PlannedExperiment
        self.ExpectedHop = ExpectedHop
        self.PlannedExperiment = PlannedExperiment

    def _experiment(self, hop):
        return self.PlannedExperiment(
            id="T", scenario=None, policy_name="t", intent="t", headend="A",
            steers=None, segment_list=(), behaviours=("End",),
            observation_points=(), expected_observations=(), hops=(hop,),
            inner_destinations=(),
        )

    def _evidence(self, headers_in, headers_out):
        """A stand-in evidence model exposing only what the rule reads."""
        class Stub:
            def headers_on(_self, node, address):
                if address == "2001:db8:a::":
                    return headers_in
                if address == "2001:db8:b::":
                    return headers_out
                return []
        return Stub()

    def _hop(self, compression="none"):
        return self.ExpectedHop(
            node="R1", behaviour="End", role="transit",
            da_in="2001:db8:a::", da_out="2001:db8:b::",
            bound_interface=None, sid=None,
            forwards_carrier=True, binds_interface=False,
            compression=compression,
        )

    def _header(self, segments_left, segment_list):
        return {
            "srh_present": True,
            "routing_type": 4,
            "segments_left": segments_left,
            "last_entry": len(segment_list) - 1,
            "segment_list": segment_list,
        }

    def test_passes_when_segments_left_decrements_and_indexes_the_new_destination(self):
        segments = ["2001:db8:c::", "2001:db8:b::", "2001:db8:a::"]
        hop = self._hop()
        evidence = self._evidence(
            [("R1:eth1", self._header(2, segments))],
            [("R1:eth2", self._header(1, segments))],
        )
        result = verifier.verify_srh_evolution(self._experiment(hop), None, evidence)
        self.assertEqual(result.status, verifier.PASS, result.reason)

    def test_fails_when_segments_left_does_not_move(self):
        # The mirror of the uSID test: an uncompressed endpoint that left
        # Segments Left alone did not consume a segment.
        segments = ["2001:db8:c::", "2001:db8:b::", "2001:db8:a::"]
        hop = self._hop()
        evidence = self._evidence(
            [("R1:eth1", self._header(2, segments))],
            [("R1:eth2", self._header(2, segments))],
        )
        result = verifier.verify_srh_evolution(self._experiment(hop), None, evidence)
        self.assertEqual(result.status, verifier.FAIL)
        self.assertIn("decrement it by exactly one", result.reason)

    def test_fails_when_the_destination_is_not_the_segment_it_indexes(self):
        # Segment List[1] is not the address observed leaving the node.
        segments = ["2001:db8:c::", "2001:db8:9::", "2001:db8:a::"]
        hop = self._hop()
        evidence = self._evidence(
            [("R1:eth1", self._header(2, segments))],
            [("R1:eth2", self._header(1, segments))],
        )
        result = verifier.verify_srh_evolution(self._experiment(hop), None, evidence)
        self.assertEqual(result.status, verifier.FAIL)
        self.assertIn("Segment List[1]", result.reason)

    def test_the_same_observation_passes_under_next_csid_and_fails_uncompressed(self):
        # The two encodings are held to opposite contracts, which is the whole
        # point of reading `compression` from the catalogue rather than assuming.
        segments = ["2001:db8:c::"]
        held = self._evidence(
            [("R1:eth1", self._header(0, segments))],
            [("R1:eth2", self._header(0, segments))],
        )
        compressed = verifier.verify_srh_evolution(
            self._experiment(self._hop("NEXT-CSID")), None, held)
        uncompressed = verifier.verify_srh_evolution(
            self._experiment(self._hop("none")), None, held)

        self.assertEqual(compressed.status, verifier.PASS, compressed.reason)
        self.assertEqual(uncompressed.status, verifier.FAIL, uncompressed.reason)


if __name__ == "__main__":
    unittest.main(verbosity=2)
