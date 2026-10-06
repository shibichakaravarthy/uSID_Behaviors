"""Experiment 5 measures repeatability without inventing any of it.

The defects these tests exist against, in order:

* a metric that reads a repetition as its own expectation, so a condition that
  drifted consistently would still score perfectly;
* an unavailable parameter quietly promoted to an inferred one, which turns a
  gap in the evidence into coverage;
* a component the declared model marks *not applicable* counted as a failure to
  observe, which penalises a representation for a field it cannot carry;
* Segments Left read as the NEXT-CSID instruction pointer, which under-counts
  every compressed advance;
* a standard deviation of a single observation reported as 0, which makes one
  run look perfectly repeatable.
"""

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from srv6obs.experiments.exp5 import repeatability as RP


def instruction(*, index=2, node="R4", behaviour="End.X", destination=None,
                segments_left=None, hop_limit="DECREMENT", packet_length="UNCHANGED",
                srh_present=True, carrier=None, basis=RP.ADJACENCY_BOUND,
                egress="eth4", required=("executing_node", "ipv6_destination",
                                         "segments_left", "srh", "hop_limit",
                                         "packet_length", "forwarding_state"),
                forwarding_entry="fcbb:2000:0004:0005:0:0:0:0"):
    expected = {
        "step": index,
        "instruction": {"node": node, "behaviour": behaviour},
        "node": node,
        "ipv6_destination": ({"status": "declared", "value": destination}
                             if destination else {"status": "unconstrained",
                                                  "reason": "removed"}),
        "segments_left": ({"status": "declared", "value": segments_left}
                          if segments_left is not None
                          else {"status": "not_applicable"}),
        "srh": {"status": "declared", "present": srh_present},
        "carrier_state": ({"status": "declared", "value": carrier}
                          if carrier else {"status": "not_applicable"}),
        "hop_limit": {"status": "predicted", "rule": hop_limit},
        "packet_length": {"status": "predicted", "rule": packet_length},
        "forwarding_state": {"status": "predicted", "rule": behaviour,
                             "description": basis},
        "required_parameters": [{"parameter": p, "meaning": ""} for p in required],
    }
    return RP.Instruction(index=index, declared_order=index - 1, node=node,
                          behaviour=behaviour, expected=expected,
                          forwarding_basis=basis,
                          egress_interface=egress if basis == RP.ADJACENCY_BOUND else None,
                          forwarding_entry=forwarding_entry)


def event(*, destination_before="fcbb:2000:4:5::", destination_after="fcbb:2000:7:5::",
          hop_before=63, hop_after=62, length=216, segments_before=3, segments_after=2,
          segment_list=None, srh_after=True, usid_after=None, egress="eth4",
          bracket="same_node"):
    def state(destination, hop, segments, srh, usid):
        return {
            "encapsulation_depth": 1,
            "transport": {"destination_address": destination, "hop_limit": hop,
                          "packet_length": length, "payload_length": length - 40},
            "payload": {"destination_address": "fc00:1000:1213::10", "hop_limit": 63},
            "srh": {"present": srh, "segments_left": segments,
                    "segment_list": segment_list, "size_bytes": 72},
            "usid": usid or {"carrier": None, "active_microsid": None,
                             "remaining_microsids": None, "microsid_position": None},
        }
    return {
        "traffic_direction": "forward", "behaviour_is_declared": True,
        "declared_order": 1, "evidence_status": "CONFIRMED",
        "packet_correlation_id": "probe-1", "bracket_basis": bracket,
        "state_before": state(destination_before, hop_before, segments_before, True, None),
        "state_after": state(destination_after, hop_after, segments_after, srh_after,
                             usid_after),
        "observed_at_before": {"node": "R4", "interface": "eth1", "direction": "ingress"},
        "observed_at_after": {"node": "R4", "interface": egress, "direction": "egress"},
    }


class ExpectationIsIndependentOfObservation(unittest.TestCase):
    def test_a_matching_transition_is_a_match(self):
        outcome = RP.compare_state(
            instruction(destination="fcbb:2000:0007:0005:0:0:0:0", segments_left=2),
            event(), "classic")
        self.assertEqual(outcome["ipv6_destination"]["status"], RP.MATCH)
        self.assertEqual(outcome["segments_left"]["status"], RP.MATCH)
        self.assertEqual(outcome["hop_limit"]["status"], RP.MATCH)

    def test_a_drifted_transition_is_a_mismatch_not_a_new_expectation(self):
        """The whole point of D_T: the expectation cannot follow the observation."""
        outcome = RP.compare_state(
            instruction(destination="fcbb:2000:0007:0005:0:0:0:0", segments_left=2),
            event(destination_after="fcbb:2000:9:9::"), "classic")
        self.assertEqual(outcome["ipv6_destination"]["status"], RP.MISMATCH)
        self.assertEqual(outcome["ipv6_destination"]["expected"], "fcbb:2000:7:5::")

    def test_addresses_compare_by_value_not_by_spelling(self):
        outcome = RP.compare_state(
            instruction(destination="fcbb:2000:0007:0005:0000:0000:0000:0000",
                        segments_left=2),
            event(destination_after="fcbb:2000:7:5::"), "classic")
        self.assertEqual(outcome["ipv6_destination"]["status"], RP.MATCH)


class NotApplicableIsNotAFailureToObserve(unittest.TestCase):
    def test_an_unconstrained_component_leaves_the_denominator(self):
        outcome = RP.compare_state(instruction(destination=None, segments_left=None),
                                   event(), "classic")
        self.assertEqual(outcome["ipv6_destination"]["status"], RP.NOT_APPLICABLE)
        self.assertEqual(outcome["segments_left"]["status"], RP.NOT_APPLICABLE)

    def test_a_constrained_component_with_no_evidence_stays_in_it(self):
        outcome = RP.compare_state(
            instruction(destination="fcbb:2000:0007:0005:0:0:0:0", segments_left=2),
            event(segments_after=None), "classic")
        self.assertEqual(outcome["segments_left"]["status"], RP.NOT_ESTABLISHED)
        self.assertNotEqual(outcome["segments_left"]["status"], RP.NOT_APPLICABLE)


class SegmentsLeftIsNotTheNextCsidPointer(unittest.TestCase):
    def test_a_micro_sid_advance_is_recognised_with_segments_left_unchanged(self):
        outcome = RP.compare_state(
            instruction(index=2, destination="fcbb:3000:0007:0005:0006:0005::",
                        segments_left=1, carrier={"active_carrier": 0}),
            event(destination_before="fcbb:3000:4:5:7:5:6:5",
                  destination_after="fcbb:3000:7:5:6:5::",
                  segments_before=1, segments_after=1,
                  usid_after={"carrier": ["0007", "0005", "0006", "0005"],
                              "active_microsid": "0007", "remaining_microsids": 4,
                              "microsid_position": 2}),
            "usid")
        self.assertEqual(outcome["segments_left"]["status"], RP.MATCH)
        self.assertEqual(outcome["active_csid"]["status"], RP.MATCH)
        self.assertEqual(outcome["active_csid"]["expected"], "7")
        self.assertEqual(outcome["carrier_state"]["status"], RP.MATCH)
        self.assertEqual(outcome["carrier_state"]["expected"], 4)

    def test_classic_reports_no_micro_sid_and_usid_reports_no_segment_list(self):
        classic = RP.compare_state(
            instruction(destination="fcbb:2000:0007:0005:0:0:0:0", segments_left=2),
            event(), "classic")
        self.assertEqual(classic["active_csid"]["status"], RP.NOT_APPLICABLE)
        self.assertEqual(classic["carrier_state"]["status"], RP.NOT_APPLICABLE)
        usid = RP.compare_state(
            instruction(destination="fcbb:3000:0007:0005::", segments_left=1,
                        carrier={"active_carrier": 0}),
            event(usid_after={"carrier": ["0007", "0005"], "active_microsid": "0007",
                              "remaining_microsids": 2, "microsid_position": 0}),
            "usid")
        self.assertEqual(usid["active_sid"]["status"], RP.NOT_APPLICABLE)

    def test_groups_after_the_block_drop_only_trailing_padding(self):
        self.assertEqual(RP._groups_after_block("fcbb:3000:7:5:6:5::"),
                         ["7", "5", "6", "5"])
        self.assertEqual(RP._groups_after_block("fcbb:3000:10:100::"), ["10", "100"])


class EgressIsConstrainedOnlyWhereAnAdjacencyIsBound(unittest.TestCase):
    def test_an_adjacency_bound_instruction_constrains_its_egress(self):
        outcome = RP.compare_state(
            instruction(destination="fcbb:2000:0007:0005:0:0:0:0", segments_left=2),
            event(egress="eth3"), "classic")
        self.assertEqual(outcome["egress_interface"]["status"], RP.MISMATCH)

    def test_a_declared_nexthop_does_not_constrain_an_interface(self):
        """The End.DX6 defect: `dev` on the route is not the bound adjacency."""
        outcome = RP.compare_state(
            instruction(behaviour="End.DX6", destination=None,
                        basis="nexthop declared with the local SID", egress="eth1"),
            event(egress="eth2"), "classic")
        self.assertEqual(outcome["egress_interface"]["status"], RP.NOT_APPLICABLE)


class ObservationClassesArePartitionedAndNeverPromoted(unittest.TestCase):
    def test_a_carried_field_is_direct_and_a_decoded_one_is_inferable(self):
        classes = RP.classify_parameters(
            instruction(destination="fcbb:3000:0007:0005::", segments_left=1,
                        carrier={"active_carrier": 0},
                        required=("executing_node", "ipv6_destination", "segments_left",
                                  "srh", "carrier_state", "forwarding_state")),
            event(usid_after={"carrier": ["0007", "0005"], "active_microsid": "0007",
                              "remaining_microsids": 2, "microsid_position": 0}),
            RP.RunRef("P01", "usid", 1, Path("."), "r", True), entry_archived=True)
        self.assertEqual(classes["ipv6_destination"], RP.DIRECT)
        self.assertEqual(classes["segments_left"], RP.DIRECT)
        self.assertEqual(classes["carrier_state"], RP.INFERABLE)
        self.assertEqual(classes["executing_node"], RP.DIRECT)
        self.assertEqual(classes["forwarding_state"], RP.DIRECT)

    def test_absent_evidence_is_unavailable_and_is_never_inferred(self):
        classes = RP.classify_parameters(
            instruction(destination="fcbb:2000:0007:0005:0:0:0:0", segments_left=2),
            event(segments_after=None), RP.RunRef("P01", "classic", 1, Path("."), "r",
                                                  True),
            entry_archived=False)
        self.assertEqual(classes["segments_left"], RP.UNAVAILABLE)
        # No archived SID line, but an observed egress: an inference, not a reading.
        self.assertEqual(classes["forwarding_state"], RP.INFERABLE)

    def test_a_topology_bracket_is_weaker_evidence_than_a_same_node_bracket(self):
        run = RP.RunRef("P01", "classic", 1, Path("."), "r", True)
        base = instruction(destination="fcbb:2000:0007:0005:0:0:0:0", segments_left=2)
        self.assertEqual(
            RP.classify_parameters(base, event(bracket="bracketed"), run,
                                   entry_archived=True)
            ["executing_node"], RP.INFERABLE)
        self.assertEqual(
            RP.classify_parameters(base, event(bracket="not_bracketed"), run,
                                   entry_archived=True)
            ["executing_node"], RP.UNAVAILABLE)

    def test_no_event_at_all_is_unavailable_across_the_board(self):
        classes = RP.classify_parameters(
            instruction(destination="fcbb:2000:0007:0005:0:0:0:0", segments_left=2),
            None, RP.RunRef("P01", "classic", 1, Path("."), "r", True), True)
        self.assertTrue(all(v == RP.UNAVAILABLE for v in classes.values()))


class ForwardingStateIsMatchedOnTheEntryNotOnTheWordSeg6(unittest.TestCase):
    """A node that carries any SRv6 route at all must not satisfy F_i for every
    instruction. The claim is about *this* instruction's installed entry."""

    def _run_with_routes(self, directory, node, text):
        root = Path(directory) / "raw" / "node_state" / "pre" / node
        root.mkdir(parents=True)
        (root / "ip_route_show_table_all.txt").write_text(text)
        return RP.RunRef("P01", "classic", 1, Path(directory), "r", True)

    def test_the_instructions_own_entry_is_found_however_it_is_spelled(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            run = self._run_with_routes(directory, "R4", (
                "$ ip -6 route show table all\n"
                "fcbb:2000:4:5::  encap seg6local action End.X nh6 fc00:1000:508::2 "
                "dev eth4 metric 1024 pref medium\n"))
            self.assertTrue(RP._forwarding_entry_archived(
                run, instruction(forwarding_entry="fcbb:2000:0004:0005:0:0:0:0")))

    def test_a_different_instructions_entry_does_not_count(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            run = self._run_with_routes(directory, "R4", (
                "$ ip -6 route show table all\n"
                "fcbb:2000:7:5::  encap seg6local action End.X dev eth4\n"))
            self.assertFalse(RP._forwarding_entry_archived(
                run, instruction(forwarding_entry="fcbb:2000:0004:0005:0:0:0:0")))

    def test_a_plain_route_to_the_same_address_does_not_count(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            run = self._run_with_routes(directory, "R4", (
                "$ ip -6 route show table all\n"
                "fcbb:2000:4:5::  via fe80::1 dev eth4 proto isis metric 20\n"))
            self.assertFalse(RP._forwarding_entry_archived(
                run, instruction(forwarding_entry="fcbb:2000:0004:0005:0:0:0:0")))


class UndefinedStatisticsStayUndefined(unittest.TestCase):
    def test_one_observation_has_no_sample_standard_deviation(self):
        summary = RP._describe([0.97])
        self.assertEqual(summary["n"], 1)
        self.assertEqual(summary["mean"], 0.97)
        self.assertIsNone(summary["sd"])
        self.assertIsNone(summary["cv_pct"])

    def test_an_empty_sample_has_no_mean(self):
        self.assertIsNone(RP._describe([])["mean"])

    def test_a_real_sample_gets_a_sample_sd_not_a_population_one(self):
        summary = RP._describe([1.0, 2.0, 3.0])
        self.assertAlmostEqual(summary["sd"], 1.0)  # sample SD; population is 0.816


class CorpusMembershipIsDeclaredNotInferred(unittest.TestCase):
    def test_a_run_declaring_another_experiment_is_refused(self):
        import tempfile
        import yaml
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for experiment, name in (("E1", "R01"), ("E5", "R02")):
                run = root / "P01" / "classic" / name
                run.mkdir(parents=True)
                (run / "run.yaml").write_text(yaml.safe_dump(
                    {"experiment": experiment, "run_id": f"x-{name}"}))
            original = RP.RUNS_ROOT
            try:
                RP.RUNS_ROOT = root
                found = RP.discover_corpus()
            finally:
                RP.RUNS_ROOT = original
        self.assertEqual([r.run_id for r in found], ["x-R02"])


if __name__ == "__main__":
    unittest.main()
