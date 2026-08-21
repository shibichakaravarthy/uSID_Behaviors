#!/usr/bin/env python3
"""Tests for the packet-state reconstruction layer.

The negative cases carry most of the weight. A comparison that has only been
shown to accept correct evidence has not been shown to reject incorrect
evidence, and the distinction this project rests on - that missing evidence
yields INCOMPLETE and never FAIL - is only worth claiming if something checks it.

Run with:  python3 -m unittest discover -s tests -v
"""

import sys
import unittest
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_ROOT / "scripts"))

from models.observation import (  # noqa: E402
    Observation, DIRECT, INFERRED, MISSING, NOT_APPLICABLE,
)
from models import transition  # noqa: E402
from analysis.compare import (  # noqa: E402
    compare_execution, MATCH, MISMATCH, UNDETERMINED, NOT_APPLICABLE as NA_OUTCOME,
    PASS, FAIL, INCOMPLETE,
)
from correlation.packet_join import (  # noqa: E402
    NodeExecution, PacketJourney, correlate, build_events, diff_states,
)
from common.usid import shift_carrier, active_usid  # noqa: E402


def observation(point="R1:eth1", node="R1", interface="eth1", number=1, **fields):
    """A minimal observation with everything supplied classified as DIRECT."""
    item = Observation(
        observation_id=f"t/{point}/{number}", run_id="t",
        capture_point=point, node=node, interface=interface, packet_number=number,
    )
    for name, value in fields.items():
        item.set(name, value, DIRECT)
    return item


def usid_hop(before_da, after_da, sl_before=1, sl_after=1, hop_limit=64,
             segments=None, behaviour="uN"):
    """A node execution shaped like a compressed forwarding hop."""
    segments = segments if segments is not None else ["fcbb:3000:77:10:100::"]
    ingress = observation(
        point="R1:eth1", interface="eth1",
        ipv6_source="fc00::1", ipv6_destination=before_da, hop_limit=hop_limit,
        srh_present=True, segments_left=sl_before, last_entry=len(segments) - 1,
        segment_list=list(segments), payload_length=144, packet_length=198,
    )
    egress = observation(
        point="R1:eth2", interface="eth2", number=1,
        ipv6_source="fc00::1", ipv6_destination=after_da, hop_limit=hop_limit - 1,
        srh_present=True, segments_left=sl_after, last_entry=len(segments) - 1,
        segment_list=list(segments), payload_length=144, packet_length=198,
    )
    execution = NodeExecution(packet_id="p1", node="R1", ingress=ingress,
                              egress=egress, behaviour=behaviour)
    execution.differences = diff_states(ingress, egress)
    return execution


class TestUsidArithmetic(unittest.TestCase):
    """The shared carrier arithmetic every stage depends on."""

    def test_shift_consumes_leading_slot(self):
        self.assertEqual(shift_carrier("fcbb:3000:1:2:4:7:8:0"),
                         "fcbb:3000:2:4:7:8::")

    def test_shift_preserves_locator_block(self):
        self.assertTrue(shift_carrier("fcbb:3000:1:2::").startswith("fcbb:3000:"))

    def test_active_usid_is_the_slot_after_the_block(self):
        self.assertEqual(active_usid("fcbb:3000:1:2:4::", pad=True), "0001")

    def test_exhausted_carrier_detected(self):
        self.assertTrue(transition.carrier_exhausted("fcbb:3000:1::"))
        self.assertFalse(transition.carrier_exhausted("fcbb:3000:1:2::"))

    def test_unparseable_address_declines_rather_than_raises(self):
        self.assertIsNone(transition.carrier_exhausted("not-an-address"))


class TestCorrectExecutions(unittest.TestCase):
    """Evidence that matches the specification must be accepted."""

    def test_un_shift_branch_passes(self):
        execution = usid_hop("fcbb:3000:1:2:4:7:8:0", "fcbb:3000:2:4:7:8::")
        result = compare_execution(execution)
        self.assertEqual(result["verdict"], PASS)
        self.assertEqual(result["counts"].get(MISMATCH), None)

    def test_un_carrier_boundary_branch_passes(self):
        # Container spent: the endpoint must take the next SRH segment and
        # decrement Segments Left. Modelling only the shift branch would report
        # this correct hop as a contradiction.
        execution = usid_hop("fcbb:3000:1::", "fcbb:3000:77:10:100::",
                             sl_before=1, sl_after=0,
                             segments=["fcbb:3000:77:10:100::", "fcbb:3000:82:1::"])
        result = compare_execution(execution)
        self.assertEqual(result["verdict"], PASS)

    def test_unchanged_segments_left_is_reported_not_hidden(self):
        execution = usid_hop("fcbb:3000:1:2:4:7:8:0", "fcbb:3000:2:4:7:8::")
        self.assertEqual(execution.differences["segments_left"]["status"], "UNCHANGED")


class TestMutations(unittest.TestCase):
    """Deliberately wrong evidence must be rejected, and named."""

    def field_outcome(self, result, field):
        for record in result["fields"]:
            if record["field"] == field:
                return record["outcome"]
        return None

    def test_segments_left_moving_on_a_compressed_hop_fails(self):
        execution = usid_hop("fcbb:3000:1:2:4:7:8:0", "fcbb:3000:2:4:7:8::",
                             sl_before=1, sl_after=0)
        result = compare_execution(execution)
        self.assertEqual(result["verdict"], FAIL)
        self.assertEqual(self.field_outcome(result, "segments_left"), MISMATCH)

    def test_wrong_destination_fails(self):
        execution = usid_hop("fcbb:3000:1:2:4:7:8:0", "fcbb:3000:9:9:9::")
        result = compare_execution(execution)
        self.assertEqual(result["verdict"], FAIL)
        self.assertEqual(self.field_outcome(result, "ipv6_destination"), MISMATCH)

    def test_rewritten_segment_list_fails(self):
        execution = usid_hop("fcbb:3000:1:2:4:7:8:0", "fcbb:3000:2:4:7:8::")
        execution.egress.set("segment_list", ["fcbb:3000:dead::"], DIRECT)
        result = compare_execution(execution)
        self.assertEqual(result["verdict"], FAIL)
        self.assertEqual(self.field_outcome(result, "segment_list"), MISMATCH)

    def test_hop_limit_not_decremented_fails(self):
        execution = usid_hop("fcbb:3000:1:2:4:7:8:0", "fcbb:3000:2:4:7:8::")
        execution.egress.set("hop_limit", 64, DIRECT)
        result = compare_execution(execution)
        self.assertEqual(self.field_outcome(result, "hop_limit"), MISMATCH)

    def test_routing_header_surviving_decapsulation_fails(self):
        ingress = observation(ipv6_destination="fcbb:3000:10:100::",
                              srh_present=True, segments_left=0,
                              segment_list=["fcbb:3000:10:100::"],
                              hop_limit=64, packet_length=198)
        egress = observation(point="edge4:eth2", node="edge4", interface="eth2",
                             ipv6_destination="fc00:1000:1213::10",
                             srh_present=True, segments_left=0,
                             segment_list=["fcbb:3000:10:100::"],
                             hop_limit=63, packet_length=118)
        execution = NodeExecution(packet_id="p1", node="edge4", ingress=ingress,
                                  egress=egress, behaviour="End.DX6")
        execution.differences = diff_states(ingress, egress)
        result = compare_execution(execution)
        self.assertEqual(result["verdict"], FAIL)
        self.assertEqual(self.field_outcome(result, "srh_present"), MISMATCH)


class TestMissingEvidence(unittest.TestCase):
    """Absent evidence must never be reported as a contradiction."""

    def test_missing_egress_capture_is_incomplete_not_fail(self):
        execution = usid_hop("fcbb:3000:1:2:4:7:8:0", "fcbb:3000:2:4:7:8::")
        execution.egress = None
        execution.differences = diff_states(execution.ingress, None)
        result = compare_execution(execution)
        self.assertEqual(result["verdict"], INCOMPLETE)
        self.assertNotIn(MISMATCH, result["counts"])

    def test_unobserved_field_is_undetermined_not_mismatch(self):
        execution = usid_hop("fcbb:3000:1:2:4:7:8:0", "fcbb:3000:2:4:7:8::")
        execution.egress.set("segments_left", None, MISSING)
        result = compare_execution(execution)
        outcome = [r for r in result["fields"] if r["field"] == "segments_left"][0]
        self.assertEqual(outcome["outcome"], UNDETERMINED)
        self.assertEqual(result["verdict"], INCOMPLETE)

    def test_unknown_behaviour_yields_undetermined_not_invented_expectation(self):
        execution = usid_hop("fcbb:3000:1:2:4:7:8:0", "fcbb:3000:2:4:7:8::",
                             behaviour="End.NoSuchThing")
        result = compare_execution(execution)
        self.assertEqual(result["verdict"], INCOMPLETE)
        self.assertFalse(result["behaviour_known"])
        for record in result["fields"]:
            self.assertIsNone(record["expected_after"])


class TestNotApplicable(unittest.TestCase):
    """An absent field is not the same as an unobserved one."""

    def test_absent_srh_is_not_applicable_not_missing(self):
        item = Observation(observation_id="t", run_id="t", capture_point="h:eth1",
                           node="h", interface="eth1", packet_number=1)
        item.set("srh_present", False, DIRECT)
        for name in ("segments_left", "segment_list"):
            item.set(name, None, NOT_APPLICABLE)
        self.assertEqual(item.evidence_of("segments_left"), NOT_APPLICABLE)
        self.assertFalse(item.is_known("segments_left"))

    def test_both_sides_not_applicable_reports_not_applicable(self):
        before = observation(ipv6_destination="fc00::1", hop_limit=64)
        after = observation(point="R1:eth2", interface="eth2",
                            ipv6_destination="fc00::1", hop_limit=63)
        for item in (before, after):
            item.set("segments_left", None, NOT_APPLICABLE)
        differences = diff_states(before, after)
        self.assertEqual(differences["segments_left"]["status"], "NOT_APPLICABLE")

    def test_direct_class_with_no_value_is_downgraded_to_missing(self):
        # A parser returning None must not be able to claim it read bytes.
        item = Observation(observation_id="t", run_id="t", capture_point="p",
                           node="n", interface="i", packet_number=1)
        item.set("hop_limit", None, DIRECT)
        self.assertEqual(item.evidence_of("hop_limit"), MISSING)


class TestCorrelation(unittest.TestCase):
    """Joining observations into journeys, and the link invariant."""

    def _flow(self, count=2, points=("A:eth2", "B:eth1")):
        observations = []
        for index in range(count):
            for order, point in enumerate(points):
                node = point.split(":")[0]
                observations.append(observation(
                    point=point, node=node, interface=point.split(":")[1],
                    number=index + 1,
                    timestamp=f"2026-01-01T00:00:0{index}.{order:06d}Z",
                    ipv6_source="fc00::1", flow_label=7,
                    ipv6_destination="fcbb:3000:1::", hop_limit=64,
                    srh_present=False,
                ))
        return observations

    def test_packets_are_separated_within_a_flow(self):
        journeys = correlate(self._flow(count=3), run_id="t")
        self.assertEqual(len(journeys), 3)
        for journey in journeys:
            self.assertEqual(len(journey.observations), 2)
            self.assertEqual(journey.confidence, "HIGH")

    def test_uneven_capture_counts_downgrade_confidence(self):
        observations = self._flow(count=2)
        # Drop one sighting: the capture points no longer agree on how many
        # packets crossed, so the ordinal join is no longer safe to trust.
        observations = [o for o in observations
                        if not (o.capture_point == "B:eth1" and o.packet_number == 2)]
        journeys = correlate(observations, run_id="t")
        self.assertTrue(all(j.confidence == "DEGRADED" for j in journeys))

    def test_link_traversal_flags_a_packet_changed_on_the_wire(self):
        observations = self._flow(count=1)
        observations[1].set("ipv6_destination", "fcbb:3000:dead::", DIRECT)
        journey = correlate(observations, run_id="t")[0]
        build_events(journey)
        self.assertEqual(len(journey.traversals), 1)
        self.assertFalse(journey.traversals[0].preserved)
        self.assertIn("ipv6_destination", journey.traversals[0].changed_fields)

    def test_clean_link_traversal_is_preserved(self):
        journey = correlate(self._flow(count=1), run_id="t")[0]
        build_events(journey)
        self.assertTrue(journey.traversals[0].preserved)


class TestActiveInstruction(unittest.TestCase):
    """How the active instruction is obtained decides what may be claimed of it."""

    def test_usid_is_inferred_because_it_needs_declared_geometry(self):
        item = observation(ipv6_destination="fcbb:3000:1:2::", srh_present=True,
                           segment_list=["fcbb:3000:77::"], segments_left=0)
        value, evidence, kind = transition.active_instruction(item, "fcbb:3000::/32")
        self.assertEqual(value, "0001")
        self.assertEqual(evidence, INFERRED)
        self.assertEqual(kind, "usid")

    def test_uncompressed_sid_is_direct_because_it_is_read_from_the_list(self):
        item = observation(ipv6_destination="fcbb:2000:6::", srh_present=True,
                           segment_list=["fcbb:2000:10::", "fcbb:2000:6::"],
                           segments_left=1)
        value, evidence, kind = transition.active_instruction(item, None)
        self.assertEqual(value, "fcbb:2000:6::")
        self.assertEqual(evidence, DIRECT)
        self.assertEqual(kind, "sid")


if __name__ == "__main__":
    unittest.main()
