"""Stage 8/9 checks: correlation must not merge ambiguous evidence, and
reconstruction must not attribute an executing node without bracketing
observation points, must not fabricate values, and must preserve provenance
back to the originating frame."""

from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from srv6obs.correlate import packet_id, _group_status
from srv6obs.reconstruct import (
    _build_packet_trace,
    _diff_fields,
    _element_state,
    intervening_node,
)

# A slice of the declared topology: R1 - R7 - R6 - edge4, plus edge4's
# customer-facing link. Enough to express every bracketing case.
OBSERVATION_POINTS = {
    "R1": {"interfaces": [{"name": "eth4", "connects_to": "R7"}]},
    "R7": {"interfaces": [{"name": "eth1", "connects_to": "R1"}, {"name": "eth4", "connects_to": "R6"}]},
    "R6": {"interfaces": [{"name": "eth3", "connects_to": "R7"}, {"name": "eth4", "connects_to": "edge4"}]},
    "edge4": {"interfaces": [{"name": "eth1", "connects_to": "R6"}, {"name": "eth2", "connects_to": "ce2"}]},
}


def _frame(identifier=1, sequence=1, type_name="Echo Request",
           src="fc00:1000:1101::10", dst="fc00:1000:1213::10", payload="p1"):
    return {
        "icmpv6_present": True,
        "icmpv6": {"identifier": identifier, "sequence": sequence, "type_name": type_name,
                   "payload_sha256": payload},
        "encapsulation": {"present": False, "layers": []},
        "ipv6": {"source": src, "destination": dst},
        "observation_point": {"node": "R7", "interface": "eth4"},
    }


class PacketIdTest(unittest.TestCase):
    def test_no_icmpv6_yields_no_correlation_key(self):
        self.assertIsNone(packet_id({"icmpv6_present": False}))

    def test_identical_frames_share_a_packet_id(self):
        a, b = _frame(), _frame()
        self.assertEqual(packet_id(a), packet_id(b))

    def test_different_sequence_numbers_are_distinct_packets(self):
        self.assertNotEqual(packet_id(_frame(sequence=1)), packet_id(_frame(sequence=2)))

    def test_duplicate_key_at_one_observation_point_is_ambiguous(self):
        status, reason = _group_status([_frame(), _frame()])
        self.assertEqual(status, "ambiguous")
        self.assertIn("more than once", reason)

    def test_diverging_payload_under_the_same_key_is_ambiguous(self):
        status, reason = _group_status([
            {**_frame(), "observation_point": {"node": "R7", "interface": "eth4"}},
            {**_frame(payload="p2"), "observation_point": {"node": "R6", "interface": "eth1"}},
        ])
        self.assertEqual(status, "ambiguous")
        self.assertIn("payload content differs", reason)


def _observation(node, interface, timestamp_epoch, destination, segments_left=0,
                  srh_present=True, hop_limit=59, frame_number=1):
    return {
        "observation_point": {"node": node, "interface": interface},
        "capture_timestamp": str(timestamp_epoch),
        "capture_timestamp_epoch": timestamp_epoch,
        "evidence_ref": {"capture_file": f"raw/captures/{node}_{interface}.pcap",
                          "frame_number": frame_number, "frame_sha256": "deadbeef"},
        "state": {
            "ipv6": {"destination": destination, "hop_limit": hop_limit},
            "srh_present": srh_present,
            "srh": {"segments_left": segments_left, "segment_list": [destination],
                    "header_ext_len_units": 2} if srh_present else None,
            "usid_carrier_state": None,
            "frame_length_captured": 182,
            "frame_length_on_wire": 182,
        },
    }


class ReconstructionTest(unittest.TestCase):
    def test_two_links_sharing_one_node_bracket_that_node(self):
        # Captured either side of R7: on the R1-R7 wire, then on the R7-R6 wire.
        node, basis = intervening_node(
            {"node": "R1", "interface": "eth4"}, {"node": "R7", "interface": "eth4"},
            OBSERVATION_POINTS,
        )
        self.assertEqual((node, basis), ("R7", "bracketed"))

    def test_two_interfaces_of_one_node_bracket_that_node(self):
        # The same bracket, instrumented at R7 itself rather than at its
        # neighbours: in on eth1, out on eth4.
        node, basis = intervening_node(
            {"node": "R7", "interface": "eth1"}, {"node": "R7", "interface": "eth4"},
            OBSERVATION_POINTS,
        )
        self.assertEqual((node, basis), ("R7", "bracketed"))

    def test_two_captures_on_the_same_link_bracket_nothing(self):
        # R7:eth4 and R6:eth3 are the two ends of one wire. A packet seen at
        # both has not been processed in between, and attributing execution to
        # R6 here would claim a transition the evidence does not contain.
        node, basis = intervening_node(
            {"node": "R7", "interface": "eth4"}, {"node": "R6", "interface": "eth3"},
            OBSERVATION_POINTS,
        )
        self.assertEqual((node, basis), (None, "same_link"))

    def test_links_sharing_no_node_bracket_nothing(self):
        node, basis = intervening_node(
            {"node": "R7", "interface": "eth4"}, {"node": "edge4", "interface": "eth2"},
            OBSERVATION_POINTS,
        )
        self.assertEqual((node, basis), (None, "not_bracketed"))

    def test_a_point_absent_from_the_topology_brackets_nothing(self):
        node, basis = intervening_node(
            {"node": "R7", "interface": "eth9"}, {"node": "R6", "interface": "eth4"},
            OBSERVATION_POINTS,
        )
        self.assertEqual((node, basis), (None, "not_bracketed"))

    def test_single_observation_point_produces_no_transitions(self):
        obs = [_observation("R7", "eth4", 100.0, "fcbb:3000:6:10:100::")]
        trace = _build_packet_trace("pid", obs, OBSERVATION_POINTS, ROOT / "nonexistent")
        self.assertEqual(trace["transitions"], [])
        self.assertEqual(len(trace["states"]), 1)

    def test_bracketed_transition_reports_changed_and_unchanged_fields(self):
        # Either side of R6: on the R7-R6 wire, then on the R6-edge4 wire.
        obs = [
            _observation("R7", "eth4", 100.0, "fcbb:3000:6:10:100::", segments_left=0),
            _observation("R6", "eth4", 100.1, "fcbb:3000:10:100::", segments_left=0),
        ]
        trace = _build_packet_trace("pid", obs, OBSERVATION_POINTS, ROOT / "nonexistent")
        self.assertEqual(len(trace["transitions"]), 1)
        transition = trace["transitions"][0]
        self.assertTrue(transition["is_transition"])
        self.assertIn("ipv6_destination", transition["changed_fields"])
        self.assertIn("segments_left", transition["unchanged_fields"])
        self.assertEqual(transition["executing_node"]["candidate_node"], "R6")
        # No node-state directory exists here, so the attribution rests on the
        # bracket alone and says so; it is never upgraded to "supported".
        self.assertEqual(transition["executing_node"]["status"], "bracketed")
        self.assertIsNone(transition["executing_node"]["supporting_evidence"])

    def test_same_link_pair_is_not_a_transition_and_attributes_nobody(self):
        obs = [
            _observation("R7", "eth4", 100.0, "fcbb:3000:6:10:100::"),
            _observation("R6", "eth3", 100.05, "fcbb:3000:6:10:100::"),
        ]
        trace = _build_packet_trace("pid", obs, OBSERVATION_POINTS, ROOT / "nonexistent")
        transition = trace["transitions"][0]
        self.assertFalse(transition["is_transition"])
        self.assertEqual(transition["bracket_basis"], "same_link")
        self.assertIsNone(transition["executing_node"]["candidate_node"])
        self.assertEqual(transition["executing_node"]["status"], "not_applicable")

    def test_unbracketed_pair_never_attributes_an_executing_node(self):
        obs = [
            _observation("R7", "eth4", 100.0, "fcbb:3000:6:10:100::"),
            _observation("edge4", "eth2", 100.2, "fc00:1000:1213::10", srh_present=False),
        ]
        trace = _build_packet_trace("pid", obs, OBSERVATION_POINTS, ROOT / "nonexistent")
        executing_node = trace["transitions"][0]["executing_node"]
        self.assertIsNone(executing_node["candidate_node"])
        self.assertEqual(executing_node["status"], "unestablished")

    def test_no_value_is_fabricated_when_ipv6_is_absent(self):
        obs = _observation("R7", "eth4", 100.0, "fcbb:3000:6:10:100::")
        obs["state"]["ipv6"] = None
        elements = _element_state(obs)
        self.assertEqual(elements["ipv6_destination"]["status"], "unestablished")
        self.assertEqual(elements["hop_limit"]["status"], "unestablished")

    def test_provenance_links_back_to_the_originating_frame(self):
        obs = [_observation("R7", "eth4", 100.0, "fcbb:3000:6:10:100::", frame_number=7)]
        trace = _build_packet_trace("pid", obs, OBSERVATION_POINTS, ROOT / "nonexistent")
        provenance = trace["states"][0]["elements"]["ipv6_destination"]["provenance"]
        self.assertEqual(provenance["frame_number"], 7)
        self.assertEqual(provenance["capture_file"], "raw/captures/R7_eth4.pcap")


if __name__ == "__main__":
    unittest.main()
