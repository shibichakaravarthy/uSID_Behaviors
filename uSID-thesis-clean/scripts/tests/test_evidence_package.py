#!/usr/bin/env python3
"""The contract between Stage 2's exporter and Stage 3's loader.

Stage 2 writes `evidence_package.yaml`; Stage 3 reads it and nothing else. The
two stages are otherwise independent, which is the design - and which is exactly
why the contract between them can break without either stage failing. It had:
the exporter stopped writing the file and stopped summarising routing headers,
so Stage 3 had nothing to read and the SRH rule could reach no verdict.

This test writes a package the way Stage 2 does and reads it the way Stage 3
does, so a future change to either side that breaks the other fails here first.

Run:  python3 scripts/tests/test_evidence_package.py
"""

import sys
import tempfile
import unittest
from pathlib import Path

_SCRIPTS = Path(__file__).resolve().parents[1]
for _path in (_SCRIPTS, _SCRIPTS / "stage2", _SCRIPTS / "stage3"):
    sys.path.insert(0, str(_path))

import evidence_collector  # noqa: E402
import evidence_exporter  # noqa: E402
from evidence_loader import load_evidence  # noqa: E402


def _packet(destination, segments_left=None, segment_list=(), upper=58):
    """One parsed packet, shaped as evidence_collector.read_ipv6_packet returns."""
    if segments_left is None:
        srh = None
    else:
        srh = {
            "routing_type": 4,
            "segments_left": segments_left,
            "last_entry": max(len(segment_list) - 1, 0),
            "flags": 0,
            "tag": 0,
            "segment_list": list(segment_list),
        }
    return {"ipv6": {
        "source": "fc00:1000:f2a1::1",
        "destination": destination,
        "srh": srh,
        "upper_protocol": upper,
    }}


class SummariseHeaders(unittest.TestCase):

    def test_identical_packets_are_counted_not_listed(self):
        packets = [_packet("fcbb:3000:7:8::", 0, ["fcbb:3000:1:7:8::"])] * 20
        headers = evidence_collector.summarise_headers(packets)
        self.assertEqual(len(headers), 1)
        self.assertEqual(headers[0]["packets"], 20)
        self.assertEqual(headers[0]["segments_left"], 0)

    def test_a_native_packet_is_recorded_as_carrying_no_header(self):
        # What the exposed packet after a decapsulation looks like. Recording it
        # is what lets the SRH rule check that the header did not survive.
        headers = evidence_collector.summarise_headers([_packet("fc00:1000:1213::10")])
        self.assertEqual(len(headers), 1)
        self.assertFalse(headers[0]["srh_present"])
        self.assertNotIn("segments_left", headers[0])

    def test_the_two_sides_of_a_hop_are_kept_apart(self):
        # One capture file holds both directions. Grouping by destination as
        # well as by header is what lets a rule tell them apart.
        packets = ([_packet("fcbb:3000:7:8::", 0, ["s1"])] * 10
                   + [_packet("fcbb:3000:8:10::", 0, ["s1"])] * 10)
        headers = evidence_collector.summarise_headers(packets)
        self.assertEqual(len(headers), 2)
        self.assertEqual({h["destination_address"] for h in headers},
                         {"fcbb:3000:7:8::", "fcbb:3000:8:10::"})

    def test_the_same_destination_under_two_headers_is_two_observations(self):
        packets = ([_packet("fcbb:3000:7:8::", 0, ["s1"])] * 3
                   + [_packet("fcbb:3000:7:8::", 1, ["s1", "s2"])] * 2)
        headers = evidence_collector.summarise_headers(packets)
        self.assertEqual(len(headers), 2)
        self.assertEqual(sorted(h["packets"] for h in headers), [2, 3])


class _StubInterface:
    def __init__(self, node, interface):
        self.node = node
        self.interface = interface
        self.point = node + ":" + interface


class _StubRecord:
    """A CaptureRecord as the exporter sees it, after inspection."""

    def __init__(self, node, interface, packets):
        self.interface = _StubInterface(node, interface)
        self.output_path = Path(node + "_" + interface + ".pcap")
        self.file_created = True
        self.packet_count = len(packets)
        self.packets = packets
        self.error = None
        self.dst_addrs = {}
        for packet in packets:
            destination = packet["ipv6"]["destination"]
            self.dst_addrs[destination] = self.dst_addrs.get(destination, 0) + 1
        with_srh = sum(1 for p in packets if p["ipv6"]["srh"])
        self.srh = {
            "packets_examined": len(packets),
            "with_srh": with_srh,
            "without_srh": len(packets) - with_srh,
            "headers": evidence_collector.summarise_headers(packets),
        }


class _StubJourney:
    id = "OBS-T"
    policy = {"name": "Explicit", "headend": "edge1"}
    traffic = {"src_host": "client1", "dst_addr": "fc00:1000:1213::10"}
    hops = [{"node": "edge1", "role": "encap", "behaviour": "H.Encaps",
             "da_in": None, "da_out": "fcbb:3000:1:7::"}]
    mandatory_points = ["R1:eth1"]
    alternative_groups = ()

    def __init__(self, capture_points):
        self.capture_points = capture_points


class _StubTraffic:
    journey_id = "OBS-T"
    requested = 20
    replies = 19
    exit_code = 0


class RoundTrip(unittest.TestCase):
    """Written by Stage 2's exporter, read by Stage 3's loader."""

    def setUp(self):
        self.records = {
            "R1:eth1": _StubRecord("R1", "eth1", [
                _packet("fcbb:3000:1:7::", 0, ["fcbb:3000:1:7::"])] * 10),
            "R1:eth4": _StubRecord("R1", "eth4", [
                _packet("fcbb:3000:7::", 0, ["fcbb:3000:1:7::"])] * 10),
        }
        points = [record.interface for record in self.records.values()]
        self.journeys = [_StubJourney(points)]

    def _write_and_load(self):
        directory = Path(tempfile.mkdtemp())
        (directory / "pcaps").mkdir()
        for record in self.records.values():
            (directory / "pcaps" / record.output_path.name).write_bytes(b"")
        path = evidence_exporter.write_package_document(
            output_dir=directory,
            journeys=self.journeys,
            records=self.records,
            traffic_results=[_StubTraffic()],
            kernel_state=None,
        )
        return load_evidence(path)

    def test_the_exporter_writes_the_file_the_loader_expects(self):
        # The break this test exists for: the exporter wrote four JSON Lines
        # files and no package, so Stage 3 could not start at all.
        evidence = self._write_and_load()
        self.assertEqual(len(evidence.journeys), 1)
        self.assertEqual(len(evidence.captures), 2)

    def test_routing_headers_survive_the_round_trip(self):
        # The second half of the break: the package was written without header
        # summaries, so the SRH rule reached INCOMPLETE on every hop.
        evidence = self._write_and_load()
        inbound = evidence.headers_on("R1", "fcbb:3000:1:7::")
        outbound = evidence.headers_on("R1", "fcbb:3000:7::")

        self.assertEqual(len(inbound), 1)
        self.assertEqual(len(outbound), 1)
        self.assertEqual(inbound[0][1]["segments_left"], 0)
        self.assertEqual(outbound[0][1]["segments_left"], 0)
        self.assertEqual(inbound[0][0], "R1:eth1")

    def test_traffic_counts_reach_the_loader(self):
        evidence = self._write_and_load()
        traffic = evidence.journeys[0].traffic
        self.assertEqual(traffic["echo_requests_sent"], 20)
        self.assertEqual(traffic["echo_replies_received"], 19)

    def test_destination_counts_reach_the_loader(self):
        evidence = self._write_and_load()
        self.assertEqual(evidence.packets_with("fcbb:3000:1:7::"), 10)
        self.assertIn("R1:eth1", evidence.points_with("fcbb:3000:1:7::"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
