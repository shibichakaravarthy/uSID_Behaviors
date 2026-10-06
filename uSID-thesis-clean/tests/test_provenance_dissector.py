"""The provenance dissector reads THIS frame, never a packet quoted inside it.

The trap these tests exist against: several ICMPv6 message types carry a copy
of the packet that provoked them, and a parser that SEARCHES a frame for "the
IPv6 header" or asks a packet library for "the SRH layer" can find the quoted
one. It then reports a Segments Left, a destination address and even a PacketID
that were never on this wire in this frame. Walking the header chain from
offset 0 makes that impossible by construction, and these tests hold the
dissector to it.
"""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from srv6obs.experiments.exp1.provenance import dissect

try:
    from scapy.layers.inet6 import (ICMPv6EchoRequest, ICMPv6TimeExceeded,
                                    IPv6, IPv6ExtHdrSegmentRouting)
    from scapy.layers.l2 import Ether
    HAVE_SCAPY = True
except ImportError:                                          # pragma: no cover
    HAVE_SCAPY = False

OUTER = "fc00:1000:1213::10"
INNER = "fc00:1000:1101::10"
QUOTED_DESTINATION = "fc00:9999:dead::beef"


@unittest.skipUnless(HAVE_SCAPY, "scapy is needed to synthesise frames")
class DissectorTest(unittest.TestCase):

    def test_a_plain_echo_reports_no_srh_and_no_segments_left(self):
        frame = bytes(Ether() / IPv6(src=INNER, dst=OUTER, hlim=63)
                      / ICMPv6EchoRequest(data=b"probe"))
        observed = dissect(frame)
        self.assertIsNone(observed["parse_error"])
        self.assertFalse(observed["srh_present"])
        # Not 0. A packet with no SRH does not carry a Segments Left of zero.
        self.assertIsNone(observed["segments_left"])
        self.assertEqual(observed["destination"], OUTER)
        self.assertEqual(observed["hop_limit"], 63)
        self.assertEqual(observed["icmpv6_type"], 128)

    def test_an_srh_frame_reports_the_segments_left_on_the_wire(self):
        srh = IPv6ExtHdrSegmentRouting(
            addresses=[OUTER, "fc00:1000:1201::1"], segleft=1, lastentry=1)
        frame = bytes(Ether() / IPv6(src=INNER, dst=OUTER, hlim=62) / srh
                      / ICMPv6EchoRequest(data=b"probe"))
        observed = dissect(frame)
        self.assertIsNone(observed["parse_error"])
        self.assertTrue(observed["srh_present"])
        self.assertEqual(observed["segments_left"], 1)
        self.assertEqual(len(observed["segment_list"]), 2)
        self.assertEqual(observed["icmpv6_type"], 128)

    def test_an_encapsulated_probe_is_walked_through_to_its_icmpv6(self):
        """IPv6-in-IPv6 is a real header chain and IS followed.

        The inner ICMPv6 is reached through a Next Header field, so the probe
        payload is genuinely this frame's. The reported packet state stays the
        OUTER header's, because that is the state the node acted on.
        """
        srh = IPv6ExtHdrSegmentRouting(addresses=[OUTER], segleft=0, lastentry=0)
        frame = bytes(Ether() / IPv6(src=INNER, dst=OUTER, hlim=61) / srh
                      / IPv6(src=INNER, dst=QUOTED_DESTINATION, hlim=64)
                      / ICMPv6EchoRequest(data=b"probe"))
        observed = dissect(frame)
        self.assertIsNone(observed["parse_error"])
        self.assertEqual(observed["encapsulation_depth"], 1)
        self.assertEqual(observed["icmpv6_type"], 128)
        self.assertEqual(observed["probe_payload"], b"probe")
        # Outer state, not inner: the SRH and the addresses the node saw.
        self.assertEqual(observed["destination"], OUTER)
        self.assertEqual(observed["hop_limit"], 61)
        self.assertTrue(observed["srh_present"])
        self.assertEqual(observed["inner_destination"], QUOTED_DESTINATION)

    def test_an_icmpv6_error_is_not_mistaken_for_the_packet_it_quotes(self):
        """The quoted packet's SRH and destination must not surface.

        The error message here quotes an SRv6 packet whose Segments Left is 3
        and whose destination is a segment this frame never carried. A parser
        that searched the frame would report both.
        """
        quoted = (IPv6(src=INNER, dst=QUOTED_DESTINATION, hlim=1)
                  / IPv6ExtHdrSegmentRouting(
                      addresses=[QUOTED_DESTINATION, OUTER, INNER, OUTER],
                      segleft=3, lastentry=3)
                  / ICMPv6EchoRequest(data=b"probe"))
        frame = bytes(Ether() / IPv6(src=OUTER, dst=INNER, hlim=64)
                      / ICMPv6TimeExceeded() / quoted)
        observed = dissect(frame)

        self.assertIsNone(observed["parse_error"])
        self.assertEqual(observed["icmpv6_type"], 3)
        self.assertTrue(observed["icmpv6_quotes_another_packet"])
        # The quoted SRH is inside the ICMPv6 body and stays there.
        self.assertFalse(observed["srh_present"])
        self.assertIsNone(observed["segments_left"])
        self.assertIsNone(observed["segment_list"])
        # The wire destination is this frame's, not the quoted packet's.
        self.assertEqual(observed["destination"], INNER)
        self.assertNotEqual(observed["destination"], QUOTED_DESTINATION)
        # No probe payload is offered from an error message, so a PacketID can
        # never be read out of a packet this frame merely mentions.
        self.assertIsNone(observed["probe_payload"])

    def test_a_truncated_frame_reports_a_parse_error_rather_than_guessing(self):
        frame = bytes(Ether() / IPv6(src=INNER, dst=OUTER))[:30]
        observed = dissect(frame)
        self.assertIsNotNone(observed["parse_error"])

    def test_a_non_ipv6_frame_is_rejected(self):
        observed = dissect(bytes(Ether(type=0x0800)) + b"\x00" * 40)
        self.assertIn("not IPv6", observed["parse_error"])


if __name__ == "__main__":
    unittest.main()
