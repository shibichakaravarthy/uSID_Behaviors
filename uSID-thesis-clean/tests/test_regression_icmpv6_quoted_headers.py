"""Regression test for R-10: an ICMPv6 message that quotes a packet is not an
observation of that packet.

RFC 4443's error messages (Destination Unreachable, Packet Too Big, Time
Exceeded, Parameter Problem) carry "as much of the invoking packet as
possible", and RFC 4861's Redirect carries the same thing in its Redirected
Header option. Those quoted headers were never transmitted in the frame that
carries them.

`extract._scapy_read` used to locate headers with `Packet.getlayer()`, which
descends into a layer's *fields* as well as its payload and therefore reported
the quoted copy as if it were on the wire. In P02-usid, ids1's own hairpin
(its End.uN result routes back out the interface the packet arrived on) made
the kernel emit 15 rate-limited ICMPv6 Redirects toward the headend. Each one
was read as an SRv6-encapsulated echo request carrying the *original* packet's
ICMPv6 identifier and sequence number, so it correlated onto that packet and
split one real CARRIER_ADVANCE at ids1 into a spurious ENCAPSULATION
(CONTRADICTED) plus a spurious DECAPSULATION — 15 of 100 packets.

What must stay true: only headers actually on the wire are reported, and only
an echo carries the identifier/sequence pair that correlation keys on.
"""

from __future__ import annotations

import sys
from pathlib import Path

from scapy.layers.inet6 import (
    ICMPv6EchoRequest,
    ICMPv6ND_Redirect,
    ICMPv6NDOptDstLLAddr,
    ICMPv6NDOptRedirectedHdr,
    IPv6,
    IPv6ExtHdrSegmentRouting,
)
from scapy.layers.l2 import Ether

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from srv6obs.correlate import packet_id
from srv6obs.extract import _cross_check, _manual_read, _scapy_read


def _encapsulated_echo() -> bytes:
    """One H.Encaps'd probe as it appears on the wire mid-path."""
    return bytes(
        Ether(src="aa:c1:ab:b9:c0:5f", dst="aa:c1:ab:66:35:57")
        / IPv6(src="fc00:1000:f2a1::1", dst="fcbb:3000:82:7:8:77::", hlim=60)
        / IPv6ExtHdrSegmentRouting(addresses=["fcbb:3000:10:100::"], segleft=1)
        / IPv6(src="fc00:1000:1101::10", dst="fc00:1000:1213::10", hlim=63)
        / ICMPv6EchoRequest(id=49484, seq=11, data=b"x" * 56)
    )


def _redirect_quoting(inner: bytes) -> bytes:
    """The Redirect a hairpinning node emits about that probe. Its Redirected
    Header option carries a copy of the probe, quoted — not forwarded."""
    quoted = Ether(inner).payload  # the IPv6 packet, without its link layer
    return bytes(
        Ether(src="aa:c1:ab:66:35:57", dst="aa:c1:ab:b9:c0:5f")
        / IPv6(src="fe80::a8c1:abff:fe0f:48a5", dst="fc00:1000:f2a1::1", hlim=255)
        / ICMPv6ND_Redirect(tgt="fe80::a8c1:abff:feb4:748d", dst="fcbb:3000:7:8:77::")
        / ICMPv6NDOptDstLLAddr(lladdr="aa:c1:ab:b4:74:8d")
        / ICMPv6NDOptRedirectedHdr(pkt=quoted)
    )


# --- R-10: quoted headers are never reported as wire headers ----------------

def test_quoted_packet_is_not_read_as_an_encapsulation_of_this_frame():
    record = _scapy_read(_redirect_quoting(_encapsulated_echo()))
    assert record["icmpv6"]["type"] == 137, "the wire header is a Redirect"
    assert record["srh_present"] is False, "the quoted SRH is not on this wire"
    assert record["encapsulation"] == {"present": False, "layers": []}


def test_quoted_echo_identity_cannot_correlate_onto_the_packet_it_describes():
    """The Redirect must not inherit the probe's correlation key, or the two
    are merged into one logical packet and the node appears to execute twice."""
    echo = _scapy_read(_encapsulated_echo())
    redirect = _scapy_read(_redirect_quoting(_encapsulated_echo()))
    assert packet_id(echo) is not None
    assert packet_id(redirect) is None
    assert redirect["icmpv6"]["identifier"] is None
    assert redirect["icmpv6"]["sequence"] is None


def test_both_readers_agree_on_a_quoting_icmpv6_message():
    """The dual-read cross-check is the safety net that caught this. It only
    holds if the scapy reader stops at the wire headers, as the byte-level
    reader already does."""
    raw = _redirect_quoting(_encapsulated_echo())
    assert _cross_check(_scapy_read(raw), _manual_read(raw))["status"] == "agree"


def test_a_genuine_encapsulated_probe_is_still_read_in_full():
    """The fix must not cost the real H.Encaps chain any depth."""
    record = _scapy_read(_encapsulated_echo())
    assert record["icmpv6"]["type"] == 128
    assert record["icmpv6"]["identifier"] == 49484
    assert record["icmpv6"]["sequence"] == 11
    assert record["srh_present"] is True
    assert record["srh"]["segments_left"] == 1
    assert len(record["encapsulation"]["layers"]) == 1
    assert record["encapsulation"]["layers"][0]["source"] == "fc00:1000:1101::10"
