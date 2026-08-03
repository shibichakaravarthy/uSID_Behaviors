

from scapy.all import rdpcap
from scapy.layers.inet6 import (ICMPv6EchoReply, ICMPv6EchoRequest, IPv6,
                                IPv6ExtHdrSegmentRouting)

ECHO_REQUEST = 128
ECHO_REPLY = 129


def _icmp_echo(packet):
    """(type, id, seq) for the innermost ICMPv6 echo, or None."""
    echo = packet.getlayer(ICMPv6EchoRequest)
    if echo is not None:
        return ECHO_REQUEST, echo.id, echo.seq
    echo = packet.getlayer(ICMPv6EchoReply)
    if echo is not None:
        return ECHO_REPLY, echo.id, echo.seq
    return None


def parse_pcap(path):
    """Yield one record per ICMPv6 echo frame in the capture.

    Raises ValueError if the capture cannot be read, matching the failure
    observe.py already handles (it logs and skips the point).
    """
    try:
        packets = rdpcap(str(path))
    except Exception as err:                      # unreadable / truncated
        raise ValueError(f"cannot read {path}: {err}") from err

    for packet in packets:
        outer = packet.getlayer(IPv6, 1)          # outermost IPv6 header
        if outer is None:
            continue
        echo = _icmp_echo(packet)
        if echo is None:
            continue
        icmpv6_type, icmp_id, icmp_seq = echo

        inner = {"icmpv6_type": icmpv6_type,
                 "icmp_id": icmp_id, "icmp_seq": icmp_seq}
        inner_ip = packet.getlayer(IPv6, 2)       # present iff encapsulated
        if inner_ip is not None:
            inner["src"] = inner_ip.src
            inner["dst"] = inner_ip.dst

        srh_layer = packet.getlayer(IPv6ExtHdrSegmentRouting)
        srh = None
        if srh_layer is not None:
            srh = {"segments": [str(a) for a in (srh_layer.addresses or [])],
                   "segments_left": srh_layer.segleft}

        yield {
            "time": float(packet.time),
            "length": len(packet),
            "outer": {"src": outer.src, "dst": outer.dst,
                      "hop_limit": outer.hlim},
            "srh": srh,
            "inner": inner,
        }
