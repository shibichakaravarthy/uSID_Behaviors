"""characterization/pcap_parser.py — pure-Python pcap/SRv6 dissector.

Descendant of the Phase 1 programmatic parser (scripts/phase1/observer.py):
stdlib struct/ipaddress only, so dissection is independent of both the
crafting code and any external tool. Extended for behavior
characterization: outer hop limit, SRH detail, inner ICMPv6 echo id/seq
(the pairing key), and a sha256 over the inner packet bytes (payload-
integrity evidence).
"""

import hashlib
import ipaddress
import struct
from pathlib import Path


def parse_pcap(path: Path) -> list[dict]:
    """One record per IPv6 frame; non-IPv6 frames are skipped."""
    data = Path(path).read_bytes()
    magic = data[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian, ns = "<", magic[0] == 0x4D
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian, ns = ">", magic[3] == 0x4D
    else:
        raise ValueError(f"{path}: not a pcap file")
    linktype = struct.unpack(endian + "I", data[20:24])[0]
    if linktype != 1:  # LINKTYPE_ETHERNET
        raise ValueError(f"{path}: unsupported linktype {linktype}")

    packets, off, frame = [], 24, 0
    while off + 16 <= len(data):
        ts_s, ts_f, caplen, origlen = struct.unpack(
            endian + "IIII", data[off:off + 16])
        off += 16
        pkt = data[off:off + caplen]
        off += caplen
        frame += 1
        if caplen < origlen or len(pkt) < 54 or pkt[12:14] != b"\x86\xdd":
            continue
        rec = _parse_ipv6_packet(pkt[14:])
        if rec:
            rec["frame"] = frame
            rec["length"] = origlen - 14      # IPv6 packet bytes (no L2 header)
            rec["time"] = ts_s + ts_f / (1e9 if ns else 1e6)
            rec["dst_mac"] = pkt[0:6].hex(":")
            rec["src_mac"] = pkt[6:12].hex(":")
            packets.append(rec)
    return packets


def _parse_ipv6_packet(b: bytes) -> dict | None:
    if len(b) < 40 or b[0] >> 4 != 6:
        return None
    rec = {
        "outer": {
            "src": str(ipaddress.IPv6Address(b[8:24])),
            "dst": str(ipaddress.IPv6Address(b[24:40])),
            "dst_bytes": b[24:40].hex(),
            "next_header": b[6],
            "hop_limit": b[7],
        },
        "srh": None, "inner": None, "inner_sha256": None,
    }
    nxt, payload = b[6], b[40:]
    while True:
        if nxt == 43:  # Routing header
            if len(payload) < 8:
                return rec
            hdrlen = (payload[1] + 1) * 8
            if payload[2] == 4:  # SRH, RFC 8754
                seg_bytes = payload[8:hdrlen]
                rec["srh"] = {
                    "segments_left": payload[3],
                    "last_entry": payload[4],
                    "segments": [
                        str(ipaddress.IPv6Address(seg_bytes[i:i + 16]))
                        for i in range(0, len(seg_bytes) - 15, 16)],
                }
            nxt, payload = payload[0], payload[hdrlen:]
        elif nxt in (0, 60):  # Hop-by-Hop / Destination Options
            if len(payload) < 2:
                return rec
            hdrlen = (payload[1] + 1) * 8
            nxt, payload = payload[0], payload[hdrlen:]
        elif nxt == 41:  # inner IPv6 begins: hash + dissect it
            rec["inner_sha256"] = hashlib.sha256(payload).hexdigest()
            rec["inner"] = _parse_inner(payload)
            return rec
        elif nxt == 58:  # ICMPv6 directly on the outer header
            rec["inner_sha256"] = hashlib.sha256(payload).hexdigest()
            rec["inner"] = _icmp(payload)
            return rec
        else:
            return rec


def _parse_inner(b: bytes) -> dict | None:
    if len(b) < 40 or b[0] >> 4 != 6:
        return None
    inner = {
        "src": str(ipaddress.IPv6Address(b[8:24])),
        "dst": str(ipaddress.IPv6Address(b[24:40])),
        "next_header": b[6],
    }
    if b[6] == 58:
        inner.update(_icmp(b[40:]) or {})
    return inner


def _icmp(b: bytes) -> dict | None:
    if len(b) < 8:
        return None
    rec = {"icmpv6_type": b[0]}
    if b[0] in (128, 129):  # echo request/reply carry the pairing key
        rec["icmp_id"] = (b[4] << 8) | b[5]
        rec["icmp_seq"] = (b[6] << 8) | b[7]
    return rec
