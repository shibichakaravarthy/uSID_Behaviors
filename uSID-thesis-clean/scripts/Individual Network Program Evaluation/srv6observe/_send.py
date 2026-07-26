#!/usr/bin/env python3
"""_send.py — raw-socket transmit shim (stdlib only).

Copied into the tester container and run there with the container's own
python3, so the lab nodes need no extra software (no Scapy, no tcpreplay).
Reads a pcap of Ethernet frames written by traffic.py and transmits each
frame on the given interface through an AF_PACKET raw socket at a fixed
rate.

Usage (inside the container):  python3 _send.py <iface> <pcap> <pps>
"""

import socket
import struct
import sys
import time


def frames(path):
    data = open(path, "rb").read()
    magic = data[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian = ">"
    else:
        raise SystemExit(f"ERROR: {path}: not a pcap file")
    off = 24
    while off + 16 <= len(data):
        _, _, caplen, _ = struct.unpack(endian + "IIII", data[off:off + 16])
        off += 16
        
        # Validate that the frame isn't truncated
        if off + caplen > len(data):
            raise SystemExit("ERROR: corrupted pcap")
            
        yield data[off:off + caplen]
        off += caplen


def main():
    if len(sys.argv) != 4:
        raise SystemExit("usage: _send.py <iface> <pcap> <pps>")
    iface, pcap, pps = sys.argv[1], sys.argv[2], float(sys.argv[3])
    gap = 1.0 / pps if pps > 0 else 0.0

    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    sock.bind((iface, 0))
    sent = 0
    for frame in frames(pcap):
        sock.send(frame)
        sent += 1
        time.sleep(gap)
    sock.close()
    print(f"sent {sent} frames on {iface}")


if __name__ == "__main__":
    main()