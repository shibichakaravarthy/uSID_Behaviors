#!/usr/bin/env python3
"""execution/sender.py — in-container frame replayer (stdlib only).

Copied into the tester container and executed there with the container's
own python3; it must therefore be fully self-contained (no framework
imports). Reads a pcap written by injector.py and transmits every
frame on the given interface through an AF_PACKET raw socket at a fixed
rate. Prints a single JSON line so the orchestrating side can parse the
result mechanically.

Usage (inside the container):
    python3 /tmp/bve/sender.py <iface> <pcap> <pps>
"""

import json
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
        yield data[off:off + caplen]
        off += caplen


def main():
    if len(sys.argv) != 4:
        raise SystemExit("usage: sender.py <iface> <pcap> <pps>")
    iface, pcap, pps = sys.argv[1], sys.argv[2], float(sys.argv[3])
    gap = 1.0 / pps if pps > 0 else 0.0

    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    sock.bind((iface, 0))

    sent, t0 = 0, time.monotonic()
    for frame in frames(pcap):
        sock.send(frame)
        sent += 1
        time.sleep(gap)
    sock.close()
    print(json.dumps({"sent": sent, "iface": iface, "pcap": pcap,
                      "pps": pps,
                      "duration_s": round(time.monotonic() - t0, 3)}))


if __name__ == "__main__":
    main()
