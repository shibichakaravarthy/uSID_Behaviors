#!/usr/bin/env python3
"""Stage 2 - evidence collection.

Records what the network actually did: sidecar tcpdump captures on the planned
interfaces, and the outer IPv6 destination addresses read back out of the
resulting PCAPs.

Everything here is a measurement. No capture is compared against an
expectation, and no capture is called correct or incorrect - a point that
carried no packets is recorded as a point that carried no packets.
"""

from __future__ import annotations

import ipaddress
import logging
import struct
import time
from dataclasses import dataclass, field
from pathlib import Path

from experiment_runner import ensure_container_running, run_command

SIDECAR_IMAGE = "nicolaka/netshoot"
SIDECAR_PREFIX = "obscap-"

# BPF filter for SRv6-encapsulated traffic (Routing Header = 43) OR raw ICMPv6
# data traffic, excluding ND (135/136) and RA/RS (133/134) control messages.
DATA_TRAFFIC_FILTER = (
    "ip6 proto 43 or "
    "(icmp6 and ip6[40] != 133 and ip6[40] != 134 and ip6[40] != 135 and ip6[40] != 136)"
)

# Classic-pcap link-layer types we may capture on, each mapped to
# (IPv6-payload offset, EtherType/protocol-field offset) within a frame:
#   1 = Ethernet, 113 = Linux cooked (SLL), 276 = Linux cooked v2 (SLL2).
PCAP_LINKLAYER = {1: (14, 12), 113: (16, 14), 276: (20, 0)}
PCAP_LE_MAGICS = (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1")
PCAP_BE_MAGICS = (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d")
ETHERTYPE_IPV6 = b"\x86\xdd"
IP6_HEADER_LEN = 40
IP6_DST_OFFSET = 24  # start of the 16-byte destination within the IPv6 header


def pcap_dst_addresses(path: Path) -> dict[str, int]:
    """Outer IPv6 destination-address histogram of a capture file.

    A classic pcap is a 24-byte global header followed by 16-byte-prefixed
    records; each Ethernet/SLL frame carrying IPv6 has its 16-byte destination
    at a fixed offset. For an SRv6 packet that destination is the uSID carrier,
    so the shift a node performs shows up as different DAs on its ingress and
    egress. Parsed directly here to avoid a scapy/tshark dependency.
    """
    counts: dict[str, int] = {}
    try:
        raw = path.read_bytes()
    except OSError:
        return counts
    if len(raw) < 24:
        return counts

    magic = raw[:4]
    if magic in PCAP_LE_MAGICS:
        endian = "<"
    elif magic in PCAP_BE_MAGICS:
        endian = ">"
    else:
        return counts  # pcapng or unknown; leave empty so callers fall back

    linktype = struct.unpack(endian + "I", raw[20:24])[0]
    if linktype not in PCAP_LINKLAYER:
        return counts
    l2_len, ethertype_at = PCAP_LINKLAYER[linktype]

    offset, end = 24, len(raw)
    while offset + 16 <= end:
        incl_len = struct.unpack(endian + "I", raw[offset + 8: offset + 12])[0]
        offset += 16
        frame = raw[offset: offset + incl_len]
        offset += incl_len
        if len(frame) < l2_len + IP6_HEADER_LEN:
            continue
        if frame[ethertype_at: ethertype_at + 2] != ETHERTYPE_IPV6 or (frame[l2_len] >> 4) != 6:
            continue
        dst = frame[l2_len + IP6_DST_OFFSET: l2_len + IP6_DST_OFFSET + 16]
        addr = str(ipaddress.IPv6Address(dst))
        counts[addr] = counts.get(addr, 0) + 1
    return counts


@dataclass(frozen=True)
class CaptureInterface:
    """A single unique capture destination."""

    node: str
    interface: str

    @property
    def point(self) -> str:
        return f"{self.node}:{self.interface}"

    @property
    def filename(self) -> str:
        return f"{self.node}_{self.interface}.pcap"


@dataclass
class CaptureRecord:
    """What was recorded at one capture interface.

    Purely factual: whether a file came back, how many IPv6 packets it held,
    and which destination addresses they carried. There is deliberately no
    'valid' or 'expected' field - zero packets is a measurement, not a failure.
    """

    interface: CaptureInterface
    container_name: str
    output_path: Path
    started: bool = False
    auto_stopped: bool = False
    file_created: bool = False
    packet_count: int = 0
    dst_addrs: dict[str, int] = field(default_factory=dict)
    error: str | None = None


def cleanup_output_dir(output_dir: Path) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)
    for pcap_file in output_dir.glob("*.pcap"):
        pcap_file.unlink()


def preflight_capture_tooling() -> None:
    run_command(["docker", "--version"], timeout=30)
    run_command(["docker", "run", "--rm", SIDECAR_IMAGE, "which", "tcpdump"], timeout=120)


class CaptureSession:
    """Owns sidecar-based tcpdump captures for a set of unique interfaces."""

    def __init__(self, lab_prefix: str, output_dir: Path, interfaces: list[CaptureInterface]):
        self.lab_prefix = lab_prefix
        self.output_dir = output_dir
        self.interfaces = interfaces
        self.records: dict[str, CaptureRecord] = {}

    def start(self) -> None:
        for capture in self.interfaces:
            container_name = f"{SIDECAR_PREFIX}{capture.node}-{capture.interface}"
            record = CaptureRecord(
                interface=capture,
                container_name=container_name,
                output_path=self.output_dir / capture.filename,
            )
            self.records[capture.point] = record
            run_command(["docker", "rm", "-f", container_name], check=False, timeout=30)
            ensure_container_running(f"{self.lab_prefix}{capture.node}")

            run_command(
                [
                    "docker",
                    "run",
                    "-d",
                    "--name",
                    container_name,
                    "--network",
                    f"container:{self.lab_prefix}{capture.node}",
                    SIDECAR_IMAGE,
                    "tcpdump",
                    "-i",
                    capture.interface,
                    "-s",
                    "0",
                    "-U",
                    "--immediate-mode",
                    "-w",
                    "/cap.pcap",
                    DATA_TRAFFIC_FILTER,
                ],
                timeout=120,
            )
            record.started = True
        time.sleep(2)

    def stop_and_collect(self) -> None:
        for record in self.records.values():
            state = run_command(
                ["docker", "inspect", "-f", "{{.State.Running}}", record.container_name],
                timeout=30,
                check=False,
            )
            if state.returncode == 0 and state.stdout.strip() == "true":
                run_command(["docker", "kill", "-s", "INT", record.container_name], timeout=30, check=False)
            else:
                record.auto_stopped = True

        for record in self.records.values():
            for _ in range(20):
                state = run_command(
                    ["docker", "inspect", "-f", "{{.State.Running}}", record.container_name],
                    timeout=30,
                    check=False,
                )
                if state.returncode != 0 or state.stdout.strip() == "false":
                    break
                time.sleep(0.5)

            cp_result = run_command(
                ["docker", "cp", f"{record.container_name}:/cap.pcap", str(record.output_path)],
                timeout=120,
                check=False,
            )

            if (
                cp_result.returncode == 0
                and record.output_path.exists()
                and record.output_path.stat().st_size >= 24
            ):
                record.file_created = True
            else:
                record.error = (
                    (cp_result.stderr or cp_result.stdout).strip()
                    or "PCAP missing or contained only a file header"
                )

            run_command(["docker", "rm", "-f", record.container_name], timeout=30, check=False)

    def inspect_pcaps(self) -> None:
        """Read each PCAP once for its packet count and destination histogram.

        A single in-process pass yields both - no second read of the file, and
        no per-file tcpdump container.
        """
        for record in self.records.values():
            if not record.file_created:
                continue
            record.dst_addrs = pcap_dst_addresses(record.output_path)
            record.packet_count = sum(record.dst_addrs.values())
            logging.debug(
                "%s: %d packets, %d distinct destinations",
                record.interface.point,
                record.packet_count,
                len(record.dst_addrs),
            )
