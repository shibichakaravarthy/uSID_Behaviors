#!/usr/bin/env python3

import ipaddress
import hashlib
import logging
import struct
import time
from datetime import datetime, timezone
from pathlib import Path

from experiment_runner import ensure_container_running, run_command


# The docker image used for the tcpdump sidecar containers, and the name prefix
# we give those sidecar containers.
SIDECAR_IMAGE = "nicolaka/netshoot"
SIDECAR_PREFIX = "obscap-"

# This is the tcpdump/BPF filter. It keeps SRv6 traffic (routing header,
# protocol number 43) OR plain ICMPv6 data traffic, while throwing away the
# ICMPv6 control messages 133, 134, 135 and 136 (router/neighbor discovery).
DATA_TRAFFIC_FILTER = (
    "ip6 proto 43 or "
    "(icmp6 and ip6[40] != 133 and ip6[40] != 134 and ip6[40] != 135 and ip6[40] != 136)"
)

# The PCAP file format can use several link-layer types. For each type we need
# to know two offsets inside a frame:
#   - where the IPv6 payload starts
#   - where the EtherType / protocol field sits
# 1 = Ethernet, 113 = Linux cooked (SLL), 276 = Linux cooked v2 (SLL2).
PCAP_LINKLAYER = {
    1: (14, 12),
    113: (16, 14),
    276: (20, 0),
}

# PCAP files begin with a "magic number" that tells us the byte order and the
# timestamp resolution. These are the byte patterns we recognise.
PCAP_LE_MAGICS = (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1")
PCAP_BE_MAGICS = (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d")
PCAP_NSEC_MAGICS = (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")

# The two-byte EtherType value that marks an IPv6 frame.
ETHERTYPE_IPV6 = b"\x86\xdd"

# Fixed sizes and offsets inside an IPv6 header.
IP6_HEADER_LEN = 40
IP6_DST_OFFSET = 24  # start of the 16-byte destination inside the IPv6 header
IP6_NEXT_HEADER_OFFSET = 6

# IPv6 lets you chain "extension headers" before the real payload. To find the
# routing header we must walk this chain instead of assuming it comes first.
# These are the extension-header type numbers we know about.
ROUTING_HEADER = 43
FRAGMENT_HEADER = 44
AUTH_HEADER = 51
ESP_HEADER = 50
EXTENSION_HEADERS = frozenset({0, ROUTING_HEADER, FRAGMENT_HEADER, AUTH_HEADER, 60, 135, 139, 140})

# Routing type 4 is the Segment Routing Header (SRH). Other routing types are
# just recorded by their number, not parsed into a segment list.
SRH_ROUTING_TYPE = 4
SRH_FIXED_LEN = 8
SEGMENT_LEN = 16

# Human-readable names for a few upper-layer protocol numbers. If we do not
# recognise a number, we simply keep the number itself as text.
PROTOCOL_NAMES = {
    4: "IPv4",
    6: "TCP",
    17: "UDP",
    41: "IPv6",
    58: "ICMPv6",
    59: "no next header",
    143: "Ethernet",
}


def protocol_name(number):
    # Turn a protocol number into a readable name, if we have one.
    if number is None:
        return None
    if number in PROTOCOL_NAMES:
        return PROTOCOL_NAMES[number]
    return str(number)


def parse_srh(chunk):
    """One routing header, read as RFC 8754 defines it.

    Type 4 carries (Last Entry + 1) segments after the 8-byte fixed part. The
    segment list is recorded exactly as it appears on the wire.
    """
    # The first four bytes of a routing header always mean the same thing.
    header = {
        "next_header": chunk[0],
        "hdr_ext_len": chunk[1],
        "routing_type": chunk[2],
        "segments_left": chunk[3],
    }

    # If this is not routing type 4 (SRH), we stop here and return what we have.
    if chunk[2] != SRH_ROUTING_TYPE:
        return header

    # For a real SRH there are three more fixed fields.
    last_entry = chunk[4]
    header["last_entry"] = last_entry
    header["flags"] = chunk[5]
    # struct.unpack reads the two bytes at positions 6 and 7 as one big-endian
    # 16-bit number (the "tag"). unpack returns a tuple, so we take item [0].
    header["tag"] = struct.unpack("!H", chunk[6:8])[0]

    # After the fixed part come the segments, each SEGMENT_LEN (16) bytes long.
    # There are (last_entry + 1) of them.
    segments = []
    segment_count = last_entry + 1
    for index in range(segment_count):
        start = SRH_FIXED_LEN + index * SEGMENT_LEN
        end = start + SEGMENT_LEN
        # Stop early if the data is shorter than the header claims.
        if end > len(chunk):
            break
        segment_bytes = chunk[start:end]
        segment_text = str(ipaddress.IPv6Address(segment_bytes))
        segments.append(segment_text)

    header["segment_list"] = segments
    return header


def _header_length(header_type, chunk):
    """Total number of bytes in one extension header."""
    # We need at least two bytes to read a length field.
    if len(chunk) < 2:
        return None
    # A fragment header is always 8 bytes.
    if header_type == FRAGMENT_HEADER:
        return 8
    # The authentication header measures its length in 4-byte units.
    if header_type == AUTH_HEADER:
        return (chunk[1] + 2) * 4
    # Every other extension header measures its length in 8-byte units.
    return (chunk[1] + 1) * 8


def read_ipv6_packet(packet):
    """The destination, routing header and upper-layer protocol of one packet.

    Returns None for anything that is not IPv6. A returned "srh" of None means
    the packet carried no routing header, which is itself a real observation.
    """
    # A valid IPv6 packet must be long enough, and its first nibble (top 4 bits
    # of the first byte) must be 6 (the IP version).
    if len(packet) < IP6_HEADER_LEN:
        return None
    ip_version = packet[0] >> 4
    if ip_version != 6:
        return None

    # The source address is the 16 bytes starting at offset 8.
    source_bytes = packet[8:24]
    source = str(ipaddress.IPv6Address(source_bytes))

    # The destination address is the 16 bytes starting at offset 24.
    destination_bytes = packet[IP6_DST_OFFSET:IP6_DST_OFFSET + SEGMENT_LEN]
    destination = str(ipaddress.IPv6Address(destination_bytes))

    # The first four bytes of the header hold the version, traffic class and
    # flow label packed together. Read them as one big-endian 32-bit number.
    first_word = struct.unpack("!I", packet[:4])[0]

    # The "next header" byte tells us what comes after the IPv6 header.
    next_header = packet[IP6_NEXT_HEADER_OFFSET]
    # Remember the original next-header value before we start walking the chain.
    ipv6_next_header = next_header

    # We now walk the chain of extension headers to find the routing header.
    offset = IP6_HEADER_LEN
    srh = None

    while next_header in EXTENSION_HEADERS and next_header != ESP_HEADER:
        chunk = packet[offset:]
        length = _header_length(next_header, chunk)

        # Stop if we cannot read a valid length, or the data is too short.
        if not length:
            break
        smallest_needed = length
        if SRH_FIXED_LEN < smallest_needed:
            smallest_needed = SRH_FIXED_LEN
        if len(chunk) < smallest_needed:
            break

        # If this is the routing header and we have not read one yet, parse it.
        if next_header == ROUTING_HEADER and srh is None:
            srh = parse_srh(chunk[:length])

        # Move on to the next header in the chain.
        next_header = chunk[0]
        offset = offset + length

    # Pull the traffic class and flow label out of the packed first word.
    traffic_class = (first_word >> 20) & 0xff
    flow_label = first_word & 0xfffff

    # The payload length is a 16-bit number at bytes 4 and 5.
    payload_length = struct.unpack("!H", packet[4:6])[0]

    result = {
        "source": source,
        "destination": destination,
        "traffic_class": traffic_class,
        "flow_label": flow_label,
        "payload_length": payload_length,
        "next_header": ipv6_next_header,
        "hop_limit": packet[7],
        "header_hex": packet[:IP6_HEADER_LEN].hex(),
        "srh": srh,
        "upper_protocol": next_header,
    }
    return result


def _srh_signature(observation):
    # Build a small tuple that uniquely describes the SRH of one packet.
    # (This helper is kept for compatibility with the original module.)
    srh = observation["srh"]
    if not srh:
        srh = {}

    segment_list = srh.get("segment_list")
    if not segment_list:
        segment_list = ()
    segment_tuple = tuple(segment_list)

    signature = (
        observation["destination"],
        srh.get("routing_type"),
        srh.get("segments_left"),
        srh.get("last_entry"),
        srh.get("flags"),
        srh.get("tag"),
        segment_tuple,
        observation["upper_protocol"],
    )
    return signature


def inspect_pcap(path):
    """Return one record per IPv6 packet, with no cross-packet inference."""
    packets = []
    metadata = {"pcap_format": "classic-pcap", "parse_status": "unread"}

    # Try to read the whole file. If we cannot, return empty results.
    try:
        raw = path.read_bytes()
    except OSError:
        return packets, metadata

    # A PCAP file must have at least a 24-byte global header.
    if len(raw) < 24:
        metadata["parse_status"] = "truncated-global-header"
        return packets, metadata

    # The first four bytes tell us the byte order (endianness).
    magic = raw[:4]
    if magic in PCAP_LE_MAGICS:
        endian = "<"
    elif magic in PCAP_BE_MAGICS:
        endian = ">"
    else:
        metadata["parse_status"] = "unsupported-pcap-format"
        return packets, metadata

    # Bytes 20 to 23 hold the link-layer type as a 32-bit number.
    linktype = struct.unpack(endian + "I", raw[20:24])[0]

    # Work out the timestamp resolution from the magic number.
    if magic in PCAP_NSEC_MAGICS:
        timestamp_resolution = "nanoseconds"
    else:
        timestamp_resolution = "microseconds"

    metadata["parse_status"] = "ok"
    metadata["link_type"] = linktype
    metadata["timestamp_resolution"] = timestamp_resolution
    metadata["pcap_sha256"] = hashlib.sha256(raw).hexdigest()

    # If we do not understand this link type, stop here.
    if linktype not in PCAP_LINKLAYER:
        metadata["parse_status"] = "unsupported-link-type"
        return packets, metadata

    # Look up where the IPv6 payload and the EtherType field sit for this type.
    link_offsets = PCAP_LINKLAYER[linktype]
    l2_len = link_offsets[0]
    ethertype_at = link_offsets[1]

    # Now walk through the file record by record. Each record has a 16-byte
    # header followed by the captured frame bytes.
    offset = 24
    end = len(raw)
    record_number = 0

    while offset + 16 <= end:
        record_number = record_number + 1

        # Read the 16-byte record header: 4 numbers each 32 bits wide.
        record_header = raw[offset:offset + 16]
        four_numbers = struct.unpack(endian + "IIII", record_header)
        ts_sec = four_numbers[0]
        ts_fraction = four_numbers[1]
        incl_len = four_numbers[2]
        orig_len = four_numbers[3]
        offset = offset + 16

        # Read the captured frame itself.
        frame = raw[offset:offset + incl_len]
        offset = offset + incl_len

        # Skip frames that are too short to hold an IPv6 header.
        if len(frame) < l2_len + IP6_HEADER_LEN:
            continue

        # Skip frames whose EtherType is not IPv6.
        ethertype_bytes = frame[ethertype_at:ethertype_at + 2]
        if ethertype_bytes != ETHERTYPE_IPV6:
            continue

        # Parse the IPv6 part of the frame (everything after the link layer).
        ipv6_part = frame[l2_len:]
        observation = read_ipv6_packet(ipv6_part)
        if observation is None:
            continue

        # Build the capture timestamp text. First the whole-seconds part as a
        # UTC time, then the fractional part with the right number of digits.
        moment = datetime.fromtimestamp(ts_sec, tz=timezone.utc)
        stamp = moment.strftime("%Y-%m-%dT%H:%M:%S")
        if magic in PCAP_NSEC_MAGICS:
            fraction_width = 9
        else:
            fraction_width = 6
        fraction_text = str(ts_fraction).zfill(fraction_width)
        timestamp = stamp + "." + fraction_text + "Z"

        one_packet = {
            "packet_number": record_number,
            "capture_timestamp": timestamp,
            "captured_frame_length": incl_len,
            "original_frame_length": orig_len,
            "ipv6": observation,
        }
        packets.append(one_packet)

    return packets, metadata


class CaptureInterface:
    """A single unique capture destination."""

    def __init__(self, node, interface):
        self.node = node
        self.interface = interface

    # "point" is the node and interface joined with a colon, e.g. "r1:eth0".
    @property
    def point(self):
        return self.node + ":" + self.interface

    # "filename" is the name of the pcap file for this interface.
    @property
    def filename(self):
        return self.node + "_" + self.interface + ".pcap"


class CaptureRecord:
    """What was recorded at one capture interface.

    Purely factual: whether a file came back, how many IPv6 packets it held,
    which destination addresses they carried, and what routing header they
    carried it under. Zero packets is a measurement, not a failure.
    """

    def __init__(self, interface, container_name, output_path):
        self.interface = interface
        self.container_name = container_name
        self.output_path = output_path
        self.started = False
        self.auto_stopped = False
        self.file_created = False
        self.packet_count = 0
        self.dst_addrs = {}
        self.srh = {}
        self.packets = []
        self.pcap_metadata = {}
        self.error = None


def cleanup_output_dir(output_dir):
    # Make sure the output folder exists, then delete any old pcap files in it.
    output_dir.mkdir(parents=True, exist_ok=True)
    for pcap_file in output_dir.glob("*.pcap"):
        pcap_file.unlink()


def preflight_capture_tooling():
    # Check that docker works and that the sidecar image has tcpdump inside it.
    run_command(["docker", "--version"], timeout=30)
    run_command(
        ["docker", "run", "--rm", SIDECAR_IMAGE, "which", "tcpdump"],
        timeout=120,
    )


class CaptureSession:
    """Owns sidecar-based tcpdump captures for a set of unique interfaces."""

    def __init__(self, lab_prefix, output_dir, interfaces):
        self.lab_prefix = lab_prefix
        self.output_dir = output_dir
        self.interfaces = interfaces
        self.records = {}

    def start(self):
        # For every interface we want to capture on, start one tcpdump sidecar
        # container that shares the network of the target node.
        for capture in self.interfaces:
            container_name = SIDECAR_PREFIX + capture.node + "-" + capture.interface

            output_file = self.output_dir / capture.filename
            record = CaptureRecord(
                interface=capture,
                container_name=container_name,
                output_path=output_file,
            )
            self.records[capture.point] = record

            # Remove any leftover sidecar with the same name, then make sure the
            # real target node container is running.
            run_command(["docker", "rm", "-f", container_name], check=False, timeout=30)
            ensure_container_running(self.lab_prefix + capture.node)

            # Start the tcpdump sidecar. It shares the network namespace of the
            # target node, listens on the chosen interface, and writes to a pcap
            # file inside the container. Our data-traffic filter is applied.
            network_argument = "container:" + self.lab_prefix + capture.node
            run_command(
                [
                    "docker",
                    "run",
                    "-d",
                    "--name",
                    container_name,
                    "--network",
                    network_argument,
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

        # Give the sidecars a moment to actually start capturing.
        time.sleep(2)

    def stop_and_collect(self):
        # First pass: ask each sidecar to stop. If it is running we send it an
        # interrupt signal; if it already stopped on its own we note that.
        for record in self.records.values():
            state = run_command(
                ["docker", "inspect", "-f", "{{.State.Running}}", record.container_name],
                timeout=30,
                check=False,
            )
            is_running = state.returncode == 0 and state.stdout.strip() == "true"
            if is_running:
                run_command(
                    ["docker", "kill", "-s", "INT", record.container_name],
                    timeout=30,
                    check=False,
                )
            else:
                record.auto_stopped = True

        # Second pass: wait for each sidecar to finish, then copy its pcap file
        # out of the container and onto our disk.
        for record in self.records.values():
            # Wait up to about 10 seconds (20 tries, half a second each) for the
            # container to stop running.
            for _try in range(20):
                state = run_command(
                    ["docker", "inspect", "-f", "{{.State.Running}}", record.container_name],
                    timeout=30,
                    check=False,
                )
                stopped = state.returncode != 0 or state.stdout.strip() == "false"
                if stopped:
                    break
                time.sleep(0.5)

            # Copy the capture file out of the container.
            source_in_container = record.container_name + ":/cap.pcap"
            cp_result = run_command(
                ["docker", "cp", source_in_container, str(record.output_path)],
                timeout=120,
                check=False,
            )

            # Decide whether we really got a usable file. It must have been
            # copied successfully, must exist, and must be bigger than just an
            # empty 24-byte header.
            copy_ok = cp_result.returncode == 0
            file_exists = record.output_path.exists()
            big_enough = False
            if file_exists:
                big_enough = record.output_path.stat().st_size >= 24

            if copy_ok and file_exists and big_enough:
                record.file_created = True
            else:
                # Build a helpful error message from whatever docker told us.
                message = cp_result.stderr
                if not message:
                    message = cp_result.stdout
                message = message.strip()
                if not message:
                    message = "PCAP missing or contained only a file header"
                record.error = message

            # Remove the sidecar container now that we are done with it.
            run_command(
                ["docker", "rm", "-f", record.container_name],
                timeout=30,
                check=False,
            )

    def inspect_pcaps(self):
        """Read each PCAP once and retain one observation per IPv6 packet."""
        for record in self.records.values():
            # Skip any capture that never produced a file.
            if not record.file_created:
                continue

            # Parse the pcap file into a list of packet records plus metadata.
            record.packets, record.pcap_metadata = inspect_pcap(record.output_path)
            record.packet_count = len(record.packets)

            # Count how many packets went to each destination address.
            record.dst_addrs = {}
            for packet in record.packets:
                destination = packet["ipv6"]["destination"]
                if destination in record.dst_addrs:
                    record.dst_addrs[destination] = record.dst_addrs[destination] + 1
                else:
                    record.dst_addrs[destination] = 1

            # Count how many packets carried an SRH and how many did not.
            with_srh = 0
            without_srh = 0
            for packet in record.packets:
                if packet["ipv6"]["srh"]:
                    with_srh = with_srh + 1
                else:
                    without_srh = without_srh + 1

            record.srh = {
                "packets_examined": record.packet_count,
                "with_srh": with_srh,
                "without_srh": without_srh,
            }

            logging.debug(
                "%s: %d packets, %d distinct destinations, %d carrying an SRH",
                record.interface.point,
                record.packet_count,
                len(record.dst_addrs),
                with_srh,
            )


# --------------------------------------------------------------------------
# Routing state
# --------------------------------------------------------------------------

# `ip -6 route` prints a seg6local route as a flat list of keywords. We read the
# keywords rather than the behaviour names, so whatever the dataplane installed
# comes back as whatever it calls itself, and the raw line is always kept.
SEG6_ENCAPSULATIONS = ("seg6local", "seg6 ")
LOCALSID_KEYWORDS = (
    "action", "lblen", "nflen", "table", "vrftable", "nh4", "nh6",
    "iif", "oif", "dev", "srh", "count", "mode",
)
LOCALSID_LIST_KEYWORDS = ("flavors", "segs")
ROUTE_KEYWORDS = frozenset(
    LOCALSID_KEYWORDS + LOCALSID_LIST_KEYWORDS
    + ("encap", "proto", "metric", "pref", "nhid", "via", "weight", "scope", "src")
)


class RoutingStateRecord:
    """The forwarding state one node reported, as it reported it.

    `collected` says whether the node answered at all. Nothing here judges the
    state: a node with no local SIDs installed is recorded as exactly that.
    """

    def __init__(self, node, collected=False, localsids=None, lookups=None, error=None):
        self.node = node
        self.collected = collected
        # We create new empty lists here instead of sharing one default list.
        if localsids is None:
            localsids = []
        if lookups is None:
            lookups = []
        self.localsids = localsids
        self.lookups = lookups
        self.error = error


def parse_localsid_route(line):
    """One `ip -6 route` line carrying an SRv6 encapsulation, read by keyword."""
    tokens = line.split()
    entry = {"prefix": tokens[0]}

    index = 1
    while index < len(tokens):
        token = tokens[index]

        # A simple keyword is followed by exactly one value.
        if token in LOCALSID_KEYWORDS and index + 1 < len(tokens):
            entry[token] = tokens[index + 1]
            index = index + 2

        # A list keyword is followed by several values until the next keyword.
        elif token in LOCALSID_LIST_KEYWORDS:
            values = []
            index = index + 1
            while index < len(tokens) and tokens[index] not in ROUTE_KEYWORDS:
                current = tokens[index]
                # In "segs 1 [ a b ]" the count and the brackets are just syntax,
                # not real values, so we skip them and keep only the segments.
                is_bracket = current in ("[", "]")
                is_number = current.isdigit()
                if not is_bracket and not is_number:
                    values.append(current)
                index = index + 1
            entry[token] = values

        # Anything else we just skip over.
        else:
            index = index + 1

    entry["raw"] = line.strip()
    return entry


def collect_routing_state(lab_prefix, targets):
    """The SRv6 local SIDs and forwarding decisions on each instrumented node.

    For each node we ask two questions of the dataplane: which local SIDs it has
    installed, and where it would send each address this experiment uses. A node
    that cannot be reached is recorded as not collected, and the run continues.
    """
    records = {}

    for node in targets:
        addresses = targets[node]
        record = RoutingStateRecord(node=node)
        container = lab_prefix + node

        # Ask the node for its full IPv6 routing table.
        listing = run_command(
            ["docker", "exec", container, "ip", "-6", "route", "show", "table", "all"],
            timeout=60,
            check=False,
        )

        # If that failed, record the error and move on to the next node.
        if listing.returncode != 0:
            message = listing.stderr
            if not message:
                message = listing.stdout
            message = message.strip()
            if not message:
                message = "route listing failed"
            record.error = message
            records[node] = record
            continue

        record.collected = True

        # Keep only the routing-table lines that describe an SRv6 encapsulation.
        local_sid_entries = []
        for line in listing.stdout.splitlines():
            is_srv6_line = False
            for marker in SEG6_ENCAPSULATIONS:
                if marker in line:
                    is_srv6_line = True
                    break
            if is_srv6_line:
                local_sid_entries.append(parse_localsid_route(line))
        record.localsids = local_sid_entries

        # For every address of interest, ask the node how it would route it.
        for address in addresses:
            lookup = run_command(
                ["docker", "exec", container, "ip", "-6", "route", "get", address],
                timeout=60,
                check=False,
            )
            resolved = lookup.returncode == 0 and bool(lookup.stdout.strip())
            if resolved:
                result_text = lookup.stdout.strip()
            else:
                result_text = lookup.stderr.strip()
            if not result_text:
                result_text = None

            record.lookups.append({
                "address": address,
                "resolved": resolved,
                "result": result_text,
            })

        logging.debug(
            "%s: %d local SID(s), %d address lookup(s)",
            node,
            len(record.localsids),
            len(record.lookups),
        )
        records[node] = record

    return records