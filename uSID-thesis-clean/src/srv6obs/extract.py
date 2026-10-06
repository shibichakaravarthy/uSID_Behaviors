"""Stage 9: packet parsing and normalization (docs/NEW_METHODOLOGY.md, step 9).

Turns each raw packet capture (`raw/pcaps/*.pcap`) into one canonical,
human-inspectable per-frame observation dataset (`derived/frames.jsonl`).
Every frame in every capture gets a record — not just the ones that look
interesting — so the dataset preserves the capture's own evidence
provenance rather than a curated subset of it.

Each record is built twice, independently: once via scapy's packet
dissection, once via a byte-level struct parser written in this module that
does not call into scapy's dissectors at all. Where the two disagree on a
field, both values are kept and the field is marked unreliable — never
silently resolved to one reader's answer. `derived/extraction_check.json`
aggregates that agreement across the whole run.

This module does NOT:
- infer which node executed a behaviour (step 11, `events.py`);
- reconstruct an execution event, or decide what a change means;
- open anything under `expected/` — nothing here compares a value to a
  prediction, only to the same packet's bytes read a second way.

The one piece of interpretation performed is mechanical: splitting a
uSID/NEXT-CSID address into its 16-bit micro-SID groups, using the locator
geometry `catalogue/sid_allocation.yaml` declares (established knowledge,
read the same way every other stage reads the catalogue). It records the raw
groups and where the trailing zero group begins; it makes no claim about
which group is "active" or what behaviour it names — that is reconstruction,
not extraction.
"""

from __future__ import annotations

import argparse
import datetime
import ipaddress
import json
import struct
from pathlib import Path
from typing import Any

import yaml
from scapy.layers.inet6 import IPv6, IPv6ExtHdrSegmentRouting
from scapy.layers.l2 import Ether
from scapy.packet import NoPayload
from scapy.utils import RawPcapReader

from srv6obs import probe
from srv6obs.evidence import sha256_bytes, sha256_file

REPO_ROOT = Path(__file__).resolve().parents[2]

ETHERTYPE_IPV6 = 0x86DD
ETHERTYPE_VLAN = 0x8100
SRH_ROUTING_TYPE = 4
EXTENSION_HEADERS = {0, 43, 44, 51, 60, 135}  # Hop-by-Hop, Routing, Fragment, AH, DestOpts, Mobility

IPV6_NEXT_HEADER_NAMES = {
    0: "Hop-by-Hop Options",
    6: "TCP",
    17: "UDP",
    41: "IPv6-in-IPv6",
    43: "Routing",
    44: "Fragment",
    51: "Authentication",
    58: "ICMPv6",
    59: "No Next Header",
    60: "Destination Options",
}

# Fields compared between the two independent readers, per §4.10.4.
CROSS_CHECKED_FIELDS = [
    "ipv6.source", "ipv6.destination", "ipv6.hop_limit", "ipv6.payload_length",
    "ipv6.next_header", "srh_present", "srh.header_ext_len_units",
    "srh.segments_left", "srh.last_entry", "srh.flags", "srh.tag", "srh.segment_list",
    "srh.next_header", "encapsulation.present", "encapsulation.layers",
    "icmpv6_present", "icmpv6.type", "icmpv6.code", "icmpv6.identifier", "icmpv6.sequence",
    "icmpv6.payload_sha256", "icmpv6.payload_hex",
]

ICMPV6_ECHO_TYPES = {128: "Echo Request", 129: "Echo Reply"}

#: How many bytes of an ICMPv6 payload are kept verbatim on a frame record.
#: The controlled probe's payload is 56 bytes (probe.DEFAULT_PAYLOAD_BYTES), so
#: this holds every probe payload whole and the fingerprint check is exact. The
#: cap exists for the other ICMPv6 messages a domain-wide capture meets — an
#: error message quoting a large packet would otherwise be copied into the
#: dataset in full. ``payload_truncated`` states when it bit, and
#: ``payload_sha256`` always covers the WHOLE payload regardless.
PAYLOAD_BYTES_RETAINED = 256


def load_usid_geometry(run_dir: Path | None = None,
                        repo_root: Path = REPO_ROOT) -> dict[str, Any]:
    """The uSID/NEXT-CSID locator geometry, as declared in the catalogue.

    Established knowledge (§4.1) — read, never computed from a capture. It is
    read from the *run's own* frozen copy (``inputs/catalogue/``) whenever one
    exists, so extracting an archived run twelve months later reproduces the
    decomposition that run declared, not whatever the working tree says today
    (§4.10.3: a run is interpretable from its stored artefacts). The source
    actually used is returned alongside the geometry and recorded in every
    frame's carrier decomposition, because §4.6 requires every reported
    decomposition to state the lblen/nflen values applied.
    """
    candidates = []
    if run_dir is not None:
        candidates.append(run_dir / "inputs" / "catalogue" / "sid_allocation.yaml")
    candidates.append(repo_root / "catalogue" / "sid_allocation.yaml")
    for path in candidates:
        if path.is_file():
            allocation = yaml.safe_load(path.read_text())
            usid = allocation["representations"]["usid"]
            return {
                "locator_block": usid["locator_block"],
                "node_len": usid["node_len"],
                "function_len": usid["function_len"],
                "source": str(path.relative_to(run_dir)) if run_dir is not None and path.is_relative_to(run_dir) else str(path),
            }
    raise FileNotFoundError(
        "no sid_allocation.yaml found in the run's frozen inputs or in the working tree"
    )


def micro_sid_groups(address: str, geometry: dict[str, Any]) -> dict[str, Any] | None:
    """Mechanically split *address* into its 16-bit groups under the declared
    locator block. Returns ``None`` if the address does not fall under that
    block at all (not a uSID/NEXT-CSID address in this deployment)."""
    network = ipaddress.ip_network(geometry["locator_block"])
    try:
        addr = ipaddress.IPv6Address(address)
    except ValueError:
        return None
    if addr not in network:
        return None
    if geometry["node_len"] != 16 or geometry["function_len"] != 16:
        # This deployment's geometry is 16/16 (§4.4); a different geometry
        # would need a different group width, not assumed here.
        return {
            "locator_block": geometry["locator_block"],
            "node_len": geometry["node_len"],
            "function_len": geometry["function_len"],
            "geometry_source": geometry.get("source"),
            "raw_groups": None,
            "active_groups": None,
            "note": "group width other than 16 bits is not decomposed by this extractor",
        }
    block_bits = network.prefixlen
    total_bits = 128
    remainder_bits = total_bits - block_bits
    group_count = remainder_bits // 16
    packed = int(addr)
    remainder = packed & ((1 << remainder_bits) - 1)
    raw_groups = []
    for i in range(group_count):
        shift = (group_count - 1 - i) * 16
        raw_groups.append(f"{(remainder >> shift) & 0xFFFF:04x}")
    active_groups: list[str] = []
    for group in raw_groups:
        if group == "0000":
            break
        active_groups.append(group)
    return {
        "locator_block": geometry["locator_block"],
        "node_len": geometry["node_len"],
        "function_len": geometry["function_len"],
        "geometry_source": geometry.get("source"),
        "raw_groups": raw_groups,
        "active_groups": active_groups,
        "carrier_slots_used": len(active_groups),
    }


def _payload_view(payload: bytes) -> dict[str, Any]:
    """The retained bytes of an ICMPv6 payload, as both readers record them.

    One function, called by both, so the two independent readers cannot differ
    on how much they keep or how they render it — which is what makes
    ``icmpv6.payload_hex`` usable as a cross-checked field.
    """
    retained = payload[:PAYLOAD_BYTES_RETAINED]
    return {
        "payload_length": len(payload),
        "payload_hex": retained.hex(),
        "payload_bytes_retained": len(retained),
        "payload_truncated": len(payload) > len(retained),
    }


def _wire_layers(pkt: Any) -> list[Any]:
    """The layers scapy dissected that are actually ON THE WIRE, in order.

    Walks the payload chain rather than searching the whole layer tree.
    ``Packet.getlayer()`` descends into a layer's *fields* as well as its
    payload, and several ICMPv6 message types carry a copy of the packet that
    triggered them inside such a field: RFC 4443's error messages (Destination
    Unreachable, Packet Too Big, Time Exceeded, Parameter Problem) quote "as
    much of the invoking packet as possible", and RFC 4861's Redirect carries
    the same thing in its Redirected Header option. Those quoted headers were
    never transmitted in this frame; reading them as if they were reports one
    node's control-plane message about a packet as a data-plane observation of
    that packet. Walking the payload chain leaves the quoted copy where it
    belongs — inside the ICMPv6 body — and is what the manual reader's
    header-chain walk sees too.
    """
    layers = []
    layer = pkt
    while layer is not None and not isinstance(layer, NoPayload):
        layers.append(layer)
        layer = layer.payload
    return layers


def _scapy_read(raw: bytes) -> dict[str, Any]:
    """Reader 1: scapy's own dissectors."""
    record: dict[str, Any] = {
        "parse_error": None, "ipv6_present": False, "srh_present": False,
        "encapsulation": {"present": False, "layers": []},
        "icmpv6_present": False, "icmpv6": None,
    }
    try:
        pkt = Ether(raw)
    except Exception as exc:  # noqa: BLE001 - record, never raise past a stage 7 frame
        record["parse_error"] = f"scapy Ether(): {exc}"
        return record
    record["link_layer"] = {
        "src_mac": pkt.src if hasattr(pkt, "src") else None,
        "dst_mac": pkt.dst if hasattr(pkt, "dst") else None,
        "ethertype": f"0x{pkt.type:04x}" if hasattr(pkt, "type") else None,
    }
    wire = _wire_layers(pkt)
    ipv6_on_wire = [layer for layer in wire if isinstance(layer, IPv6)]
    ipv6 = ipv6_on_wire[0] if ipv6_on_wire else None
    if ipv6 is None:
        return record
    record["ipv6_present"] = True
    record["ipv6"] = {
        "source": ipv6.src,
        "destination": ipv6.dst,
        "hop_limit": ipv6.hlim,
        "payload_length": ipv6.plen,
        "next_header": ipv6.nh,
        "next_header_name": IPV6_NEXT_HEADER_NAMES.get(ipv6.nh, str(ipv6.nh)),
    }
    srh = next((layer for layer in wire
                if isinstance(layer, IPv6ExtHdrSegmentRouting)), None)
    if srh is not None:
        # scapy exposes the SRH flags byte as five separate bit fields rather
        # than one integer; reassemble it so it is directly comparable to the
        # manual parser's single-byte read of the same wire position.
        flags_byte = (
            (srh.unused1 << 7) | (srh.protected << 6) | (srh.oam << 5)
            | (srh.alert << 4) | (srh.hmac << 3) | (srh.unused2 & 0x7)
        )
        record["srh_present"] = True
        record["srh"] = {
            "header_ext_len_units": srh.len,
            "size_bytes": (srh.len + 1) * 8,
            "routing_type": srh.type,
            "segments_left": srh.segleft,
            "last_entry": srh.lastentry,
            "flags": flags_byte,
            "tag": srh.tag,
            "segment_list": list(srh.addresses),
            "next_header": srh.nh,
            "next_header_name": IPV6_NEXT_HEADER_NAMES.get(srh.nh, str(srh.nh)),
        }

    # Encapsulated inner IPv6 header(s) — H.Encaps carries the original
    # packet inside, past the SRH, rather than replacing its addresses.
    inner_layers = [{
        "source": inner.src,
        "destination": inner.dst,
        "hop_limit": inner.hlim,
        "payload_length": inner.plen,
        "next_header": inner.nh,
        "next_header_name": IPV6_NEXT_HEADER_NAMES.get(inner.nh, str(inner.nh)),
    } for inner in ipv6_on_wire[1:]]
    record["encapsulation"] = {"present": bool(inner_layers), "layers": inner_layers}

    upper = ipv6_on_wire[-1].payload
    if hasattr(upper, "type") and hasattr(upper, "code"):
        # bytes(upper) is the ICMPv6 header plus payload; the fixed header is
        # 8 bytes (type, code, checksum, then 4 bytes of type-specific data),
        # matching the manual parser's byte offsets exactly.
        upper_bytes = bytes(upper)
        record["icmpv6_present"] = True
        record["icmpv6"] = {
            "type": int(upper.type),
            "type_name": ICMPV6_ECHO_TYPES.get(int(upper.type), str(int(upper.type))),
            "code": int(upper.code),
            # Only an echo carries the identifier/sequence pair correlation
            # keys on. Other ICMPv6 types reuse those header bytes for
            # unrelated fields, and scapy names some of them `id`/`seq` too.
            "identifier": getattr(upper, "id", None) if int(upper.type) in ICMPV6_ECHO_TYPES else None,
            "sequence": getattr(upper, "seq", None) if int(upper.type) in ICMPV6_ECHO_TYPES else None,
            "payload_sha256": sha256_bytes(upper_bytes[8:]) if len(upper_bytes) > 8 else None,
            # The payload bytes themselves, so the embedded probe fingerprint can
            # be read and checked without going back to the pcap. Never modified.
            **_payload_view(upper_bytes[8:] if len(upper_bytes) > 8 else b""),
        }
    else:
        record["icmpv6_present"] = False
        record["icmpv6"] = None
    return record


def _walk_extension_headers(raw: bytes, offset: int, next_header: int) -> tuple[dict[str, Any] | None, int, int]:
    """Walk one IPv6 header's extension-header chain, byte by byte.

    Returns ``(srh_or_none, header_after_chain, offset_after_chain)``. Does
    not stop at the SRH — a program may carry further extension headers, or
    an encapsulated inner packet, after it."""
    srh = None
    cursor = offset
    current_header = next_header
    while current_header in EXTENSION_HEADERS and cursor < len(raw):
        if current_header == 44:  # Fragment header: fixed 8 bytes, no hdr_ext_len
            if len(raw) < cursor + 8:
                break
            nh = raw[cursor]
            cursor += 8
            current_header = nh
            continue
        if len(raw) < cursor + 2:
            break
        nh = raw[cursor]
        hdr_ext_len_units = raw[cursor + 1]
        ext_len_bytes = (hdr_ext_len_units + 1) * 8
        if len(raw) < cursor + ext_len_bytes:
            break
        if current_header == 43 and srh is None:  # Routing header
            routing_type = raw[cursor + 2]
            if routing_type == SRH_ROUTING_TYPE:
                segments_left = raw[cursor + 3]
                last_entry = raw[cursor + 4]
                flags = raw[cursor + 5]
                tag = struct.unpack("!H", raw[cursor + 6:cursor + 8])[0]
                segment_count = last_entry + 1
                addrs = []
                for i in range(segment_count):
                    start = cursor + 8 + i * 16
                    addrs.append(str(ipaddress.IPv6Address(raw[start:start + 16])))
                srh = {
                    "header_ext_len_units": hdr_ext_len_units,
                    "size_bytes": ext_len_bytes,
                    "routing_type": routing_type,
                    "segments_left": segments_left,
                    "last_entry": last_entry,
                    "flags": flags,
                    "tag": tag,
                    "segment_list": addrs,
                    "next_header": nh,
                    "next_header_name": IPV6_NEXT_HEADER_NAMES.get(nh, str(nh)),
                }
        cursor += ext_len_bytes
        current_header = nh
    return srh, current_header, cursor


def _manual_read(raw: bytes) -> dict[str, Any]:
    """Reader 2: a byte-level struct parser, written independently of scapy's
    dissectors. Walks the Ethernet/IPv6/extension-header chain directly."""
    record: dict[str, Any] = {
        "parse_error": None, "ipv6_present": False, "srh_present": False,
        "encapsulation": {"present": False, "layers": []},
        "icmpv6_present": False, "icmpv6": None,
    }
    try:
        if len(raw) < 14:
            raise ValueError("frame shorter than an Ethernet header")
        dst_mac, src_mac, ethertype = struct.unpack("!6s6sH", raw[0:14])
        offset = 14
        if ethertype == ETHERTYPE_VLAN:
            if len(raw) < 18:
                raise ValueError("frame shorter than a VLAN-tagged Ethernet header")
            ethertype = struct.unpack("!H", raw[16:18])[0]
            offset = 18
        record["link_layer"] = {
            "src_mac": ":".join(f"{b:02x}" for b in src_mac),
            "dst_mac": ":".join(f"{b:02x}" for b in dst_mac),
            "ethertype": f"0x{ethertype:04x}",
        }
        if ethertype != ETHERTYPE_IPV6:
            return record
        if len(raw) < offset + 40:
            raise ValueError("frame shorter than a fixed IPv6 header")
        ver_class_flow, payload_len, next_header, hop_limit, src_bytes, dst_bytes = struct.unpack(
            "!IHBB16s16s", raw[offset:offset + 40]
        )
        version = ver_class_flow >> 28
        if version != 6:
            raise ValueError(f"IPv6 version field is {version}, not 6")
        record["ipv6_present"] = True
        record["ipv6"] = {
            "source": str(ipaddress.IPv6Address(src_bytes)),
            "destination": str(ipaddress.IPv6Address(dst_bytes)),
            "hop_limit": hop_limit,
            "payload_length": payload_len,
            "next_header": next_header,
            "next_header_name": IPV6_NEXT_HEADER_NAMES.get(next_header, str(next_header)),
        }
        srh, current_header, cursor = _walk_extension_headers(raw, offset + 40, next_header)
        if srh is not None:
            record["srh_present"] = True
            record["srh"] = srh

        inner_layers = []
        while current_header == 41 and len(raw) >= cursor + 40:  # IPv6-in-IPv6
            (_, i_payload_len, i_next_header, i_hop_limit,
             i_src_bytes, i_dst_bytes) = struct.unpack("!IHBB16s16s", raw[cursor:cursor + 40])
            inner_layers.append({
                "source": str(ipaddress.IPv6Address(i_src_bytes)),
                "destination": str(ipaddress.IPv6Address(i_dst_bytes)),
                "hop_limit": i_hop_limit,
                "payload_length": i_payload_len,
                "next_header": i_next_header,
                "next_header_name": IPV6_NEXT_HEADER_NAMES.get(i_next_header, str(i_next_header)),
            })
            cursor += 40
            _, current_header, cursor = _walk_extension_headers(raw, cursor, i_next_header)
        record["encapsulation"] = {"present": bool(inner_layers), "layers": inner_layers}

        if current_header == 58 and len(raw) >= cursor + 4:  # ICMPv6
            icmpv6_type, icmpv6_code = raw[cursor], raw[cursor + 1]
            identifier = sequence = None
            if icmpv6_type in ICMPV6_ECHO_TYPES and len(raw) >= cursor + 8:
                identifier, sequence = struct.unpack("!HH", raw[cursor + 4:cursor + 8])
            # Bounded by the immediately enclosing IPv6 header's payload
            # length, so the hash covers exactly the ICMPv6 payload and not
            # link-layer padding — the same bytes scapy's dissector sees.
            enclosing_payload_length = inner_layers[-1]["payload_length"] if inner_layers else payload_len
            data_end = min(cursor + enclosing_payload_length, len(raw))
            payload_sha256 = sha256_bytes(raw[cursor + 8:data_end]) if data_end > cursor + 8 else None
            record["icmpv6_present"] = True
            payload_bytes = raw[cursor + 8:data_end] if data_end > cursor + 8 else b""
            record["icmpv6"] = {
                "type": icmpv6_type,
                "type_name": ICMPV6_ECHO_TYPES.get(icmpv6_type, str(icmpv6_type)),
                "code": icmpv6_code,
                "identifier": identifier,
                "sequence": sequence,
                "payload_sha256": payload_sha256,
                **_payload_view(payload_bytes),
            }
    except Exception as exc:  # noqa: BLE001 - record, never raise past a stage 7 frame
        record["parse_error"] = f"manual parser: {exc}"
    return record


def _get(record: dict[str, Any], dotted: str) -> Any:
    node: Any = record
    for part in dotted.split("."):
        if not isinstance(node, dict) or part not in node:
            return None
        node = node[part]
    return node


def _cross_check(scapy_record: dict[str, Any], manual_record: dict[str, Any]) -> dict[str, Any]:
    disagreements = []
    for field_name in CROSS_CHECKED_FIELDS:
        a, b = _get(scapy_record, field_name), _get(manual_record, field_name)
        if a != b:
            disagreements.append({"field": field_name, "scapy": a, "manual": b})
    status = "not_checked" if (scapy_record.get("parse_error") or manual_record.get("parse_error")) else (
        "disagree" if disagreements else "agree"
    )
    return {"status": status, "fields_disagreeing": disagreements}


def read_capture_records(run_dir: Path) -> dict[str, Any]:
    """The run's own list of what it captured.

    ``capture_manifest.json`` is the authoritative record and is read first.
    Runs archived before the manifest existed carry ``index.json`` instead, and
    are read from that — an archived run must stay re-extractable from the
    artefacts it actually has, so the older file is a fallback and not a
    duplicate that both are kept in step.

    The pcap directory is deliberately NOT globbed. Enumerating a list that
    states what was *planned and produced* is what makes a missing capture
    visible as an absence; enumerating the files that happen to be present can
    only ever find what is there.
    """
    manifest_path = run_dir / "raw" / "pcaps" / "capture_manifest.json"
    if manifest_path.is_file():
        return json.loads(manifest_path.read_text())
    legacy_path = run_dir / "raw" / "pcaps" / "index.json"
    if legacy_path.is_file():
        return json.loads(legacy_path.read_text())
    raise FileNotFoundError(
        f"{run_dir}: neither raw/pcaps/capture_manifest.json nor raw/pcaps/index.json "
        "exists, so the run does not state what it captured"
    )


def extract_capture(capture_meta: dict[str, Any], run_dir: Path, run_id: str,
                     geometry: dict[str, Any]) -> list[dict[str, Any]]:
    """Extract every frame of one capture into canonical frame records."""
    pcap_path = run_dir / capture_meta["file"]
    capture_sha256 = sha256_file(pcap_path)
    records: list[dict[str, Any]] = []
    for frame_number, (raw, pkt_metadata) in enumerate(RawPcapReader(str(pcap_path)), start=1):
        timestamp_epoch = pkt_metadata.sec + pkt_metadata.usec / 1_000_000
        timestamp_iso = datetime.datetime.fromtimestamp(
            timestamp_epoch, tz=datetime.timezone.utc
        ).isoformat()

        scapy_record = _scapy_read(bytes(raw))
        manual_record = _manual_read(bytes(raw))
        reliability = _cross_check(scapy_record, manual_record)

        # Canonical value: prefer whichever reader parsed cleanly; if both did
        # and disagree, keep both under `reliability` rather than picking one.
        canonical = scapy_record if not scapy_record.get("parse_error") else manual_record

        usid_state = None
        if canonical.get("ipv6_present"):
            usid_state = {
                "destination": micro_sid_groups(canonical["ipv6"]["destination"], geometry),
                "source": micro_sid_groups(canonical["ipv6"]["source"], geometry),
            }
            if canonical.get("srh_present"):
                usid_state["segment_list"] = [
                    micro_sid_groups(seg, geometry) for seg in canonical["srh"]["segment_list"]
                ]

        record = {
            "schema": "frame-record-v1",
            "run_id": run_id,
            "observation_point": {
                "node": capture_meta.get("node"),
                "interface": capture_meta.get("interface"),
                # Laboratory-derived, from the capture manifest. ``None`` for a
                # run archived before the manifest carried it.
                "interface_role": capture_meta.get("interface_role"),
                "capture_file": capture_meta["file"],
                "capture_file_sha256": capture_sha256,
            },
            "frame_number": frame_number,
            "frame_timestamp": timestamp_iso,
            "frame_timestamp_epoch": timestamp_epoch,
            "frame_length_captured": len(raw),
            "frame_length_on_wire": getattr(pkt_metadata, "wirelen", None),
            "frame_sha256": sha256_bytes(bytes(raw)),
            "link_layer": canonical.get("link_layer"),
            "ipv6_present": canonical.get("ipv6_present", False),
            "ipv6": canonical.get("ipv6"),
            "srh_present": canonical.get("srh_present", False),
            "srh": canonical.get("srh"),
            "encapsulation": canonical.get("encapsulation", {"present": False, "layers": []}),
            "icmpv6_present": canonical.get("icmpv6_present", False),
            "icmpv6": canonical.get("icmpv6"),
            # The controlled-probe fingerprint, read out of the payload bytes
            # above by the one module that owns the format. Identity only: no
            # field of this block is ever read as evidence that a behaviour
            # executed (srv6obs.probe, "what the fingerprint is for").
            "probe": probe.read_frame(canonical.get("icmpv6")),
            "usid_carrier_state": usid_state,
            "reliability": {
                **reliability,
                "scapy_parse_error": scapy_record.get("parse_error"),
                "manual_parse_error": manual_record.get("parse_error"),
            },
        }
        records.append(record)
    return records


def extract_run(run_dir: Path) -> dict[str, Any]:
    """Extract every capture recorded in ``raw/pcaps/index.json`` into one
    canonical ``derived/frames.jsonl``, plus an extraction-agreement report."""
    run_dir = run_dir.resolve()
    run_yaml = yaml.safe_load((run_dir / "run.yaml").read_text())
    run_id = run_yaml["run_id"]
    index = read_capture_records(run_dir)
    geometry = load_usid_geometry(run_dir)

    derived_dir = run_dir / "derived"
    derived_dir.mkdir(parents=True, exist_ok=True)
    frames_path = derived_dir / "frames.jsonl"

    all_records: list[dict[str, Any]] = []
    for capture_meta in index["captures"]:
        all_records.extend(extract_capture(capture_meta, run_dir, run_id, geometry))

    with frames_path.open("w") as handle:
        for record in all_records:
            handle.write(json.dumps(record, sort_keys=False) + "\n")

    field_agreement: dict[str, dict[str, int]] = {
        f: {"agree": 0, "disagree": 0, "not_checked": 0} for f in CROSS_CHECKED_FIELDS
    }
    frame_status_counts = {"agree": 0, "disagree": 0, "not_checked": 0}
    for record in all_records:
        rel = record["reliability"]
        frame_status_counts[rel["status"]] += 1
        disagreeing = {d["field"] for d in rel["fields_disagreeing"]}
        for f in CROSS_CHECKED_FIELDS:
            if rel["status"] == "not_checked":
                field_agreement[f]["not_checked"] += 1
            elif f in disagreeing:
                field_agreement[f]["disagree"] += 1
            else:
                field_agreement[f]["agree"] += 1

    extraction_check = {
        "schema": "extraction-check-v1",
        "run_id": run_id,
        "total_frames": len(all_records),
        "carrier_geometry": geometry,
        "frame_status_counts": frame_status_counts,
        "field_agreement": field_agreement,
        "note": (
            "A field the two readers disagree on is recorded as unreliable in "
            "frames.jsonl (both values kept under `reliability`), never dropped "
            "or silently resolved to one reader's answer (§4.10.4)."
        ),
    }
    (derived_dir / "extraction_check.json").write_text(json.dumps(extraction_check, indent=2) + "\n")

    return {
        "run_id": run_id,
        "frames_written": len(all_records),
        "frames_path": str(frames_path),
        "extraction_check_path": str(derived_dir / "extraction_check.json"),
        "frame_status_counts": frame_status_counts,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_dir", type=Path, help="a run directory produced by srv6obs.run (stages 1-6)")
    args = parser.parse_args()
    summary = extract_run(args.run_dir)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
