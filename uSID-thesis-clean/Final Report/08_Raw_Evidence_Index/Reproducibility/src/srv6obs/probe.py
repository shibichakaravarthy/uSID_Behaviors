"""The controlled probe: its fingerprint format, its identity, and its manifest.

One module owns the wire format of an experimental probe payload, the canonical
``PacketID`` derived from it, and the manifest the generator writes before it
sends anything. Encoder and decoder sit side by side here so a format change
cannot land on one side only, and the in-node generator never encodes: it is
handed already-encoded bytes (``observe.generate_traffic``), so the bytes on the
wire are always the bytes ``encode_payload`` produced.

WHAT THE FINGERPRINT IS FOR
---------------------------
Packet **correlation**, and nothing else. A frame carrying a known fingerprint
proves the observation belongs to this controlled experiment and states which
probe it is. It proves nothing about SRv6 execution: that evidence comes from
the packet's own observable state — destination address, Segments Left, SRH
presence and size, uSID carrier state, hop limit, length — read by
``extract.py`` and graded by ``core.evidence``. The two are kept apart on
purpose, and no field here is ever read as a behaviour fact.

WHERE IT LIVES, AND WHERE IT MUST NOT
-------------------------------------
Inside the ICMPv6 Echo payload, which the SRv6 data plane does not touch: an
SR-capable node rewrites the outer header, pushes or pops an SRH, decrements
Segments Left and forwards; it does not read or alter the transport payload.
The identifier is therefore *carried* by the packet under test rather than
*added* to the program under test. Nothing here writes to the IPv6 destination
address, the source address, the segment list, Segments Left, the uSID carrier,
the hop limit, or any local SID configuration — those are the execution state
being observed and must stay authentic (requirement §12, §23).

THE PAYLOAD
-----------
A fixed 28-byte header followed by a deterministic pattern to the declared
payload size::

    offset  size  field            encoding
    ------  ----  ---------------  ----------------------------------------
      0      7    MAGIC            b"SRV6OBS", ASCII
      7      1    VERSION          uint8, currently 1
      8      4    EXPERIMENT_ID    ASCII, space-padded ("EXP1")
     12      4    POLICY_ID        ASCII, space-padded ("P03 ")
     16      1    REPRESENTATION   ASCII, 'C' classic / 'U' uSID
     17      1    RESERVED         0x00
     18      2    RUN_NUMBER       uint16, big-endian
     20      4    PACKET_SEQUENCE  uint32, big-endian
     24      4    HEADER_CRC32     uint32, big-endian, over offsets 0..23
     28    n-28   PADDING          byte i of the payload = i & 0xFF

Every field is fixed-width, so the header is 28 bytes for **every** policy,
representation and run. A Classic probe and a uSID probe of the same declared
payload size are byte-length identical, which is what keeps observed packet
length usable as SRv6 evidence (§14, §15): the fingerprint contributes the same
constant to both sides of every comparison and is never part of the difference.

Because the padding is a pure function of the offset and the header is a pure
function of the identity, the **entire** payload is reproducible from the
decoded identity. ``verify_payload`` uses that: it re-encodes and compares byte
for byte, so a payload altered anywhere along the path is reported with the
offset at which it first differs. The observed bytes are never repaired.

WHAT IS NOT IN THE PAYLOAD
--------------------------
No timestamp. A timestamp is supporting evidence and cannot be an identity —
two probes can share one, and a clock can move. iputils' ping puts a struct
timeval in the first bytes of its payload; this format deliberately does not,
which is also why a probe payload is byte-identical across runs of the same
identity and a ping payload never is.
"""

from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass, replace
from typing import Any

#: Wire format version. Bump when the layout below changes; a decoder that
#: meets an unknown version says so rather than reading the bytes anyway.
FINGERPRINT_VERSION = 1
FINGERPRINT_FORMAT = "srv6obs-probe-v1"

MAGIC = b"SRV6OBS"
_HEADER_STRUCT = struct.Struct("!7sB4s4sccHI")   # 24 bytes, CRC'd
_CRC_STRUCT = struct.Struct("!I")                # 4 bytes
HEADER_SIZE = _HEADER_STRUCT.size + _CRC_STRUCT.size  # 28

#: The smallest payload that can carry a fingerprint at all.
MIN_PAYLOAD_BYTES = HEADER_SIZE

#: The payload size the thesis policies declare, and iputils ping's default, so
#: a fingerprinted run stays length-comparable with anything captured before
#: this module existed.
DEFAULT_PAYLOAD_BYTES = 56

#: ICMPv6 Echo header bytes, ahead of the payload. Stated here because §15 asks
#: for the base probe length to be recorded separately from the observed length.
ICMPV6_ECHO_HEADER_BYTES = 8
IPV6_HEADER_BYTES = 40

#: Representation <-> single-byte code. A representation absent from this table
#: is refused rather than abbreviated by a guess, because the byte is what a
#: reader uses to tell two conditions apart.
REPRESENTATION_CODES = {"classic": b"C", "usid": b"U"}
CODE_REPRESENTATIONS = {v: k for k, v in REPRESENTATION_CODES.items()}

#: The tag carried by a run that does not sit under an experiment directory.
#: Recorded explicitly, and reported by the decoder with
#: ``experiment_declared=False``, so such a run is never silently filed as EXP1.
EXPERIMENT_UNSET = "EXP0"

#: Direction markers for the logical probe identity (§13). The fingerprint of a
#: reply is byte-identical to the request's, because the responder echoes the
#: payload back; only the ICMPv6 type separates them, and it is what these come
#: from — never from which node saw the frame.
REQUEST = "REQ"
REPLY = "REP"
ICMPV6_ECHO_REQUEST = 128
ICMPV6_ECHO_REPLY = 129

#: Every fingerprint status a decoder can return. ``absent`` is the normal
#: answer for a frame that is not one of ours (control-plane ICMPv6, a ping
#: issued by hand); the other three describe a probe payload that arrived
#: damaged and are never repaired.
STATUS_PRESENT = "present"
STATUS_ABSENT = "absent"
STATUS_TRUNCATED = "truncated"
STATUS_CRC_MISMATCH = "crc_mismatch"
STATUS_UNKNOWN_VERSION = "unknown_version"

#: The correlation hierarchy this project applies, strongest first (§11).
#: Published as data so a record can state on what basis it was matched.
CORRELATION_HIERARCHY = (
    "probe.packet_id (embedded fingerprint, generator-authoritative)",
    "icmpv6.identifier",
    "icmpv6.sequence",
    "innermost_ipv6.source / innermost_ipv6.destination",
    "icmpv6.payload_sha256",
    "observation point (node/interface)",
    "capture timestamp (supporting evidence only, never an identity)",
)


class ProbeFormatError(ValueError):
    """A probe identity or payload size cannot be encoded as declared."""


# ---------------------------------------------------------------------------
# Identity
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ProbeIdentity:
    """Everything that names one experimental packet, before it is sent.

    The generator constructs this; nothing downstream reconstructs it from
    observed data. ``packet_id`` is a pure function of these fields, so the
    manifest and the payload cannot disagree about what a packet is called.
    """

    experiment: str
    policy_id: str
    representation: str
    run_number: int
    sequence: int

    def __post_init__(self) -> None:
        if len(self.experiment.strip()) > 4:
            raise ProbeFormatError(
                f"experiment tag {self.experiment!r} does not fit the 4-byte field")
        if len(self.policy_id.strip()) > 4:
            raise ProbeFormatError(
                f"policy id {self.policy_id!r} does not fit the 4-byte field")
        if self.representation not in REPRESENTATION_CODES:
            raise ProbeFormatError(
                f"representation {self.representation!r} has no declared code; "
                f"known: {sorted(REPRESENTATION_CODES)}"
            )
        if not 0 <= self.run_number <= 0xFFFF:
            raise ProbeFormatError(f"run number {self.run_number} does not fit uint16")
        if not 0 <= self.sequence <= 0xFFFFFFFF:
            raise ProbeFormatError(f"sequence {self.sequence} does not fit uint32")

    @property
    def packet_id(self) -> str:
        """The canonical PacketID, e.g. ``EXP1:P03:CLASSIC:R001:0042``."""
        return packet_id(self.experiment, self.policy_id, self.representation,
                         self.run_number, self.sequence)

    def logical_probe_id(self, direction: str) -> str:
        """``<PacketID>:REQ`` or ``<PacketID>:REP`` (§13)."""
        return logical_probe_id(self.packet_id, direction)

    def at_sequence(self, sequence: int) -> "ProbeIdentity":
        return replace(self, sequence=sequence)

    def as_record(self) -> dict[str, Any]:
        return {
            "experiment": self.experiment,
            "policy_id": self.policy_id,
            "representation": self.representation,
            "run_number": self.run_number,
            "packet_sequence": self.sequence,
            "packet_id": self.packet_id,
        }


def packet_id(experiment: str, policy_id: str, representation: str,
              run_number: int, sequence: int) -> str:
    """The canonical PacketID string. One definition, used everywhere."""
    return (f"{experiment.strip()}:{policy_id.strip()}:{representation.upper()}:"
            f"R{run_number:03d}:{sequence:04d}")


def logical_probe_id(pid: str, direction: str) -> str:
    """A PacketID plus its direction marker.

    A request and the reply it provokes carry the SAME fingerprint — the
    responder copies the payload back — so the PacketID alone would correlate
    the two as one packet. The direction marker keeps them apart (§13).
    """
    if direction not in (REQUEST, REPLY):
        raise ProbeFormatError(f"direction must be {REQUEST!r} or {REPLY!r}, got {direction!r}")
    return f"{pid}:{direction}"


def direction_of_icmpv6_type(icmpv6_type: int | None) -> str | None:
    """``REQ``/``REP`` from the ICMPv6 type, or ``None`` for any other type."""
    if icmpv6_type == ICMPV6_ECHO_REQUEST:
        return REQUEST
    if icmpv6_type == ICMPV6_ECHO_REPLY:
        return REPLY
    return None


# ---------------------------------------------------------------------------
# The payload
# ---------------------------------------------------------------------------

def padding_byte(offset: int) -> int:
    """The deterministic filler byte at *offset* of a probe payload."""
    return offset & 0xFF


def encode_payload(identity: ProbeIdentity,
                   payload_bytes: int = DEFAULT_PAYLOAD_BYTES) -> bytes:
    """The exact ICMPv6 Echo payload for one probe.

    Deterministic: the same identity and size always produce the same bytes,
    which is what makes ``verify_payload`` able to say whether an observed
    payload was altered in flight.
    """
    if payload_bytes < MIN_PAYLOAD_BYTES:
        raise ProbeFormatError(
            f"payload_bytes={payload_bytes} cannot carry the {HEADER_SIZE}-byte "
            f"fingerprint header; declare at least {MIN_PAYLOAD_BYTES}"
        )
    header = _HEADER_STRUCT.pack(
        MAGIC,
        FINGERPRINT_VERSION,
        identity.experiment.strip().ljust(4).encode("ascii"),
        identity.policy_id.strip().ljust(4).encode("ascii"),
        REPRESENTATION_CODES[identity.representation],
        b"\x00",
        identity.run_number,
        identity.sequence,
    )
    header += _CRC_STRUCT.pack(zlib.crc32(header) & 0xFFFFFFFF)
    padding = bytes(padding_byte(offset) for offset in range(HEADER_SIZE, payload_bytes))
    return header + padding


def decode_payload(payload: bytes | None) -> dict[str, Any]:
    """Read a probe fingerprint out of an observed ICMPv6 Echo payload.

    Always returns a record; never raises on malformed input, because a frame
    that is not one of ours is a normal thing to meet on a domain-wide capture
    and is not an error. ``fingerprint_status`` says which case this is, and a
    damaged fingerprint is reported as damaged rather than partially believed:
    identity fields are filled in only when the CRC over them holds.
    """
    record: dict[str, Any] = {
        "fingerprint_format": FINGERPRINT_FORMAT,
        "fingerprint_status": STATUS_ABSENT,
        "fingerprint_present": False,
        "magic": None,
        "version": None,
        "experiment": None,
        "experiment_declared": None,
        "policy_id": None,
        "representation": None,
        "run_number": None,
        "packet_sequence": None,
        "packet_id": None,
        "header_crc32": None,
        "header_crc32_ok": None,
        "payload_length_observed": len(payload) if payload is not None else None,
        "reason": None,
    }
    if not payload or len(payload) < len(MAGIC) or payload[:len(MAGIC)] != MAGIC:
        record["reason"] = (
            "no SRV6OBS magic at the start of the ICMPv6 payload: this frame is not "
            "one of the controlled probes"
        )
        return record
    record["magic"] = MAGIC.decode("ascii")
    if len(payload) < HEADER_SIZE:
        record["fingerprint_status"] = STATUS_TRUNCATED
        record["reason"] = (
            f"magic present but the payload is {len(payload)} bytes, short of the "
            f"{HEADER_SIZE}-byte fingerprint header"
        )
        return record

    header = payload[:_HEADER_STRUCT.size]
    (magic, version, experiment_raw, policy_raw, representation_code,
     _reserved, run_number, sequence) = _HEADER_STRUCT.unpack(header)
    stored_crc, = _CRC_STRUCT.unpack(payload[_HEADER_STRUCT.size:HEADER_SIZE])
    computed_crc = zlib.crc32(header) & 0xFFFFFFFF
    record["version"] = version
    record["header_crc32"] = stored_crc
    record["header_crc32_ok"] = stored_crc == computed_crc

    if stored_crc != computed_crc:
        record["fingerprint_status"] = STATUS_CRC_MISMATCH
        record["reason"] = (
            f"the fingerprint header's CRC32 is 0x{stored_crc:08x} but its bytes hash "
            f"to 0x{computed_crc:08x}: the header was altered after generation, so no "
            "identity is read from it"
        )
        return record
    if version != FINGERPRINT_VERSION:
        record["fingerprint_status"] = STATUS_UNKNOWN_VERSION
        record["reason"] = (
            f"fingerprint version {version} is not version {FINGERPRINT_VERSION}, which "
            "is the only layout this decoder knows"
        )
        return record

    experiment = experiment_raw.decode("ascii", errors="replace").strip()
    policy_id = policy_raw.decode("ascii", errors="replace").strip()
    representation = CODE_REPRESENTATIONS.get(representation_code)
    if representation is None:
        record["fingerprint_status"] = STATUS_CRC_MISMATCH
        record["reason"] = (
            f"representation code {representation_code!r} is not a declared code, and "
            "the identity is not guessed from it"
        )
        return record

    record.update({
        "fingerprint_status": STATUS_PRESENT,
        "fingerprint_present": True,
        "experiment": experiment,
        "experiment_declared": experiment != EXPERIMENT_UNSET,
        "policy_id": policy_id,
        "representation": representation,
        "run_number": run_number,
        "packet_sequence": sequence,
        "packet_id": packet_id(experiment, policy_id, representation, run_number, sequence),
        "reason": None,
    })
    return record


def verify_payload(payload: bytes | None,
                   decoded: dict[str, Any] | None = None) -> dict[str, Any]:
    """Did this payload survive the path unchanged? (§12)

    The whole payload is a function of the identity, so the check is exact:
    re-encode at the observed length and compare. A difference is *recorded*,
    with the offset at which it first appears and both bytes — never corrected,
    and never used to adjust anything downstream.
    """
    decoded = decode_payload(payload) if decoded is None else decoded
    result: dict[str, Any] = {
        "payload_intact": None,
        "payload_first_difference_offset": None,
        "payload_expected_byte": None,
        "payload_observed_byte": None,
        "payload_check_basis": (
            "the probe payload is fully determined by its identity, so the expected "
            "bytes are re-encoded and compared byte for byte"
        ),
        "payload_check_note": None,
    }
    if decoded.get("fingerprint_status") != STATUS_PRESENT or payload is None:
        result["payload_check_note"] = (
            "no intact fingerprint header, so there is no identity to re-encode from "
            "and the payload cannot be checked"
        )
        return result
    identity = ProbeIdentity(
        experiment=decoded["experiment"],
        policy_id=decoded["policy_id"],
        representation=decoded["representation"],
        run_number=decoded["run_number"],
        sequence=decoded["packet_sequence"],
    )
    expected = encode_payload(identity, len(payload))
    if expected == payload:
        result["payload_intact"] = True
        return result
    result["payload_intact"] = False
    for offset, (want, got) in enumerate(zip(expected, payload)):
        if want != got:
            result["payload_first_difference_offset"] = offset
            result["payload_expected_byte"] = want
            result["payload_observed_byte"] = got
            break
    else:
        result["payload_first_difference_offset"] = min(len(expected), len(payload))
        result["payload_check_note"] = (
            f"the payload is {len(payload)} bytes where the identity encodes to "
            f"{len(expected)}; the common prefix is unchanged"
        )
    return result


def read_frame(icmpv6: dict[str, Any] | None) -> dict[str, Any]:
    """The probe view of one extracted ICMPv6 record.

    Takes the ``icmpv6`` block ``extract.py`` writes (which carries the payload
    bytes as hex) and returns the fingerprint, the payload-integrity check, the
    direction marker and the LogicalProbeID. Kept here rather than in
    ``extract.py`` so both readers, the correlator and the tests all obtain the
    probe view through one function.
    """
    if not icmpv6:
        return {**decode_payload(None), **verify_payload(None),
                "probe_direction": None, "logical_probe_id": None,
                "icmpv6_sequence_matches_fingerprint": None}
    payload_hex = icmpv6.get("payload_hex")
    payload = bytes.fromhex(payload_hex) if payload_hex else None
    decoded = decode_payload(payload)
    verified = verify_payload(payload, decoded)
    direction = direction_of_icmpv6_type(icmpv6.get("type"))
    pid = decoded.get("packet_id")
    matches = None
    if decoded["fingerprint_status"] == STATUS_PRESENT and icmpv6.get("sequence") is not None:
        # The ICMPv6 sequence field is 16 bits; the fingerprint's is 32. The
        # generator sets the header field to the low 16 bits of the same
        # counter, so a disagreement means the two identities came from
        # different packets and is worth seeing (§27.6).
        matches = int(icmpv6["sequence"]) == (decoded["packet_sequence"] & 0xFFFF)
    return {
        **decoded,
        **verified,
        "probe_direction": direction,
        "logical_probe_id": (
            logical_probe_id(pid, direction) if pid and direction else None
        ),
        "icmpv6_sequence_matches_fingerprint": matches,
    }


# ---------------------------------------------------------------------------
# The traffic manifest (§26)
# ---------------------------------------------------------------------------

def build_manifest(*, identity: ProbeIdentity, run_id: str, sequences: list[int],
                   payload_bytes: int, interval_seconds: float,
                   icmp_identifier: int, source_node: str, source_address: str | None,
                   destination_address: str, protocol: str) -> dict[str, Any]:
    """The authoritative record of what the generator is about to send.

    Written BEFORE transmission and never rewritten from observed data: the
    generator is the only source of a PacketID (§5). Generation start and end
    are filled in by the caller once the send loop has run.
    """
    return {
        "schema": "traffic-manifest-v1",
        "experiment": identity.experiment,
        "experiment_declared": identity.experiment != EXPERIMENT_UNSET,
        "policy_id": identity.policy_id,
        "representation": identity.representation,
        "run_id": run_id,
        "run_number": identity.run_number,
        "source_node": source_node,
        "source_address": source_address,
        "destination_address": destination_address,
        "protocol": protocol,
        "packet_count": len(sequences),
        "payload_size_bytes": payload_bytes,
        "packet_interval_seconds": interval_seconds,
        "icmp_identifier": icmp_identifier,
        "first_sequence": sequences[0] if sequences else None,
        "last_sequence": sequences[-1] if sequences else None,
        "generation_start": None,
        "generation_end": None,
        "fingerprint_format": FINGERPRINT_FORMAT,
        "fingerprint_version": FINGERPRINT_VERSION,
        "fingerprint_magic": MAGIC.decode("ascii"),
        "fingerprint_header_bytes": HEADER_SIZE,
        "base_probe_length_bytes": {
            "icmpv6_payload": payload_bytes,
            "icmpv6_message": ICMPV6_ECHO_HEADER_BYTES + payload_bytes,
            "ipv6_packet": IPV6_HEADER_BYTES + ICMPV6_ECHO_HEADER_BYTES + payload_bytes,
            "note": (
                "the probe as generated, before any SRv6 header is added. Recorded "
                "separately from observed length so the fingerprint is never counted "
                "as SRv6 overhead"
            ),
        },
        "packets": [
            {"packet_id": identity.at_sequence(sequence).packet_id, "sequence": sequence}
            for sequence in sequences
        ],
    }


def manifest_duplicates(manifest: dict[str, Any]) -> list[str]:
    """PacketIDs the manifest lists more than once. Expected to be empty (§6)."""
    seen: dict[str, int] = {}
    for entry in manifest.get("packets") or []:
        seen[entry["packet_id"]] = seen.get(entry["packet_id"], 0) + 1
    return sorted(pid for pid, count in seen.items() if count > 1)
