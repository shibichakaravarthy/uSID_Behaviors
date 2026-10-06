"""The controlled probe's identity: format, survival, and what it must not do.

Three groups of test:

*The format itself* — round-trips, fixed width, determinism, and the refusal to
read a damaged fingerprint as if it were intact.

*Survival through SRv6* — a probe payload is carried through an H.Encaps +
SRH encapsulation and out the other side, and must decode identically at both
ends. This is the property the whole correlation scheme rests on.

*The boundary* — the fingerprint must not change packet length between Classic
and uSID, and must not appear in any field of the SRv6 execution state.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from scapy.layers.inet6 import (  # noqa: E402
    ICMPv6EchoReply,
    ICMPv6EchoRequest,
    IPv6,
    IPv6ExtHdrSegmentRouting,
)
from scapy.layers.l2 import Ether  # noqa: E402

from srv6obs import correlate, extract, probe  # noqa: E402


def identity(sequence: int = 42, representation: str = "classic",
             policy: str = "P03", run_number: int = 1) -> probe.ProbeIdentity:
    return probe.ProbeIdentity(
        experiment="EXP1", policy_id=policy, representation=representation,
        run_number=run_number, sequence=sequence,
    )


# ---------------------------------------------------------------------------
# The format
# ---------------------------------------------------------------------------

def test_packet_id_is_the_documented_canonical_string():
    assert identity().packet_id == "EXP1:P03:CLASSIC:R001:0042"
    assert identity(sequence=1, run_number=2).packet_id == "EXP1:P03:CLASSIC:R002:0001"


def test_payload_round_trips_to_the_same_identity():
    for sequence in (1, 42, 100, 500, 65535, 70000):
        payload = probe.encode_payload(identity(sequence))
        decoded = probe.decode_payload(payload)
        assert decoded["fingerprint_status"] == probe.STATUS_PRESENT
        assert decoded["packet_id"] == identity(sequence).packet_id
        assert decoded["packet_sequence"] == sequence
        assert decoded["experiment"] == "EXP1"
        assert decoded["policy_id"] == "P03"
        assert decoded["representation"] == "classic"
        assert decoded["run_number"] == 1


def test_encoding_is_deterministic_across_calls():
    assert probe.encode_payload(identity()) == probe.encode_payload(identity())


def test_a_payload_carries_no_timestamp():
    """Two encodings a moment apart are byte-identical.

    This is what separates the probe from ping, whose payload starts with a
    struct timeval: a fingerprint must be an identity, not a clock reading.
    """
    import time
    first = probe.encode_payload(identity())
    time.sleep(0.01)
    assert probe.encode_payload(identity()) == first


def test_header_is_the_same_width_for_every_condition():
    """§14/§15: the fingerprint must not make Classic and uSID differ in length."""
    sizes = {
        len(probe.encode_payload(
            probe.ProbeIdentity("EXP1", policy, representation, 1, 42)))
        for policy in ("P01", "P02", "P03")
        for representation in ("classic", "usid")
    }
    assert sizes == {probe.DEFAULT_PAYLOAD_BYTES}


def test_padding_is_deterministic_and_position_only():
    payload = probe.encode_payload(identity())
    for offset in range(probe.HEADER_SIZE, len(payload)):
        assert payload[offset] == offset & 0xFF


def test_a_payload_too_small_for_the_header_is_refused():
    with pytest.raises(probe.ProbeFormatError):
        probe.encode_payload(identity(), probe.HEADER_SIZE - 1)


def test_an_undeclared_representation_is_refused_not_abbreviated():
    with pytest.raises(probe.ProbeFormatError):
        probe.ProbeIdentity("EXP1", "P03", "compressed", 1, 1)


def test_a_non_probe_payload_reads_as_absent_not_as_an_error():
    decoded = probe.decode_payload(b"\x00" * 56)
    assert decoded["fingerprint_status"] == probe.STATUS_ABSENT
    assert decoded["packet_id"] is None
    assert "not one of the controlled probes" in decoded["reason"]


def test_a_corrupted_header_yields_no_identity_at_all():
    """A damaged fingerprint is reported as damaged, never partially believed."""
    payload = bytearray(probe.encode_payload(identity()))
    payload[20] ^= 0xFF                       # inside the CRC'd region
    decoded = probe.decode_payload(bytes(payload))
    assert decoded["fingerprint_status"] == probe.STATUS_CRC_MISMATCH
    assert decoded["packet_id"] is None
    assert decoded["header_crc32_ok"] is False


def test_a_truncated_payload_is_reported_as_truncated():
    decoded = probe.decode_payload(probe.encode_payload(identity())[:20])
    assert decoded["fingerprint_status"] == probe.STATUS_TRUNCATED
    assert decoded["packet_id"] is None


def test_an_altered_padding_byte_is_located_and_not_repaired():
    payload = bytearray(probe.encode_payload(identity()))
    payload[40] ^= 0xFF                       # outside the CRC'd header
    decoded = probe.decode_payload(bytes(payload))
    verified = probe.verify_payload(bytes(payload), decoded)
    # The identity still reads: only the padding moved.
    assert decoded["fingerprint_status"] == probe.STATUS_PRESENT
    assert verified["payload_intact"] is False
    assert verified["payload_first_difference_offset"] == 40
    # And the observed byte is reported as observed, not corrected.
    assert verified["payload_observed_byte"] == (40 & 0xFF) ^ 0xFF


def test_request_and_reply_are_distinct_logical_probes():
    pid = identity().packet_id
    assert probe.logical_probe_id(pid, probe.REQUEST) != probe.logical_probe_id(pid, probe.REPLY)
    assert probe.direction_of_icmpv6_type(128) == probe.REQUEST
    assert probe.direction_of_icmpv6_type(129) == probe.REPLY
    assert probe.direction_of_icmpv6_type(1) is None


def test_manifest_lists_every_packet_id_and_flags_reuse():
    manifest = probe.build_manifest(
        identity=identity(sequence=0), run_id="P03-classic-run_001",
        sequences=list(range(1, 101)), payload_bytes=56, interval_seconds=0.1,
        icmp_identifier=0x8001, source_node="client1",
        source_address="fc00:1000:1101::10",
        destination_address="fc00:1000:1213::10", protocol="icmpv6-echo",
    )
    assert manifest["packet_count"] == 100
    assert len(manifest["packets"]) == 100
    assert manifest["packets"][41]["packet_id"] == "EXP1:P03:CLASSIC:R001:0042"
    assert probe.manifest_duplicates(manifest) == []
    # A manifest that repeated an id would be caught before any traffic was sent.
    manifest["packets"].append(dict(manifest["packets"][0]))
    assert probe.manifest_duplicates(manifest) == ["EXP1:P03:CLASSIC:R001:0001"]


def test_run_id_differentiates_a_repeated_sequence(tmp_path):
    """§24: sequence 1 of run 1 and of run 2 are different packets."""
    first = probe.encode_payload(identity(sequence=1, run_number=1))
    second = probe.encode_payload(identity(sequence=1, run_number=2))
    assert first != second
    assert probe.decode_payload(first)["packet_id"] != probe.decode_payload(second)["packet_id"]


# ---------------------------------------------------------------------------
# Survival through SRv6 processing
# ---------------------------------------------------------------------------

def _probe_frame(ident: probe.ProbeIdentity, *, reply: bool = False,
                 payload_bytes: int = 56) -> bytes:
    payload = probe.encode_payload(ident, payload_bytes)
    echo = (ICMPv6EchoReply if reply else ICMPv6EchoRequest)(
        id=0x8001, seq=ident.sequence & 0xFFFF, data=payload)
    inner = IPv6(src="fc00:1000:1101::10", dst="fc00:1000:1213::10") / echo
    return bytes(Ether(src="aa:bb:cc:00:00:01", dst="aa:bb:cc:00:00:02") / inner)


def _encapsulated_probe_frame(ident: probe.ProbeIdentity) -> bytes:
    """The same probe after H.Encaps: outer IPv6, SRH, then the original packet."""
    payload = probe.encode_payload(ident)
    inner = IPv6(src="fc00:1000:1101::10", dst="fc00:1000:1213::10") / ICMPv6EchoRequest(
        id=0x8001, seq=ident.sequence & 0xFFFF, data=payload)
    srh = IPv6ExtHdrSegmentRouting(
        addresses=["fc00:0:d004::", "fc00:0:7000::", "fc00:0:6000::"],
        segleft=2, lastentry=2, nh=41)
    outer = IPv6(src="fc00:0:1000::", dst="fc00:0:6000::", nh=43) / srh / inner
    return bytes(Ether(src="aa:bb:cc:00:00:03", dst="aa:bb:cc:00:00:04") / outer)


def test_the_parser_reads_the_fingerprint_out_of_a_plain_probe():
    record = extract._scapy_read(_probe_frame(identity()))
    view = probe.read_frame(record["icmpv6"])
    assert view["packet_id"] == "EXP1:P03:CLASSIC:R001:0042"
    assert view["probe_direction"] == probe.REQUEST
    assert view["logical_probe_id"] == "EXP1:P03:CLASSIC:R001:0042:REQ"
    assert view["payload_intact"] is True
    assert view["icmpv6_sequence_matches_fingerprint"] is True


def test_the_fingerprint_survives_encapsulation_unchanged():
    """The property the whole scheme rests on: same packet, same identity, both
    before and after an SRv6 headend wraps it."""
    ident = identity()
    plain = probe.read_frame(extract._scapy_read(_probe_frame(ident))["icmpv6"])
    encapsulated = probe.read_frame(
        extract._scapy_read(_encapsulated_probe_frame(ident))["icmpv6"])
    assert encapsulated["packet_id"] == plain["packet_id"]
    assert encapsulated["logical_probe_id"] == plain["logical_probe_id"]
    assert encapsulated["payload_intact"] is True


def test_both_independent_readers_agree_on_the_payload_bytes():
    """§4.10.4's cross-check now covers the payload itself, so a reader that
    mis-locates the ICMPv6 body cannot silently produce a fingerprint."""
    for frame in (_probe_frame(identity()), _encapsulated_probe_frame(identity())):
        scapy_record = extract._scapy_read(frame)
        manual_record = extract._manual_read(frame)
        assert scapy_record["icmpv6"]["payload_hex"] == manual_record["icmpv6"]["payload_hex"]
        assert extract._cross_check(scapy_record, manual_record)["status"] == "agree"


def test_a_reply_carries_the_same_fingerprint_but_a_different_logical_probe():
    ident = identity()
    request = probe.read_frame(extract._scapy_read(_probe_frame(ident))["icmpv6"])
    reply = probe.read_frame(
        extract._scapy_read(_probe_frame(ident, reply=True))["icmpv6"])
    assert reply["packet_id"] == request["packet_id"]
    assert reply["logical_probe_id"] == f"{request['packet_id']}:REP"
    assert reply["logical_probe_id"] != request["logical_probe_id"]


# ---------------------------------------------------------------------------
# The boundary: identity must not touch execution state
# ---------------------------------------------------------------------------

def test_classic_and_usid_probes_are_byte_length_identical():
    """§15: the fingerprint contributes the same constant to both sides, so a
    length difference between representations is SRv6 overhead and nothing else."""
    classic = _probe_frame(identity(representation="classic"))
    usid = _probe_frame(identity(representation="usid"))
    assert len(classic) == len(usid)


def test_the_fingerprint_appears_in_no_srv6_execution_field():
    """§12/§23: the identity lives in the payload and nowhere else."""
    frame = _encapsulated_probe_frame(identity())
    record = extract._scapy_read(frame)
    payload = bytes.fromhex(record["icmpv6"]["payload_hex"])
    assert payload.startswith(probe.MAGIC)

    # Nothing that is part of the SRv6 program's state carries the magic, the
    # experiment tag, or the sequence.
    execution_state = " ".join(str(value) for value in (
        record["ipv6"]["source"], record["ipv6"]["destination"],
        record["ipv6"]["hop_limit"], record["srh"]["segment_list"],
        record["srh"]["segments_left"], record["srh"]["last_entry"],
        record["srh"]["tag"], record["srh"]["flags"],
        record["encapsulation"]["layers"],
    ))
    for token in ("SRV6OBS", "EXP1", "R001", "0042"):
        assert token.lower() not in execution_state.lower()


# ---------------------------------------------------------------------------
# Correlation
# ---------------------------------------------------------------------------

def _frame_record(raw: bytes, node: str, interface: str, number: int) -> dict:
    parsed = extract._scapy_read(raw)
    return {
        "run_id": "P03-classic-run_001",
        "observation_point": {"node": node, "interface": interface,
                              "capture_file": f"raw/pcaps/{node}_{interface}.pcap",
                              "interface_role": "core"},
        "frame_number": number,
        "frame_timestamp": "2026-08-27T10:00:00+00:00",
        "frame_timestamp_epoch": 1000.0 + number,
        "frame_sha256": f"sha{number}",
        "icmpv6_present": parsed["icmpv6_present"],
        "icmpv6": parsed["icmpv6"],
        "ipv6": parsed["ipv6"],
        "srh_present": parsed["srh_present"],
        "srh": parsed.get("srh"),
        "encapsulation": parsed["encapsulation"],
        "link_layer": parsed["link_layer"],
        "probe": probe.read_frame(parsed["icmpv6"]),
    }


def test_duplicate_fingerprints_are_marked_and_never_resolved():
    """§11: one PacketID under two echo keys is an identity fault, and every
    group involved is kept."""
    ident = identity()
    first = _frame_record(_probe_frame(ident), "R4", "eth1", 1)
    second = _frame_record(_probe_frame(ident), "R4", "eth2", 2)
    # Same fingerprint, different ICMPv6 sequence: two packets claiming one id.
    second["icmpv6"]["sequence"] = 99
    pids = [correlate.packet_id(first), correlate.packet_id(second)]
    duplicates = correlate._duplicate_fingerprints([first, second], pids)
    assert list(duplicates) == ["EXP1:P03:CLASSIC:R001:0042:REQ"]
    assert len(duplicates["EXP1:P03:CLASSIC:R001:0042:REQ"]) == 2


def test_one_packet_seen_at_two_points_is_not_a_duplicate():
    """The same frame observed at both ends of a wire shares its correlation
    key, so it is one packet observed twice — not two packets."""
    ident = identity()
    raw = _probe_frame(ident)
    first = _frame_record(raw, "R4", "eth2", 1)
    second = _frame_record(raw, "R7", "eth1", 2)
    pids = [correlate.packet_id(first), correlate.packet_id(second)]
    assert pids[0] == pids[1]
    assert correlate._duplicate_fingerprints([first, second], pids) == {}


def test_a_frame_without_a_fingerprint_still_correlates_on_the_echo_key():
    """A run archived before the fingerprint existed must stay interpretable."""
    echo = ICMPv6EchoRequest(id=7, seq=3, data=b"\xa5" * 56)
    raw = bytes(Ether() / IPv6(src="fc00:1000:1101::10", dst="fc00:1000:1213::10") / echo)
    record = _frame_record(raw, "R4", "eth1", 1)
    assert record["probe"]["fingerprint_status"] == probe.STATUS_ABSENT
    assert correlate.packet_id(record) is not None


# ---------------------------------------------------------------------------
# Coverage counting
# ---------------------------------------------------------------------------

def _observation(logical: str, node: str, interface: str, *, correlation: str = "unique",
                 payload_intact: bool = True, duplicates: list | None = None) -> dict:
    pid = logical.rsplit(":", 1)[0]
    return {
        "run_id": "P03-classic-run_001",
        "policy_id": "P03", "representation": "classic",
        "packet_id": f"Echo Request|1|1|a|b",
        "observation_point": {"node": node, "interface": interface,
                              "capture_file": f"raw/pcaps/{node}_{interface}.pcap"},
        "capture_timestamp": "2026-08-27T10:00:00+00:00",
        "capture_timestamp_epoch": 1000.0,
        "correlation": correlation,
        "duplicate_fingerprint_keys": duplicates or [],
        "state": {"ipv6": {}, "srh": {}},
        "active_segment": {},
        "evidence_ref": {},
        "probe": {"logical_probe_id": logical, "packet_id": pid,
                  "payload_intact": payload_intact, "probe_direction": logical[-3:],
                  "packet_sequence": 1, "fingerprint_status": probe.STATUS_PRESENT},
    }


def _run(observations: list[dict], generated: list[str]) -> dict:
    return {
        "run_dir": Path("results/EXP1/P03/classic/P03-classic-run_001"),
        "run": {"run_id": "P03-classic-run_001", "policy_id": "P03",
                "representation": "classic"},
        "manifests": {"manifests": [{"packets": [
            {"packet_id": pid, "sequence": index + 1}
            for index, pid in enumerate(generated)]}]},
        "traffic": None,
        "observations": observations,
        "journey": None,
        "correlation_summary": {},
    }


def test_a_generated_packet_never_observed_is_counted_as_an_absence():
    from srv6obs.experiments.exp1 import packet_report

    run = _run([_observation("EXP1:P03:CLASSIC:R001:0001:REQ", "R4", "eth1")],
               ["EXP1:P03:CLASSIC:R001:0001", "EXP1:P03:CLASSIC:R001:0002"])
    row = packet_report.coverage_rows([run])[0]
    assert row["Generated"] == 2
    assert row["Observed"] == 1
    assert row["Fully_Correlated"] == 1
    assert row["Not_Observed"] == 1


def test_an_altered_payload_downgrades_a_packet_from_fully_correlated():
    from srv6obs.experiments.exp1 import packet_report

    run = _run(
        [_observation("EXP1:P03:CLASSIC:R001:0001:REQ", "R4", "eth1"),
         _observation("EXP1:P03:CLASSIC:R001:0001:REQ", "R7", "eth2", payload_intact=False)],
        ["EXP1:P03:CLASSIC:R001:0001"])
    row = packet_report.coverage_rows([run])[0]
    assert row["Fully_Correlated"] == 0
    assert row["Partially_Correlated"] == 1


def test_replies_are_counted_separately_from_forward_probes():
    from srv6obs.experiments.exp1 import packet_report

    run = _run(
        [_observation("EXP1:P03:CLASSIC:R001:0001:REQ", "R4", "eth1"),
         _observation("EXP1:P03:CLASSIC:R001:0001:REP", "R4", "eth1")],
        ["EXP1:P03:CLASSIC:R001:0001"])
    row = packet_report.coverage_rows([run])[0]
    assert row["Generated"] == 1          # one forward probe, not two
    assert row["Fully_Correlated"] == 1
    assert row["Replies_Observed"] == 1


def test_a_declared_condition_with_no_run_is_reported_not_omitted(tmp_path):
    from srv6obs.experiments.exp1 import packet_report

    (tmp_path / "policies").mkdir()
    (tmp_path / "policies" / "P09.yaml").write_text(
        "policy_id: P09\nrepresentations: [classic, usid]\n")
    rows = packet_report.policy_summary_rows([], tmp_path)
    assert [row["Policy"] for row in rows] == ["P09", "P09"]
    assert all(row["Runs"] == 0 and "no run" in row["Note"] for row in rows)


def test_traffic_summary_reports_an_unanswered_probe_by_packet_id():
    from srv6obs import observe

    record = {
        "sent": [{"sequence": 1, "icmp_sequence": 1, "packet_id": "EXP1:P03:CLASSIC:R001:0001"},
                 {"sequence": 2, "icmp_sequence": 2, "packet_id": "EXP1:P03:CLASSIC:R001:0002"}],
        "replies": [{"icmp_sequence": 1, "rtt_ms": 1.5}],
    }
    summary = observe.summarise_traffic([record])
    assert summary["rtt_samples_ms"] == [1.5]
    assert summary["delivery"]["transmitted"] == 2
    assert summary["delivery"]["received"] == 1
    assert summary["delivery"]["unanswered_packet_ids"] == ["EXP1:P03:CLASSIC:R001:0002"]
