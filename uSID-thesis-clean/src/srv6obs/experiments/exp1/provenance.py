"""Independent packet-provenance verification for the Experiment 1 package.

    PYTHONPATH=src python -m srv6obs.experiments.exp1.provenance

For a deterministic sample of published execution events, walk the whole chain
back to the bytes on the wire::

    event -> run -> PacketID -> PCAP -> frame -> raw packet

and establish, for each sampled event, that

* the PCAP named by the event exists;
* the frame number named by the event exists in it;
* the SHA-256 of that frame's bytes recomputes to the digest the event stores;
* the frame carries the PacketID the event claims;
* the ingress timestamp precedes the egress timestamp;
* the packet fields the event recorded are the fields actually on the wire;
* the frame is the wire-level probe and not an ICMPv6 error QUOTING the probe;
* where no SRH is present, no Segments Left value was fabricated.

Independence
------------

This module does not import the extraction, correlation or event-construction
code whose output it is checking. It re-reads the capture file and walks the
IPv6 header chain here, in :func:`dissect`, with its own byte arithmetic. A
checker that reuses the parser under test cannot detect a parser error; it can
only confirm that the parser agrees with itself.

The one thing deliberately shared is :func:`srv6obs.probe.decode_payload`. The
PacketID is the GENERATOR's fact, fixed before transmission, and its payload
encoding is a format rather than an interpretation. Re-implementing the decoder
would test a copy of the format, not the identity.

The ICMPv6 quoted-header trap
-----------------------------

Several ICMPv6 message types carry a copy of the packet that provoked them:
RFC 4443 errors quote "as much of the invoking packet as possible", and RFC
4861's Redirect carries one in its Redirected Header option. A parser that
searches a frame for "the IPv6 header" can find the QUOTED one and report a
Segments Left, a destination address and even a PacketID that were never on
this wire in this frame. This module never searches: it walks the header chain
from offset 0 and stops at the first upper-layer header, so a quoted copy stays
where it belongs — inside the ICMPv6 body — and a sampled frame whose ICMPv6
type is not an Echo Request or Reply is reported as NOT the probe.

Nothing here modifies any evidence. It opens capture files read-only.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import random
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Iterator

from srv6obs.probe import decode_payload

ROOT = Path(__file__).resolve().parents[4]

#: Fixed so a rerun samples the same events. Recorded in the output.
DEFAULT_SEED = 20260829

#: The strata §15 requires: every behaviour under both representations, plus
#: the two uSID sequences that terminate in a decapsulating behaviour.
STRATA: tuple[tuple[str, str, str], ...] = (
    ("classic", "End", "Classic End"),
    ("classic", "End.X", "Classic End.X"),
    ("classic", "End.DX6", "Classic End.DX6"),
    ("classic", "End.DT6", "Classic End.DT6"),
    ("usid", "End", "uSID End"),
    ("usid", "End.X", "uSID End.X"),
    ("usid", "End.DX6", "uSID sequence terminating in End.DX6"),
    ("usid", "End.DT6", "uSID sequence terminating in End.DT6"),
)

ETHERTYPE_IPV6 = 0x86DD
IPV6_HEADER_BYTES = 40

#: Extension headers that are walked through to reach the upper layer.
HOP_BY_HOP, ROUTING, FRAGMENT, DESTINATION_OPTIONS = 0, 43, 44, 60
ICMPV6 = 58
#: IPv6-in-IPv6 encapsulation. An encapsulated probe's ICMPv6 header sits
#: inside an inner IPv6 header, and walking into it is walking the real header
#: chain — unlike descending into an ICMPv6 error's quoted packet, which is
#: reading a copy of a DIFFERENT packet's headers as though they were this
#: frame's. The two are distinguished here by construction: the chain is
#: entered through a Next Header field, never by searching the ICMPv6 body.
IPV6_IN_IPV6 = 41
#: A guard against a malformed or hostile chain rather than a real limit; the
#: laboratory encapsulates at most once.
MAX_ENCAPSULATION_DEPTH = 4
SRH_ROUTING_TYPE = 4

ECHO_REQUEST, ECHO_REPLY = 128, 129
#: ICMPv6 types that carry a quoted copy of another packet.
QUOTING_TYPES = {1: "Destination Unreachable", 2: "Packet Too Big",
                 3: "Time Exceeded", 4: "Parameter Problem",
                 137: "Redirect"}


# ---------------------------------------------------------------------------
# An independent dissector
# ---------------------------------------------------------------------------

def dissect(frame: bytes) -> dict[str, Any]:
    """Walk one frame from offset 0 and report what is actually on the wire.

    Returns a dict of observations, plus ``parse_error`` if the frame ends
    before a header it announced. Never searches for a header: every offset is
    reached by walking, so a quoted inner packet is never mistaken for the
    outer one.
    """
    out: dict[str, Any] = {
        "srh_present": False, "segments_left": None, "last_entry": None,
        "segment_list": None, "icmpv6_type": None, "probe_payload": None,
        "parse_error": None, "encapsulation_depth": 0, "inner_destination": None,
        "payload": {}, "frame_length": len(frame),
    }
    if len(frame) < 14:
        out["parse_error"] = "frame shorter than an Ethernet header"
        return out
    ethertype = int.from_bytes(frame[12:14], "big")
    if ethertype != ETHERTYPE_IPV6:
        out["parse_error"] = f"ethertype 0x{ethertype:04x} is not IPv6"
        return out

    cursor = 14
    outermost = True
    while True:
        if len(frame) < cursor + IPV6_HEADER_BYTES:
            out["parse_error"] = "frame ends inside an IPv6 header"
            return out
        payload_length = int.from_bytes(frame[cursor + 4:cursor + 6], "big")
        next_header = frame[cursor + 6]
        hop_limit = frame[cursor + 7]
        source = _address(frame[cursor + 8:cursor + 24])
        destination = _address(frame[cursor + 24:cursor + 40])
        # Overwritten at each nesting level, so it is the innermost IPv6 object
        # when the walk finishes and the outer/native object at depth zero.
        out["payload"] = {
            "source_address": source, "destination_address": destination,
            "hop_limit": hop_limit, "payload_length": payload_length,
            "packet_length": IPV6_HEADER_BYTES + payload_length,
            "next_header": next_header,
        }
        if outermost:
            # The recorded packet state is the OUTER header's: that is the state
            # the node acted on and the state the event dataset compares.
            out["hop_limit"] = hop_limit
            out["source"] = source
            out["destination"] = destination
            # "Packet length" throughout this package is the IPv6 packet: the
            # 40-byte fixed header plus everything it announces, not the frame.
            out["packet_length"] = IPV6_HEADER_BYTES + payload_length
        else:
            out["inner_destination"] = destination
        cursor += IPV6_HEADER_BYTES

        while next_header in (HOP_BY_HOP, ROUTING, FRAGMENT, DESTINATION_OPTIONS):
            if next_header == FRAGMENT:
                if len(frame) < cursor + 8:
                    out["parse_error"] = "frame ends inside a Fragment header"
                    return out
                next_header, cursor = frame[cursor], cursor + 8
                continue
            if len(frame) < cursor + 2:
                out["parse_error"] = "frame ends inside an extension header"
                return out
            header_length = (frame[cursor + 1] + 1) * 8
            if len(frame) < cursor + header_length:
                out["parse_error"] = (
                    f"extension header announces {header_length} bytes, "
                    f"{len(frame) - cursor} remain")
                return out
            # Only the OUTER SRH is the program state this event is about. An
            # inner SRH, were one ever present, belongs to a different header.
            if (next_header == ROUTING and frame[cursor + 2] == SRH_ROUTING_TYPE
                    and outermost):
                out["srh_present"] = True
                out["srh_size"] = header_length
                out["segments_left"] = frame[cursor + 3]
                out["last_entry"] = frame[cursor + 4]
                segments = []
                offset = cursor + 8
                while offset + 16 <= cursor + header_length:
                    segments.append(_address(frame[offset:offset + 16]))
                    offset += 16
                out["segment_list"] = segments
            next_header, cursor = frame[cursor], cursor + header_length

        if next_header != IPV6_IN_IPV6:
            break
        out["encapsulation_depth"] += 1
        outermost = False
        if out["encapsulation_depth"] > MAX_ENCAPSULATION_DEPTH:
            out["parse_error"] = "encapsulation nested beyond the sanity limit"
            return out

    out["upper_protocol"] = next_header
    if next_header != ICMPV6:
        return out
    if len(frame) < cursor + 4:
        out["parse_error"] = "frame ends inside the ICMPv6 header"
        return out
    icmp_type = frame[cursor]
    out["icmpv6_type"] = icmp_type
    out["icmpv6_quotes_another_packet"] = icmp_type in QUOTING_TYPES
    out["icmpv6_type_name"] = QUOTING_TYPES.get(
        icmp_type, {ECHO_REQUEST: "Echo Request", ECHO_REPLY: "Echo Reply"}.get(
            icmp_type, f"type {icmp_type}"))
    if icmp_type in (ECHO_REQUEST, ECHO_REPLY):
        # Echo header is type/code/checksum/identifier/sequence = 8 bytes; the
        # probe fingerprint lives in the data that follows it. Everything after
        # is payload, and it is NOT walked into: an echo payload is opaque.
        if len(frame) >= cursor + 8:
            out["icmpv6_identifier"] = int.from_bytes(frame[cursor + 4:cursor + 6],
                                                      "big")
            out["icmpv6_sequence"] = int.from_bytes(frame[cursor + 6:cursor + 8],
                                                    "big")
            out["probe_payload"] = frame[cursor + 8:]
    return out


def _address(raw: bytes) -> str:
    """An IPv6 address in the compressed form the datasets use."""
    import ipaddress
    return str(ipaddress.IPv6Address(raw))


# ---------------------------------------------------------------------------
# Reading a frame back out of a capture
# ---------------------------------------------------------------------------

def frame_at(pcap: Path, number: int) -> tuple[bytes | None, float | None, int]:
    """The bytes of frame *number* (1-based), its epoch time, and the total.

    Uses scapy's raw reader, which returns the recorded bytes untouched. The
    frame is located by counting, exactly as the extractor numbered it.
    """
    from scapy.utils import RawPcapReader

    reader = RawPcapReader(str(pcap))
    found: bytes | None = None
    when: float | None = None
    total = 0
    try:
        for index, (raw, metadata) in enumerate(reader, start=1):
            total = index
            if index == number:
                found = bytes(raw)
                seconds = getattr(metadata, "sec", None)
                micro = getattr(metadata, "usec", None)
                if seconds is not None:
                    when = float(seconds) + float(micro or 0) / 1e6
    finally:
        reader.close()
    return found, when, total


# ---------------------------------------------------------------------------
# Sampling
# ---------------------------------------------------------------------------

def read_events(path: Path) -> Iterator[dict[str, Any]]:
    csv.field_size_limit(min(sys.maxsize, 2 ** 31 - 1))
    with path.open(newline="") as handle:
        yield from csv.DictReader(handle)


def sample(events: list[dict[str, Any]], *, per_stratum: int, seed: int
           ) -> list[dict[str, Any]]:
    """A deterministic sample: *per_stratum* events from each required stratum.

    Deterministic in the strict sense — the events are sorted by their own
    event key before sampling, so the selection depends on the data and the
    seed, never on dictionary or filesystem ordering.
    """
    chosen: list[dict[str, Any]] = []
    for representation, behaviour, label in STRATA:
        members = sorted(
            (row for row in events
             if row["representation"] == representation
             and row["behaviour"] == behaviour
             and row["event_class"] == "EXERCISED_INSTRUCTION"),
            key=lambda row: row["event_key"])
        if not members:
            chosen.append({"__stratum": label, "__missing": True,
                           "representation": representation,
                           "behaviour": behaviour})
            continue
        rng = random.Random(f"{seed}:{label}")
        for row in rng.sample(members, min(per_stratum, len(members))):
            picked = dict(row)
            picked["__stratum"] = label
            picked["__missing"] = False
            chosen.append(picked)
    return chosen


# ---------------------------------------------------------------------------
# The checks
# ---------------------------------------------------------------------------

def _as_int(value: Any) -> int | None:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def _check(results: list[dict[str, Any]], name: str, passed: bool | None,
           detail: str) -> None:
    results.append({"check": name,
                    "result": "PASS" if passed else ("N/A" if passed is None
                                                     else "FAIL"),
                    "detail": detail})


def verify_side(event: dict[str, Any], side: str, run_root: Path
                ) -> list[dict[str, Any]]:
    """Every provenance check for one side (ingress or egress) of one event."""
    results: list[dict[str, Any]] = []
    capture = event[f"{side}_capture"]
    number = _as_int(event[f"{side}_frame"])
    recorded_digest = event[f"{side}_frame_sha256"]

    if not capture or number is None:
        _check(results, f"{side}: event names a capture and a frame", False,
               f"capture={capture!r} frame={event[f'{side}_frame']!r}")
        return results

    pcap = run_root / capture
    _check(results, f"{side}: PCAP exists", pcap.is_file(), str(pcap))
    if not pcap.is_file():
        return results

    raw, when, total = frame_at(pcap, number)
    _check(results, f"{side}: frame exists in the PCAP", raw is not None,
           f"frame {number} of {total} in {capture}")
    if raw is None:
        return results

    digest = hashlib.sha256(raw).hexdigest()
    _check(results, f"{side}: SHA-256 recomputes from the capture",
           digest == recorded_digest,
           f"recomputed {digest[:16]}... recorded {str(recorded_digest)[:16]}...")

    observed = dissect(raw)
    _check(results, f"{side}: frame parses as IPv6", observed["parse_error"] is None,
           observed["parse_error"] or "IPv6 header chain walked from offset 0")
    if observed["parse_error"]:
        return results

    # The quoted-header trap: this frame must BE the probe, not quote it.
    is_echo = observed["icmpv6_type"] in (ECHO_REQUEST, ECHO_REPLY)
    _check(results, f"{side}: frame is the wire-level probe, not a quoted copy",
           is_echo,
           f"ICMPv6 {observed.get('icmpv6_type_name')}"
           + ("; an error message quoting another packet was recorded as the probe"
              if observed.get("icmpv6_quotes_another_packet") else ""))

    if is_echo:
        decoded = decode_payload(observed["probe_payload"])
        _check(results, f"{side}: PacketID on the wire matches the event",
               decoded.get("packet_id") == event["packet_id"],
               f"wire {decoded.get('packet_id')!r} vs event {event['packet_id']!r}")

    # The recorded packet state must be the state on the wire.
    prefix = "before" if side == "ingress" else "after"
    comparisons = (
        ("IPv6 destination", event[f"{prefix}_ipv6_destination"],
         observed["destination"]),
        ("Hop Limit", event[f"{prefix}_hop_limit"], observed["hop_limit"]),
        ("packet length", event[f"{prefix}_packet_length"],
         observed["packet_length"]),
        ("SRH presence", event[f"{prefix}_srh_present"], observed["srh_present"]),
        ("encapsulation depth", event.get(f"encap_depth_{'before' if side == 'ingress' else 'after'}"),
         observed["encapsulation_depth"]),
        ("wire-frame length", event.get(f"packet_length_{'before' if side == 'ingress' else 'after'}"),
         observed["frame_length"]),
    )
    for name, recorded, actual in comparisons:
        if recorded in ("", None):
            _check(results, f"{side}: {name} matches the wire", None,
                   "the event records no value for this field")
            continue
        agree = str(recorded).strip().lower() == str(actual).strip().lower()
        _check(results, f"{side}: {name} matches the wire", agree,
               f"event {recorded!r} vs wire {actual!r}")

    # No fabricated Segments Left where there is no SRH to carry one.
    recorded_sl = event[f"{prefix}_segments_left"]
    if observed["srh_present"]:
        _check(results, f"{side}: Segments Left matches the wire",
               _as_int(recorded_sl) == observed["segments_left"],
               f"event {recorded_sl!r} vs wire {observed['segments_left']}")
    else:
        _check(results, f"{side}: absent SRH carries no Segments Left value",
               recorded_sl in ("", None),
               f"no SRH on the wire; event records {recorded_sl!r}")

    if str(event.get("inner_preservation_established", "")).lower() == "true":
        payload = observed.get("payload") or {}
        for column in ("ipv6_source", "ipv6_destination", "hop_limit",
                       "payload_length", "packet_length", "next_header"):
            recorded = event.get(f"inner_{prefix}_{column}")
            actual = payload.get({
                "ipv6_source": "source_address",
                "ipv6_destination": "destination_address",
            }.get(column, column))
            agree = str(recorded).strip().lower() == str(actual).strip().lower()
            _check(results, f"{side}: correlated inner {column} matches the wire",
                   agree, f"event {recorded!r} vs wire {actual!r}")
    return results


def verify_event(event: dict[str, Any]) -> dict[str, Any]:
    """Every check for one sampled event, plus its own summary."""
    run_directory = event["run_key"].split(":")[1]
    run_root = ROOT / run_directory
    results: list[dict[str, Any]] = []

    _check(results, "run directory exists", run_root.is_dir(), str(run_root))
    if run_root.is_dir():
        results.extend(verify_side(event, "ingress", run_root))
        results.extend(verify_side(event, "egress", run_root))

    # Temporal order comes from timestamps. Frame numbers index one capture file
    # each and never establish order across two of them.
    ingress, egress = event["ingress_timestamp"], event["egress_timestamp"]
    if ingress and egress:
        try:
            ordered = datetime.fromisoformat(ingress) < datetime.fromisoformat(egress)
            detail = f"{ingress} < {egress}"
        except ValueError:
            ordered, detail = False, f"unparseable: {ingress!r}, {egress!r}"
    else:
        ordered, detail = False, "one or both timestamps are missing"
    _check(results, "ingress timestamp precedes egress timestamp", ordered, detail)

    failed = [row for row in results if row["result"] == "FAIL"]
    return {
        "stratum": event["__stratum"],
        "event_key": event["event_key"],
        "packet_id": event["packet_id"],
        "run_key": event["run_key"],
        "policy": event["policy_id"],
        "representation": event["representation"],
        "behaviour": event["behaviour"],
        "node": event["node"],
        "ingress_capture": event["ingress_capture"],
        "ingress_frame": event["ingress_frame"],
        "egress_capture": event["egress_capture"],
        "egress_frame": event["egress_frame"],
        "checks": len(results),
        "passed": sum(1 for row in results if row["result"] == "PASS"),
        "not_applicable": sum(1 for row in results if row["result"] == "N/A"),
        "failed": len(failed),
        "result": "PASS" if not failed else "FAIL",
        "failures": "; ".join(f"{row['check']} ({row['detail']})" for row in failed),
        "detail": results,
    }


def run(events_csv: Path, *, per_stratum: int = 1, seed: int = DEFAULT_SEED
        ) -> dict[str, Any]:
    events = list(read_events(events_csv))
    picked = sample(events, per_stratum=per_stratum, seed=seed)

    rows, missing = [], []
    for event in picked:
        if event.get("__missing"):
            missing.append(event["__stratum"])
            rows.append({
                "stratum": event["__stratum"], "event_key": "", "packet_id": "",
                "run_key": "", "policy": "", "representation": event["representation"],
                "behaviour": event["behaviour"], "node": "",
                "ingress_capture": "", "ingress_frame": "", "egress_capture": "",
                "egress_frame": "", "checks": 0, "passed": 0, "not_applicable": 0,
                "failed": 0, "result": "NOT EXERCISED",
                "failures": "this behaviour was not exercised under this "
                            "representation in the admitted corpus",
                "detail": []})
            continue
        rows.append(verify_event(event))

    verified = [row for row in rows if row["result"] != "NOT EXERCISED"]
    failed = [row for row in verified if row["result"] == "FAIL"]
    return {
        "schema": "provenance-sample-v1",
        "seed": seed,
        "per_stratum": per_stratum,
        "sampling": ("deterministic: events sorted by event_key, then sampled with "
                     f"random.Random('{seed}:<stratum>')"),
        "strata_required": [label for _, _, label in STRATA],
        "strata_not_exercised": missing,
        "events_sampled": len(verified),
        "checks": sum(row["checks"] for row in verified),
        "checks_passed": sum(row["passed"] for row in verified),
        "checks_not_applicable": sum(row["not_applicable"] for row in verified),
        "checks_failed": sum(row["failed"] for row in verified),
        "events_failed": len(failed),
        "result": "PASS" if not failed else "FAIL",
        "samples": rows,
    }


def flat_rows(report: dict[str, Any]) -> list[dict[str, Any]]:
    """The per-sample rows, without the nested per-check detail."""
    return [{key: value for key, value in row.items() if key != "detail"}
            for row in report["samples"]]


def check_rows(report: dict[str, Any]) -> list[dict[str, Any]]:
    """One row per individual check, for the workbook and the CSV."""
    rows = []
    for sample_row in report["samples"]:
        for check in sample_row["detail"]:
            rows.append({
                "stratum": sample_row["stratum"],
                "event_key": sample_row["event_key"],
                "packet_id": sample_row["packet_id"],
                "run_key": sample_row["run_key"],
                "check": check["check"],
                "result": check["result"],
                "detail": check["detail"],
            })
    return rows


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--package", type=Path,
                        default=ROOT / "results" / "FINAL" / "EXP1")
    parser.add_argument("--per-stratum", type=int, default=1)
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    arguments = parser.parse_args(argv)

    events_csv = arguments.package / "data" / "EXP1_Operational_Events.csv"
    if not events_csv.is_file():
        print(f"error: no event dataset at {events_csv}", file=sys.stderr)
        return 2

    report = run(events_csv, per_stratum=arguments.per_stratum, seed=arguments.seed)
    print(f"seed              {report['seed']}")
    print(f"events sampled    {report['events_sampled']} "
          f"across {len(STRATA)} required strata")
    if report["strata_not_exercised"]:
        print(f"not exercised     {', '.join(report['strata_not_exercised'])}")
    print(f"checks            {report['checks']} "
          f"({report['checks_passed']} passed, {report['checks_failed']} failed, "
          f"{report['checks_not_applicable']} n/a)")
    for row in report["samples"]:
        mark = {"PASS": "PASS", "FAIL": "FAIL"}.get(row["result"], "SKIP")
        print(f"  {mark}  {row['stratum']:<40} {row['packet_id']}")
        if row["failures"]:
            print(f"        {row['failures']}")
    print(f"\nPROVENANCE: {report['result']}")
    return 0 if report["result"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
