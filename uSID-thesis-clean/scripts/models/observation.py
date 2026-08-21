#!/usr/bin/env python3
"""The canonical representation of one packet seen at one observation point.

Stage 2 already writes everything this module needs. `Packet_Evidence.txt` holds
one JSON Lines record per packet per capture point (timestamp, source,
destination, hop limit, frame and payload lengths, traffic class, flow label,
next header) and `SRv6_Evidence.txt` holds the parallel routing-header record
for the same packets. What did not exist before is a single object joining the
two, and an explicit statement of how well each field is known.

That second part is the point. A field that was read from the wire and a field
that was computed from a declared locator geometry are both "available", but
they do not support the same claims. Recording the difference is what lets a
later stage say "the evidence does not decide this" instead of quietly guessing,
and it is what makes the three-valued verdict fall out of the evidence rather
than being asserted next to it.

    DIRECT          read from the captured bytes
    CORRELATED      established by joining two or more observations
    INFERRED        derived from observed bytes plus declared configuration
    MISSING         should exist for this observation point, and does not
    NOT_APPLICABLE  cannot exist here, and its absence is not a gap

MISSING and NOT_APPLICABLE must never be conflated. A packet carrying no routing
header has NOT_APPLICABLE Segments Left - that is what a decapsulated packet
looks like, and reporting it as MISSING would make correct evidence read as an
instrumentation failure.
"""

import json
from dataclasses import dataclass, field
from pathlib import Path

DIRECT = "DIRECT"
CORRELATED = "CORRELATED"
INFERRED = "INFERRED"
MISSING = "MISSING"
NOT_APPLICABLE = "NOT_APPLICABLE"

# Evidence classes ordered by how much weight a claim resting on them can bear.
# Used when a field is available from more than one route and the stronger
# provenance should win.
EVIDENCE_STRENGTH = {
    DIRECT: 4,
    CORRELATED: 3,
    INFERRED: 2,
    NOT_APPLICABLE: 1,
    MISSING: 0,
}

# The two Stage 2 evidence files, and the key that joins them. A capture point
# plus a packet number identifies one packet in one file uniquely, because the
# packet number is the ordinal within that point's own pcap.
PACKET_EVIDENCE = "Packet_Evidence.txt"
SRV6_EVIDENCE = "SRv6_Evidence.txt"
JOIN_KEY = ("capture_point", "packet_number")


@dataclass
class Observation:
    """One packet at one capture point, with the provenance of every field.

    Field values live in `values`; the evidence class of each lives in
    `evidence`. Reading through `get()` rather than touching `values` directly
    keeps the two in step, and makes it impossible to consume a value without
    the caller having had the chance to see how it was obtained.
    """

    observation_id: str
    run_id: str
    capture_point: str
    node: str
    interface: str
    packet_number: int
    values: dict = field(default_factory=dict)
    evidence: dict = field(default_factory=dict)

    # Assigned by the correlation stage once this observation has been matched
    # to the other sightings of the same packet. Absent until then, which is why
    # neither is a constructor argument.
    packet_id: str = None
    correlation_method: str = None
    correlation_confidence: str = None

    def set(self, name, value, evidence_class):
        """Record one field together with how it was obtained.

        A value of None with a DIRECT class is a contradiction - DIRECT means
        bytes were read - so it is stored as MISSING instead. This keeps the
        common case (a parser returning None for an absent field) from silently
        claiming stronger provenance than it has.
        """
        if value is None and evidence_class in (DIRECT, CORRELATED, INFERRED):
            evidence_class = MISSING
        self.values[name] = value
        self.evidence[name] = evidence_class

    def get(self, name):
        """The value of a field, or None when it is not known."""
        return self.values.get(name)

    def evidence_of(self, name):
        """How `name` was obtained. Unset fields report MISSING, not None."""
        return self.evidence.get(name, MISSING)

    def is_known(self, name):
        """Whether a field carries a value a comparison may rely upon.

        NOT_APPLICABLE is deliberately excluded: it is a definite statement that
        no value can exist, which is different from a value being present.
        """
        return self.evidence_of(name) in (DIRECT, CORRELATED, INFERRED)

    def as_record(self):
        """A flat JSON-serialisable form, one line per observation."""
        record = {
            "observation_id": self.observation_id,
            "run_id": self.run_id,
            "packet_id": self.packet_id,
            "capture_point": self.capture_point,
            "node": self.node,
            "interface": self.interface,
            "packet_number": self.packet_number,
            "correlation_method": self.correlation_method,
            "correlation_confidence": self.correlation_confidence,
        }
        for name in sorted(self.values):
            record[name] = self.values[name]
        record["evidence"] = dict(sorted(self.evidence.items()))
        return record


def _read_json_lines(path):
    """Every JSON object in a Stage 2 evidence file.

    The files carry a comment banner before the records, so non-JSON lines are
    skipped rather than treated as corruption.
    """
    records = []
    if not Path(path).exists():
        return records
    with open(path, "r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return records


def _srh_fields(observation, srh_record):
    """Attach the routing-header fields, distinguishing absent from unobserved.

    When `srh_present` is false the SRH fields are NOT_APPLICABLE: an exposed
    inner packet after a decapsulation genuinely has no Segments Left, and that
    absence is itself the observation which proves the decapsulation happened.
    When no SRv6 record was found at all, the same fields are MISSING, because
    the evidence that would have decided is not there.
    """
    if srh_record is None:
        for name in ("srh_present", "routing_type", "segments_left", "last_entry",
                     "flags", "tag", "segment_list", "srh_next_header",
                     "hdr_ext_len"):
            observation.set(name, None, MISSING)
        return

    present = bool(srh_record.get("srh_present"))
    observation.set("srh_present", present, DIRECT)

    # Absent header: every field below it is inapplicable rather than unknown.
    header_class = DIRECT if present else NOT_APPLICABLE
    for name in ("routing_type", "segments_left", "last_entry", "flags", "tag",
                 "srh_next_header", "hdr_ext_len"):
        observation.set(name, srh_record.get(name) if present else None, header_class)

    # Stage 2 names the segment list `sid_list`; it is exposed here under the
    # RFC 8754 field name so that every consumer speaks the specification's
    # vocabulary rather than the collector's.
    segments = srh_record.get("sid_list") if present else None
    observation.set("segment_list", list(segments) if segments else
                    ([] if present else None), header_class)


def load_observations(run_dir, run_id=None):
    """Every packet observation in one run, joined across the two evidence files.

    Reads `Packet_Evidence.txt` and `SRv6_Evidence.txt` and pairs their records
    on (capture point, packet number). Nothing is aggregated: one Observation is
    produced per packet per capture point, which is the granularity the two
    source files already carry and which the aggregated evidence package does
    not preserve.

    Args:
        run_dir: a run directory, or its `evidence/` subdirectory.
        run_id: identity recorded on each observation; defaults to the run
            directory's own name.

    Returns:
        A list of Observation, ordered by capture timestamp then capture point,
        so that a stable ordinal within a capture point is available to the
        correlation stage.
    """
    run_path = Path(run_dir)
    evidence_dir = run_path if run_path.name == "evidence" else run_path / "evidence"
    if run_id is None:
        run_id = run_path.name if run_path.name != "evidence" else run_path.parent.name

    packet_records = _read_json_lines(evidence_dir / PACKET_EVIDENCE)
    srv6_records = _read_json_lines(evidence_dir / SRV6_EVIDENCE)

    srv6_index = {}
    for record in srv6_records:
        key = tuple(record.get(name) for name in JOIN_KEY)
        srv6_index[key] = record

    observations = []
    for record in packet_records:
        key = tuple(record.get(name) for name in JOIN_KEY)
        point = record.get("capture_point") or ""
        node = record.get("node") or (point.split(":")[0] if ":" in point else point)
        interface = record.get("interface") or (point.split(":")[1] if ":" in point else "")

        observation = Observation(
            observation_id=f"{run_id}/{point}/{record.get('packet_number')}",
            run_id=run_id,
            capture_point=point,
            node=node,
            interface=interface,
            packet_number=record.get("packet_number"),
        )

        # Read from the captured bytes: these are the strongest evidence there is.
        for name, source in (
            ("timestamp", "capture_timestamp"),
            ("ipv6_source", "source_address"),
            ("ipv6_destination", "destination_address"),
            ("hop_limit", "hop_limit"),
            ("traffic_class", "traffic_class"),
            ("flow_label", "flow_label"),
            ("payload_length", "payload_length"),
            ("packet_length", "original_frame_length"),
            ("captured_length", "captured_frame_length"),
            ("next_header", "next_header"),
        ):
            observation.set(name, record.get(source), DIRECT)

        observation.set("pcap_file", record.get("pcap_file"), DIRECT)
        _srh_fields(observation, srv6_index.get(key))
        observations.append(observation)

    observations.sort(key=lambda item: (item.get("timestamp") or "", item.capture_point))
    return observations


def summarise_evidence(observations):
    """How many observations carry each evidence class, per field.

    The aggregated view that Stage 2 used to persist instead of the detail. It
    is reproduced here as what it should always have been - a view computed from
    retained evidence, never the only surviving form of it.
    """
    summary = {}
    for observation in observations:
        for name in observation.evidence:
            counts = summary.setdefault(name, {})
            evidence_class = observation.evidence_of(name)
            counts[evidence_class] = counts.get(evidence_class, 0) + 1
    return summary
