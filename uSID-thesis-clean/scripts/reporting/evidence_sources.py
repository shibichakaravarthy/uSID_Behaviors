#!/usr/bin/env python3
"""Reporting - evidence loading and source detection.

Stage 2 writes its evidence as JSON Lines text files. This module reads every
such file in a directory and decides, from the shape of the records alone,
which observation family each file carries:

    kernel   - what each node's kernel reported about its forwarding state
    packet   - the IPv6 header of every captured packet
    srv6     - the SRH of every captured packet
    capture  - one metadata record per capture point

Detection is by key signature, never by file name, so renaming an input file
(or adding another one of the same family) changes nothing. Nothing here
interprets the data; it only loads and labels it.
"""

import json
from pathlib import Path

# Printed wherever an evidence record simply does not carry a field. Reports
# stay rectangular instead of failing on data that was never collected.
MISSING = "n/a"

# A record belongs to the first family whose keys it carries; a file belongs to
# the family that most of its records matched. Add a tuple here to teach the
# loader about a new evidence family - no other module needs to change.
SOURCE_SIGNATURES = (
    ("capture", ("pcap_parse_status",)),
    ("srv6", ("srh_present",)),
    ("packet", ("source_address", "destination_address")),
    ("kernel", ("record",)),
)


class EvidenceSource:
    """One loaded evidence family: where it came from and what it holds."""

    def __init__(self, family):
        self.family = family
        self.paths = []
        self.records = []
        self.header_lines = []
        self.unreadable_lines = 0

    def add_file(self, path, records, header_lines, unreadable_lines):
        self.paths.append(Path(path))
        self.records.extend(records)
        self.header_lines.extend(header_lines)
        self.unreadable_lines += unreadable_lines

    @property
    def file_names(self):
        return [path.name for path in self.paths]

    def __len__(self):
        return len(self.records)


def load_jsonl(path):
    """Read one JSON Lines evidence file.

    Returns (records, header_lines, unreadable_lines). Comment lines starting
    with '#' are kept separately as provenance, and a line that does not parse
    is counted rather than raised, so one damaged line cannot lose a run.
    """
    records = []
    header_lines = []
    unreadable_lines = 0

    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            text = line.strip()
            if not text:
                continue
            if text.startswith("#"):
                header_lines.append(text.lstrip("# ").strip())
                continue
            try:
                parsed = json.loads(text)
            except ValueError:
                unreadable_lines += 1
                continue
            # Only mappings can be turned into report rows.
            if isinstance(parsed, dict):
                records.append(parsed)
            else:
                unreadable_lines += 1

    return records, header_lines, unreadable_lines


def classify_record(record):
    """Return the evidence family a single record looks like, or None."""
    for family, required_keys in SOURCE_SIGNATURES:
        if all(key in record for key in required_keys):
            return family
    return None


def detect_family(records):
    """Return the family that most records in a file match, or None."""
    votes = {}
    for record in records:
        family = classify_record(record)
        if family:
            votes[family] = votes.get(family, 0) + 1

    if not votes:
        return None

    # The winner is simply the family with the most matching records.
    return max(votes, key=lambda family: votes[family])


def discover_sources(evidence_dir, patterns=("*.txt",)):
    """Load every evidence file in a directory and group them by family.

    Files of the same family are merged, so a run split over several files is
    reported exactly like a run written to one.
    """
    evidence_dir = Path(evidence_dir)
    if not evidence_dir.is_dir():
        raise FileNotFoundError("Evidence directory not found: %s" % evidence_dir)

    candidates = []
    for pattern in patterns:
        candidates.extend(sorted(evidence_dir.glob(pattern)))

    sources = {}
    skipped = []

    for path in candidates:
        records, header_lines, unreadable = load_jsonl(path)
        family = detect_family(records)
        if not family:
            # A text file that carries no recognisable record is not evidence.
            skipped.append(path.name)
            continue

        source = sources.setdefault(family, EvidenceSource(family))
        source.add_file(path, records, header_lines, unreadable)

    return sources, skipped


def records_for(sources, family):
    """Records of one family, or an empty list when that family is absent."""
    source = sources.get(family)
    if not source:
        return []
    return source.records


def pick(record, candidates, default=MISSING):
    """First present, non-empty value among several possible field names.

    This is how the reports stay generic: a column asks for the meanings it
    wants ("whichever field holds the outgoing device") instead of naming one
    exact key, and a field that was never collected degrades to MISSING.
    """
    for key in candidates:
        if key not in record:
            continue
        value = record[key]
        if value is None:
            continue
        if isinstance(value, str) and not value.strip():
            continue
        if isinstance(value, (list, tuple, dict)) and not value:
            continue
        return value
    return default


def present_keys(records):
    """Sorted union of every field name seen in a set of records."""
    keys = set()
    for record in records:
        keys.update(record.keys())
    return sorted(keys)


def as_text(value, separator=" > "):
    """Flatten a value into something a table cell can hold."""
    if value is None:
        return MISSING
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, (list, tuple)):
        if not value:
            return MISSING
        return separator.join(as_text(item, separator) for item in value)
    if isinstance(value, dict):
        if not value:
            return MISSING
        return " ".join("%s=%s" % (key, as_text(val, separator)) for key, val in value.items())
    return str(value)
