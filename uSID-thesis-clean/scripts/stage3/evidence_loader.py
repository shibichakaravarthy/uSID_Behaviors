#!/usr/bin/env python3
"""Stage 3 - evidence package loader.

    evidence_package.yaml -> captures, journeys, indexes

Reads Stage 2's Evidence Package and nothing else. It indexes what was
captured so a rule can ask a question in one call - which points saw this
destination address, what did this node record, does this pcap exist - and it
answers only in terms of what is in the package.

Nothing here compares evidence to expectation, and nothing here decides whether
a capture is good. A point with zero packets is loaded as a point with zero
packets; whether that silence is allowed is a question about the plan, and the
plan is not visible from this module.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from plan_loader import normalize

# Keys that, if Stage 2 ever writes them, carry these kinds of observation.
# Absence is what makes an evidence kind unavailable, and absence is reported
# as incomplete evidence - never as a failed verification.
SRH_KEYS = frozenset({"srh", "segment_routing_header", "extension_headers", "packet_fields"})
ROUTING_STATE_KEYS = frozenset({"routing_state", "routes", "fib", "localsid_table"})


class EvidenceError(RuntimeError):
    """Raised when the Evidence Package cannot be read as collected evidence."""


@dataclass(frozen=True)
class Capture:
    """One capture point as Stage 2 recorded it."""

    point: str
    node: str
    interface: str
    file: str | None
    file_created: bool
    packet_count: int
    destination_addresses: dict[str, int]
    error: str | None
    file_exists: bool = False
    file_bytes: int = 0

    def count_for(self, addresses) -> int:
        """Packets recorded here whose destination is one of `addresses`."""
        return sum(count for addr, count in self.destination_addresses.items()
                   if addr in addresses)

    @property
    def intact(self) -> bool:
        return self.file_created and self.error is None and self.file_exists


@dataclass(frozen=True)
class ObservedJourney:
    """One journey as Stage 2 instrumented and ran it."""

    id: str
    policy: dict
    traffic: dict
    instrumented_hops: tuple[dict, ...]
    all_points: tuple[str, ...]
    mandatory_points: tuple[str, ...]
    ecmp_groups: tuple[tuple[tuple[str, ...], ...], ...]

    @property
    def node_sequence(self) -> tuple[str, ...]:
        return tuple(hop.get("node") for hop in self.instrumented_hops)

    @property
    def target_address(self) -> str | None:
        return normalize(self.traffic.get("dst_addr"))


@dataclass(frozen=True)
class EvidenceModel:
    """Everything Stage 3 is allowed to know about what was collected."""

    path: Path
    meta: dict
    journeys: tuple[ObservedJourney, ...]
    captures: dict[str, Capture]
    provided_kinds: frozenset[str]
    points_by_node: dict[str, tuple[str, ...]] = field(default_factory=dict)
    points_by_address: dict[str, tuple[str, ...]] = field(default_factory=dict)

    def journey(self, journey_id: str) -> ObservedJourney | None:
        for journey in self.journeys:
            if journey.id == journey_id:
                return journey
        return None

    def points_with(self, address: str | None) -> tuple[str, ...]:
        """Every capture point that recorded a packet destined to `address`."""
        return self.points_by_address.get(normalize(address), ()) if address else ()

    def points_on(self, node: str, address: str | None = None) -> tuple[str, ...]:
        """Capture points on a node, optionally only those that saw an address."""
        points = self.points_by_node.get(node, ())
        if address is None:
            return points
        seen = set(self.points_with(address))
        return tuple(point for point in points if point in seen)

    def packets_with(self, address: str | None) -> int:
        return sum(self.captures[point].destination_addresses.get(normalize(address), 0)
                   for point in self.points_with(address))

    def observed_addresses(self) -> frozenset[str]:
        """Every distinct destination address anywhere in the package."""
        return frozenset(
            address
            for capture in self.captures.values()
            for address in capture.destination_addresses
        )


# ── Reading ─────────────────────────────────────────────────────────────────

def read_package(path: Path) -> dict:
    if not path.exists():
        raise EvidenceError(f"Evidence package not found: {path}")
    try:
        document = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise EvidenceError(f"Invalid YAML in {path}") from exc
    if not isinstance(document, dict):
        raise EvidenceError(f"Evidence package is not a mapping: {path}")
    for section in ("journeys", "captures"):
        if section not in document:
            raise EvidenceError(f"Evidence package has no '{section}' section: {path}")
    return document


def _detect_kinds(document: dict, captures: list) -> frozenset[str]:
    """Which kinds of observation the package actually carries.

    Named in the vocabulary Stage 1 uses for `expected_observations`, so a rule
    can ask for what was planned without knowing Stage 2's field names.
    """
    kinds = set()
    fields = {key for capture in captures if isinstance(capture, dict) for key in capture}
    top_level = set(document)

    if any(key in fields for key in ("packet_count", "file")):
        kinds.add("Packet Path")
    if "destination_addresses" in fields:
        kinds.add("Destination Address")
    if (fields | top_level) & SRH_KEYS:
        kinds.add("SRH")
    if (fields | top_level) & ROUTING_STATE_KEYS:
        kinds.add("Routing State")
    return frozenset(kinds)


def _load_captures(document: dict, package_dir: Path) -> dict[str, Capture]:
    captures: dict[str, Capture] = {}
    for entry in document.get("captures", []) or []:
        point = entry.get("point")
        if not point:
            raise EvidenceError("A capture record has no 'point'")

        relative = entry.get("file")
        resolved = (package_dir / relative) if relative else None
        exists = bool(resolved and resolved.exists())

        captures[point] = Capture(
            point=point,
            node=entry.get("node") or point.split(":", 1)[0],
            interface=entry.get("interface") or point.partition(":")[2],
            file=relative,
            file_created=bool(entry.get("file_created")),
            packet_count=int(entry.get("packet_count") or 0),
            destination_addresses={
                normalize(address): int(count)
                for address, count in (entry.get("destination_addresses") or {}).items()
            },
            error=entry.get("error"),
            file_exists=exists,
            file_bytes=resolved.stat().st_size if exists else 0,
        )
    return captures


def _load_journeys(document: dict) -> tuple[ObservedJourney, ...]:
    journeys = []
    for entry in document.get("journeys", []) or []:
        points = entry.get("observation_points", {}) or {}
        planned = entry.get("planned_execution_path", {}) or {}
        journeys.append(ObservedJourney(
            id=entry.get("id") or "unnamed",
            policy=entry.get("policy", {}) or {},
            traffic=entry.get("traffic", {}) or {},
            instrumented_hops=tuple(planned.get("hops", []) or []),
            all_points=tuple(points.get("all", []) or []),
            mandatory_points=tuple(points.get("mandatory", []) or []),
            ecmp_groups=tuple(
                tuple(tuple(branch) for branch in group)
                for group in (points.get("ecmp_alternatives", []) or [])
            ),
        ))
    return tuple(journeys)


def load_evidence(path: Path) -> EvidenceModel:
    """The Evidence Package, indexed for the questions the rules will ask."""
    document = read_package(path)
    captures = _load_captures(document, path.parent)

    by_node: dict[str, list[str]] = defaultdict(list)
    by_address: dict[str, list[str]] = defaultdict(list)
    for point in sorted(captures):
        capture = captures[point]
        by_node[capture.node].append(point)
        for address, count in capture.destination_addresses.items():
            if count:
                by_address[address].append(point)

    journeys = _load_journeys(document)
    if not journeys:
        raise EvidenceError(f"Evidence package records no journeys: {path}")

    return EvidenceModel(
        path=path,
        meta=document.get("evidence_package", {}) or {},
        journeys=journeys,
        captures=captures,
        provided_kinds=_detect_kinds(document, document.get("captures", []) or []),
        points_by_node={node: tuple(points) for node, points in by_node.items()},
        points_by_address={addr: tuple(points) for addr, points in by_address.items()},
    )
