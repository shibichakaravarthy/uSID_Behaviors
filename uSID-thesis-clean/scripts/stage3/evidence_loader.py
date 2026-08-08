#!/usr/bin/env python3

import sys
from pathlib import Path

_SCRIPTS_ROOT = Path(__file__).resolve().parents[1]
if str(_SCRIPTS_ROOT) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_ROOT))

from common.documents import read_mapping  # noqa: E402
# `normalize` is the shared address normaliser; it reaches this module through
# plan_loader so that the plan and the evidence are normalised identically
# before they are compared.
from plan_loader import normalize  # noqa: E402

# Keys that carry these kinds of observation. Stage 2 writes the first name in
# each set; the others are accepted so a package written by a different
# collector is still readable. A key that is present but empty carries nothing,
# and is treated as absence - absence being reported as incomplete evidence,
# never as a failed verification.
#
# These are plain sets of the accepted key names.
SRH_KEYS = {"srh", "segment_routing_header", "extension_headers", "packet_fields"}
ROUTING_STATE_KEYS = {"routing_state", "routes", "fib", "localsid_table"}


class EvidenceError(RuntimeError):
    """Raised when the Evidence Package cannot be read as collected evidence."""


class Capture:
    """One capture point as Stage 2 recorded it."""

    def __init__(self, point, node, interface, file, file_created, packet_count,
                 destination_addresses, error, file_exists=False, file_bytes=0,
                 srh=None):
        self.point = point
        self.node = node
        self.interface = interface
        self.file = file
        self.file_created = file_created
        self.packet_count = packet_count
        self.destination_addresses = destination_addresses
        self.error = error
        self.file_exists = file_exists
        self.file_bytes = file_bytes
        # Default to an empty dict, created fresh per instance.
        if srh is None:
            srh = {}
        self.srh = srh

    def count_for(self, addresses):
        """Packets recorded here whose destination is one of `addresses`."""
        total = 0
        for addr, count in self.destination_addresses.items():
            if addr in addresses:
                total = total + count
        return total

    def headers_for(self, address):
        """Every distinct routing-header shape recorded here for one destination.

        Stage 2 groups packets by (destination, header), so one entry stands for
        every packet that carried that header to that address. A destination the
        capture saw but recorded no header shape for returns an empty tuple,
        which is the absence of evidence rather than the absence of an SRH.
        """
        key = normalize(address)
        if not key:
            return ()

        entries = self.srh.get("headers")
        if not entries:
            return ()

        matched = []
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            if normalize(entry.get("destination_address")) == key:
                matched.append(entry)
        return tuple(matched)

    @property
    def intact(self):
        # A capture is intact when its file was created, it had no error, and
        # the referenced file is actually present on disk.
        if not self.file_created:
            return False
        if self.error is not None:
            return False
        if not self.file_exists:
            return False
        return True


class ObservedJourney:
    """One journey as Stage 2 instrumented and ran it."""

    def __init__(self, id, policy, traffic, instrumented_hops, all_points,
                 mandatory_points, ecmp_groups):
        self.id = id
        self.policy = policy
        self.traffic = traffic
        self.instrumented_hops = instrumented_hops
        self.all_points = all_points
        self.mandatory_points = mandatory_points
        self.ecmp_groups = ecmp_groups

    @property
    def node_sequence(self):
        nodes = []
        for hop in self.instrumented_hops:
            nodes.append(hop.get("node"))
        return tuple(nodes)

    @property
    def target_address(self):
        return normalize(self.traffic.get("dst_addr"))


class EvidenceModel:
    """Everything Stage 3 is allowed to know about what was collected."""

    def __init__(self, path, meta, journeys, captures, provided_kinds,
                 points_by_node=None, points_by_address=None, routing_state=()):
        self.path = path
        self.meta = meta
        self.journeys = journeys
        self.captures = captures
        self.provided_kinds = provided_kinds
        # Default empty dicts, created fresh so instances never share one dict.
        if points_by_node is None:
            points_by_node = {}
        if points_by_address is None:
            points_by_address = {}
        self.points_by_node = points_by_node
        self.points_by_address = points_by_address
        self.routing_state = routing_state

    def journey(self, journey_id):
        for journey in self.journeys:
            if journey.id == journey_id:
                return journey
        return None

    def points_with(self, address):
        """Every capture point that recorded a packet destined to `address`."""
        if not address:
            return ()
        key = normalize(address)
        return self.points_by_address.get(key, ())

    def points_on(self, node, address=None):
        """Capture points on a node, optionally only those that saw an address."""
        points = self.points_by_node.get(node, ())
        if address is None:
            return points
        # Keep only the points that also saw the given address.
        seen = set(self.points_with(address))
        kept = []
        for point in points:
            if point in seen:
                kept.append(point)
        return tuple(kept)

    def packets_with(self, address):
        key = normalize(address)
        total = 0
        for point in self.points_with(address):
            capture = self.captures[point]
            total = total + capture.destination_addresses.get(key, 0)
        return total

    def observed_addresses(self):
        """Every distinct destination address anywhere in the package."""
        addresses = set()
        for capture in self.captures.values():
            for address in capture.destination_addresses:
                addresses.add(address)
        return frozenset(addresses)

    def headers_on(self, node, address):
        """Routing-header shapes recorded for `address` at any point on `node`.

        Returns a list of (point, header) pairs so a finding can name the
        capture that produced it. The same header seen on two interfaces of one
        node appears twice, which is what lets the caller tell an ingress
        observation from an egress one.
        """
        found = []
        for point in self.points_on(node, address):
            for header in self.captures[point].headers_for(address):
                found.append((point, header))
        return found


# -- Reading -----------------------------------------------------------------

def read_package(path):
    return read_mapping(
        path,
        "Evidence package",
        error=EvidenceError,
        require=("journeys", "captures"),
    )


def _srh_observed(captures):
    """Whether the package says, for packets it saw, what routing header they held.

    A capture that examined packets and found none carrying an SRH still
    carries SRH evidence - "no routing header on the wire" is what a uSID
    deployment, or one applying PSP, is expected to show. What does not count is
    a package that never looked.
    """
    for capture in captures:
        # Only dict-shaped capture records have an 'srh' field.
        if isinstance(capture, dict):
            srh = capture.get("srh")
        else:
            srh = None

        if isinstance(srh, dict):
            examined = srh.get("packets_examined")
            if not examined:
                examined = 0
            if int(examined) > 0:
                return True
        elif srh:
            # A non-dict, non-empty srh value still counts as SRH evidence.
            return True
    return False


def _routing_state_observed(document):
    """Whether at least one node actually reported its forwarding state."""
    entries = document.get("routing_state")
    if isinstance(entries, list):
        for entry in entries:
            if isinstance(entry, dict) and entry.get("collected"):
                return True
        return False
    # Not a list: it counts only if it is otherwise "truthy" (non-empty).
    return bool(entries)


def _detect_kinds(document, captures):
    """Which kinds of observation the package actually carries.

    Named in the vocabulary Stage 1 uses for `expected_observations`, so a rule
    can ask for what was planned without knowing Stage 2's field names. A kind
    counts as carried only when something was recorded under it: a key written
    but left empty - a routing-state read that no node answered, a capture whose
    packets were never examined - is the observation not having been made.
    """
    kinds = set()

    # Every field name that appears on any dict-shaped capture record.
    fields = set()
    for capture in captures:
        if isinstance(capture, dict):
            for key in capture:
                fields.add(key)

    top_level = set(document)
    other_keys = fields | top_level

    if ("packet_count" in fields) or ("file" in fields):
        kinds.add("Packet Path")
    if "destination_addresses" in fields:
        kinds.add("Destination Address")

    # SRH counts if packets were actually examined, or if an alternative SRH
    # key (other than "srh") is present.
    srh_alt_keys = (other_keys & SRH_KEYS) - {"srh"}
    if _srh_observed(captures) or srh_alt_keys:
        kinds.add("SRH")

    # Routing state counts if a node reported it, or if an alternative
    # routing-state key (other than "routing_state") is present.
    routing_alt_keys = (other_keys & ROUTING_STATE_KEYS) - {"routing_state"}
    if _routing_state_observed(document) or routing_alt_keys:
        kinds.add("Routing State")

    return frozenset(kinds)


def _load_captures(document, package_dir):
    captures = {}
    entries = document.get("captures", [])
    if not entries:
        entries = []
    for entry in entries:
        point = entry.get("point")
        if not point:
            raise EvidenceError("A capture record has no 'point'")

        relative = entry.get("file")
        if relative:
            resolved = package_dir / relative
        else:
            resolved = None

        exists = bool(resolved and resolved.exists())

        # Derive node/interface from the point string if not given explicitly.
        # A point looks like "node:interface".
        node = entry.get("node")
        if not node:
            node = point.split(":", 1)[0]

        interface = entry.get("interface")
        if not interface:
            # partition splits on the first ":"; index [2] is the part after it.
            interface = point.partition(":")[2]

        # Normalize every destination address key, keeping the integer count.
        raw_addresses = entry.get("destination_addresses")
        if not raw_addresses:
            raw_addresses = {}
        destination_addresses = {}
        for address, count in raw_addresses.items():
            destination_addresses[normalize(address)] = int(count)

        packet_count = entry.get("packet_count")
        if not packet_count:
            packet_count = 0

        if exists:
            file_bytes = resolved.stat().st_size
        else:
            file_bytes = 0

        srh = entry.get("srh")
        if not srh:
            srh = {}

        captures[point] = Capture(
            point=point,
            node=node,
            interface=interface,
            file=relative,
            file_created=bool(entry.get("file_created")),
            packet_count=int(packet_count),
            destination_addresses=destination_addresses,
            error=entry.get("error"),
            file_exists=exists,
            file_bytes=file_bytes,
            srh=srh,
        )
    return captures


def _load_journeys(document):
    journeys = []
    entries = document.get("journeys", [])
    if not entries:
        entries = []
    for entry in entries:
        points = entry.get("observation_points", {})
        if not points:
            points = {}
        planned = entry.get("planned_execution_path", {})
        if not planned:
            planned = {}

        hops = planned.get("hops", [])
        if not hops:
            hops = []

        all_points = points.get("all", [])
        if not all_points:
            all_points = []

        mandatory_points = points.get("mandatory", [])
        if not mandatory_points:
            mandatory_points = []

        # Each ECMP group is a list of branches; each branch is a list of
        # points. Turn every level into tuples so nothing can be changed later.
        raw_groups = points.get("ecmp_alternatives", [])
        if not raw_groups:
            raw_groups = []
        ecmp_groups_list = []
        for group in raw_groups:
            branches_list = []
            for branch in group:
                branches_list.append(tuple(branch))
            ecmp_groups_list.append(tuple(branches_list))
        ecmp_groups = tuple(ecmp_groups_list)

        journey_id = entry.get("id")
        if not journey_id:
            journey_id = "unnamed"

        policy = entry.get("policy", {})
        if not policy:
            policy = {}
        traffic = entry.get("traffic", {})
        if not traffic:
            traffic = {}

        journeys.append(ObservedJourney(
            id=journey_id,
            policy=policy,
            traffic=traffic,
            instrumented_hops=tuple(hops),
            all_points=tuple(all_points),
            mandatory_points=tuple(mandatory_points),
            ecmp_groups=ecmp_groups,
        ))
    return tuple(journeys)


def load_evidence(path):
    """The Evidence Package, indexed for the questions the rules will ask."""
    document = read_package(path)
    captures = _load_captures(document, path.parent)

    # Build two indexes: which points sit on each node, and which points saw
    # each destination address. Iterate points in sorted order so the lists are
    # stable and reproducible.
    by_node = {}
    by_address = {}
    for point in sorted(captures):
        capture = captures[point]

        if capture.node not in by_node:
            by_node[capture.node] = []
        by_node[capture.node].append(point)

        for address, count in capture.destination_addresses.items():
            if count:
                if address not in by_address:
                    by_address[address] = []
                by_address[address].append(point)

    journeys = _load_journeys(document)
    if not journeys:
        raise EvidenceError(f"Evidence package records no journeys: {path}")

    # Freeze each index list into a tuple.
    points_by_node = {}
    for node, points in by_node.items():
        points_by_node[node] = tuple(points)

    points_by_address = {}
    for addr, points in by_address.items():
        points_by_address[addr] = tuple(points)

    meta = document.get("evidence_package", {})
    if not meta:
        meta = {}

    raw_captures = document.get("captures", [])
    if not raw_captures:
        raw_captures = []
    provided_kinds = _detect_kinds(document, raw_captures)

    routing_state_raw = document.get("routing_state")
    if not routing_state_raw:
        routing_state_raw = ()
    routing_state = tuple(routing_state_raw)

    return EvidenceModel(
        path=path,
        meta=meta,
        journeys=journeys,
        captures=captures,
        provided_kinds=provided_kinds,
        points_by_node=points_by_node,
        points_by_address=points_by_address,
        routing_state=routing_state,
    )