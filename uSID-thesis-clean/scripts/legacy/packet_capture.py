#!/usr/bin/env python3

from __future__ import annotations

import argparse
import ipaddress
import json
import logging
import struct
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path


DEFAULT_PING_TARGET = 20
DEFAULT_PING_INTERVAL = 0.2
SIDECAR_IMAGE = "nicolaka/netshoot"
SIDECAR_PREFIX = "obscap-"

# BPF Filter to capture SRv6 encapsulated traffic (Routing Header = 43)
# OR raw ICMPv6 data traffic (ignoring ND 135/136 and RAs/RSs 133/134).
DATA_TRAFFIC_FILTER = "ip6 proto 43 or (icmp6 and ip6[40] != 133 and ip6[40] != 134 and ip6[40] != 135 and ip6[40] != 136)"

# seg6local behaviors that forward the carrier on rather than terminating it.
# Everything else (End.DX6, End.DT6, ...) decapsulates, ending the SRv6 path.
# Must agree with the 'forwarding' column of SEG6LOCAL_BEHAVIORS in
# scripts/stage1/info_collector.py, which is what names the behaviors this
# module reads back out of policies.json: uA is the uSID End.X and shifts the
# carrier on, so omitting it here made every uA transit hop look like an
# endpoint, with no outgoing DA for the carrier shift to be verified against.
FORWARDING_BEHAVIORS = frozenset({"uN", "uA", "End", "End.X", "End.T"})


def is_terminating_behavior(behavior: str | None) -> bool:
    """Whether a local-SID behavior decapsulates (ends the path) vs forwards."""
    return bool(behavior) and behavior not in FORWARDING_BEHAVIORS


def normalize_addr(addr: str | None) -> str | None:
    """Canonical IPv6 string, so a full-form and a compressed DA compare equal."""
    if not addr:
        return None
    try:
        return str(ipaddress.IPv6Address(addr))
    except ValueError:
        return addr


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


class CaptureError(RuntimeError):
    """Raised when traffic generation or packet capture fails."""


class PlanError(RuntimeError):
    """Raised when the observation plan is invalid."""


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


@dataclass(frozen=True)
class JourneyTraffic:
    """Traffic generation inputs derived from one journey."""

    journey_id: str
    src_host: str
    dst_addr: str


@dataclass(frozen=True)
class RuntimePaths:
    """Resolved filesystem layout for this module."""

    repo_root: Path
    config_dir: Path
    output_dir: Path


@dataclass
class CaptureRecord:
    """Operational status for one capture interface."""

    interface: CaptureInterface
    container_name: str
    output_path: Path
    started: bool = False
    auto_stopped: bool = False
    file_created: bool = False
    valid_packets: bool = False
    packet_count: int = 0
    dst_addrs: dict[str, int] = field(default_factory=dict)
    error: str | None = None


@dataclass(frozen=True)
class JourneyValidation:
    """Per-journey validation rules derived from the observation plan."""

    journey_id: str
    mandatory_points: frozenset[str]
    alternative_groups: tuple[tuple[frozenset[str], ...], ...]


def configure_logging(verbose: bool) -> None:
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(level=level, format="%(levelname)s: %(message)s")


def resolve_paths(config_override: str | None, output_override: str | None) -> RuntimePaths:
    script_dir = Path(__file__).resolve().parent
    repo_root = script_dir.parents[1]
    config_dir = (
        Path(config_override).resolve()
        if config_override
        # NOTE: this expects the seven per-section JSON files of the previous
        # Stage 1. Stage 1 now emits a single observation_plan.yaml instead, so
        # this module needs its input contract repointed at that plan by
        # whichever stage ends up owning capture. Left explicit rather than
        # silently defaulting into Stage 1's directory, which holds the plan
        # only: capture generates traffic and records packets, and Stage 1 does
        # neither.
        else repo_root / "scripts" / "final" / "collected"
    )
    output_dir = (
        Path(output_override).resolve()
        if output_override
        else repo_root / "scripts" / "final" / "results" / "observation_packets" / "pcaps"
    )

    return RuntimePaths(
        repo_root=repo_root,
        config_dir=config_dir,
        output_dir=output_dir,
    )


def load_configs(config_dir: Path) -> dict:
    configs = {}
    for name in ("experiment", "hosts", "localsids", "policies", "routers", "topology"):
        path = config_dir / f"{name}.json"
        if not path.exists():
            path = config_dir / f"{name.rstrip('s')}.json"
            if not path.exists():
                raise PlanError(f"Configuration file not found: {name}(s).json in {config_dir}")
        try:
            configs[name] = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise PlanError(f"Invalid JSON in {path}") from exc
    return configs


def build_hop_model(headend: str, usid_path: list[dict], dst_host: str | None) -> list[dict]:
    """The logical observation path of one policy: its ordered SRv6 hops.

    uSID compresses the segment list into the destination address, so the
    per-hop change is the DA carrier shift - the active uSID advancing - not a
    Segments-Left decrement (the SRH carries one segment, SL stays 0). Each hop
    records the active uSID and DA it forwards on, and what they become after
    its behavior runs; a terminating behavior (End.DX6) decapsulates instead.
    """
    hops: list[dict] = []
    if not usid_path:
        return hops

    hops.append({
        "node": headend,
        "role": "encap",
        "behavior": "H.Encaps",
        "active_usid_in": None,
        "active_usid_out": usid_path[0].get("usid"),
        "da_in": None,
        "da_out": usid_path[0].get("address"),
        "next_node": usid_path[0].get("node"),
    })

    for index, seg in enumerate(usid_path):
        nxt = usid_path[index + 1] if index + 1 < len(usid_path) else None
        terminating = is_terminating_behavior(seg.get("behavior"))
        hops.append({
            "node": seg.get("node"),
            "role": "decap" if terminating else "transit",
            "behavior": seg.get("behavior"),
            "active_usid_in": seg.get("usid"),
            "active_usid_out": None if terminating else (nxt.get("usid") if nxt else None),
            "da_in": seg.get("address"),
            "da_out": None if terminating else (nxt.get("address") if nxt else None),
            "next_node": dst_host if terminating else (nxt.get("node") if nxt else None),
        })
    return hops


def generate_journeys(configs: dict) -> list[dict]:
    policies = configs["policies"]
    hosts = configs["hosts"]
    topology = configs["topology"]
    
    adj = {}
    for link in topology.get("links", []):
        node_a, iface_a = link[0].split(":")
        node_b, iface_b = link[1].split(":")
        adj.setdefault(node_a, {})[node_b] = (iface_a, iface_b)
        adj.setdefault(node_b, {})[node_a] = (iface_b, iface_a)

    def all_shortest_paths(src: str, dst: str) -> list[list[str]]:
        """Every equal-cost (minimum-hop) path from `src` to `dst`.

        IS-IS carries no per-link metric in this lab, so all links cost the
        same and a FIB leg with several minimum-hop paths is true ECMP: the
        kernel picks one by flow-hash, unknowable from the static config. The
        capture plans for all of them and validation accepts whichever the
        kernel used.
        """
        if src == dst:
            return [[src]]
        dist = {src: 0}
        preds: dict[str, list[str]] = {}
        queue = [src]
        while queue:
            node = queue.pop(0)
            for neighbor in adj.get(node, {}):
                if neighbor not in dist:
                    dist[neighbor] = dist[node] + 1
                    preds[neighbor] = [node]
                    queue.append(neighbor)
                elif dist[neighbor] == dist[node] + 1:
                    preds[neighbor].append(node)
        if dst not in dist:
            raise PlanError(f"No path found between {src} and {dst}")
        paths: list[list[str]] = []

        def build(node: str, tail: list[str]) -> None:
            if node == src:
                paths.append([src, *tail])
                return
            for pred in preds.get(node, []):
                build(pred, [node, *tail])

        build(dst, [])
        return paths

    def shortest_path(src: str, dst: str) -> list[str]:
        """One minimum-hop path; any of the equal-cost options will do."""
        return all_shortest_paths(src, dst)[0]

    def find_host_in_subnet(subnet_str: str) -> tuple[str | None, str | None]:
        subnet = ipaddress.IPv6Network(subnet_str, strict=False)
        for hname, hinfo in hosts.items():
            ip_str = hinfo.get("ipv6", "")
            if ip_str:
                ip = ipaddress.IPv6Interface(ip_str).ip
                if ip in subnet:
                    return hname, str(ip)
        return None, None

    def find_src_host(headend: str, dst_host: str) -> str | None:
        for hname in hosts:
            if hname == dst_host:
                continue
            try:
                path = shortest_path(hname, dst_host)
                if headend in path:
                    return hname
            except Exception:
                pass
        for hname in hosts:
            if hname != dst_host:
                return hname
        return None

    # Interface -> neighbouring node, so a pinned egress (a headend policy dev,
    # or an End.X local-SID dev) can be followed to the next physical node.
    iface_neighbor: dict[tuple[str, str], str] = {}
    for endpoint_a, endpoint_b in topology.get("links", []):
        na, ia = endpoint_a.split(":")
        nb, ib = endpoint_b.split(":")
        iface_neighbor[(na, ia)] = nb
        iface_neighbor[(nb, ib)] = na

    localsids = configs["localsids"]

    def forwarding_interface(node: str) -> str | None:
        """Interface an End.X local-SID pins this node's egress to, else None."""
        for entry in localsids.get(node, {}).get("localsids", []):
            if entry.get("behavior") == "End.X" and entry.get("interface"):
                return entry["interface"]
        return None

    def terminating_interface(node: str) -> str | None:
        """Interface a decap local-SID (End.DX6, ...) hands the packet out on."""
        for entry in localsids.get(node, {}).get("localsids", []):
            if is_terminating_behavior(entry.get("behavior")) and entry.get("interface"):
                return entry["interface"]
        return None

    journeys = []
    for headend, data in policies.items():
        for pol in data.get("policies", []):
            dst_subnet = pol.get("destination", "")
            dst_host, dst_addr = find_host_in_subnet(dst_subnet)
            if not dst_host:
                continue
            
            src_host = find_src_host(headend, dst_host)
            anchors = [headend] + [seg["node"] for seg in pol.get("usid_path", [])]

            nodes_capture = []
            transit_legs = []

            # Pre-encap ingress at the headend, from the source-host side.
            if src_host:
                try:
                    src_path = shortest_path(src_host, headend)
                    nodes_capture.append({"name": headend, "interface": adj[headend][src_path[-2]][0]})
                except Exception:
                    pass

            # Walk each policy leg. The headend leaves on the policy dev and each
            # uSID hop on its own forwarding interface (End.X pins its dev), which
            # fixes the first hop; the rest of the leg is FIB, so every equal-cost
            # path is a candidate. Emit each leg's options as a transit_leg so the
            # validator makes the shared (pinned) hops mandatory and the divergent
            # ECMP interfaces alternatives - pass if any one full path carried it.
            for i in range(len(anchors) - 1):
                start, end = anchors[i], anchors[i + 1]
                first_iface = pol.get("interface") if i == 0 else forwarding_interface(start)

                if first_iface and (start, first_iface) in iface_neighbor:
                    neighbor = iface_neighbor[(start, first_iface)]
                    options = [sp[:-1] for sp in all_shortest_paths(neighbor, end)]
                else:
                    options = [sp[1:-1] for sp in all_shortest_paths(start, end)]

                transit_legs.append({"from": start, "to": end, "paths": options})

                # Capture every interface any equal-cost option crosses.
                for path in options:
                    chain = [start, *path, end]
                    for u, v in zip(chain, chain[1:]):
                        out_iface, in_iface = adj[u][v]
                        nodes_capture.append({"name": u, "interface": out_iface})
                        nodes_capture.append({"name": v, "interface": in_iface})

            # Decap egress at the terminating node, toward the destination host.
            term_iface = terminating_interface(anchors[-1])
            if term_iface:
                nodes_capture.append({"name": anchors[-1], "interface": term_iface})

            seen_n = set()
            unique_nc = []
            for nc in nodes_capture:
                key = (nc["name"], nc["interface"])
                if key not in seen_n:
                    seen_n.add(key)
                    unique_nc.append(nc)

            journeys.append({
                "id": f"{headend}-{pol.get('name', 'POL')}",
                "traffic": {"src_host": src_host, "dst_host": dst_host, "dst_addr": dst_addr},
                "nodes": unique_nc,
                "transit_legs": transit_legs,
                "hops": build_hop_model(headend, pol.get("usid_path", []), dst_host),
            })
            
    return journeys


def journey_capture_interfaces(journey: dict) -> list[CaptureInterface]:
    if journey.get("nodes"):
        seen: set[tuple[str, str]] = set()
        interfaces: list[CaptureInterface] = []
        for node in journey["nodes"]:
            key = (node["name"], node["interface"])
            if key in seen:
                continue
            seen.add(key)
            interfaces.append(CaptureInterface(node=node["name"], interface=node["interface"]))
        return interfaces

    if journey.get("capture_points"):
        seen = set()
        interfaces = []
        for capture_point in journey["capture_points"]:
            node_name = capture_point["node"]
            for direction in ("ingress_interfaces", "egress_interfaces"):
                for iface in capture_point.get(direction, []):
                    key = (node_name, iface)
                    if key in seen:
                        continue
                    seen.add(key)
                    interfaces.append(CaptureInterface(node=node_name, interface=iface))
        return interfaces

    raise PlanError(f"Journey '{journey.get('id', '<unknown>')}' has no capture interfaces.")


def collect_unique_interfaces(journeys: list[dict]) -> list[CaptureInterface]:
    unique: dict[tuple[str, str], CaptureInterface] = {}
    for journey in journeys:
        for capture in journey_capture_interfaces(journey):
            unique.setdefault((capture.node, capture.interface), capture)
    return sorted(unique.values(), key=lambda item: (item.node, item.interface))


def journey_traffic(journey: dict) -> JourneyTraffic:
    traffic = journey.get("traffic") or {}
    src_host = traffic.get("src_host")
    dst_addr = traffic.get("dst_addr")
    journey_id = journey.get("id", "<unknown>")
    if not src_host or not dst_addr:
        raise PlanError(f"Journey '{journey_id}' is missing traffic.src_host or traffic.dst_addr.")
    return JourneyTraffic(journey_id=journey_id, src_host=src_host, dst_addr=dst_addr)


def build_topology_links(topology: dict) -> dict[frozenset[str], tuple[tuple[str, str], tuple[str, str]]]:
    links: dict[frozenset[str], tuple[tuple[str, str], tuple[str, str]]] = {}
    for endpoint_a, endpoint_b in topology.get("links", []):
        node_a, iface_a = endpoint_a.split(":")
        node_b, iface_b = endpoint_b.split(":")
        links[frozenset((node_a, node_b))] = ((node_a, iface_a), (node_b, iface_b))
    return links


def journey_node_index(journey: dict) -> dict[tuple[str, str], dict]:
    return {
        (node["name"], node["interface"]): node
        for node in journey.get("nodes", [])
    }


def interfaces_for_node_chain(
    node_chain: list[str],
    topology_links: dict[frozenset[str], tuple[tuple[str, str], tuple[str, str]]],
    indexed_nodes: dict[tuple[str, str], dict],
) -> set[str]:
    points: set[str] = set()
    for node_a, node_b in zip(node_chain, node_chain[1:]):
        link = topology_links.get(frozenset((node_a, node_b)))
        if not link:
            raise PlanError(f"No topology link found between {node_a} and {node_b}.")
        for node_name, iface in link:
            if (node_name, iface) in indexed_nodes:
                points.add(f"{node_name}:{iface}")
    return points


def build_journey_validation(
    journey: dict,
    topology_links: dict[frozenset[str], tuple[tuple[str, str], tuple[str, str]]],
) -> JourneyValidation:
    indexed_nodes = journey_node_index(journey)
    planned_points = {
        f"{node['name']}:{node['interface']}"
        for node in journey.get("nodes", [])
    }
    mandatory_points: set[str] = set()
    alternative_groups: list[tuple[frozenset[str], ...]] = []

    for leg in journey.get("transit_legs", []):
        path_sets: list[set[str]] = []
        for path in leg.get("paths", [[]]):
            node_chain = [leg["from"], *path, leg["to"]]
            path_sets.append(interfaces_for_node_chain(node_chain, topology_links, indexed_nodes))

        if len(path_sets) <= 1:
            mandatory_points.update(path_sets[0] if path_sets else set())
            continue

        shared_points = set.intersection(*path_sets) if path_sets else set()
        mandatory_points.update(shared_points)

        exclusive_sets = tuple(
            frozenset(path_points - shared_points)
            for path_points in path_sets
            if path_points - shared_points
        )
        if exclusive_sets:
            alternative_groups.append(exclusive_sets)

    covered_points = mandatory_points | {
        point
        for alt_group in alternative_groups
        for alt_points in alt_group
        for point in alt_points
    }
    mandatory_points.update(planned_points - covered_points)

    return JourneyValidation(
        journey_id=journey.get("id", "<unknown>"),
        mandatory_points=frozenset(sorted(mandatory_points)),
        alternative_groups=tuple(alternative_groups),
    )


def run_command(argv: list[str], *, timeout: int = 120, check: bool = True) -> subprocess.CompletedProcess[str]:
    logging.debug("Running command: %s", " ".join(argv))
    proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    if check and proc.returncode != 0:
        raise CaptureError(
            f"Command failed ({proc.returncode}): {' '.join(argv)}\n"
            f"stdout: {proc.stdout.strip()}\n"
            f"stderr: {proc.stderr.strip()}"
        )
    return proc


def cleanup_output_dir(output_dir: Path) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)
    for pcap_file in output_dir.glob("*.pcap"):
        pcap_file.unlink()


def derive_lab_prefix(topology: dict, repo_root: Path) -> str:
    topology_name = topology.get("name")
    if not topology_name:
        raise PlanError("Unable to derive lab prefix from topology configuration.")

    topology_data_path = repo_root / "topology" / f"clab-{topology_name}" / "topology-data.json"
    if topology_data_path.exists():
        data = json.loads(topology_data_path.read_text(encoding="utf-8"))
        node_values = list((data.get("nodes") or {}).values())
        if node_values:
            longname = node_values[0].get("longname", "")
            if longname:
                shortname = node_values[0].get("shortname", "")
                if shortname and longname.endswith(shortname):
                    return longname[: -len(shortname)]
    return f"clab-{topology_name}-"


def preflight_capture_tooling() -> None:
    run_command(["docker", "--version"], timeout=30)
    run_command(["docker", "run", "--rm", SIDECAR_IMAGE, "which", "tcpdump"], timeout=120)


def ensure_container_running(container_name: str) -> None:
    proc = run_command(
        ["docker", "inspect", "-f", "{{.State.Running}}", container_name],
        timeout=30,
        check=False,
    )
    if proc.returncode != 0 or proc.stdout.strip() != "true":
        raise CaptureError(f"Required container is not running: {container_name}")


class CaptureSession:
    """Owns sidecar-based tcpdump captures for unique interfaces."""

    def __init__(self, lab_prefix: str, output_dir: Path, interfaces: list[CaptureInterface]):
        self.lab_prefix = lab_prefix
        self.output_dir = output_dir
        self.interfaces = interfaces
        self.records: dict[str, CaptureRecord] = {}

    def start(self) -> None:
        for capture in self.interfaces:
            container_name = f"{SIDECAR_PREFIX}{capture.node}-{capture.interface}"
            output_path = self.output_dir / capture.filename
            record = CaptureRecord(
                interface=capture,
                container_name=container_name,
                output_path=output_path,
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
            
            if cp_result.returncode == 0 and record.output_path.exists() and record.output_path.stat().st_size >= 24:
                record.file_created = True
            else:
                record.error = (cp_result.stderr or cp_result.stdout).strip() or "PCAP missing or purely empty header"

            run_command(["docker", "rm", "-f", record.container_name], timeout=30, check=False)

    def inspect_pcaps(self) -> None:
        """Parse each PCAP once for its packet count and destination histogram.

        A single in-process pass yields both the count (the validity signal) and
        the outer-IPv6 DAs the observation report verifies hops against - no
        second read of the file, and no per-file tcpdump container.
        """
        for record in self.records.values():
            if not record.file_created:
                continue
            record.dst_addrs = pcap_dst_addresses(record.output_path)
            record.packet_count = sum(record.dst_addrs.values())
            if record.packet_count:
                record.valid_packets = True
            else:
                record.error = "No captured packets found in PCAP"

    def validate_pcaps(self, journeys: list[JourneyValidation]) -> None:
        failures = []

        for record in self.records.values():
            if not record.file_created:
                failures.append(f"{record.interface.point}: {record.error or 'PCAP was not created'}")

        for journey in journeys:
            for point in sorted(journey.mandatory_points):
                record = self.records.get(point)
                if not record or not record.valid_packets:
                    failures.append(
                        f"{journey.journey_id}: mandatory interface {point} has no captured packets"
                    )

            for alt_group in journey.alternative_groups:
                if any(
                    all(self.records.get(point) and self.records[point].valid_packets for point in alt_points)
                    for alt_points in alt_group
                ):
                    continue

                rendered_group = " | ".join(
                    ", ".join(sorted(alt_points))
                    for alt_points in alt_group
                )
                failures.append(
                    f"{journey.journey_id}: none of the alternative interface groups carried traffic ({rendered_group})"
                )

        if failures:
            details = "\n  - " + "\n  - ".join(failures)
            raise CaptureError(f"PCAP validation failed:{details}")


def generate_traffic(lab_prefix: str, journeys: list[JourneyTraffic], target_success: int, interval: float) -> None:
    for journey in journeys:
        container_name = f"{lab_prefix}{journey.src_host}"
        ensure_container_running(container_name)

        logging.info(
            "Generating %d ICMPv6 packets for journey %s (%s -> %s)",
            target_success,
            journey.journey_id,
            journey.src_host,
            journey.dst_addr,
        )
        result = run_command(
            [
                "docker",
                "exec",
                container_name,
                "ping",
                "-6",
                "-n",
                "-c",
                str(target_success),
                "-i",
                str(interval),
                "-W",
                "2",
                journey.dst_addr,
            ],
            timeout=int(target_success * max(interval + 2, 1) + 30),
            check=False,
        )
        successful_exchanges = sum(1 for line in result.stdout.splitlines() if "bytes from" in line)
        if result.returncode != 0 or successful_exchanges < target_success:
            raise CaptureError(
                f"Traffic generation failed for journey {journey.journey_id}. "
                f"Only observed {successful_exchanges}/{target_success} successful exchanges."
            )


def print_summary(
    output_dir: Path,
    interfaces: list[CaptureInterface],
    records: dict[str, CaptureRecord],
    target_count: int,
    optional_points: set[str],
) -> None:
    status = "SUCCESS" if all(record.file_created for record in records.values()) else "FAILED"
    validated_files = [record for record in records.values() if record.valid_packets]

    print("=" * 52)
    print("Packet Capture Summary")
    print("=" * 52)
    print(f"Observation Folder     : {output_dir}")
    print(f"Captured Interfaces    : {len(interfaces)}")
    print(f"Validated PCAP Files   : {len(validated_files)}")
    print(f"Required Exchanges/Jny : {target_count}")
    print(f"Capture Status         : {status}")
    print("=" * 52)
    print(f"{'Interface':<25} {'Status':<25}")
    print("-" * 52)
    
    for point, record in sorted(records.items()):
        if record.valid_packets:
            status_text = f"✓ {record.packet_count} packets"
        elif point in optional_points and record.file_created:
            status_text = "optional branch/no traffic"
        else:
            error_reason = record.error or "Unknown failure"
            status_text = f"✗ FAILED ({error_reason[:15]}...)" if len(error_reason) > 18 else f"✗ FAILED ({error_reason})"
        print(f"{point:<25} {status_text}")
    print("=" * 52)


# Hop-verification states, best to worst: (marker, description). Single source
# for both the per-hop mark and the report legend.
VERIFICATION_STATES = {
    "shift-verified": ("🟢", "both DAs seen — the carrier shift is proven"),
    "endpoint-verified": ("🟢", "the one relevant DA seen (encap / decap)"),
    "partial": ("🟡", "only one of the two expected DAs seen"),
    "packets-only": ("🔵", "DA parsing unavailable; node carried traffic"),
    "not-observed": ("🔴", "neither expected DA seen"),
}


def build_observation(
    journey: dict,
    records: dict[str, CaptureRecord],
    da_by_point: dict[str, dict[str, int]],
) -> dict:
    """Fold capture results into one journey's logical hop model.

    Each hop is verified against the packets themselves: its expected carrier
    DA on ingress (`da_in`) and the shifted DA it emits (`da_out`) are matched
    against the destination addresses actually seen on that node's interfaces.
    This is per-journey precise - the two journeys carry different uSID carriers
    - and a transit hop counts as observed only when both DAs appear, proving
    the behavior ran. If no capture could be parsed, it falls back to the weaker
    node-carried-traffic signal.
    """
    da_available = any(da_by_point.values())
    records_by_node: dict[str, dict[str, CaptureRecord]] = {}
    for point, record in records.items():
        records_by_node.setdefault(record.interface.node, {})[point] = record

    hops = []
    for hop in journey.get("hops", []):
        node_points = records_by_node.get(hop["node"], {})
        node_das: dict[str, int] = {}
        for point in node_points:
            for addr, count in da_by_point.get(point, {}).items():
                node_das[addr] = node_das.get(addr, 0) + count

        # The DAs a hop should show: its incoming carrier and the one it emits.
        expected = [a for a in (normalize_addr(hop.get("da_in")), normalize_addr(hop.get("da_out"))) if a]
        present = [a for a in expected if a in node_das]

        if not da_available:
            observed = any(r.valid_packets for r in node_points.values())
            shift_verified = False
            verification = "packets-only" if observed else "not-observed"
        elif expected and len(present) == len(expected):
            observed = True
            shift_verified = len(expected) == 2  # both da_in and da_out proven
            verification = "shift-verified" if shift_verified else "endpoint-verified"
        else:
            observed = False
            shift_verified = False
            verification = "partial" if present else "not-observed"

        hops.append({
            **hop,
            "observed": observed,
            "verification": verification,
            "shift_verified": shift_verified,
            "interfaces": {p: r.packet_count for p, r in node_points.items() if r.valid_packets},
        })

    traffic = journey.get("traffic", {})
    return {
        "journey": journey.get("id", "<unknown>"),
        "src_host": traffic.get("src_host"),
        "dst_host": traffic.get("dst_host"),
        "dst_addr": traffic.get("dst_addr"),
        "hop_count": len(hops),
        "observed_count": sum(1 for hop in hops if hop["observed"]),
        "shift_verified_count": sum(1 for hop in hops if hop["shift_verified"]),
        "traversal_completed": bool(hops) and all(hop["observed"] for hop in hops),
        "hops": hops,
    }


def render_observation_mermaid(observation: dict) -> str:
    """A left-to-right flow graph of the policy path, nodes coloured by status."""
    lines = ["flowchart LR", f'    src(["{observation.get("src_host") or "source"}"])']
    prev_id = "src"
    groups: dict[str, list[str]] = {"observed": [], "partial": [], "missing": []}

    for index, hop in enumerate(observation["hops"]):
        node_id = f"h{index}"
        lines.append(f'    {node_id}["{hop["node"]}<br/>{hop["behavior"]}"]')
        edge = hop.get("active_usid_in")  # the uSID carried into this node
        lines.append(f'    {prev_id} -->|{edge}| {node_id}' if edge else f'    {prev_id} --> {node_id}')
        css = "observed" if hop["observed"] else "partial" if hop.get("verification") == "partial" else "missing"
        groups[css].append(node_id)
        prev_id = node_id

    lines.append(f'    dst(["{observation.get("dst_addr") or "dest"}"])')
    lines.append(f'    {prev_id} --> dst')
    lines.append("    classDef observed fill:#c6f6d5,stroke:#2f855a,color:#22543d;")
    lines.append("    classDef partial fill:#fefcbf,stroke:#b7791f,color:#744210;")
    lines.append("    classDef missing fill:#fed7d7,stroke:#c53030,color:#742a2a;")
    for css, node_ids in groups.items():
        if node_ids:
            lines.append(f'    class {",".join(node_ids)} {css}')
    return "\n".join(lines)


def render_observation_markdown(observations: list[dict]) -> str:
    out = ["# SRv6 uSID Observation Report", ""]
    for obs in observations:
        status = "completed" if obs["traversal_completed"] else "incomplete"
        out += [
            f"## Journey `{obs['journey']}`",
            "",
            f"- Source `{obs['src_host']}` -> destination `{obs['dst_addr']}`",
            f"- Hops observed: {obs['observed_count']}/{obs['hop_count']} "
            f"({obs.get('shift_verified_count', 0)} DA-shifts verified from packets)",
            f"- Traversal: **{status}**",
            "",
            "| # | Node | Behavior | active uSID (in->out) | DA (in->out) | next | verified |",
            "|---|------|----------|-----------------------|--------------|------|:--------:|",
        ]
        for index, hop in enumerate(obs["hops"]):
            usid = f'{hop.get("active_usid_in") or "—"} -> {hop.get("active_usid_out") or "decap"}'
            da = f'`{hop.get("da_in") or "—"}` -> `{hop.get("da_out") or "decap"}`'
            verification = hop.get("verification", "not-observed")
            mark = VERIFICATION_STATES.get(verification, ("🔴", ""))[0]
            out.append(
                f'| {index} | {hop["node"]} | {hop["behavior"]} | {usid} | {da} '
                f'| {hop.get("next_node") or "—"} | {mark} {verification} |'
            )
        out += ["", "```mermaid", render_observation_mermaid(obs), "```", ""]
    out.append("---")
    out += [f"{mark} `{state}` — {desc}" for state, (mark, desc) in VERIFICATION_STATES.items()]
    out.append("")
    return "\n".join(out)


def write_observation_report(
    journeys: list[dict], records: dict[str, CaptureRecord], output_dir: Path
) -> tuple[list[dict], Path, Path]:
    """Write observation_report.json and .md alongside the pcaps/ directory."""
    da_by_point = {point: rec.dst_addrs for point, rec in records.items() if rec.file_created}
    observations = [build_observation(journey, records, da_by_point) for journey in journeys]
    report_dir = output_dir.parent
    report_dir.mkdir(parents=True, exist_ok=True)
    json_path = report_dir / "observation_report.json"
    md_path = report_dir / "observation_report.md"
    json_path.write_text(json.dumps(observations, indent=2) + "\n", encoding="utf-8")
    md_path.write_text(render_observation_markdown(observations) + "\n", encoding="utf-8")
    return observations, json_path, md_path


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Generate ICMPv6 traffic dynamically and capture SRv6 observation PCAPs.")
    parser.add_argument("--config-dir", help="Override the configuration directory path.")
    parser.add_argument("--output-dir", help="Override the PCAP output directory.")
    parser.add_argument("--target-count", type=int, default=DEFAULT_PING_TARGET, help="Number of successful Echo Request/Reply exchanges required.")
    parser.add_argument("--interval", type=float, default=DEFAULT_PING_INTERVAL, help="Interval between ICMPv6 echo requests.")
    parser.add_argument("--verbose", action="store_true", help="Enable debug logging.")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    configure_logging(args.verbose)
    capture_session: CaptureSession | None = None

    try:
        paths = resolve_paths(args.config_dir, args.output_dir)
        configs = load_configs(paths.config_dir)
        journeys = generate_journeys(configs)
        if not journeys:
            raise PlanError("No journeys found in configurations.")

        lab_prefix = derive_lab_prefix(configs["topology"], paths.repo_root)
        capture_interfaces = collect_unique_interfaces(journeys)
        if not capture_interfaces:
            raise PlanError("No capture interfaces found in configurations.")

        traffic_matrix = [journey_traffic(journey) for journey in journeys]
        topology_links = build_topology_links(configs["topology"])
        validation_rules = [build_journey_validation(journey, topology_links) for journey in journeys]
        optional_points = {
            point
            for journey in validation_rules
            for alt_group in journey.alternative_groups
            for alt_points in alt_group
            for point in alt_points
        }

        cleanup_output_dir(paths.output_dir)
        preflight_capture_tooling()

        capture_session = CaptureSession(
            lab_prefix=lab_prefix,
            output_dir=paths.output_dir,
            interfaces=capture_interfaces,
        )
        capture_session.start()
        generate_traffic(lab_prefix, traffic_matrix, args.target_count, args.interval)
        capture_session.stop_and_collect()
        capture_session.inspect_pcaps()

        # Observation-centric output, written before validation so it exists
        # even when a mandatory hop is missing (the report then shows it red).
        observations, obs_json, obs_md = write_observation_report(
            journeys, capture_session.records, paths.output_dir
        )

        capture_session.validate_pcaps(validation_rules)
        print_summary(
            paths.output_dir,
            capture_interfaces,
            capture_session.records,
            args.target_count,
            optional_points,
        )
        for obs in observations:
            state = "completed" if obs["traversal_completed"] else "INCOMPLETE"
            print(f"Observation {obs['journey']:<20} {obs['observed_count']}/{obs['hop_count']} hops  [{state}]")
        print(f"Observation report     : {obs_md}")
        print(f"Observation data       : {obs_json}")
        return 0
    except (CaptureError, PlanError, OSError, subprocess.SubprocessError, TimeoutError) as exc:
        logging.error("%s", exc)
        return 1
    finally:
        if capture_session and any(record.started for record in capture_session.records.values()):
            incomplete = any(not record.valid_packets for record in capture_session.records.values())
            if incomplete:
                try:
                    capture_session.stop_and_collect()
                except Exception:
                    pass


if __name__ == "__main__":
    sys.exit(main())
