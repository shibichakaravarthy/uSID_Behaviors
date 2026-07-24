#!/usr/bin/env python3
"""SRv6 packet generation and capture only.

This module reads the Phase 1 observation plan, derives the required
capture interfaces, generates ICMPv6 traffic for each journey, captures
packets on the planned interfaces, and stores one Wireshark-compatible
PCAP per unique interface.

Start packet capture before traffic generation. Generate ICMPv6 traffic 
continuously until 20 successful Echo Replies are received. Once the traffic 
generation objective has been achieved, gracefully stop packet capture and 
save the resulting PCAP files.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import logging
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path


DEFAULT_PING_TARGET = 20
DEFAULT_PING_INTERVAL = 0.2
SIDECAR_IMAGE = "nicolaka/netshoot"
SIDECAR_PREFIX = "obscap-"

# BPF Filter to capture SRv6 encapsulated traffic (Routing Header = 43) 
# OR raw ICMPv6 data traffic (ignoring ND 135/136 and RAs/RSs 133/134).
DATA_TRAFFIC_FILTER = "ip6 proto 43 or (icmp6 and ip6[40] != 133 and ip6[40] != 134 and ip6[40] != 135 and ip6[40] != 136)"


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
        else repo_root / "scripts" / "phase1" / "collected"
    )
    output_dir = (
        Path(output_override).resolve()
        if output_override
        else repo_root / "scripts" / "phase1" / "results" / "observation_packets" / "pcaps"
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

    def shortest_path(src: str, dst: str) -> list[str]:
        if src == dst:
            return [src]
        queue = [[src]]
        seen = {src}
        while queue:
            path = queue.pop(0)
            node = path[-1]
            for neighbor in adj.get(node, {}):
                if neighbor == dst:
                    return path + [neighbor]
                if neighbor not in seen:
                    seen.add(neighbor)
                    queue.append(path + [neighbor])
        raise PlanError(f"No path found between {src} and {dst}")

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

    journeys = []
    for headend, data in policies.items():
        for pol in data.get("policies", []):
            dst_subnet = pol.get("destination", "")
            dst_host, dst_addr = find_host_in_subnet(dst_subnet)
            if not dst_host:
                continue
            
            src_host = find_src_host(headend, dst_host)
            policy_nodes = [headend]
            for segment in pol.get("usid_path", []):
                policy_nodes.append(segment["node"])
                
            nodes_capture = []
            
            if src_host:
                try:
                    src_path = shortest_path(src_host, headend)
                    headend_ingress = adj[headend][src_path[-2]][0]
                    nodes_capture.append({"name": headend, "interface": headend_ingress})
                except Exception:
                    pass
            
            for i in range(len(policy_nodes) - 1):
                start = policy_nodes[i]
                end = policy_nodes[i+1]
                path = shortest_path(start, end)
                
                egress_iface = adj[start][path[1]][0]
                nodes_capture.append({"name": start, "interface": egress_iface})
                
                ingress_iface = adj[end][path[-2]][0]
                nodes_capture.append({"name": end, "interface": ingress_iface})
                
            if dst_host:
                try:
                    dst_path = shortest_path(policy_nodes[-1], dst_host)
                    egress_egress_iface = adj[policy_nodes[-1]][dst_path[1]][0]
                    nodes_capture.append({"name": policy_nodes[-1], "interface": egress_egress_iface})
                except Exception:
                    pass
            
            seen_n = set()
            unique_nc = []
            for nc in nodes_capture:
                key = (nc["name"], nc["interface"])
                if key not in seen_n:
                    seen_n.add(key)
                    unique_nc.append(nc)
                    
            journeys.append({
                "id": f"{headend}-{pol.get('name', 'POL')}",
                "traffic": {"src_host": src_host, "dst_addr": dst_addr},
                "nodes": unique_nc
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
        """Inspect each PCAP and record how many captured packets it contains."""
        for record in self.records.values():
            if not record.file_created:
                continue

            try:
                with open(record.output_path, "rb") as f:
                    proc = subprocess.run(
                        [
                            "docker", "run", "--rm", "-i",
                            SIDECAR_IMAGE, "tcpdump", "-r", "-", "-n",
                        ],
                        stdin=f,
                        capture_output=True,
                        text=True,
                        timeout=30,
                    )

                packets_found = [line for line in proc.stdout.splitlines() if line.strip()]
                if packets_found:
                    record.valid_packets = True
                    record.packet_count = len(packets_found)
                else:
                    record.error = "No captured packets found in PCAP"

            except Exception as exc:
                record.error = f"Validation error: {exc}"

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
        capture_session.validate_pcaps(validation_rules)
        print_summary(
            paths.output_dir,
            capture_interfaces,
            capture_session.records,
            args.target_count,
            optional_points,
        )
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
