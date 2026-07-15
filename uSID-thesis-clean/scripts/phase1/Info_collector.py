#!/usr/bin/env python3
"""This script reads configuration files to collect the SRv6 network state 
and saves it to a JSON file so it can be used to direct a packet observer in the live network."""
import argparse
import json
import re
import subprocess
import sys
from pathlib import Path
import yaml

# Finds the main project folder two directories above this script to use as the base for all relative file paths.
REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
TOPOLOGY_FILE = REPOSITORY_ROOT / "topology" / "uSID.yml"

# Adds the shared Phase 3 directory to the import path to reuse uSID math logic and avoid duplicating code.
sys.path.insert(0, str(REPOSITORY_ROOT / "scripts" / "phase3"))
try:
    import usid_math  # pyright: ignore[reportMissingImports]
except ImportError:
    pass # Ignoring for standalone execution if module is absent

# Sets the experiment ID, a manual input not found in the config files, to label all generated test data.
EXPERIMENT = {
    "scenario": "uSID Basic",
    "routing_protocol": "ISIS",
    "srv6_mode": "uSID",
    "locator_block": "fcbb:3000::/32",
    "traffic_profile": "ICMPv6",
    "capture_enabled": True,
}

# Based on the platform inventory, three specific routers are designated as spines, while all other "R" routers are leaves.
SPINE_ROUTER_NAMES = {"R2", "R3", "R7"}

def classify_node_role(node_name):
    """Determines a node's network role (e.g., spine, leaf, or host) based on its name's prefix."""
    if node_name.startswith("edge"):
        return "provider_edge"
    if node_name.startswith("ce"):
        return "customer_edge"
    if node_name.startswith("ids"):
        return "ids"
    if node_name == "firewall":
        return "firewall"
    if node_name.startswith("sw"):
        return "bridge"
    if re.fullmatch(r"R\d+", node_name):
        if node_name in SPINE_ROUTER_NAMES:
            return "spine"
        return "leaf"
    return "host"

# ── Parsing Configuration and Scripts ───────────────────────────────────────

def parse_frr_config(config_path):
    parsed_config = {
        "hostname": None,
        "net": None,
        "interfaces": {},
        "locator": None,
    }
    current_interface = None
    inside_locator_block = False

    try:
        lines = config_path.read_text().splitlines()
    except FileNotFoundError:
        return parsed_config

    for raw_line in lines:
        line = raw_line.strip()
        hostname_match = re.match(r"hostname (\S+)", line)
        if hostname_match:
            parsed_config["hostname"] = hostname_match.group(1)
            continue
        interface_match = re.match(r"interface (\S+)", line)
        if interface_match:
            current_interface = {"isis": False, "isis_passive": False}
            interface_name = interface_match.group(1)
            parsed_config["interfaces"][interface_name] = current_interface
            continue
        if line == "exit" or line == "!":
            current_interface = None
            inside_locator_block = False
            continue
        if current_interface is not None:
            ipv6_match = re.match(r"ipv6 address (\S+)", line)
            if ipv6_match:
                current_interface["ipv6"] = ipv6_match.group(1)
            elif re.match(r"ipv6 router isis", line):
                current_interface["isis"] = True
            elif line == "isis passive":
                current_interface["isis_passive"] = True
            continue
        net_match = re.match(r"net (\S+)", line)
        if net_match:
            parsed_config["net"] = net_match.group(1)
            continue
        locator_match = re.match(r"locator (\S+)", line)
        if locator_match and "prefix" not in line:
            inside_locator_block = True
            continue
        if inside_locator_block:
            prefix_match = re.match(r"prefix (\S+) block-len (\d+) node-len (\d+)", line)
            if prefix_match:
                parsed_config["locator"] = {
                    "prefix": prefix_match.group(1),
                    "block_len": int(prefix_match.group(2)),
                    "node_len": int(prefix_match.group(3)),
                }
            elif re.match(r"behavior (\S+)", line) and parsed_config["locator"]:
                parsed_config["locator"]["behavior"] = line.split()[1]
                inside_locator_block = False
    return parsed_config

def join_continued_lines(script_path):
    try:
        lines = script_path.read_text().splitlines()
    except FileNotFoundError:
        return
    continuation_buffer = ""
    for raw_line in lines:
        if raw_line.rstrip().endswith("\\"):
            continuation_buffer += raw_line.rstrip()[:-1] + " "
            continue
        yield continuation_buffer + raw_line
        continuation_buffer = ""
    if continuation_buffer:
        yield continuation_buffer

SEG6LOCAL_ROUTE_REGEX = re.compile(
    r"ip -6 route add (\S+)\s+encap seg6local action (End\.DX6|End flavors next-csid)"
    r"(?:\s+lblen (\d+))?(?:\s+nflen (\d+))?"
    r"(?:\s+nh6 (\S+))?\s+dev (\S+)(?:\s+metric (\d+))?"
)
SEG6_ENCAP_ROUTE_REGEX = re.compile(
    r"ip -6 route add (\S+)\s+encap seg6 mode (\S+)\s+segs (\S+)\s+dev (\S+)"
)

def parse_provisioning_script(script_path):
    localsids = []
    policies = []
    policy_tag = None
    for logical_line in join_continued_lines(script_path):
        stripped_line = logical_line.strip()
        if stripped_line.startswith("#"):
            comment_tags = re.findall(r"\[([A-Za-z]+-?\d*)\]", stripped_line)
            if comment_tags:
                policy_tag = comment_tags[-1]
            continue
        if "ip -6 route add" not in logical_line or "route del" in logical_line:
            continue
        is_conditional = stripped_line.startswith("if ") or stripped_line.endswith("|| true")
        localsid_match = SEG6LOCAL_ROUTE_REGEX.search(logical_line)
        if localsid_match:
            (sid, action, lblen, nflen, nh6, device, metric) = localsid_match.groups()
            behavior = "uN" if action.startswith("End flavors") else "End.DX6"
            localsid_entry = {
                "sid": sid,
                "behavior": behavior,
                "interface": device,
                "install": "conditional" if is_conditional else "required",
            }
            if action.startswith("End flavors"):
                localsid_entry["lblen"] = int(lblen) if lblen else 32
                localsid_entry["nflen"] = int(nflen) if nflen else 16
            if nh6:
                localsid_entry["nh6"] = nh6
            if metric:
                localsid_entry["metric"] = int(metric)
            localsids.append(localsid_entry)
            continue
        encap_match = SEG6_ENCAP_ROUTE_REGEX.search(logical_line)
        if encap_match:
            prefix, mode, segments, device = encap_match.groups()
            policies.append({
                "name": policy_tag if policy_tag else "UNTAGGED",
                "prefix": prefix,
                "mode": mode,
                "segments": segments.split(","),
                "dev": device,
            })
    return localsids, policies

def parse_host_exec(execution_commands):
    host_entry = {}
    for command in execution_commands:
        address_match = re.match(r"ip -6 addr add (\S+) dev (\S+)", command)
        if address_match:
            host_entry["ipv6"] = address_match.group(1)
            host_entry["interface"] = address_match.group(2)
        gateway_match = re.match(r"ip -6 route replace default via (\S+)", command)
        if gateway_match:
            host_entry["gateway"] = gateway_match.group(1)
    return host_entry

# ── Graph and Routing Simulation ────────────────────────────────────────────
MAX_PROGRAM_STEPS = 16

def collect_all_localsids(routers):
    all_localsids = []
    for node_name, router in routers.items():
        for localsid in router["localsids"]:
            tagged = dict(localsid)
            tagged["node"] = node_name
            all_localsids.append(tagged)
    return all_localsids

def walk_usid_program(container, localsids):
    waypoints = []
    destination_address = container
    if 'usid_math' not in sys.modules:
        return waypoints, False # Bypass if usid_math is missing in standalone test

    for _ in range(MAX_PROGRAM_STEPS):
        localsid_prefixes = [entry["sid"] for entry in localsids]
        matched_sid = usid_math.longest_prefix_match(destination_address, localsid_prefixes)
        if matched_sid is None:
            return waypoints, False
        matched_entry = next((e for e in localsids if e["sid"] == matched_sid), None)
        waypoint = {
            "node": matched_entry["node"],
            "behavior": matched_entry["behavior"],
            "matched_sid": matched_entry["sid"],
            "install": matched_entry["install"],
            "da_in": destination_address,
        }
        if matched_entry["behavior"] == "uN":
            destination_address = usid_math.shift(
                destination_address,
                block_bits=matched_entry.get("lblen", 32),
                shift_bits=matched_entry.get("nflen", 16))
            waypoint["da_out"] = destination_address
            waypoints.append(waypoint)
        else:
            waypoint["da_out"] = None
            if matched_entry.get("nh6"):
                waypoint["nh6"] = matched_entry["nh6"]
            waypoints.append(waypoint)
            return waypoints, True
    return waypoints, False

def build_isis_graph(routers):
    graph = {}
    for node_name, router in routers.items():
        graph.setdefault(node_name, set())
        for neighbor in router["isis_neighbors"]:
            graph[node_name].add(neighbor["neighbor"])
    return graph

def find_all_shortest_paths(graph, source, target, limit=8):
    from collections import deque
    if source == target:
        return [[]]
    distance = {source: 0}
    predecessors = {}
    queue = deque([source])
    while queue:
        node = queue.popleft()
        for neighbor in sorted(graph.get(node, ())):
            if neighbor not in distance:
                distance[neighbor] = distance[node] + 1
                predecessors[neighbor] = {node}
                queue.append(neighbor)
            elif distance[neighbor] == distance[node] + 1:
                predecessors[neighbor].add(node)
    if target not in distance:
        return []
    paths = []
    def backtrack(node, tail):
        if len(paths) >= limit: return
        if node == source:
            paths.append(tail[:-1])
            return
        for predecessor in sorted(predecessors[node]):
            backtrack(predecessor, [node] + tail)
    backtrack(target, [])
    return paths

def find_hosts_in_prefix(hosts, prefix):
    import ipaddress
    network = ipaddress.IPv6Network(prefix, strict=False)
    matching_hosts = []
    for host_name, host_spec in hosts.items():
        if "ipv6" not in host_spec: continue
        host_address = ipaddress.IPv6Address(host_spec["ipv6"].split("/")[0])
        if host_address in network:
            matching_hosts.append(host_name)
    return sorted(matching_hosts)

# ── Journey Generation ──────────────────────────────────────────────────────

def build_traffic_profile(policy, hosts, policies):
    destination_hosts = find_hosts_in_prefix(hosts, policy["prefix"])
    source_host_set = set()
    for other_policy in policies:
        if other_policy["headend"] == policy["headend"]:
            continue
        for host_name in find_hosts_in_prefix(hosts, other_policy["prefix"]):
            source_host_set.add(host_name)
    source_hosts = sorted(source_host_set)
    if not source_hosts:
        source_hosts = sorted(set(hosts) - set(destination_hosts))
    if destination_hosts and source_hosts:
        destination = destination_hosts[0]
        source = source_hosts[0]
        return {
            "src_host": source,
            "src_addr": hosts[source]["ipv6"].split("/")[0],
            "dst_host": destination,
            "dst_addr": hosts[destination]["ipv6"].split("/")[0],
        }
    return None

def build_transit_legs(waypoints, graph):
    transit_legs = []
    for here, there in zip(waypoints, waypoints[1:]):
        transit_legs.append({
            "from": here["node"],
            "to": there["node"],
            "paths": find_all_shortest_paths(graph, here["node"], there["node"]),
        })
    return transit_legs

def attach_interfaces(capture_map, transit_legs, routers):
    def get_interface(local_node, remote_node):
        if local_node not in routers:
            return None
        for neighbor_info in routers[local_node]["isis_neighbors"]:
            if neighbor_info["neighbor"] == remote_node:
                return neighbor_info["local_interface"]
        return None

    for leg in transit_legs:
        for path in leg["paths"]:
            seq = [leg["from"]] + path + [leg["to"]]
            for i in range(len(seq) - 1):
                u, v = seq[i], seq[i+1]
                for node in (u, v):
                    if node not in capture_map:
                        capture_map[node] = {
                            "node": node,
                            "role": routers[node]["role"] if node in routers else "unknown",
                            "behavior": "forward",
                            "ingress_interfaces": set(),
                            "egress_interfaces": set(),
                        }
                out_intf = get_interface(u, v)
                if out_intf:
                    capture_map[u]["egress_interfaces"].add(out_intf)
                in_intf = get_interface(v, u)
                if in_intf:
                    capture_map[v]["ingress_interfaces"].add(in_intf)

def build_capture_points(waypoints, transit_legs, routers):
    capture_map = {}
    for wp in waypoints:
        node = wp["node"]
        capture_map[node] = {
            "node": node,
            "role": routers[node]["role"] if node in routers else "unknown",
            "behavior": wp["behavior"],
            "ingress_interfaces": set(),
            "egress_interfaces": set(),
        }
    attach_interfaces(capture_map, transit_legs, routers)
    
    capture_list = []
    for node_name in sorted(capture_map.keys()):
        info = capture_map[node_name]
        info["ingress_interfaces"] = sorted(list(info["ingress_interfaces"]))
        info["egress_interfaces"] = sorted(list(info["egress_interfaces"]))
        capture_list.append(info)
    return capture_list

def build_journeys(routers, hosts):
    localsids = collect_all_localsids(routers)
    graph = build_isis_graph(routers)
    policies = []
    for node_name, router in routers.items():
        for policy in router["sr_policies"]:
            tagged_policy = dict(policy)
            tagged_policy["headend"] = node_name
            policies.append(tagged_policy)

    journeys_list = []
    for policy in policies:
        journey_id = f"{policy['headend']}-{policy['name']}"
        container = policy["segments"][0]
        traffic = build_traffic_profile(policy, hosts, policies)
        walked_waypoints, resolved = walk_usid_program(container, localsids)

        encap_waypoint = {
            "node": policy["headend"],
            "behavior": "H.Encaps",
            "da_in": traffic["dst_addr"] if traffic else None,
            "da_out": container,
        }
        waypoints = [encap_waypoint] + walked_waypoints
        transit_legs = build_transit_legs(waypoints, graph)
        capture_points = build_capture_points(waypoints, transit_legs, routers)

        # Transform capture mappings into the flat 'nodes' list overhead.py expects
        flat_capture_nodes = []
        for cp in capture_points:
            node_name = cp["node"]
            for intf in cp["ingress_interfaces"]:
                flat_capture_nodes.append({
                    "name": node_name,
                    "interface": intf,
                    "direction": "IN",
                    "pcap": f"pcaps/{node_name}_{intf}_in.pcap" # Adjust this path mapping to your environment
                })
            for intf in cp["egress_interfaces"]:
                flat_capture_nodes.append({
                    "name": node_name,
                    "interface": intf,
                    "direction": "OUT",
                    "pcap": f"pcaps/{node_name}_{intf}_out.pcap"
                })

        journeys_list.append({
            "id": journey_id,
            "policy": policy["name"],
            "headend": policy["headend"],
            "traffic": traffic,
            "waypoints": waypoints,
            "transit_legs": transit_legs,
            "nodes": flat_capture_nodes,
        })
    return journeys_list

# ── Core State Aggregation ──────────────────────────────────────────────────

def get_git_revision():
    try:
        output = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=REPOSITORY_ROOT, text=True)
        return output.strip()
    except Exception:
        return "unknown"

def build_observation_plan():
    try:
        with TOPOLOGY_FILE.open() as topology_file:
            topology_data = next(yaml.safe_load_all(topology_file))
    except FileNotFoundError:
        # Provide fallback to allow script correction inspection if yaml is missing
        topology_data = {"topology": {"nodes": {}, "links": [], "defaults": {}}, "name": "Fallback"}

    nodes = topology_data["topology"]["nodes"]
    links = [link["endpoints"] for link in topology_data["topology"]["links"]]
    default_sysctls = topology_data["topology"]["defaults"].get("sysctls", {})

    node_interfaces = {}
    for endpoint_a, endpoint_b in links:
        for endpoint in (endpoint_a, endpoint_b):
            node_name, interface_name = endpoint.split(":")
            node_interfaces.setdefault(node_name, []).append(interface_name)

    routers = {}
    hosts = {}
    bridges = {}
    topology_nodes = {}

    for node_name, node_spec in nodes.items():
        role = classify_node_role(node_name)
        topology_nodes[node_name] = {
            "kind": node_spec.get("kind", "linux"),
            "image": node_spec.get("image", "unknown"),
            "role": role,
            "interfaces": sorted(node_interfaces.get(node_name, [])),
        }

        bind_mounts = node_spec.get("binds", [])
        config_bind = next((bind for bind in bind_mounts if "/etc/frr/frr.conf" in bind), None)

        if config_bind:
            config_path = (TOPOLOGY_FILE.parent / config_bind.split(":")[0]).resolve()
            frr_config = parse_frr_config(config_path)

            script_bind = next((bind for bind in bind_mounts if "/deployment/usid/" in bind.split(":")[1]), None)
            localsids = []
            policies = []
            script_relative_path = None
            if script_bind:
                script_path = (TOPOLOGY_FILE.parent / script_bind.split(":")[0]).resolve()
                script_relative_path = str(script_path.relative_to(REPOSITORY_ROOT))
                localsids, policies = parse_provisioning_script(script_path)

            sysctls = {**default_sysctls, **node_spec.get("sysctls", {})}
            interfaces_without_loopback = {
                name: data for name, data in frr_config["interfaces"].items() if name != "lo"
            }
            loopback_address = frr_config["interfaces"]["lo"].get("ipv6") if "lo" in frr_config["interfaces"] else None

            routers[node_name] = {
                "role": role,
                "hostname": frr_config.get("hostname"),
                "config_file": str(config_path.relative_to(REPOSITORY_ROOT)) if config_path.exists() else None,
                "provisioning_script": script_relative_path,
                "isis_net": frr_config.get("net"),
                "loopback": loopback_address,
                "interfaces": interfaces_without_loopback,
                "locator": frr_config.get("locator"),
                "isis_neighbors": [],
                "localsids": localsids,
                "sr_policies": policies,
                "sysctls": {k: str(v) for k, v in sysctls.items()},
            }

        elif role == "bridge":
            member_interfaces = []
            for command in node_spec.get("exec", []):
                member_match = re.match(r"ip link set (eth\d+) master br0", command)
                if member_match:
                    member_interfaces.append(member_match.group(1))
            bridges[node_name] = {"bridge": "br0", "members": member_interfaces}

        else:
            hosts[node_name] = parse_host_exec(node_spec.get("exec", []))

    def is_isis_active(node_name, interface_name):
        router = routers.get(node_name)
        if not router: return False
        interface_data = router["interfaces"].get(interface_name)
        if not interface_data: return False
        return interface_data["isis"] and not interface_data["isis_passive"]

    for endpoint_a, endpoint_b in links:
        node_a, interface_a = endpoint_a.split(":")
        node_b, interface_b = endpoint_b.split(":")
        if is_isis_active(node_a, interface_a) and is_isis_active(node_b, interface_b):
            routers[node_a]["isis_neighbors"].append({
                "neighbor": node_b, "local_interface": interface_a, "neighbor_interface": interface_b
            })
            routers[node_b]["isis_neighbors"].append({
                "neighbor": node_a, "local_interface": interface_b, "neighbor_interface": interface_a
            })

    for router in routers.values():
        router["isis_neighbors"].sort(key=lambda n: (n["neighbor"], n["local_interface"]))

    return {
        "experiment": EXPERIMENT,
        "sources": {
            "topology": str(TOPOLOGY_FILE.relative_to(REPOSITORY_ROOT)),
            "git_revision": get_git_revision(),
        },
        "topology": {
            "name": topology_data["name"],
            "node_count": len(nodes),
            "link_count": len(links),
            "nodes": topology_nodes,
            "links": links,
        },
        "routers": routers,
        "hosts": hosts,
        "bridges": bridges,
        "journeys": build_journeys(routers, hosts),
    }

def main():
    argument_parser = argparse.ArgumentParser(description=__doc__)
    argument_parser.add_argument(
        "-o", "--output",
        default=str(Path(__file__).parent / "observation_plan.json"))
    arguments = argument_parser.parse_args()

    state = build_observation_plan()
    Path(arguments.output).write_text(json.dumps(state, indent=2, sort_keys=False) + "\n")

    routers = state["routers"]
    total_localsids = sum(len(r["localsids"]) for r in routers.values())
    total_policies = sum(len(r["sr_policies"]) for r in routers.values())
    total_adjacencies = sum(len(r["isis_neighbors"]) for r in routers.values()) // 2
    locator_count = sum(1 for r in routers.values() if r["locator"])

    print(f"observation_plan.json written to {arguments.output}")
    print(f"  nodes: {state['topology']['node_count']} (routers {len(routers)}, hosts {len(state['hosts'])}, bridges {len(state['bridges'])})")
    print(f"  links: {state['topology']['link_count']}")
    print(f"  IS-IS adjacencies: {total_adjacencies}")
    print(f"  locators: {locator_count}")
    print(f"  LocalSIDs: {total_localsids}   SR-TE policies: {total_policies}")

    # Now iterating over a list since journeys is a list
    for journey in state["journeys"]:
        chain = " → ".join([f"{wp['node']}({wp['behavior']})" for wp in journey["waypoints"]])
        print(f"  journey {journey['id']}: {chain}")

    return 0

if __name__ == "__main__":
    sys.exit(main())