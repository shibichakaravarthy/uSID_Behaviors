#!/usr/bin/env python3
"""Phase 1 - Information Collector.

Reads the static configuration sources of the lab (Containerlab topology
YAML, FRR configuration files, uSID provisioning scripts) and writes small
JSON files describing the *declared* network state.

This script performs no routing computation, no traffic simulation and no
packet planning.  It answers only one question:

    "What was configured?"

What actually happens at runtime is Phase 2's concern.

The collectors are independent - each reads its own sources and returns its
own structure, so a new one can be added without touching the others:

    collect_topology()   - nodes and links, from the YAML
    collect_routers()    - identity, locator and IS-IS interfaces, from frr.conf
    collect_localsids()  - declared LocalSIDs, from the provisioning scripts
    collect_hosts()      - endpoint addressing, from the YAML exec commands

Sections below: Helpers, Readers, Collectors, Output, Main.
"""

import argparse
import ipaddress
import json
import re
import sys
from pathlib import Path

import yaml

# Project root is two directories above this script.
REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_TOPOLOGY_FILE = REPOSITORY_ROOT / "topology" / "uSID.yml"

# Container-side paths that identify what a bind mount is for.
FRR_CONFIG_MARKER = "/etc/frr/frr.conf"
PROVISIONING_MARKER = "/deployment/usid/"


# ── Helpers ─────────────────────────────────────────────────────────────────

def classify_node_role(node_name, node_spec):
    """Human-readable label only. Nothing downstream branches on this value."""
    for command in node_spec.get("exec", []) or []:
        if "type bridge" in command:
            return "bridge"
    if node_name.startswith("edge"):
        return "provider_edge"
    if node_name.startswith("ce"):
        return "customer_edge"
    if node_name.startswith("ids"):
        return "ids"
    if node_name == "firewall":
        return "firewall"
    if re.fullmatch(r"R\d+", node_name):
        return "router"
    return "host"


def join_continued_lines(script_path):
    """Yield logical lines from a shell script, joining backslash continuations."""
    try:
        lines = script_path.read_text().splitlines()
    except OSError:
        return
    buffer = ""
    for raw_line in lines:
        stripped = raw_line.rstrip()
        if stripped.endswith("\\"):
            buffer += stripped[:-1] + " "
            continue
        yield buffer + raw_line
        buffer = ""
    if buffer:
        yield buffer


def relative_to_root(path):
    """Repository-relative path string, or the absolute path if outside the repo."""
    try:
        return str(Path(path).resolve().relative_to(REPOSITORY_ROOT))
    except ValueError:
        return str(path)


def bind_source(bind):
    """Host-side part of a Containerlab bind mount ('src:dst' or 'src:dst:ro')."""
    return bind.split(":")[0]


def bind_target(bind):
    """Container-side part of a bind mount, ignoring any ':ro' suffix."""
    parts = bind.split(":")
    return parts[1] if len(parts) > 1 else ""


def find_bind(node_spec, marker):
    """Host-side path of the bind mount whose container target contains `marker`."""
    for bind in node_spec.get("binds", []) or []:
        if marker in bind_target(bind):
            return bind_source(bind)
    return None


def derive_locator_block(routers):
    """Common locator block (e.g. 'fcbb:3000::/32') derived from parsed locators."""
    locators = [r["locator"] for r in routers.values() if r.get("locator")]
    if not locators:
        return None
    first = locators[0]
    try:
        network = ipaddress.IPv6Network(first["prefix"], strict=False)
        return str(network.supernet(new_prefix=first["block_len"]))
    except (ValueError, KeyError):
        return None


# ── Readers ─────────────────────────────────────────────────────────────────

def read_topology_file(topology_file):
    """Load the first YAML document, returning an empty topology if unreadable."""
    empty = {"name": "unknown", "topology": {"nodes": {}, "links": []}}
    try:
        with topology_file.open() as handle:
            data = next(yaml.safe_load_all(handle), None)
    except OSError as error:
        print(f"error: cannot read {topology_file}: {error}", file=sys.stderr)
        return empty
    except yaml.YAMLError as error:
        print(f"error: cannot parse {topology_file}: {error}", file=sys.stderr)
        return empty
    if not isinstance(data, dict):
        return empty
    data.setdefault("name", topology_file.stem)
    topology = data.setdefault("topology", {})
    topology["nodes"] = topology.get("nodes") or {}
    topology["links"] = topology.get("links") or []
    return data


def parse_frr_config(config_path):
    """Extract the IS-IS NET, interfaces and the SRv6 locator from frr.conf."""
    parsed = {"net": None, "interfaces": {}, "locator": None}
    try:
        lines = config_path.read_text().splitlines()
    except OSError:
        return parsed

    current_interface = None
    inside_locator_block = False

    for raw_line in lines:
        line = raw_line.strip()
        if not line:
            continue

        if line in ("exit", "!"):
            current_interface = None
            inside_locator_block = False
            continue

        # Inside an interface stanza consume only interface sub-commands, so a
        # stray top-level keyword cannot leak out of the block.
        if current_interface is not None:
            match = re.match(r"ipv6 address (\S+)", line)
            if match:
                current_interface["ipv6"] = match.group(1)
            elif line.startswith("ipv6 router isis"):
                current_interface["isis"] = True
            elif line == "isis passive":
                current_interface["isis_passive"] = True
            continue

        match = re.match(r"interface (\S+)", line)
        if match:
            current_interface = {"isis": False, "isis_passive": False}
            parsed["interfaces"][match.group(1)] = current_interface
            inside_locator_block = False
            continue

        match = re.match(r"net (\S+)", line)
        if match:
            parsed["net"] = match.group(1)
            continue

        if inside_locator_block:
            match = re.match(r"prefix (\S+) block-len (\d+) node-len (\d+)", line)
            if match:
                parsed["locator"] = {
                    "prefix": match.group(1),
                    "block_len": int(match.group(2)),
                    "node_len": int(match.group(3)),
                }
                continue
            match = re.match(r"behavior (\S+)", line)
            if match and parsed["locator"]:
                parsed["locator"]["behavior"] = match.group(1)
                inside_locator_block = False
                continue

        # 'locator NAME' opens the block; anchored so it cannot match the
        # 'prefix ...' line that lives inside it.
        if re.match(r"locator (\S+)$", line):
            inside_locator_block = True

    return parsed


SEG6LOCAL_ROUTE_REGEX = re.compile(
    r"ip -6 route add (\S+)\s+encap seg6local action "
    r"(End\.DX6|End flavors next-csid)"
    r"(?:\s+lblen \d+)?(?:\s+nflen \d+)?"
    r"(?:\s+nh6 \S+)?\s+dev (\S+)"
)


def parse_provisioning_script(script_path):
    """Extract the declared LocalSIDs: sid, behavior, interface, method.

    `method` is "seg6local" for an unconditional kernel install, or
    "fallback" when the script itself hedges the install (`if ip -6 route
    add ...; then` or a trailing `|| true`) because the kernel seg6local
    next-csid flavor may be unsupported by the container's iproute2 — in
    that case an nftables SID-shift (or plain-transit degradation) is the
    script's own declared substitute, so the SID's absence there is
    expected rather than a platform defect.
    """
    localsids = []
    seen = set()
    for logical_line in join_continued_lines(script_path):
        line = logical_line.strip()
        if line.startswith("#"):
            continue
        if "ip -6 route add" not in line or "route del" in line:
            continue
        match = SEG6LOCAL_ROUTE_REGEX.search(line)
        if not match:
            continue
        sid, action, device = match.groups()
        behavior = "uN" if action.startswith("End flavors") else "End.DX6"
        key = (sid, behavior, device)
        if key in seen:
            continue
        seen.add(key)
        method = "fallback" if (line.startswith("if ") or "|| true" in line) \
            else "seg6local"
        localsids.append({"sid": sid, "behavior": behavior,
                          "interface": device, "method": method})
    return localsids


def parse_host_exec(execution_commands):
    """Extract a host's IPv6 address and the interface it is assigned to."""
    host = {}
    for command in execution_commands:
        match = re.search(r"ip -6 addr add (\S+) dev (\S+)", command)
        if match:
            host["ipv6"] = match.group(1)
            host["interface"] = match.group(2)
    return host


# ── Collectors ──────────────────────────────────────────────────────────────

def collect_topology(topology_data, topology_file, include_sources=False):
    """Nodes (kind, role, interfaces) and links, from the YAML alone."""
    nodes = topology_data["topology"]["nodes"]
    links = [
        list(link["endpoints"])
        for link in topology_data["topology"]["links"]
        if isinstance(link, dict) and len(link.get("endpoints", []) or []) == 2
    ]

    node_interfaces = {}
    for endpoint_a, endpoint_b in links:
        for endpoint in (endpoint_a, endpoint_b):
            node_name, _, interface_name = endpoint.partition(":")
            node_interfaces.setdefault(node_name, set()).add(interface_name)

    collected_nodes = {}
    for node_name, node_spec in nodes.items():
        node_spec = node_spec or {}
        collected_nodes[node_name] = {
            "kind": node_spec.get("kind", "linux"),
            "role": classify_node_role(node_name, node_spec),
            "interfaces": sorted(node_interfaces.get(node_name, ())),
        }

    topology = {
        "name": topology_data["name"],
        "node_count": len(collected_nodes),
        "link_count": len(links),
        "nodes": collected_nodes,
        "links": links,
    }
    if include_sources:
        topology["source"] = relative_to_root(topology_file)
    return topology


def collect_routers(topology_data, config_dir, include_sources=False):
    """Per-router IS-IS identity, locator and IS-IS interfaces, from each frr.conf."""
    routers = {}
    for node_name, node_spec in topology_data["topology"]["nodes"].items():
        node_spec = node_spec or {}
        config_bind = find_bind(node_spec, FRR_CONFIG_MARKER)
        if not config_bind:
            continue

        config_path = (config_dir / config_bind).resolve()
        frr = parse_frr_config(config_path)
        interfaces = frr["interfaces"]

        router = {
            "isis_net": frr["net"],
            "loopback": interfaces.get("lo", {}).get("ipv6"),
            "locator": frr["locator"],
            "isis_interfaces": sorted(
                name for name, spec in interfaces.items()
                if name != "lo" and spec.get("isis") and not spec.get("isis_passive")
            ),
        }
        if include_sources:
            router["source"] = relative_to_root(config_path) if config_path.exists() else None
        routers[node_name] = router
    return routers


def collect_localsids(topology_data, config_dir, include_sources=False):
    """Declared LocalSIDs per node, from each uSID provisioning script.

    A LocalSID is a configured My-Local-SID-Table entry: a concrete SID value
    bound to a behavior and an output interface on one node.  This is not the
    same thing as the abstract SRv6 behavior catalogue (uN, uDT6, ...), which
    is defined at specification level and verified in Phase 2.
    """
    localsids = {}
    for node_name, node_spec in topology_data["topology"]["nodes"].items():
        node_spec = node_spec or {}
        script_bind = find_bind(node_spec, PROVISIONING_MARKER)
        if not script_bind:
            continue

        script_path = (config_dir / script_bind).resolve()
        entry = {"localsids": parse_provisioning_script(script_path)}
        if include_sources:
            entry["source"] = relative_to_root(script_path) if script_path.exists() else None
        localsids[node_name] = entry
    return localsids


def collect_hosts(topology_data):
    """Endpoint addressing for every non-router, non-bridge node."""
    hosts = {}
    for node_name, node_spec in topology_data["topology"]["nodes"].items():
        node_spec = node_spec or {}
        if find_bind(node_spec, FRR_CONFIG_MARKER):
            continue
        if classify_node_role(node_name, node_spec) == "bridge":
            continue
        host = parse_host_exec(node_spec.get("exec", []) or [])
        if host:
            hosts[node_name] = host
    return hosts


def collect(topology_file, include_sources=False):
    """Run every collector against the same topology file."""
    topology_data = read_topology_file(topology_file)
    config_dir = topology_file.parent

    topology = collect_topology(topology_data, topology_file, include_sources)
    routers = collect_routers(topology_data, config_dir, include_sources)
    localsids = collect_localsids(topology_data, config_dir, include_sources)
    hosts = collect_hosts(topology_data)

    return {
        "experiment": {
            "routing_protocol": "ISIS",
            "locator_block": derive_locator_block(routers),
        },
        "topology": topology,
        "routers": routers,
        "localsids": localsids,
        "hosts": hosts,
    }


# ── Output ──────────────────────────────────────────────────────────────────

def write_json(obj, path):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2) + "\n")


def write_state(state, outdir, single_file=False):
    """Write the collected state, returning the list of paths written."""
    outdir = Path(outdir)
    if single_file:
        path = outdir / "collected_info.json"
        write_json(state, path)
        return [path]

    written = []
    for section, content in state.items():
        path = outdir / f"{section}.json"
        write_json(content, path)
        written.append(path)
    return written


def print_summary(state, topology_file, written):
    routers = state["routers"]
    localsid_count = sum(len(e["localsids"]) for e in state["localsids"].values())
    print(f"collected from {relative_to_root(topology_file)}")
    print(f"  nodes: {state['topology']['node_count']} "
          f"(routers {len(routers)}, hosts {len(state['hosts'])})")
    print(f"  links: {state['topology']['link_count']}")
    print(f"  locators: {sum(1 for r in routers.values() if r['locator'])}")
    print(f"  LocalSIDs: {localsid_count}")
    print(f"  locator block: {state['experiment']['locator_block']}")
    for path in written:
        print(f"  wrote {path}")


# ── Main ────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="Phase 1 information collector")
    parser.add_argument(
        "-t", "--topology", default=str(DEFAULT_TOPOLOGY_FILE),
        help="Containerlab topology YAML file")
    parser.add_argument(
        "-o", "--outdir", default=str(Path(__file__).parent / "collected"),
        help="directory for the generated JSON files")
    parser.add_argument(
        "--single-file", action="store_true",
        help="write one combined collected_info.json instead of separate files")
    parser.add_argument(
        "--with-sources", action="store_true",
        help="record which file each value was read from (provenance for the appendix)")
    arguments = parser.parse_args()

    topology_file = Path(arguments.topology).resolve()
    if not topology_file.exists():
        print(f"error: topology file not found: {topology_file}", file=sys.stderr)
        return 1

    state = collect(topology_file, include_sources=arguments.with_sources)
    written = write_state(state, arguments.outdir, arguments.single_file)
    print_summary(state, topology_file, written)
    return 0


if __name__ == "__main__":
    sys.exit(main())