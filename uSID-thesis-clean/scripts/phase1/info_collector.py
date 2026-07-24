#!/usr/bin/env python3
"""Phase 1 - Information Collector.

Reads the static configuration of the uSID lab (Containerlab topology YAML,
FRR configs, uSID provisioning scripts) and writes JSON files describing the
*declared* network state. It answers only "what was configured?" - what
actually happens at runtime is Phase 2's concern.

Scope is the uSID scenario only, so the topology file is fixed rather than
selectable: the other scenarios in topology/ describe different experiments
and would produce a differently-shaped state.

Collectors are independent - each reads its own sources and returns its own
structure:

    collect_topology()   - nodes and links, from the YAML
    collect_routers()    - identity, locator, IS-IS interfaces, from frr.conf
    collect_localsids()  - declared LocalSIDs, from the provisioning scripts
    collect_policies()   - declared steering policies, from the same scripts
    collect_hosts()      - endpoint addressing, from the YAML exec commands
"""

import argparse
import ipaddress
import json
import re
import sys
from pathlib import Path

import yaml

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
TOPOLOGY_FILE = REPOSITORY_ROOT / "topology" / "uSID.yml"

# Container-side paths that identify what a bind mount is for.
FRR_CONFIG_MARKER = "/etc/frr/frr.conf"
PROVISIONING_MARKER = "/deployment/usid/"


# ── Helpers ─────────────────────────────────────────────────────────────────

def classify_node_role(node_name, node_spec):
    """Human-readable label only. Nothing downstream branches on this value."""
    if "labels" in node_spec and "role" in node_spec["labels"]:
        return node_spec["labels"]["role"]
    for command in node_spec.get("exec", []) or []:
        if "type bridge" in command:
            return "bridge"
    if find_bind(node_spec, FRR_CONFIG_MARKER):
        return "router"
    return "host"


def read_logical_lines(script_path):
    """Yield lines from a shell script, joining backslash continuations."""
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
    """Repository-relative path string, for readable output."""
    try:
        return str(Path(path).resolve().relative_to(REPOSITORY_ROOT))
    except ValueError:
        return str(path)


def find_bind(node_spec, marker):
    """Host-side path of the bind mount whose container target contains marker.

    A Containerlab bind is 'src:dst' or 'src:dst:ro'.
    """
    for bind in node_spec.get("binds", []) or []:
        parts = bind.split(":")
        target = parts[1] if len(parts) > 1 else ""
        if marker in target:
            return parts[0]
    return None


def split_usid_carrier(segment, block_len, node_len):
    """The uSIDs packed into one segment, most significant first.

    A uSID carrier is one IPv6 address holding a block prefix followed by a
    list of fixed-width uSIDs. The list ends at the first all-zero uSID (the
    End-of-Carrier marker), so trailing zeros are not hops.

    The split is purely positional: it cannot tell a node uSID from the
    function bits of a terminating SID, so a carrier ending in an End.DX6
    SID yields one entry too many. resolve_usid_path() is what resolves
    this - it stops at the first non-uN behavior, which consumes those bits
    as part of the matched LocalSID rather than reading them as a hop.
    """
    try:
        value = int(ipaddress.IPv6Address(segment))
    except ValueError:
        return []
    usids = []
    for offset in range(block_len, 128, node_len):
        shift = 128 - offset - node_len
        if shift < 0:
            break
        usid = (value >> shift) & ((1 << node_len) - 1)
        if usid == 0:
            break
        usids.append(usid)
    return usids


def shift_usid_carrier(segment, usids, consumed, block_len, node_len):
    """The destination address a carrier presents after `consumed` uSID hops.

    Each uN hop shifts the carrier left by one uSID, so the address seen by
    hop N is the block prefix followed by the uSIDs still pending.
    """
    try:
        block = int(ipaddress.IPv6Address(segment)) >> (128 - block_len)
    except ValueError:
        return None
    value = block << (128 - block_len)
    for position, usid in enumerate(usids[consumed:]):
        shift = 128 - block_len - (position + 1) * node_len
        if shift < 0:
            break
        value |= usid << shift
    return ipaddress.IPv6Address(value)


def drop_covered_localsids(localsids):
    """Remove SIDs already covered by a broader entry with the same behavior.

    A script may declare both a locator-wide uN and a longer-prefix uN inside
    it; the narrower one adds no observable behavior and would appear in the
    output as a second, apparently distinct LocalSID.
    """
    kept = []
    for candidate in localsids:
        try:
            network = ipaddress.IPv6Network(candidate["sid"], strict=False)
        except ValueError:
            kept.append(candidate)
            continue
        covered = False
        for other in localsids:
            if other is candidate or other["behavior"] != candidate["behavior"]:
                continue
            try:
                wider = ipaddress.IPv6Network(other["sid"], strict=False)
            except ValueError:
                continue
            if wider.prefixlen < network.prefixlen and network.subnet_of(wider):
                covered = True
                break
        if not covered:
            kept.append(candidate)
    return kept


def match_localsid(address, localsids):
    """Longest-prefix match of `address` against every declared LocalSID.

    Longest-prefix, because a node's uN entry covers its whole locator and
    would otherwise shadow the /128 End.DX6 entries inside it.
    """
    best = None
    for node_name, entry in localsids.items():
        for localsid in entry["localsids"]:
            try:
                network = ipaddress.IPv6Network(localsid["sid"], strict=False)
            except ValueError:
                continue
            if address in network and (best is None or network.prefixlen > best[0]):
                best = (network.prefixlen, node_name, localsid)
    return (best[1], best[2]) if best else None


def match_locator(address, routers):
    """Owner of the locator that contains `address`, or None."""
    for node_name, router in routers.items():
        locator = (router.get("locator") or {}).get("prefix")
        if not locator:
            continue
        try:
            if address in ipaddress.IPv6Network(locator, strict=False):
                return node_name
        except ValueError:
            continue
    return None


def derive_locator_block(routers):
    """Common locator block (e.g. 'fcbb:3000::/32') from the parsed locators."""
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
    """Load the first YAML document from the topology file."""
    with topology_file.open() as handle:
        data = next(yaml.safe_load_all(handle), None)
    if not isinstance(data, dict):
        raise ValueError(f"{topology_file} does not contain a topology mapping")
    data.setdefault("name", topology_file.stem)
    topology = data.setdefault("topology", {})
    topology["nodes"] = topology.get("nodes") or {}
    topology["links"] = topology.get("links") or []
    return data


def parse_frr_config(config_path):
    """Extract the IS-IS NET, interfaces and SRv6 locator from frr.conf."""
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
        # 'prefix ...' line inside it.
        if re.match(r"locator (\S+)$", line):
            inside_locator_block = True

    return parsed


SEG6LOCAL_ROUTE_REGEX = re.compile(
    r"ip -6 route add (\S+)\s+encap seg6local action "
    r"(End\.DX6|End flavors next-csid)"
    r"(?:\s+lblen \d+)?(?:\s+nflen \d+)?"
    r"(?:\s+nh6 \S+)?\s+dev (\S+)"
)

SEG6_ENCAP_ROUTE_REGEX = re.compile(
    r"ip -6 route (?:add|replace) (\S+)\s+encap seg6 mode (\S+)\s+"
    r"segs (\S+)\s+dev (\S+)"
)

# '# [BASIC]  client -> Site B servers' - the tag names the policy, the rest
# is its declared intent. Phase 3 keys its result directories on this name.
POLICY_LABEL_REGEX = re.compile(r"#\s*\[([^\]]+)\]\s*(.*)")


def parse_provisioning_script(script_path):
    """Extract the declared LocalSIDs: sid, behavior, interface, method.

    A LocalSID is a configured My-Local-SID-Table entry: a concrete SID value
    bound to a behavior and an output interface on one node.
    """
    localsids = []
    seen = set()
    for logical_line in read_logical_lines(script_path):
        line = logical_line.strip()
        if line.startswith("#") or "route del" in line:
            continue
        match = SEG6LOCAL_ROUTE_REGEX.search(line)
        if not match:
            continue
        sid, action, device = match.groups()
        behavior = "uN" if action.startswith("End flavors") else "End.DX6"
        # iproute2 accepts a bare address for a host route; record it as an
        # explicit /128 so every SID in the output carries a prefix length.
        if "/" not in sid:
            sid = f"{sid}/128"
        key = (sid, behavior, device)
        if key in seen:
            continue
        seen.add(key)
        entry = {"sid": sid, "behavior": behavior}
        # uN forwards by FIB lookup on the shifted address, so the `dev`
        # argument iproute2 requires is not a forwarding decision. Only the
        # decapsulating behaviors are genuinely bound to an interface.
        if behavior != "uN":
            entry["interface"] = device
        # A hedged install (`if ip -6 route add ...; then` or a trailing
        # `|| true`) means the script itself treats the kernel route as
        # optional, because the container's iproute2 may lack the next-csid
        # flavor and an nftables SID-shift is the declared substitute. Absent
        # this marker the install is unconditional.
        if line.startswith("if ") or "|| true" in line:
            entry["method"] = "fallback"
        localsids.append(entry)
    return drop_covered_localsids(localsids)


def parse_policy_script(script_path):
    """Extract the declared steering policies: destination, segments, interface.

    A policy is an `encap seg6` route: a packet whose own destination address
    matches `destination` leaves this node inside an SRv6 encapsulation
    carrying `segments`. `destination` is therefore an address of the original
    packet, not an SRv6 SID - a /128 steers one host, a shorter prefix steers
    a subnet.

    Only the nodes that steer traffic declare these, so in this lab the result
    is empty for every node except the two provider edges - found by what the
    script declares, not by node name.
    """
    policies = []
    pending_name = None
    pending_description = None

    for logical_line in read_logical_lines(script_path):
        line = logical_line.strip()

        if line.startswith("#"):
            match = POLICY_LABEL_REGEX.match(line)
            if match:
                pending_name = match.group(1).strip()
                pending_description = match.group(2).strip() or None
            continue

        if "route del" in line:
            continue
        match = SEG6_ENCAP_ROUTE_REGEX.search(line)
        if not match:
            continue

        destination, mode, segments, device = match.groups()
        policy = {
            "name": pending_name,
            "destination": destination,
            "mode": mode,
            # iproute2 takes a comma-separated segment list; a uSID policy
            # normally carries the whole path in one segment.
            "segments": segments.split(","),
            "interface": device,
        }
        # The comment states the intended match width. Where it disagrees with
        # the destination actually declared, the route is authoritative and the
        # comment is stale - record it rather than silently emitting both.
        note = describe_destination_mismatch(destination, pending_description)
        if note:
            policy["destination_note"] = note
        policies.append(policy)
        pending_name = None
        pending_description = None

    return policies


def describe_destination_mismatch(destination, description):
    """Note explaining a description claiming a width the destination does not.

    Returns None when the comment says nothing about width or agrees with it.
    """
    if not description:
        return None
    match = re.search(r"/(\d+)", description)
    if not match:
        return None
    claimed = int(match.group(1))
    try:
        declared = ipaddress.IPv6Network(destination, strict=False).prefixlen
    except ValueError:
        return None
    if claimed == declared:
        return None
    return (f"comment describes a /{claimed} but the route declares "
            f"/{declared}; the route is authoritative")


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

def collect_topology(topology_data, topology_file):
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

    return {
        "name": topology_data["name"],
        "source": relative_to_root(topology_file),
        "node_count": len(collected_nodes),
        "link_count": len(links),
        "nodes": collected_nodes,
        "links": links,
    }


def collect_routers(topology_data, config_dir):
    """Per-router IS-IS identity, locator and IS-IS interfaces, from frr.conf."""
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
            # ce1/ce2 run IS-IS but declare no locator: they are IS-IS
            # participants outside the SRv6 domain, not misconfigured routers.
            "srv6": frr["locator"] is not None,
            "isis_interfaces": sorted(
                name for name, spec in interfaces.items()
                if name != "lo" and spec.get("isis") and not spec.get("isis_passive")
            ),
        }
        if frr["locator"]:
            router["locator"] = frr["locator"]
        routers[node_name] = router
    return routers


def collect_localsids(topology_data, config_dir):
    """Declared LocalSIDs per node, from each uSID provisioning script."""
    localsids = {}
    for node_name, node_spec in topology_data["topology"]["nodes"].items():
        node_spec = node_spec or {}
        script_bind = find_bind(node_spec, PROVISIONING_MARKER)
        if not script_bind:
            continue

        script_path = (config_dir / script_bind).resolve()
        localsids[node_name] = {
            "source": relative_to_root(script_path),
            "localsids": parse_provisioning_script(script_path),
        }
    return localsids


def resolve_usid_path(policy, locator, routers, localsids):
    """Walk one policy's segments, naming the node each uSID belongs to.

    Each hop is resolved against the *declared* state only - the LocalSIDs of
    every node, then the locators as a fallback - so this stays a reading of
    the configuration and never consults the running lab. The walk stops at
    the first behavior that terminates the encapsulation (End.DX6), which is
    the policy's egress.
    """
    block_len = locator.get("block_len", 32)
    node_len = locator.get("node_len", 16)

    hops = []
    for segment in policy["segments"]:
        usids = split_usid_carrier(segment, block_len, node_len)
        for index in range(len(usids)):
            address = shift_usid_carrier(segment, usids, index, block_len, node_len)
            if address is None:
                break
            width = node_len // 4
            hop = {"usid": f"{usids[index]:0{width}x}", "address": str(address),
                   "node": None, "behavior": None}
            found = match_localsid(address, localsids)
            if found:
                hop["node"], localsid = found
                hop["behavior"] = localsid["behavior"]
            else:
                hop["node"] = match_locator(address, routers)
            hops.append(hop)
            # Anything other than a transit uN consumes the carrier.
            if hop["behavior"] and hop["behavior"] != "uN":
                return hops
    return hops


def collect_policies(topology_data, config_dir, routers, localsids):
    """Declared SRv6 steering policies per node, from the same scripts.

    Where collect_localsids() answers "what does this node do to traffic that
    arrives encapsulated?", this answers "what does this node encapsulate, and
    along which path?". Each policy carries the raw declaration plus the uSID
    path decoded from the carrier.
    """
    policies = {}
    for node_name, node_spec in topology_data["topology"]["nodes"].items():
        node_spec = node_spec or {}
        script_bind = find_bind(node_spec, PROVISIONING_MARKER)
        if not script_bind:
            continue

        script_path = (config_dir / script_bind).resolve()
        declared = parse_policy_script(script_path)
        if not declared:
            continue

        locator = (routers.get(node_name, {}).get("locator")) or {}
        for policy in declared:
            hops = resolve_usid_path(policy, locator, routers, localsids)
            last = hops[-1] if hops else None
            policy["usid_path"] = hops
            policy["usid_count"] = len(hops)
            # Resolved means the walk reached a terminating behavior, i.e. an
            # egress was identified rather than the path running out of uSIDs.
            policy["resolved"] = bool(last and last["behavior"]
                                      and last["behavior"] != "uN")
            policy["egress"] = last["node"] if policy["resolved"] else None

        policies[node_name] = {
            "source": relative_to_root(script_path),
            "policies": declared,
        }
    return policies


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


def collect(topology_file=TOPOLOGY_FILE):
    """Run every collector against the uSID topology file."""
    topology_data = read_topology_file(topology_file)
    config_dir = topology_file.parent

    topology = collect_topology(topology_data, topology_file)
    routers = collect_routers(topology_data, config_dir)
    localsids = collect_localsids(topology_data, config_dir)
    # Policies are resolved against the locators and LocalSIDs of the other
    # nodes, so they must be collected after both.
    policies = collect_policies(topology_data, config_dir, routers, localsids)
    hosts = collect_hosts(topology_data)

    return {
        "experiment": {
            "routing_protocol": "ISIS",
            "locator_block": derive_locator_block(routers),
        },
        "topology": topology,
        "routers": routers,
        "localsids": localsids,
        "policies": policies,
        "hosts": hosts,
    }


# ── Output ──────────────────────────────────────────────────────────────────

def write_state(state, outdir):
    """Write one JSON file per section, returning the paths written."""
    outdir = Path(outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    written = []
    for section, content in state.items():
        path = outdir / f"{section}.json"
        path.write_text(json.dumps(content, indent=2) + "\n")
        written.append(path)
    return written


def print_summary(state, written):
    routers = state["routers"]
    localsid_count = sum(len(e["localsids"]) for e in state["localsids"].values())
    policies = [p for e in state["policies"].values() for p in e["policies"]]
    print(f"collected from {state['topology']['source']}")
    print(f"  nodes: {state['topology']['node_count']} "
          f"(routers {len(routers)}, hosts {len(state['hosts'])})")
    print(f"  links: {state['topology']['link_count']}")
    print(f"  locators: {sum(1 for r in routers.values() if r['srv6'])}")
    print(f"  LocalSIDs: {localsid_count}")
    print(f"  policies: {len(policies)} on {len(state['policies'])} nodes "
          f"({sum(1 for p in policies if p['resolved'])} resolved to an egress)")
    print(f"  locator block: {state['experiment']['locator_block']}")
    for path in written:
        print(f"  wrote {path}")


# ── Main ────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="Phase 1 information collector (uSID scenario, "
                    f"{relative_to_root(TOPOLOGY_FILE)})")
    parser.add_argument(
        "-o", "--outdir", default=str(Path(__file__).parent / "collected"),
        help="directory for the generated JSON files")
    arguments = parser.parse_args()

    if not TOPOLOGY_FILE.exists():
        print(f"error: topology file not found: {TOPOLOGY_FILE}", file=sys.stderr)
        return 1

    state = collect(TOPOLOGY_FILE)
    written = write_state(state, arguments.outdir)
    print_summary(state, written)
    return 0


if __name__ == "__main__":
    sys.exit(main())