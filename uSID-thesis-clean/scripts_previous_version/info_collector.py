#!/usr/bin/env python3
"""Stage 1 - Information Collection.

Reads the prepared uSID environment out of the repository and organises what it
finds into a single Observation Plan.

Stage 1 collects; it does not decide. Nothing here validates a configuration,
compares anything against a specification, judges whether a policy is correct,
generates traffic, captures packets, or reaches a verdict. Every field of the
plan is either copied from a source file or is a mechanical decoding of one -
splitting a uSID carrier into its uSIDs, walking the link list to find which
interface faces which neighbour - and every file read is listed back in the
plan's `sources` section so a reader can retrace it.

The declared configuration is the only input. Nothing is read from a running
lab, so re-running this after editing a provisioning script changes the plan,
and re-running it against a deployed lab does not.
"""

import argparse
import ipaddress
import json
import re
import sys
from collections import deque
from pathlib import Path

import yaml

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
TOPOLOGY_FILE = REPOSITORY_ROOT / "topology" / "uSID.yml"
CATALOGUE_FILE = Path(__file__).resolve().parent / "behaviour_catalogue.yaml"

# Container-side paths that identify what a bind mount is for.
FRR_CONFIG_MARKER = "/etc/frr/frr.conf"
PROVISIONING_MARKER = "/deployment/usid/"

# The behaviour a headend performs. It is not a SID in a My Local SID Table, so
# it is never parsed out of a provisioning script; it is the name under which
# the catalogue describes what an `encap seg6` route does.
HEADEND_BEHAVIOUR = "H.Encaps"

# A behaviour the catalogue does not describe. Recorded as unknown rather than
# guessed at: the carrier walk stops there because Stage 1 has no basis for
# saying what the behaviour does to the packet.
UNKNOWN_BEHAVIOUR = {"forwards_carrier": False, "binds_interface": True,
                     "specification": None}


# ── Helpers ─────────────────────────────────────────────────────────────────

def relative_to_root(path):
    """Repository-relative path string, for readable output."""
    try:
        return str(Path(path).resolve().relative_to(REPOSITORY_ROOT))
    except ValueError:
        return str(path)


def classify_node_role(node_spec):
    """Human-readable label copied from the topology. Nothing branches on it."""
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


# ── Behaviour catalogue ─────────────────────────────────────────────────────

def load_catalogue(catalogue_file):
    """Reference information for the SRv6 behaviours, read from the YAML."""
    data = yaml.safe_load(catalogue_file.read_text()) or {}
    return data.get("catalogue") or {}, data.get("terminology") or {}


def behaviour_reference(behaviour, catalogue):
    """The catalogue entry for a behaviour, or the unknown-behaviour default."""
    return catalogue.get(behaviour, UNKNOWN_BEHAVIOUR)


def canonical_behaviour(action, has_next_csid):
    """Map a seg6local `action` keyword to the name the catalogue lists it under.

    The NEXT-CSID flavor (RFC 9800) gives the two forwarding endpoints their
    compressed forms: `End` becomes uN and `End.X` becomes uA. Without the
    flavor each keyword is the uncompressed behaviour and keeps its own name.
    """
    if has_next_csid:
        if action == "End":
            return "uN"
        if action == "End.X":
            return "uA"
    return action


def forwards_carrier(behaviour, catalogue):
    """Whether the behaviour hands the packet on inside the encapsulation."""
    return bool(behaviour) and behaviour_reference(behaviour, catalogue)["forwards_carrier"]


def walk_usid_carrier(segment, block_len, node_len):
    """Yield (uSID, destination address) for each hop a carrier encodes.

    A uSID carrier is one IPv6 address holding a Locator-Block followed by a
    list of fixed-width uSIDs. The list ends at the first all-zero uSID (the
    End-of-Carrier marker), so trailing zeros are not hops.

    Each uN/uA hop shifts the carrier left by one uSID, so the address yielded
    with hop N is the block followed by the uSIDs still pending - the
    destination that hop actually sees.

    The split is purely positional: it cannot tell a node uSID from the function
    bits of a terminating SID, so a carrier ending in an End.DX6 SID yields one
    entry too many. resolve_usid_path() is what stops the walk, at the first
    behaviour the catalogue records as not forwarding the carrier.
    """
    try:
        value = int(ipaddress.IPv6Address(segment))
    except ValueError:
        return
    block = (value >> (128 - block_len)) << (128 - block_len)
    tail_mask = (1 << (128 - block_len)) - 1

    # Read the uSIDs out of the carrier and repack them on their own, so the
    # bits past the End-of-Carrier marker cannot ride along in the shift.
    usids = []
    pending = 0
    for position, offset in enumerate(range(block_len, 128 - node_len + 1, node_len)):
        usid = (value >> (128 - offset - node_len)) & ((1 << node_len) - 1)
        if usid == 0:
            break
        usids.append(usid)
        pending |= usid << (128 - block_len - (position + 1) * node_len)

    for usid in usids:
        yield usid, ipaddress.IPv6Address(block | pending)
        pending = (pending << node_len) & tail_mask


# ── Address lookups ─────────────────────────────────────────────────────────

def match_localsid(address, localsids):
    """Longest-prefix match of `address` against every declared LocalSID.

    Longest-prefix, because a node's locator-wide entry covers its whole locator
    and would otherwise shadow the /128 entries inside it.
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


def match_host(destination, hosts):
    """Hosts whose declared address lies inside a policy's destination prefix."""
    try:
        network = ipaddress.IPv6Network(destination, strict=False)
    except ValueError:
        return []
    found = []
    for host_name, host in hosts.items():
        try:
            address = ipaddress.IPv6Interface(host["ipv6"]).ip
        except (KeyError, ValueError):
            continue
        if address in network:
            found.append(host_name)
    return sorted(found)


def derive_locator_block(routers):
    """Common Locator-Block (e.g. 'fcbb:3000::/32') from the parsed locators."""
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
    """Load the first YAML document from the Containerlab topology file."""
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
    parsed = {"net": None, "interfaces": {}, "locator": None, "protocols": []}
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

        # The routing protocols this node runs, as the config declares them.
        match = re.match(r"router (isis|bgp|ospf6|ospf|rip|ripng)\b", line)
        if match and match.group(1) not in parsed["protocols"]:
            parsed["protocols"].append(match.group(1))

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


# The action keyword and the output interface are the two fixed points of a
# seg6local route; between them iproute2 accepts the behaviour's arguments
# (nh6, flavors, lblen, nflen, ...) in any order and any combination, so the
# middle is captured whole rather than enumerated.
SEG6LOCAL_ROUTE_REGEX = re.compile(
    r"ip -6 route add (\S+)\s+encap seg6local action (\S+)(.*?)\s+dev (\S+)"
)

# The cross-connect next hop of a behaviour that has one, inside those options.
SEG6LOCAL_NH6_REGEX = re.compile(r"\bnh6 (\S+)")
SEG6LOCAL_LBLEN_REGEX = re.compile(r"\blblen (\d+)")
SEG6LOCAL_NFLEN_REGEX = re.compile(r"\bnflen (\d+)")

SEG6_ENCAP_ROUTE_REGEX = re.compile(
    r"ip -6 route (?:add|replace) (\S+)\s+encap seg6 mode (\S+)\s+"
    r"segs (\S+)\s+dev (\S+)"
)

# '# [BASIC]  client -> Site B servers' - the tag names the policy, the rest is
# the intent the experimenter recorded for it. Both are copied into the plan.
POLICY_LABEL_REGEX = re.compile(r"#\s*\[([^\]]+)\]\s*(.*)")


def parse_provisioning_script(script_path, catalogue):
    """Extract the declared LocalSIDs: sid, behaviour, interface, nh6.

    A LocalSID is a configured My Local SID Table entry: a concrete SID value
    bound to a behaviour and, for the behaviours that take one, an output
    interface and next hop.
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
        sid, action, options, device = match.groups()
        behaviour = canonical_behaviour(action, "next-csid" in options)
        # iproute2 accepts a bare address for a host route; record it as an
        # explicit /128 so every SID in the plan carries a prefix length.
        if "/" not in sid:
            sid = f"{sid}/128"
        key = (sid, behaviour, device)
        if key in seen:
            continue
        seen.add(key)

        entry = {"sid": sid, "behaviour": behaviour, "action_keyword": action}
        if behaviour_reference(behaviour, catalogue)["binds_interface"]:
            # For these behaviours the interface and next hop are the forwarding
            # decision, so they are part of the SID. FIB- and table-driven
            # behaviours also take a `dev`, but it decides nothing.
            entry["interface"] = device
            nh6 = SEG6LOCAL_NH6_REGEX.search(options)
            if nh6:
                entry["nh6"] = nh6.group(1)
        if "next-csid" in options:
            entry["flavor"] = "next-csid"
            lblen = SEG6LOCAL_LBLEN_REGEX.search(options)
            nflen = SEG6LOCAL_NFLEN_REGEX.search(options)
            if lblen:
                entry["lblen"] = int(lblen.group(1))
            if nflen:
                entry["nflen"] = int(nflen.group(1))
        # A hedged install (`if ip -6 route add ...; then` or a trailing
        # `|| true`) is recorded as declared: the script itself makes the
        # kernel route conditional. What the condition is for is not Stage 1's
        # to say.
        if line.startswith("if ") or "|| true" in line:
            entry["install"] = "conditional"
        localsids.append(entry)
    return localsids


def parse_policy_script(script_path):
    """Extract the declared steering policies: destination, segments, interface.

    A policy is an `encap seg6` route: a packet whose own destination address
    matches `destination` leaves this node inside an SRv6 encapsulation carrying
    `segments`. `destination` is therefore an address of the original packet,
    not an SRv6 SID.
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
        policies.append({
            "name": pending_name,
            # The rest of the label comment: the intent the experimenter
            # recorded for this policy, copied as written.
            "description": pending_description,
            "destination": destination,
            "mode": mode,
            # iproute2 takes a comma-separated segment list; a uSID policy
            # normally carries the whole path in one segment.
            "segments": segments.split(","),
            "interface": device,
        })
        pending_name = None
        pending_description = None

    return policies


def parse_host_exec(execution_commands):
    """Extract a host's IPv6 address and the interface it is assigned to."""
    host = {}
    for command in execution_commands:
        match = re.search(r"ip -6 addr add (\S+) dev (\S+)", command)
        if match:
            host["ipv6"] = match.group(1)
            host["interface"] = match.group(2)
    return host


# The Dockerfile is where the FRR version is decided: the branch it clones, the
# extra-version string the build stamps on, and the patches it applies.
FRR_BRANCH_REGEX = re.compile(r"--branch\s+frr-(\S+)")
FRR_EXTRA_VERSION_REGEX = re.compile(r"--with-pkg-extra-version=(\S+)")
FRR_PATCH_REGEX = re.compile(r"git apply\b[^\n]*?(\S+\.patch)")


def parse_dockerfile(dockerfile_path):
    """Extract the FRR version and applied patches from an image Dockerfile."""
    parsed = {"base_version": None, "extra_version": None, "patches": []}
    try:
        text = dockerfile_path.read_text()
    except OSError:
        return parsed

    lines = [line for line in text.splitlines() if not line.lstrip().startswith("#")]
    body = "\n".join(lines)

    match = FRR_BRANCH_REGEX.search(body)
    if match:
        parsed["base_version"] = match.group(1)
    match = FRR_EXTRA_VERSION_REGEX.search(body)
    if match:
        parsed["extra_version"] = match.group(1)
    parsed["patches"] = sorted({
        Path(name).name for name in FRR_PATCH_REGEX.findall(body)
    })
    return parsed


# ── Collectors ──────────────────────────────────────────────────────────────

def collect_topology(topology_data, topology_file, sources):
    """Nodes (kind, role, interfaces, addresses) and links, from the YAML."""
    nodes = topology_data["topology"]["nodes"]
    links = [
        list(link["endpoints"])
        for link in topology_data["topology"]["links"]
        if isinstance(link, dict) and len(link.get("endpoints", []) or []) == 2
    ]
    sources.append(relative_to_root(topology_file))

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
            "role": classify_node_role(node_spec),
            "interfaces": sorted(node_interfaces.get(node_name, ())),
        }

    return {
        "name": topology_data["name"],
        "node_count": len(collected_nodes),
        "link_count": len(links),
        "nodes": collected_nodes,
        "links": [f"{a} <-> {b}" for a, b in links],
        "_links": links,
    }


def collect_routers(topology_data, config_dir, sources):
    """Per-router IS-IS identity, locator and interfaces, from each frr.conf."""
    routers = {}
    for node_name, node_spec in topology_data["topology"]["nodes"].items():
        node_spec = node_spec or {}
        config_bind = find_bind(node_spec, FRR_CONFIG_MARKER)
        if not config_bind:
            continue

        config_path = (config_dir / config_bind).resolve()
        sources.append(relative_to_root(config_path))
        frr = parse_frr_config(config_path)
        interfaces = frr["interfaces"]

        router = {
            "source": relative_to_root(config_path),
            "protocols": frr["protocols"],
            "isis_net": frr["net"],
            "loopback": interfaces.get("lo", {}).get("ipv6"),
            "srv6": frr["locator"] is not None,
            "isis_interfaces": sorted(
                name for name, spec in interfaces.items()
                if name != "lo" and spec.get("isis") and not spec.get("isis_passive")
            ),
            "addresses": {name: spec["ipv6"] for name, spec in interfaces.items()
                          if spec.get("ipv6")},
        }
        if frr["locator"]:
            router["locator"] = frr["locator"]
        routers[node_name] = router
    return routers


def collect_localsids(topology_data, config_dir, catalogue, sources):
    """Declared LocalSIDs per node, from each uSID provisioning script."""
    localsids = {}
    for node_name, node_spec in topology_data["topology"]["nodes"].items():
        node_spec = node_spec or {}
        script_bind = find_bind(node_spec, PROVISIONING_MARKER)
        if not script_bind:
            continue

        script_path = (config_dir / script_bind).resolve()
        sources.append(relative_to_root(script_path))
        declared = parse_provisioning_script(script_path, catalogue)
        if not declared:
            continue
        localsids[node_name] = {
            "source": relative_to_root(script_path),
            "localsids": declared,
        }
    return localsids


def collect_policies(topology_data, config_dir):
    """Declared SR policies per node, from the same provisioning scripts.

    Only the nodes that steer traffic declare these, so the result is empty for
    every node but the headends - found by what the script declares, not by
    node name.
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
        if classify_node_role(node_spec) == "bridge":
            continue
        host = parse_host_exec(node_spec.get("exec", []) or [])
        if host:
            hosts[node_name] = host
    return hosts


def collect_frr_build(topology_data, sources):
    """FRR version and build provenance of the router image, from its Dockerfile.

    The routers run locally built images named by their tags in the topology and
    defined by `docker/<repository>/Dockerfile`. Both the tag and what the
    Dockerfile builds are recorded, side by side and uncompared.
    """
    images = sorted({
        node_spec.get("image") for node_spec in
        (spec or {} for spec in topology_data["topology"]["nodes"].values())
        if find_bind(node_spec, FRR_CONFIG_MARKER) and node_spec.get("image")
    })
    build_info = {"images": images}

    for image in images:
        repository, _, tag = image.partition(":")
        dockerfile = REPOSITORY_ROOT / "docker" / repository / "Dockerfile"
        if not dockerfile.exists():
            continue
        build = parse_dockerfile(dockerfile)
        if not build["base_version"]:
            continue
        sources.append(relative_to_root(dockerfile))
        build_info.update({
            "image": image,
            "image_tag": tag or None,
            "source": relative_to_root(dockerfile),
            "version": build["base_version"] + (build["extra_version"] or ""),
            "base_version": build["base_version"],
            "extra_version": build["extra_version"],
            "patches": build["patches"],
        })
        break
    return build_info


# ── Organising: uSID path and observation points ────────────────────────────

def build_adjacency(links):
    """node -> {neighbour: (local interface, neighbour interface)}."""
    adjacency = {}
    for endpoint_a, endpoint_b in links:
        node_a, _, iface_a = endpoint_a.partition(":")
        node_b, _, iface_b = endpoint_b.partition(":")
        adjacency.setdefault(node_a, {})[node_b] = (iface_a, iface_b)
        adjacency.setdefault(node_b, {})[node_a] = (iface_b, iface_a)
    return adjacency


def shortest_path(adjacency, source, destination):
    """One minimum-hop node path through the link graph, or None.

    The link list is the only input: this is a reading of how the lab is cabled,
    not a claim about which way a packet will go.
    """
    if source == destination:
        return [source]
    if source not in adjacency or destination not in adjacency:
        return None
    previous = {source: None}
    queue = deque([source])
    while queue:
        node = queue.popleft()
        for neighbour in adjacency.get(node, {}):
            if neighbour in previous:
                continue
            previous[neighbour] = node
            if neighbour == destination:
                path = [destination]
                while previous[path[-1]] is not None:
                    path.append(previous[path[-1]])
                return list(reversed(path))
            queue.append(neighbour)
    return None


def resolve_usid_path(policy, locator, routers, localsids, catalogue):
    """Split one policy's segments into hops, naming the node holding each uSID.

    Each hop is resolved against the declared LocalSIDs of every node, then
    against the locators as a fallback. The walk stops at the first behaviour
    the catalogue records as not forwarding the carrier, because past that point
    the remaining bits are that SID's function bits rather than further hops.
    """
    block_len = locator.get("block_len", 32)
    node_len = locator.get("node_len", 16)
    width = node_len // 4

    hops = []
    for segment in policy["segments"]:
        for usid, address in walk_usid_carrier(segment, block_len, node_len):
            hop = {"usid": f"{usid:0{width}x}", "destination_address": str(address),
                   "node": None, "behaviour": None}
            found = match_localsid(address, localsids)
            if found:
                hop["node"], localsid = found
                hop["behaviour"] = localsid["behaviour"]
                if localsid.get("interface"):
                    hop["localsid_interface"] = localsid["interface"]
            else:
                hop["node"] = match_locator(address, routers)
            hops.append(hop)
            if hop["behaviour"] and not forwards_carrier(hop["behaviour"], catalogue):
                return hops
    return hops


def derive_observation_points(headend, policy, hops, destination_hosts, adjacency):
    """Order the nodes a journey touches, and name the interface at each.

    The ordering has two independent inputs, both collected:

      * which nodes hold a SID, and in what order - from the policy's segment
        list, decoded into hops;
      * which interface faces which neighbour, and what lies between two SID
        nodes that are not cabled directly together - from the link list.

    Every node between two SID nodes is included as a transit point, so the plan
    covers the whole path rather than only its SID-bearing nodes. No claim is
    made here that a packet will take this path; it is the path the declared
    configuration lays out.
    """
    # The node chain: headend, then each hop's node, then the destination host.
    chain = [headend]
    for hop in hops:
        if hop["node"] and hop["node"] != chain[-1]:
            chain.append(hop["node"])
    for host in destination_hosts:
        if host != chain[-1]:
            chain.append(host)
            break

    # Expand each consecutive pair into the nodes cabled between them.
    expanded = [chain[0]]
    gaps = []
    for previous, following in zip(chain, chain[1:]):
        leg = shortest_path(adjacency, previous, following)
        if leg is None:
            gaps.append(f"{previous} -> {following}: no path in the link graph")
            expanded.append(following)
            continue
        expanded.extend(leg[1:])

    # The behaviour and uSID state each SID-bearing node carries.
    hop_by_node = {}
    for hop in hops:
        if hop["node"] and hop["node"] not in hop_by_node:
            hop_by_node[hop["node"]] = hop

    points = []
    for index, node in enumerate(expanded):
        previous = expanded[index - 1] if index else None
        following = expanded[index + 1] if index + 1 < len(expanded) else None

        point = {"seq": index + 1, "node": node}
        hop = hop_by_node.get(node)

        if index == 0:
            point["role"] = "ingress"
            point["behaviour"] = HEADEND_BEHAVIOUR
        elif node in destination_hosts:
            point["role"] = "destination"
        elif hop is None:
            point["role"] = "transit"
        elif hop is hops[-1]:
            point["role"] = "egress"
            point["behaviour"] = hop["behaviour"]
        else:
            point["role"] = "execution"
            point["behaviour"] = hop["behaviour"]

        interfaces = {}
        if previous and previous in adjacency.get(node, {}):
            interfaces["from_" + previous] = adjacency[node][previous][0]
        if following and following in adjacency.get(node, {}):
            interfaces["to_" + following] = adjacency[node][following][0]
        if interfaces:
            point["observe_interfaces"] = interfaces

        if hop:
            point["active_usid"] = hop["usid"]
            point["destination_address"] = hop["destination_address"]
        elif index == 0 and hops:
            # The headend writes the first carrier rather than receiving one.
            point["destination_address_written"] = hops[0]["destination_address"]

        points.append(point)
    return points, gaps


def build_observations(policies, routers, localsids, hosts, adjacency, catalogue,
                       locator_block):
    """One observation entry per declared policy, in the order they were read."""
    observations = []
    for headend in sorted(policies):
        entry = policies[headend]
        locator = (routers.get(headend, {}).get("locator")) or {}

        for policy in entry["policies"]:
            hops = resolve_usid_path(policy, locator, routers, localsids, catalogue)
            destination_hosts = match_host(policy["destination"], hosts)
            points, gaps = derive_observation_points(
                headend, policy, hops, destination_hosts, adjacency)

            # Hosts whose minimum-hop path to the destination passes through
            # this headend. Listed rather than chosen: picking one would be a
            # decision, and Stage 1 does not make any.
            sources = sorted(
                name for name in hosts
                if name not in destination_hosts
                and (shortest_path(adjacency, name, destination_hosts[0]) or [])
                and headend in (shortest_path(adjacency, name, destination_hosts[0]) or [])
            ) if destination_hosts else []

            behaviours = []
            for point in points:
                behaviour = point.get("behaviour")
                if behaviour and behaviour not in behaviours:
                    behaviours.append(behaviour)

            observation = {
                "experiment": f"OBS-{len(observations) + 1:03d}",
                "policy": {
                    "name": policy["name"],
                    "description": policy["description"],
                    "headend": headend,
                    "source": relative_to_root(entry["source"]),
                    "type": f"seg6 mode {policy['mode']}",
                    "steers": policy["destination"],
                    "destination_hosts": destination_hosts,
                    "source_hosts": sources,
                    "encap_interface": policy["interface"],
                    "segment_list": policy["segments"],
                },
                "locator": {
                    # The block shared by every locator in the domain, and the
                    # headend's own locator inside it. The two lengths are read
                    # from the headend's locator declaration and are what split
                    # this policy's carrier into uSIDs.
                    "block": locator_block,
                    "headend_locator": locator.get("prefix"),
                    "block_len": locator.get("block_len"),
                    "node_len": locator.get("node_len"),
                },
                "sid_sequence": hops,
                "behaviours": behaviours,
                "observation_points": points,
            }
            if gaps:
                # Recorded, not resolved: a pair of SID nodes the link graph
                # does not connect is information about the topology.
                observation["unconnected_legs"] = gaps
            observations.append(observation)
    return observations


# ── The plan ────────────────────────────────────────────────────────────────

def build_plan(topology_file, catalogue_file):
    """Read every source and organise it into the Observation Plan."""
    sources = []
    catalogue, terminology = load_catalogue(catalogue_file)
    sources.append(relative_to_root(catalogue_file))

    topology_data = read_topology_file(topology_file)
    config_dir = topology_file.parent

    topology = collect_topology(topology_data, topology_file, sources)
    routers = collect_routers(topology_data, config_dir, sources)
    localsids = collect_localsids(topology_data, config_dir, catalogue, sources)
    policies = collect_policies(topology_data, config_dir)
    hosts = collect_hosts(topology_data)
    frr_build = collect_frr_build(topology_data, sources)

    adjacency = build_adjacency(topology.pop("_links"))
    locator_block = derive_locator_block(routers)
    observations = build_observations(
        policies, routers, localsids, hosts, adjacency, catalogue, locator_block)

    # Only the behaviours this environment actually declares, with the reference
    # information the catalogue holds for them.
    declared = []
    for entry in localsids.values():
        for localsid in entry["localsids"]:
            if localsid["behaviour"] not in declared:
                declared.append(localsid["behaviour"])
    if policies:
        declared.append(HEADEND_BEHAVIOUR)
    detected = {name: catalogue[name] for name in sorted(declared)
                if name in catalogue}
    uncatalogued = sorted(name for name in declared if name not in catalogue)

    protocols = []
    for router in routers.values():
        for protocol in router["protocols"]:
            if protocol not in protocols:
                protocols.append(protocol)

    plan = {
        "observation_plan": {
            "stage": "Stage 1 - Information Collection",
            "produced_by": relative_to_root(Path(__file__)),
            "input": "declared configuration only; no running lab was read",
            "sources": sorted(set(sources)),
        },
        "environment": {
            "topology": topology,
            "routing": {
                "protocols": protocols,
                "locator_block": locator_block,
                "routers": routers,
            },
            "srv6": {
                "localsids": localsids,
                "policies": policies,
            },
            "hosts": hosts,
            "frr_build": frr_build,
        },
        "behaviour_catalogue": {
            "detected": detected,
            "terminology": terminology,
        },
        "observations": observations,
    }
    if uncatalogued:
        plan["behaviour_catalogue"]["uncatalogued"] = uncatalogued
    return plan


class PlanDumper(yaml.SafeDumper):
    """SafeDumper that keeps zero-padded uSIDs readable as strings."""


def represent_plan_string(dumper, data):
    """Quote any all-digit string, so a uSID never reads back as a number.

    A uSID is zero-padded to node_len/4 hex digits, so values like '0010' and
    '0008' are strings that look like numbers. PyYAML quotes only the ones a
    YAML 1.1 reader would take as octal, which leaves '0008' bare - and a YAML
    1.2 reader then loads it as the integer 8 while '0010' stays a string.
    Quoting every digit string makes the plan read back the same either way.
    """
    style = "'" if data.isdigit() else None
    return dumper.represent_scalar("tag:yaml.org,2002:str", data, style=style)


PlanDumper.add_representer(str, represent_plan_string)


def write_plan(plan, output_path):
    """Write the plan as one YAML document."""
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    text = yaml.dump(json.loads(json.dumps(plan)), Dumper=PlanDumper,
                     sort_keys=False, default_flow_style=False,
                     width=100, allow_unicode=True)
    output_path.write_text(
        "# Observation Plan - Stage 1 output.\n"
        "# Organised information only: collected from the files listed under\n"
        "# observation_plan.sources, with nothing validated or interpreted.\n"
        "# Generated by info_collector.py; edit the sources, not this file.\n"
        + text)
    return output_path


def print_summary(plan, written):
    """What was read and what was written. No verdict, because there is none."""
    environment = plan["environment"]
    topology = environment["topology"]
    localsids = environment["srv6"]["localsids"]
    localsid_count = sum(len(e["localsids"]) for e in localsids.values())
    policy_count = sum(len(e["policies"]) for e in environment["srv6"]["policies"].values())

    print(f"read {len(plan['observation_plan']['sources'])} source files")
    print(f"  topology: {topology['name']} - {topology['node_count']} nodes, "
          f"{topology['link_count']} links")
    print(f"  routing: {', '.join(environment['routing']['protocols']) or 'none'}"
          f", locator block {environment['routing']['locator_block']}")
    print(f"  LocalSIDs: {localsid_count} on {len(localsids)} nodes")
    print(f"  policies: {policy_count}")
    print(f"  behaviours: {', '.join(plan['behaviour_catalogue']['detected']) or 'none'}")
    for observation in plan["observations"]:
        policy = observation["policy"]
        print(f"  {observation['experiment']}: {policy['headend']} "
              f"[{policy['name']}] - {len(observation['observation_points'])} "
              f"observation points, {len(observation['sid_sequence'])} SIDs")
    print(f"wrote {written}")


# ── Main ────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="Stage 1, Information Collection: read the prepared uSID "
                    "environment from its declared configuration and organise "
                    "it into one Observation Plan. Collects only - it validates "
                    "nothing, captures nothing, and decides nothing.")
    parser.add_argument(
        "-t", "--topology", default=str(TOPOLOGY_FILE), type=Path,
        help="Containerlab topology file to read")
    parser.add_argument(
        "-c", "--catalogue", default=str(CATALOGUE_FILE), type=Path,
        help="behaviour catalogue reference data")
    parser.add_argument(
        "-o", "--output", default=str(Path(__file__).parent / "observation_plan.yaml"),
        type=Path, help="path of the Observation Plan to write")
    arguments = parser.parse_args()

    for path, what in ((arguments.topology, "topology file"),
                       (arguments.catalogue, "behaviour catalogue")):
        if not path.exists():
            print(f"error: {what} not found: {path}", file=sys.stderr)
            return 1

    plan = build_plan(arguments.topology, arguments.catalogue)
    written = write_plan(plan, arguments.output)
    print_summary(plan, written)
    return 0


if __name__ == "__main__":
    sys.exit(main())
