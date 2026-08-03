#!/usr/bin/env python3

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

HEADEND_BEHAVIOUR = "H.Encaps"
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
    return (data.get("catalogue") or {},
            data.get("terminology") or {},
            data.get("observation_aspects") or [])


def behaviour_reference(behaviour, catalogue):
    """The catalogue entry for a behaviour, or the unknown-behaviour default."""
    return catalogue.get(behaviour, UNKNOWN_BEHAVIOUR)


def canonical_behaviour(action, has_next_csid):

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

SEG6LOCAL_ROUTE_REGEX = re.compile(
    r"ip -6 route add (\S+)\s+encap seg6local action (\S+)(.*?)\s+dev (\S+)"
)
SEG6LOCAL_NH6_REGEX = re.compile(r"\bnh6 (\S+)")
SEG6LOCAL_LBLEN_REGEX = re.compile(r"\blblen (\d+)")
SEG6LOCAL_NFLEN_REGEX = re.compile(r"\bnflen (\d+)")

SEG6_ENCAP_ROUTE_REGEX = re.compile(
    r"ip -6 route (?:add|replace) (\S+)\s+encap seg6 mode (\S+)\s+"
    r"segs (\S+)\s+dev (\S+)"
)

POLICY_LABEL_REGEX = re.compile(r"#\s*\[([^\]]+)\]\s*(.*)")

# '# Scenario: Traffic Engineering' - an optional line above a policy naming the
# scenario it belongs to. It exists so the scenario can be stated by whoever
# wrote the policy rather than guessed at here.
POLICY_SCENARIO_REGEX = re.compile(r"#\s*Scenario:\s*(.*)", re.IGNORECASE)


def parse_provisioning_script(script_path, catalogue):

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

    policies = []
    pending_name = None
    pending_description = None
    pending_scenario = None

    for logical_line in read_logical_lines(script_path):
        line = logical_line.strip()

        if line.startswith("#"):
            match = POLICY_SCENARIO_REGEX.match(line)
            if match:
                pending_scenario = match.group(1).strip() or None
                continue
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
            # Declared, never inferred. Classifying a policy as, say, traffic
            # engineering would be a judgement about what it is for, so the
            # scenario is only ever what a '# Scenario:' line in the script
            # says it is, and stays null when the script does not say.
            "scenario": pending_scenario,
            "destination": destination,
            "mode": mode,
            # iproute2 takes a comma-separated segment list; a uSID policy
            # normally carries the whole path in one segment.
            "segments": segments.split(","),
            "interface": device,
        })
        pending_name = None
        pending_description = None
        pending_scenario = None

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


def policy_behaviours(policy, locator, localsids, catalogue):
    """Which behaviours a policy's segment list reaches, and whether it ends.

    The segment list is read only far enough to name the behaviours it invokes.
    The ordered progression through it - which SID is active where, and what the
    destination address becomes after each shift - is deliberately not produced:
    that progression is what execution reveals, so it is evidence and belongs to
    the stage that observes it. Stage 1 knows the segment list; it does not walk
    it into SID1 -> SID2 -> SID3.

    Returns the behaviours in the order the list reaches them, and whether one
    of them ends the encapsulation.
    """
    block_len = locator.get("block_len", 32)
    node_len = locator.get("node_len", 16)

    behaviours = []
    for segment in policy["segments"]:
        for _usid, address in walk_usid_carrier(segment, block_len, node_len):
            found = match_localsid(address, localsids)
            if not found:
                continue
            behaviour = found[1]["behaviour"]
            if behaviour not in behaviours:
                behaviours.append(behaviour)
            if not forwards_carrier(behaviour, catalogue):
                return behaviours, True
    return behaviours, False


def observation_point_roles(behaviours, reaches_egress, catalogue):
    """The roles a capture would be taken at, named rather than located.

    Which node fills each role, and on which interface, is not stated here: that
    is what the run has to show. The plan says where in the journey to look.
    """
    roles = ["Ingress"]
    if any(forwards_carrier(behaviour, catalogue) for behaviour in behaviours):
        roles.append("Execution")
    if reaches_egress:
        roles.append("Egress")
    return roles


def expected_observations(behaviours, catalogue, aspects):
    """The union of what the involved behaviours make observable.

    Drawn from the catalogue's declared vocabulary and ordered by it, so the
    plan names what will be looked at without naming a field, a value, or what
    a correct result would be.
    """
    wanted = set()
    for behaviour in behaviours:
        wanted.update(behaviour_reference(behaviour, catalogue).get("observes") or [])
    return [aspect for aspect in aspects if aspect in wanted]


def build_experiments(policies, routers, localsids, hosts, adjacency, catalogue,
                      aspects):
    """One experiment per declared policy, in the order the scripts were read."""
    experiments = []
    for headend in sorted(policies):
        entry = policies[headend]
        locator = (routers.get(headend, {}).get("locator")) or {}

        for policy in entry["policies"]:
            behaviours, reaches_egress = policy_behaviours(
                policy, locator, localsids, catalogue)
            destination_hosts = match_host(policy["destination"], hosts)

            # Hosts whose minimum-hop path to the destination passes through
            # this headend. Listed rather than chosen: picking one would be a
            # decision, and Stage 1 does not make any.
            source_hosts = sorted(
                name for name in hosts
                if name not in destination_hosts
                and headend in (shortest_path(adjacency, name, destination_hosts[0]) or [])
            ) if destination_hosts else []

            # The headend runs H.Encaps before any SID in the list does anything.
            involved = [HEADEND_BEHAVIOUR] + behaviours

            experiments.append({
                "id": f"OBS-{len(experiments) + 1:03d}",
                "scenario": policy["scenario"],
                "policy": {
                    "name": policy["name"],
                    "intent": policy["description"],
                    "headend": headend,
                    "source": source_hosts,
                    "destination": destination_hosts,
                    "steers": policy["destination"],
                    "segment_list": policy["segments"],
                },
                "behaviours": involved,
                "observation_points": observation_point_roles(
                    behaviours, reaches_egress, catalogue),
                "expected_observations": expected_observations(
                    involved, catalogue, aspects),
            })
    return experiments


# ── The plan ────────────────────────────────────────────────────────────────

def build_plan(topology_file, catalogue_file):
    """Read every source and organise it into the Observation Plan."""
    sources = []
    catalogue, terminology, aspects = load_catalogue(catalogue_file)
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
    experiments = build_experiments(
        policies, routers, localsids, hosts, adjacency, catalogue, aspects)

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
        "experiments": experiments,
    }
    if uncatalogued:
        plan["behaviour_catalogue"]["uncatalogued"] = uncatalogued
    return plan


class PlanDumper(yaml.SafeDumper):
    """SafeDumper that keeps zero-padded uSIDs readable as strings."""


def represent_plan_string(dumper, data):
    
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
    for experiment in plan["experiments"]:
        policy = experiment["policy"]
        print(f"  {experiment['id']}: {policy['headend']} [{policy['name']}] "
              f"scenario={experiment['scenario'] or 'undeclared'} - "
              f"{', '.join(experiment['observation_points'])}")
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
