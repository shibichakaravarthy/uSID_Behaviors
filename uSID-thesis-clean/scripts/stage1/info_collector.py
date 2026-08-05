#!/usr/bin/env python3

# Stage 1 - Information Collection.
# This program reads the declared configuration of the uSID lab and writes
# one "Observation Plan" YAML file. It only collects information. It does not
# run the lab, capture packets, or decide anything.

import argparse
import ipaddress
import json
import re
import sys
from pathlib import Path

import yaml


# ----- File locations -----

# The repository root is two folders above this file.
REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
TOPOLOGY_FILE = REPOSITORY_ROOT / "topology" / "uSID.yml"
CATALOGUE_FILE = Path(__file__).resolve().parent / "behaviour_catalogue.yaml"

# Container-side paths that tell us what a bind mount is used for.
FRR_CONFIG_MARKER = "/etc/frr/frr.conf"
PROVISIONING_MARKER = "/deployment/usid/"

# The iproute2 "encap seg6 mode X" value names the headend behaviour that a
# policy performs. The catalogue has an entry for each of these. The mode
# "inline" inserts an SRH without encapsulating, so it claims no headend
# behaviour and is not listed here.
HEADEND_BEHAVIOUR_BY_MODE = {
    "encap": "H.Encaps",
    "encap.red": "H.Encaps.Red",
    "l2encap": "H.Encaps.L2",
    "l2encap.red": "H.Encaps.L2.Red",
}

# Default entry used when a behaviour is not found in the catalogue.
UNKNOWN_BEHAVIOUR = {
    "forwards_carrier": False,
    "binds_interface": True,
    "specification": None,
}

# The two compressed-encoding flavors from RFC 9800. The keys are how iproute2
# spells them; the values are how the catalogue records them in its
# "compression" field. Other flavors (PSP, USP, USD) are catalogue entries of
# their own but do not select a different behaviour entry.
CSID_COMPRESSION = {
    "next-csid": "NEXT-CSID",
    "replace-csid": "REPLACE-CSID",
}


# ----- Helpers -----

def relative_to_root(path):
    """Return a repository-relative path string, for readable output."""
    # Try to make the path relative to the repository root. If that is not
    # possible, just return the path unchanged.
    try:
        full_path = Path(path).resolve()
        relative_path = full_path.relative_to(REPOSITORY_ROOT)
        return str(relative_path)
    except ValueError:
        return str(path)


def classify_node_role(node_spec):
    """Return a human-readable label for a node. Nothing branches on it."""
    # 1) If the topology gives the node a "role" label, use that.
    if "labels" in node_spec:
        labels = node_spec["labels"]
        if "role" in labels:
            return labels["role"]

    # 2) If any exec command creates a bridge, the node is a bridge.
    exec_commands = node_spec.get("exec", [])
    if exec_commands is None:
        exec_commands = []
    for command in exec_commands:
        if "type bridge" in command:
            return "bridge"

    # 3) If the node binds an frr.conf, it is a router.
    if find_bind(node_spec, FRR_CONFIG_MARKER):
        return "router"

    # 4) Otherwise it is a host.
    return "host"


def read_logical_lines(script_path):
    """Read the lines of a shell script into a list.

    Lines that end with a backslash are joined with the next line, so a
    command split across several physical lines becomes one logical line.
    """
    result_lines = []

    # Read the raw lines. If the file cannot be read, return an empty list.
    try:
        file_text = script_path.read_text()
    except OSError:
        return result_lines
    raw_lines = file_text.splitlines()

    buffer = ""
    for raw_line in raw_lines:
        stripped = raw_line.rstrip()
        if stripped.endswith("\\"):
            # Remove the backslash and keep collecting the continuation.
            buffer = buffer + stripped[:-1] + " "
        else:
            result_lines.append(buffer + raw_line)
            buffer = ""

    # If the file ended with a continuation, still keep what we have.
    if buffer:
        result_lines.append(buffer)

    return result_lines


def find_bind(node_spec, marker):
    """Return the host-side path of the bind mount whose container target
    contains the marker, or None.

    A Containerlab bind looks like 'src:dst' or 'src:dst:ro'.
    """
    binds = node_spec.get("binds", [])
    if binds is None:
        binds = []

    for bind in binds:
        parts = bind.split(":")
        if len(parts) > 1:
            target = parts[1]
        else:
            target = ""
        if marker in target:
            return parts[0]
    return None


# ----- Behaviour catalogue -----

def load_catalogue(catalogue_file):
    """Read the catalogue YAML and return its four parts."""
    data = yaml.safe_load(catalogue_file.read_text())
    if data is None:
        data = {}

    catalogue = data.get("catalogue")
    if catalogue is None:
        catalogue = {}

    terminology = data.get("terminology")
    if terminology is None:
        terminology = {}

    observation_aspects = data.get("observation_aspects")
    if observation_aspects is None:
        observation_aspects = []

    encoding_notes = data.get("encoding_notes")
    if encoding_notes is None:
        encoding_notes = {}

    return catalogue, terminology, observation_aspects, encoding_notes


def behaviour_reference(behaviour, catalogue):
    """Return the catalogue entry for a behaviour, or the unknown default."""
    entry = catalogue.get(behaviour)
    if isinstance(entry, dict):
        return entry
    return UNKNOWN_BEHAVIOUR


# A compressed-encoding entry titles itself "<base> with <FLAVOR> flavor",
# and may put a long name in parentheses. That title is what an iproute2
# "action <base> flavors <flavor>" route declares.
COMPRESSED_TITLE_REGEX = re.compile(
    r"^(?P<base>\S+)(?: \([^)]*\))? with (?P<flavor>NEXT-CSID|REPLACE-CSID) flavor$")


def build_compressed_index(catalogue):
    """Build a lookup: (behaviour, CSID flavor) -> compressed catalogue name.

    We read this from the catalogue instead of hard-coding it, so a behaviour
    gains its compressed form as soon as the catalogue records one.
    """
    index = {}
    for name in catalogue:
        entry = catalogue[name]
        if not isinstance(entry, dict):
            continue

        compression = entry.get("compression")
        # Only keep entries whose compression is one of the two CSID flavors.
        if compression not in CSID_COMPRESSION.values():
            continue

        title = entry.get("title")
        if title is None:
            title = ""
        match = COMPRESSED_TITLE_REGEX.match(title)
        if match and match.group("flavor") == compression:
            base_name = match.group("base")
            index[(base_name, compression)] = name
    return index


def canonical_behaviour(action, flavors, compressed_index):
    """Return the catalogue entry an 'action ... flavors ...' route declares.

    A CSID flavor names a different behaviour (End with NEXT-CSID is uN, not
    End), so the flavor decides which entry the declared SID is read against.
    PSP, USP and USD do not change the entry.
    """
    for flavor in flavors:
        compression = CSID_COMPRESSION.get(flavor)
        if compression is not None:
            key = (action, compression)
            if key in compressed_index:
                return compressed_index[key]
    return action


def declared_flavor_entries(flavors, catalogue):
    """Return the non-CSID flavors a SID declares (PSP/USP/USD) as a list."""
    named = []
    for flavor in flavors:
        name = flavor.upper()
        entry = behaviour_reference(name, catalogue)
        if entry.get("kind") == "flavor":
            named.append(name)
    return named


def forwards_carrier(behaviour, catalogue):
    """Return True if the behaviour hands the packet on inside the encapsulation."""
    if not behaviour:
        return False
    entry = behaviour_reference(behaviour, catalogue)
    if entry.get("forwards_carrier"):
        return True
    return False


def walk_usid_carrier(segment, block_len, node_len):
    """Read the uSIDs out of one carrier address, one at a time.

    Returns a list of pairs (usid, address), where each address is the carrier
    rebuilt from the remaining uSIDs. The bits past the End-of-Carrier marker
    are dropped so they cannot ride along in the shift.
    """
    results = []

    # Turn the address text into an integer. If it is not a valid IPv6
    # address, there is nothing to walk.
    try:
        value = int(ipaddress.IPv6Address(segment))
    except ValueError:
        return results

    # Keep the top "block_len" bits (the locator block) and clear the rest.
    block = (value >> (128 - block_len)) << (128 - block_len)
    tail_mask = (1 << (128 - block_len)) - 1

    # First, read every non-zero uSID out of the carrier and repack them so
    # they start right after the block, with nothing after the last one.
    usids = []
    pending = 0
    position = 0
    offset = block_len
    while offset <= (128 - node_len):
        shift = 128 - offset - node_len
        usid_mask = (1 << node_len) - 1
        usid = (value >> shift) & usid_mask
        if usid == 0:
            break
        usids.append(usid)
        pending = pending | (usid << (128 - block_len - (position + 1) * node_len))
        position = position + 1
        offset = offset + node_len

    # Then produce one (usid, address) pair per uSID. After each one, shift the
    # remaining uSIDs left by one node so the next uSID moves into first place.
    for usid in usids:
        rebuilt = ipaddress.IPv6Address(block | pending)
        results.append((usid, rebuilt))
        pending = (pending << node_len) & tail_mask

    return results


# ----- Address lookups -----

def match_localsid(address, localsids):
    """Find the most specific LocalSID network that contains the address.

    Returns (node_name, localsid) for the longest-prefix match, or None.
    """
    best_prefixlen = None
    best_node_name = None
    best_localsid = None

    for node_name in localsids:
        entry = localsids[node_name]
        for localsid in entry["localsids"]:
            try:
                network = ipaddress.IPv6Network(localsid["sid"], strict=False)
            except ValueError:
                continue

            if address in network:
                # Keep this match if it is the first, or more specific than the
                # best one found so far.
                if best_prefixlen is None or network.prefixlen > best_prefixlen:
                    best_prefixlen = network.prefixlen
                    best_node_name = node_name
                    best_localsid = localsid

    if best_node_name is not None:
        return (best_node_name, best_localsid)
    return None


def match_host(destination, hosts):
    """Return the sorted names of hosts whose address is inside the prefix."""
    try:
        network = ipaddress.IPv6Network(destination, strict=False)
    except ValueError:
        return []

    found = []
    for host_name in hosts:
        host = hosts[host_name]
        try:
            address = ipaddress.IPv6Interface(host["ipv6"]).ip
        except (KeyError, ValueError):
            continue
        if address in network:
            found.append(host_name)

    found.sort()
    return found


def derive_locator_block(routers):
    """Return the common Locator-Block (e.g. 'fcbb:3000::/32'), or None."""
    # Collect every router's locator, if it has one.
    locators = []
    for router_name in routers:
        router = routers[router_name]
        locator = router.get("locator")
        if locator:
            locators.append(locator)

    if not locators:
        return None

    first = locators[0]
    try:
        network = ipaddress.IPv6Network(first["prefix"], strict=False)
        supernet = network.supernet(new_prefix=first["block_len"])
        return str(supernet)
    except (ValueError, KeyError):
        return None


# ----- Readers -----

def read_topology_file(topology_file):
    """Load the first YAML document from the Containerlab topology file."""
    with topology_file.open() as handle:
        documents = yaml.safe_load_all(handle)
        data = next(documents, None)

    if not isinstance(data, dict):
        raise ValueError(str(topology_file) + " does not contain a topology mapping")

    # Make sure the expected keys exist, so later code does not have to check.
    if "name" not in data:
        data["name"] = topology_file.stem

    if "topology" not in data:
        data["topology"] = {}
    topology = data["topology"]

    if not topology.get("nodes"):
        topology["nodes"] = {}
    if not topology.get("links"):
        topology["links"] = []

    return data


def parse_frr_config(config_path):
    """Read an frr.conf and extract the IS-IS NET, interfaces and locator."""
    parsed = {
        "net": None,
        "interfaces": {},
        "locator": None,
        "protocols": [],
    }

    try:
        file_text = config_path.read_text()
    except OSError:
        return parsed
    lines = file_text.splitlines()

    current_interface = None
    inside_locator_block = False

    for raw_line in lines:
        line = raw_line.strip()
        if not line:
            continue

        # "exit" or "!" closes the current stanza.
        if line == "exit" or line == "!":
            current_interface = None
            inside_locator_block = False
            continue

        # While inside an interface stanza, only read interface sub-commands,
        # so a stray top-level keyword cannot leak out of the block.
        if current_interface is not None:
            match = re.match(r"ipv6 address (\S+)", line)
            if match:
                current_interface["ipv6"] = match.group(1)
            elif line.startswith("ipv6 router isis"):
                current_interface["isis"] = True
            elif line == "isis passive":
                current_interface["isis_passive"] = True
            continue

        # Start of an interface stanza.
        match = re.match(r"interface (\S+)", line)
        if match:
            current_interface = {"isis": False, "isis_passive": False}
            parsed["interfaces"][match.group(1)] = current_interface
            inside_locator_block = False
            continue

        # The routing protocols this node runs, as the config declares them.
        match = re.match(r"router (isis|bgp|ospf6|ospf|rip|ripng)\b", line)
        if match:
            protocol_name = match.group(1)
            if protocol_name not in parsed["protocols"]:
                parsed["protocols"].append(protocol_name)

        # The IS-IS NET address.
        match = re.match(r"net (\S+)", line)
        if match:
            parsed["net"] = match.group(1)
            continue

        # Inside a locator block, read the prefix and (optionally) behavior.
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

        # "locator NAME" opens the block. The end-anchor stops this from
        # matching the "prefix ..." line inside the block.
        if re.match(r"locator (\S+)$", line):
            inside_locator_block = True

    return parsed


# Regular expressions used to read the provisioning and policy scripts.
SEG6LOCAL_ROUTE_REGEX = re.compile(
    r"ip -6 route add (\S+)\s+encap seg6local action (\S+)(.*?)\s+dev (\S+)"
)
SEG6LOCAL_NH6_REGEX = re.compile(r"\bnh6 (\S+)")
SEG6LOCAL_NH4_REGEX = re.compile(r"\bnh4 (\S+)")
SEG6LOCAL_LBLEN_REGEX = re.compile(r"\blblen (\d+)")
SEG6LOCAL_NFLEN_REGEX = re.compile(r"\bnflen (\d+)")
# iproute2 takes the flavors as one comma-separated list: "flavors psp,next-csid".
SEG6LOCAL_FLAVORS_REGEX = re.compile(r"\bflavors (\S+)")

SEG6_ENCAP_ROUTE_REGEX = re.compile(
    r"ip -6 route (?:add|replace) (\S+)\s+encap seg6 mode (\S+)\s+"
    r"segs (\S+)\s+dev (\S+)"
)

POLICY_LABEL_REGEX = re.compile(r"#\s*\[([^\]]+)\]\s*(.*)")

# "# Scenario: Traffic Engineering" - an optional line above a policy that
# names the scenario it belongs to. It exists so the scenario is stated by the
# person who wrote the policy, not guessed here.
POLICY_SCENARIO_REGEX = re.compile(r"#\s*Scenario:\s*(.*)", re.IGNORECASE)


def parse_flavors(options):
    """Return the flavors an option string declares, in listed order."""
    match = SEG6LOCAL_FLAVORS_REGEX.search(options)
    if not match:
        return []

    flavors = []
    for flavor in match.group(1).split(","):
        if flavor:
            flavors.append(flavor)
    return flavors


def parse_provisioning_script(script_path, catalogue, compressed_index):
    """Read the LocalSIDs (seg6local routes) declared in a provisioning script."""
    localsids = []
    seen = set()

    for logical_line in read_logical_lines(script_path):
        line = logical_line.strip()

        # Skip comments and route deletions.
        if line.startswith("#") or "route del" in line:
            continue

        match = SEG6LOCAL_ROUTE_REGEX.search(line)
        if not match:
            continue

        sid = match.group(1)
        action = match.group(2)
        options = match.group(3)
        device = match.group(4)

        flavors = parse_flavors(options)
        behaviour = canonical_behaviour(action, flavors, compressed_index)

        # iproute2 accepts a bare address for a host route. Record it as an
        # explicit /128 so every SID in the plan carries a prefix length.
        if "/" not in sid:
            sid = sid + "/128"

        # Skip a SID/behaviour/device combination we have already recorded.
        key = (sid, behaviour, device)
        if key in seen:
            continue
        seen.add(key)

        entry = {
            "sid": sid,
            "behaviour": behaviour,
            "action_keyword": action,
        }

        # For interface-binding behaviours, the interface and next hop are part
        # of the forwarding decision, so record them. Table-driven behaviours
        # also take a dev, but it decides nothing.
        if behaviour_reference(behaviour, catalogue).get("binds_interface"):
            entry["interface"] = device
            nexthop6 = SEG6LOCAL_NH6_REGEX.search(options)
            if nexthop6:
                entry["nh6"] = nexthop6.group(1)
            nexthop4 = SEG6LOCAL_NH4_REGEX.search(options)
            if nexthop4:
                entry["nh4"] = nexthop4.group(1)

        if flavors:
            # Keep the flavor list whole. A CSID flavor already chose the
            # behaviour above; PSP/USP/USD stay visible here.
            entry["flavors"] = flavors
            # The lengths the compressed encoding uses. Recorded as written; no
            # length rule is applied to them here.
            lblen = SEG6LOCAL_LBLEN_REGEX.search(options)
            if lblen:
                entry["lblen"] = int(lblen.group(1))
            nflen = SEG6LOCAL_NFLEN_REGEX.search(options)
            if nflen:
                entry["nflen"] = int(nflen.group(1))

        # A conditional install ("if ip -6 route add ...; then" or a trailing
        # "|| true") is recorded as declared. The script itself makes the route
        # conditional; why is not Stage 1's decision.
        if line.startswith("if ") or "|| true" in line:
            entry["install"] = "conditional"

        localsids.append(entry)

    return localsids


def parse_policy_script(script_path):
    """Read the SR policies (seg6 encap routes) declared in a script."""
    policies = []
    pending_name = None
    pending_description = None
    pending_scenario = None

    for logical_line in read_logical_lines(script_path):
        line = logical_line.strip()

        # Comment lines may carry a scenario or a policy label.
        if line.startswith("#"):
            match = POLICY_SCENARIO_REGEX.match(line)
            if match:
                scenario_text = match.group(1).strip()
                if scenario_text:
                    pending_scenario = scenario_text
                else:
                    pending_scenario = None
                continue
            match = POLICY_LABEL_REGEX.match(line)
            if match:
                pending_name = match.group(1).strip()
                description_text = match.group(2).strip()
                if description_text:
                    pending_description = description_text
                else:
                    pending_description = None
            continue

        if "route del" in line:
            continue

        match = SEG6_ENCAP_ROUTE_REGEX.search(line)
        if not match:
            continue

        destination = match.group(1)
        mode = match.group(2)
        segments = match.group(3)
        device = match.group(4)

        policies.append({
            "name": pending_name,
            # The rest of the label comment: the intent the experimenter
            # recorded for this policy, copied as written.
            "description": pending_description,
            # Declared, never inferred. The scenario is only what a
            # "# Scenario:" line says, and stays null when the script is silent.
            "scenario": pending_scenario,
            "destination": destination,
            "mode": mode,
            # iproute2 takes a comma-separated segment list; a uSID policy
            # normally carries the whole path in one segment.
            "segments": segments.split(","),
            "interface": device,
        })

        # Reset the pending label information for the next policy.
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


# The Dockerfile decides the FRR version: the branch it clones, the extra
# version string stamped on the build, and the patches it applies.
FRR_BRANCH_REGEX = re.compile(r"--branch\s+frr-(\S+)")
FRR_EXTRA_VERSION_REGEX = re.compile(r"--with-pkg-extra-version=(\S+)")
FRR_PATCH_REGEX = re.compile(r"git apply\b[^\n]*?(\S+\.patch)")


def parse_dockerfile(dockerfile_path):
    """Extract the FRR version and applied patches from an image Dockerfile."""
    parsed = {
        "base_version": None,
        "extra_version": None,
        "patches": [],
    }

    try:
        text = dockerfile_path.read_text()
    except OSError:
        return parsed

    # Drop comment lines, then join the rest back together.
    kept_lines = []
    for line in text.splitlines():
        if not line.lstrip().startswith("#"):
            kept_lines.append(line)
    body = "\n".join(kept_lines)

    match = FRR_BRANCH_REGEX.search(body)
    if match:
        parsed["base_version"] = match.group(1)

    match = FRR_EXTRA_VERSION_REGEX.search(body)
    if match:
        parsed["extra_version"] = match.group(1)

    # Collect the patch file names, remove duplicates, and sort them.
    patch_names = set()
    for name in FRR_PATCH_REGEX.findall(body):
        patch_names.add(Path(name).name)
    parsed["patches"] = sorted(patch_names)

    return parsed


# ----- Collectors -----

def collect_topology(topology_data, topology_file, sources):
    """Collect the nodes and links from the topology YAML."""
    nodes = topology_data["topology"]["nodes"]
    raw_links = topology_data["topology"]["links"]

    # Keep only links that are dictionaries with exactly two endpoints.
    links = []
    for link in raw_links:
        if isinstance(link, dict):
            endpoints = link.get("endpoints", [])
            if endpoints is None:
                endpoints = []
            if len(endpoints) == 2:
                links.append(list(endpoints))

    sources.append(relative_to_root(topology_file))

    # Work out which interfaces each node uses, from the link endpoints.
    node_interfaces = {}
    for link in links:
        endpoint_a = link[0]
        endpoint_b = link[1]
        for endpoint in (endpoint_a, endpoint_b):
            node_name, _, interface_name = endpoint.partition(":")
            if node_name not in node_interfaces:
                node_interfaces[node_name] = set()
            node_interfaces[node_name].add(interface_name)

    # Build the per-node information.
    collected_nodes = {}
    for node_name in nodes:
        node_spec = nodes[node_name]
        if node_spec is None:
            node_spec = {}

        interfaces_for_node = node_interfaces.get(node_name, set())
        collected_nodes[node_name] = {
            "kind": node_spec.get("kind", "linux"),
            "role": classify_node_role(node_spec),
            "interfaces": sorted(interfaces_for_node),
        }

    # Build the readable link list, e.g. "r1:eth1 <-> r2:eth1".
    link_texts = []
    for link in links:
        link_texts.append(link[0] + " <-> " + link[1])

    return {
        "name": topology_data["name"],
        "node_count": len(collected_nodes),
        "link_count": len(links),
        "nodes": collected_nodes,
        "links": link_texts,
        "_links": links,
    }


def collect_routers(topology_data, config_dir, sources):
    """Collect per-router information from each frr.conf."""
    routers = {}
    nodes = topology_data["topology"]["nodes"]

    for node_name in nodes:
        node_spec = nodes[node_name]
        if node_spec is None:
            node_spec = {}

        config_bind = find_bind(node_spec, FRR_CONFIG_MARKER)
        if not config_bind:
            continue

        config_path = (config_dir / config_bind).resolve()
        sources.append(relative_to_root(config_path))
        frr = parse_frr_config(config_path)
        interfaces = frr["interfaces"]

        # The loopback address, if there is a "lo" interface.
        loopback_address = None
        if "lo" in interfaces:
            loopback_address = interfaces["lo"].get("ipv6")

        # The interfaces that actively run IS-IS (not passive, not loopback).
        isis_interfaces = []
        for name in interfaces:
            spec = interfaces[name]
            if name == "lo":
                continue
            if spec.get("isis") and not spec.get("isis_passive"):
                isis_interfaces.append(name)
        isis_interfaces.sort()

        # Every interface that has an IPv6 address.
        addresses = {}
        for name in interfaces:
            spec = interfaces[name]
            if spec.get("ipv6"):
                addresses[name] = spec["ipv6"]

        router = {
            "source": relative_to_root(config_path),
            "protocols": frr["protocols"],
            "isis_net": frr["net"],
            "loopback": loopback_address,
            "srv6": frr["locator"] is not None,
            "isis_interfaces": isis_interfaces,
            "addresses": addresses,
        }
        if frr["locator"]:
            router["locator"] = frr["locator"]

        routers[node_name] = router

    return routers


def collect_localsids(topology_data, config_dir, catalogue, compressed_index, sources):
    """Collect the declared LocalSIDs per node from each provisioning script."""
    localsids = {}
    nodes = topology_data["topology"]["nodes"]

    for node_name in nodes:
        node_spec = nodes[node_name]
        if node_spec is None:
            node_spec = {}

        script_bind = find_bind(node_spec, PROVISIONING_MARKER)
        if not script_bind:
            continue

        script_path = (config_dir / script_bind).resolve()
        sources.append(relative_to_root(script_path))
        declared = parse_provisioning_script(script_path, catalogue, compressed_index)
        if not declared:
            continue

        localsids[node_name] = {
            "source": relative_to_root(script_path),
            "localsids": declared,
        }

    return localsids


def collect_policies(topology_data, config_dir):
    """Collect the declared SR policies per node from the same scripts.

    Only nodes that steer traffic declare these, so the result is empty for
    every node except the headends. They are found by what the script declares,
    not by node name.
    """
    policies = {}
    nodes = topology_data["topology"]["nodes"]

    for node_name in nodes:
        node_spec = nodes[node_name]
        if node_spec is None:
            node_spec = {}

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
    """Collect endpoint addressing for every non-router, non-bridge node."""
    hosts = {}
    nodes = topology_data["topology"]["nodes"]

    for node_name in nodes:
        node_spec = nodes[node_name]
        if node_spec is None:
            node_spec = {}

        # Skip routers (they bind an frr.conf) and bridges.
        if find_bind(node_spec, FRR_CONFIG_MARKER):
            continue
        if classify_node_role(node_spec) == "bridge":
            continue

        exec_commands = node_spec.get("exec", [])
        if exec_commands is None:
            exec_commands = []
        host = parse_host_exec(exec_commands)
        if host:
            hosts[node_name] = host

    return hosts


def collect_frr_build(topology_data, sources):
    """Collect the FRR image list and, for the first buildable one, its version."""
    nodes = topology_data["topology"]["nodes"]

    # Collect the images used by router nodes (nodes that bind an frr.conf).
    image_set = set()
    for node_name in nodes:
        node_spec = nodes[node_name]
        if node_spec is None:
            node_spec = {}
        if find_bind(node_spec, FRR_CONFIG_MARKER):
            image = node_spec.get("image")
            if image:
                image_set.add(image)
    images = sorted(image_set)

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

        if tag:
            image_tag = tag
        else:
            image_tag = None

        if build["extra_version"]:
            version = build["base_version"] + build["extra_version"]
        else:
            version = build["base_version"]

        build_info["image"] = image
        build_info["image_tag"] = image_tag
        build_info["source"] = relative_to_root(dockerfile)
        build_info["version"] = version
        build_info["base_version"] = build["base_version"]
        build_info["extra_version"] = build["extra_version"]
        build_info["patches"] = build["patches"]
        break

    return build_info


# ----- Organising: uSID path and observation points -----

def build_adjacency(links):
    """Build node -> {neighbour: (local interface, neighbour interface)}."""
    adjacency = {}
    for link in links:
        endpoint_a = link[0]
        endpoint_b = link[1]
        node_a, _, iface_a = endpoint_a.partition(":")
        node_b, _, iface_b = endpoint_b.partition(":")

        if node_a not in adjacency:
            adjacency[node_a] = {}
        adjacency[node_a][node_b] = (iface_a, iface_b)

        if node_b not in adjacency:
            adjacency[node_b] = {}
        adjacency[node_b][node_a] = (iface_b, iface_a)

    return adjacency


def shortest_path(adjacency, source, destination):
    """Find a shortest path from source to destination using breadth-first search.

    Returns the list of nodes on the path, or None if there is no path.
    """
    if source == destination:
        return [source]
    if source not in adjacency or destination not in adjacency:
        return None

    # "previous" remembers which node we came from to reach each node.
    previous = {source: None}

    # Use a plain list as a simple queue. "queue_index" marks the front.
    queue = [source]
    queue_index = 0

    while queue_index < len(queue):
        node = queue[queue_index]
        queue_index = queue_index + 1

        neighbours = adjacency.get(node, {})
        for neighbour in neighbours:
            if neighbour in previous:
                continue
            previous[neighbour] = node

            if neighbour == destination:
                # Walk back from the destination to build the path.
                path = [destination]
                while previous[path[-1]] is not None:
                    path.append(previous[path[-1]])
                path.reverse()
                return path

            queue.append(neighbour)

    return None


def policy_behaviours(policy, locator, localsids, catalogue):
    """Return the behaviours a policy's segment list reaches, and whether it ends.

    The segment list is read only far enough to name the behaviours it invokes.
    The ordered progression through it is deliberately not produced: that is
    what execution reveals, so it belongs to the stage that observes it.

    Returns (behaviours, reaches_egress).
    """
    block_len = locator.get("block_len", 32)
    node_len = locator.get("node_len", 16)

    behaviours = []
    for segment in policy["segments"]:
        for pair in walk_usid_carrier(segment, block_len, node_len):
            address = pair[1]
            found = match_localsid(address, localsids)
            if not found:
                continue

            behaviour = found[1]["behaviour"]
            if behaviour not in behaviours:
                behaviours.append(behaviour)

            # A behaviour that does not forward the carrier ends the
            # encapsulation, so the policy reaches an egress here.
            if not forwards_carrier(behaviour, catalogue):
                return behaviours, True

    return behaviours, False


def observation_point_roles(behaviours, reaches_egress, catalogue):
    """Return the roles a capture would be taken at, named rather than located."""
    roles = ["Ingress"]

    # If any behaviour forwards the carrier, there is an execution point.
    has_execution = False
    for behaviour in behaviours:
        if forwards_carrier(behaviour, catalogue):
            has_execution = True
    if has_execution:
        roles.append("Execution")

    if reaches_egress:
        roles.append("Egress")

    return roles


def expected_observations(behaviours, catalogue, aspects):
    """Return the union of what the involved behaviours make observable.

    Drawn from the catalogue's vocabulary and ordered by it, so the plan names
    what will be looked at without naming a field, a value, or a correct result.
    """
    wanted = set()
    for behaviour in behaviours:
        observes = behaviour_reference(behaviour, catalogue).get("observes")
        if observes:
            for aspect in observes:
                wanted.add(aspect)

    result = []
    for aspect in aspects:
        if aspect in wanted:
            result.append(aspect)
    return result


def build_experiments(policies, routers, localsids, hosts, adjacency, catalogue,
                      aspects):
    """Build one experiment per declared policy, in the order the scripts were read."""
    experiments = []

    for headend in sorted(policies):
        entry = policies[headend]

        # The headend's locator, if it has one.
        locator = {}
        if headend in routers:
            router_locator = routers[headend].get("locator")
            if router_locator:
                locator = router_locator

        for policy in entry["policies"]:
            behaviours, reaches_egress = policy_behaviours(
                policy, locator, localsids, catalogue)
            destination_hosts = match_host(policy["destination"], hosts)

            # Hosts whose shortest path to the destination passes through this
            # headend. Listed rather than chosen: picking one would be a
            # decision, and Stage 1 does not make any.
            source_hosts = []
            if destination_hosts:
                first_destination = destination_hosts[0]
                for name in hosts:
                    if name in destination_hosts:
                        continue
                    path = shortest_path(adjacency, name, first_destination)
                    if path is None:
                        path = []
                    if headend in path:
                        source_hosts.append(name)
                source_hosts.sort()

            # The headend behaviour runs before any SID in the list does
            # anything. Which one it is follows from the declared mode. A mode
            # the catalogue has no headend behaviour for (like "inline", which
            # inserts an SRH instead of encapsulating) adds nothing here.
            headend_behaviour = HEADEND_BEHAVIOUR_BY_MODE.get(policy["mode"])
            if headend_behaviour:
                involved = [headend_behaviour] + behaviours
            else:
                involved = behaviours

            experiment_number = len(experiments) + 1
            experiment_id = "OBS-" + format(experiment_number, "03d")

            experiments.append({
                "id": experiment_id,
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


# ----- The plan -----

def build_plan(topology_file, catalogue_file):
    """Read every source and organise it into the Observation Plan."""
    sources = []

    catalogue, terminology, aspects, encoding_notes = load_catalogue(catalogue_file)
    compressed_index = build_compressed_index(catalogue)
    sources.append(relative_to_root(catalogue_file))

    topology_data = read_topology_file(topology_file)
    config_dir = topology_file.parent

    topology = collect_topology(topology_data, topology_file, sources)
    routers = collect_routers(topology_data, config_dir, sources)
    localsids = collect_localsids(
        topology_data, config_dir, catalogue, compressed_index, sources)
    policies = collect_policies(topology_data, config_dir)
    hosts = collect_hosts(topology_data)
    frr_build = collect_frr_build(topology_data, sources)

    # Take the raw links back out of the topology dict (they were kept only for
    # this) and build the adjacency map from them.
    raw_links = topology.pop("_links")
    adjacency = build_adjacency(raw_links)

    locator_block = derive_locator_block(routers)
    experiments = build_experiments(
        policies, routers, localsids, hosts, adjacency, catalogue, aspects)

    # Collect the name of every behaviour the declared configuration mentions:
    # each LocalSID's behaviour, the flavors it carries, and the headend
    # behaviour each experiment begins with. Keep the first-seen order.
    declared = []
    for node_name in localsids:
        entry = localsids[node_name]
        for localsid in entry["localsids"]:
            names_for_localsid = [localsid["behaviour"]]
            flavors = localsid.get("flavors", [])
            extra_flavor_names = declared_flavor_entries(flavors, catalogue)
            for extra_name in extra_flavor_names:
                names_for_localsid.append(extra_name)
            for name in names_for_localsid:
                if name not in declared:
                    declared.append(name)

    for experiment in experiments:
        for name in experiment["behaviours"]:
            if name not in declared:
                declared.append(name)

    # Split the declared names into those the catalogue knows and those it does not.
    detected = {}
    for name in sorted(declared):
        if name in catalogue:
            detected[name] = catalogue[name]

    uncatalogued = []
    for name in declared:
        if name not in catalogue:
            uncatalogued.append(name)
    uncatalogued.sort()

    # Every routing protocol any router runs, in first-seen order.
    protocols = []
    for router_name in routers:
        router = routers[router_name]
        for protocol in router["protocols"]:
            if protocol not in protocols:
                protocols.append(protocol)

    # Remove duplicate source paths and sort them.
    unique_sources = sorted(set(sources))

    plan = {
        "observation_plan": {
            "stage": "Stage 1 - Information Collection",
            "produced_by": relative_to_root(Path(__file__)),
            "input": "declared configuration only; no running lab was read",
            "sources": unique_sources,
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
            # The length and next-SID rules of the two compressed encodings,
            # carried with the plan so a SID list can be read without the RFCs.
            "encoding_notes": encoding_notes,
        },
        "experiments": experiments,
    }

    if uncatalogued:
        plan["behaviour_catalogue"]["uncatalogued"] = uncatalogued

    return plan


class PlanDumper(yaml.SafeDumper):
    """A YAML dumper that keeps zero-padded uSIDs readable as strings."""
    pass


def represent_plan_string(dumper, data):
    """Quote strings that look like plain numbers, so they stay strings."""
    if data.isdigit():
        style = "'"
    else:
        style = None
    return dumper.represent_scalar("tag:yaml.org,2002:str", data, style=style)


PlanDumper.add_representer(str, represent_plan_string)


def write_plan(plan, output_path):
    """Write the plan as one YAML document."""
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    # Round-trip through JSON first. This turns any special objects into plain
    # dictionaries, lists and strings, so the YAML output is clean.
    plain_plan = json.loads(json.dumps(plan))

    text = yaml.dump(plain_plan, Dumper=PlanDumper, sort_keys=False,
                     default_flow_style=False, width=100, allow_unicode=True)

    header = (
        "# Observation Plan - Stage 1 output.\n"
        "# Organised information only: collected from the files listed under\n"
        "# observation_plan.sources, with nothing validated or interpreted.\n"
        "# Generated by info_collector.py; edit the sources, not this file.\n"
    )
    output_path.write_text(header + text)
    return output_path


def print_summary(plan, written):
    """Print what was read and what was written. No verdict, because there is none."""
    environment = plan["environment"]
    topology = environment["topology"]
    localsids = environment["srv6"]["localsids"]

    # Count the LocalSIDs across all nodes.
    localsid_count = 0
    for node_name in localsids:
        localsid_count = localsid_count + len(localsids[node_name]["localsids"])

    # Count the policies across all nodes.
    policy_count = 0
    policies = environment["srv6"]["policies"]
    for node_name in policies:
        policy_count = policy_count + len(policies[node_name]["policies"])

    source_count = len(plan["observation_plan"]["sources"])
    print("read " + str(source_count) + " source files")

    print("  topology: " + topology["name"] + " - "
          + str(topology["node_count"]) + " nodes, "
          + str(topology["link_count"]) + " links")

    protocols = environment["routing"]["protocols"]
    if protocols:
        protocols_text = ", ".join(protocols)
    else:
        protocols_text = "none"
    print("  routing: " + protocols_text
          + ", locator block " + str(environment["routing"]["locator_block"]))

    print("  LocalSIDs: " + str(localsid_count) + " on "
          + str(len(localsids)) + " nodes")
    print("  policies: " + str(policy_count))

    detected = plan["behaviour_catalogue"]["detected"]
    if detected:
        behaviours_text = ", ".join(detected)
    else:
        behaviours_text = "none"
    print("  behaviours: " + behaviours_text)

    for experiment in plan["experiments"]:
        policy = experiment["policy"]
        scenario = experiment["scenario"]
        if not scenario:
            scenario = "undeclared"
        observation_points = ", ".join(experiment["observation_points"])
        print("  " + experiment["id"] + ": " + policy["headend"]
              + " [" + str(policy["name"]) + "] scenario=" + scenario
              + " - " + observation_points)

    print("wrote " + str(written))


# ----- Main -----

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

    # Make sure both required input files exist before doing any work.
    files_to_check = [
        (arguments.topology, "topology file"),
        (arguments.catalogue, "behaviour catalogue"),
    ]
    for path, what in files_to_check:
        if not path.exists():
            print("error: " + what + " not found: " + str(path), file=sys.stderr)
            return 1

    plan = build_plan(arguments.topology, arguments.catalogue)
    written = write_plan(plan, arguments.output)
    print_summary(plan, written)
    return 0


if __name__ == "__main__":
    sys.exit(main())