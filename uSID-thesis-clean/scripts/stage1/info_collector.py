#!/usr/bin/env python3

# Stage 1 - Information Collection.
# This program reads the declared configuration of the uSID lab and writes
# one "Observation Plan" YAML file. It only collects information. It does not
# run the lab, capture packets, or decide anything.

import argparse
import ipaddress
import json
import sys
from pathlib import Path

import yaml

# The NEXT-CSID arithmetic lives in scripts/common/ so that the carrier
# progression Stage 1 declares is derived by the same code Stage 3 later checks
# the observed addresses against.
_SCRIPTS_ROOT = Path(__file__).resolve().parents[1]
if str(_SCRIPTS_ROOT) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_ROOT))

from common import sids  # noqa: E402
from common.documents import read_first_document, write_text  # noqa: E402
from common.usid import walk_carrier  # noqa: E402  (path bootstrap first)

# The RFC catalogue and the declared-file parsers live beside this module. They
# are imported by name rather than re-implemented here, and re-exported below so
# that `info_collector.parse_frr_config` keeps working for preflight and the
# tests, which reach for it by that name.
from catalogue import (  # noqa: E402,F401
    CSID_COMPRESSION,
    UNKNOWN_BEHAVIOUR,
    behaviour_reference,
    build_compressed_index,
    canonical_behaviour,
    declared_flavor_entries,
    forwards_carrier,
    load_catalogue,
)
from parsers import (  # noqa: E402,F401
    parse_dockerfile,
    parse_flavors,
    parse_frr_config,
    parse_host_exec,
    parse_policy_script,
    parse_provisioning_script,
    read_logical_lines,
)

# Reading the uSIDs out of a carrier is `common.usid.walk_carrier`. Stage 1 uses
# it to derive the expected destination-address progression; Stage 3 checks the
# observed addresses against the same arithmetic.
walk_usid_carrier = walk_carrier


# ----- File locations -----

# The repository root is two folders above this file.
REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
TOPOLOGY_FILE = REPOSITORY_ROOT / "topology" / "uSID.yml"
CATALOGUE_FILE = Path(__file__).resolve().parent / "behaviour_catalogue.yaml"

# Container-side paths that tell us what a bind mount is used for. The FRR
# config marker is a prefix of every variant's target (`frr.conf`,
# `frr.conf.src`), so it identifies the routing configuration in any lab.
FRR_CONFIG_MARKER = "/etc/frr/frr.conf"

# A provisioning script is a bind whose host-side path ends in `.sh`. The
# container-side path is not fixed: the uSID lab mounts under /deployment/usid/
# and the SRv6 lab under /bash/srv6_bash/, so recognising the script by what it
# is - a shell script the node runs at start-up - rather than by where a
# particular lab happens to put it is what lets one collector read all three
# variants.
PROVISIONING_SUFFIX = ".sh"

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


def find_provisioning_bind(node_spec):
    """The host-side path of the node's provisioning script, or None.

    Identified by its host-side suffix rather than by a fixed container-side
    directory, because each lab variant mounts its scripts somewhere different.
    A node that runs no provisioning script - every node of the plain IPv6 lab,
    and the hosts of all three - simply has none.
    """
    binds = node_spec.get("binds", [])
    if binds is None:
        binds = []

    for bind in binds:
        source = bind.split(":")[0]
        if source.endswith(PROVISIONING_SUFFIX):
            return source
    return None


# ----- Behaviour catalogue -----


def match_localsid(address, localsids):
    """Find the most specific LocalSID network that contains the address.

    Returns (node_name, localsid) for the longest-prefix match, or None.

    Stage 2 and Stage 3 resolve the same question with the same code - see
    common/sids.py. Callers matching more than one address should build the
    index once and call `sids.match` directly rather than repeating this.
    """
    return sids.match(sids.build_index(localsids), address)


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
    except ValueError:
        return None

    # Only a compressed locator divides itself into a Locator-Block and a
    # Locator-Node. Without a declared block length there is no common block to
    # report, so the locator prefix stands for itself.
    block_len = first.get("block_len")
    if block_len is None:
        return str(network)

    try:
        return str(network.supernet(new_prefix=block_len))
    except ValueError:
        return None


# ----- Readers -----

def read_topology_file(topology_file):
    """Load the first YAML document from the Containerlab topology file."""
    data = read_first_document(topology_file, "Topology", error=ValueError)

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

        script_bind = find_provisioning_bind(node_spec)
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

        script_bind = find_provisioning_bind(node_spec)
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

    # Built once: the segment list is walked address by address, and rebuilding
    # the index for each of them would re-sort the whole SID table per hop.
    sid_index = sids.build_index(localsids)

    behaviours = []
    for segment in policy["segments"]:
        for pair in walk_usid_carrier(segment, block_len, node_len):
            address = pair[1]
            found = sids.match(sid_index, address)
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


# ----- Experiment mode -----

# What the three lab variants are called, and what distinguishes them. The name
# is not read from the topology's filename or the directory a config sits in:
# both are conventions that can drift. It is derived from what the declared
# configuration actually does, so a plan cannot claim to be a uSID experiment
# while describing an uncompressed one.
MODE_USID = "usid"
MODE_SRV6 = "srv6"
MODE_IPV6 = "ipv6"


def derive_mode(routers, localsids, catalogue, provisioning_nodes=None):
    """Which of the three network-programming variants this lab declares.

    The classification rests on two independent signals, both recorded so the
    reader can see what it was based on:

      control plane  whether any router declares an SRv6 locator, and whether
                     that locator declares `behavior usid`.
      data plane     whether the declared local SIDs carry a compressed-encoding
                     flavor, per the behaviour catalogue.

    A lab with no locator anywhere is the plain IPv6 baseline. One whose local
    SIDs are compressed is the uSID variant. One with locators but no compressed
    SID is uncompressed SRv6. Where the two signals disagree - a `behavior usid`
    locator whose provisioning script installs no NEXT-CSID SID, which is
    exactly the state an unpopulated deployment script leaves behind - the
    disagreement is recorded rather than resolved silently.
    """
    locator_nodes = []
    usid_locator_nodes = []
    for name in sorted(routers):
        locator = routers[name].get("locator")
        if not locator:
            continue
        locator_nodes.append(name)
        if str(locator.get("behavior", "")).lower() == "usid":
            usid_locator_nodes.append(name)

    compressed = []
    uncompressed = []
    for node in sorted(localsids):
        for entry in localsids[node]["localsids"]:
            reference = behaviour_reference(entry.get("behaviour"), catalogue)
            if reference.get("compression") in CSID_COMPRESSION.values():
                compressed.append(node)
            else:
                uncompressed.append(node)

    provisioned_nodes = set(provisioning_nodes or [])

    if not locator_nodes:
        name = MODE_IPV6
        encoding = None
        determined_by = (
            "no router declares an SRv6 locator, so the lab forwards natively and "
            "runs no network program"
        )
    elif compressed:
        name = MODE_USID
        encoding = "NEXT-CSID"
        determined_by = (
            str(len(usid_locator_nodes)) + " of " + str(len(locator_nodes))
            + " locators declare `behavior usid`, and "
            + str(len(compressed)) + " declared local SID(s) carry a "
            "compressed-encoding flavor"
        )
    else:
        name = MODE_SRV6
        encoding = "uncompressed"
        determined_by = (
            str(len(locator_nodes)) + " router(s) declare an SRv6 locator and no "
            "declared local SID carries a compressed-encoding flavor, so segments "
            "are carried uncompressed in the SRH"
        )

    mode = {
        "name": name,
        "encoding": encoding,
        "determined_by": determined_by,
        "locators_declared": len(locator_nodes),
        "usid_locators_declared": len(usid_locator_nodes),
        "compressed_localsids": len(compressed),
        "uncompressed_localsids": len(uncompressed),
    }

    # Where the control plane and the data plane disagree, say so. Each of these
    # is a lab that will deploy, converge, and then not do what it announces -
    # a state far cheaper to name here than to diagnose later as an unexplained
    # Stage 3 verdict.
    if locator_nodes and not (compressed or uncompressed):
        mode["inconsistency"] = (
            str(len(locator_nodes)) + " router(s) declare an SRv6 locator, but no "
            "provisioning script installs a single local SID; the IGP will advertise "
            "locators that no node can act on, and no network program will execute"
        )
    elif (name == MODE_SRV6 and locator_nodes and not compressed and
          provisioned_nodes and any(node not in localsids for node in sorted(provisioned_nodes))):
        # Partial provisioning: some scripts install SIDs and others do not. This
        # is a different fault from the total absence above, and saying so matters
        # - here the lab does forward a program, just not everywhere it announces
        # one, so the failure shows up as a path that works until it reaches an
        # unprogrammed node rather than as a lab that does nothing at all.
        silent = [node for node in sorted(provisioned_nodes) if node not in localsids]
        mode["inconsistency"] = (
            str(len(silent)) + " of " + str(len(provisioned_nodes)) + " provisioning "
            "script(s) install no local SID (" + ", ".join(silent) + "), while "
            + str(len(uncompressed)) + " local SID(s) are declared elsewhere; those "
            "node(s) advertise a locator they cannot act on, so a program routed "
            "through one of them will not execute there"
        )
    elif usid_locator_nodes and not compressed:
        mode["inconsistency"] = (
            str(len(usid_locator_nodes)) + " locator(s) declare `behavior usid`, but no "
            "provisioning script installs a compressed local SID; the control plane "
            "announces uSID while the data plane is not programmed for it"
        )
    elif compressed and not usid_locator_nodes:
        mode["inconsistency"] = (
            "compressed local SIDs are installed, but no locator declares "
            "`behavior usid`; the IGP will not advertise them as uSID locators"
        )

    return mode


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
    provisioning_nodes = set()
    for node_name in topology_data["topology"]["nodes"]:
        node_spec = topology_data["topology"]["nodes"][node_name]
        if node_spec is None:
            node_spec = {}
        if find_provisioning_bind(node_spec):
            provisioning_nodes.add(node_name)

    mode = derive_mode(routers, localsids, catalogue, provisioning_nodes)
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
            # Which network-programming variant this lab declares. Read it before
            # comparing two plans: a comparison across different modes is the
            # point of the experiment, a comparison across different topologies
            # is a confound.
            "mode": mode,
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
    """Write the plan as one YAML document.

    Stage 1 serialises with its own dumper rather than the shared one: the plan
    carries zero-padded uSIDs, which YAML would otherwise render as integers and
    a later reader would parse back as the wrong address. The writing itself is
    shared - see common/documents.py.
    """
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
    write_text(output_path, header + text)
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

    mode = environment["mode"]
    if mode["encoding"]:
        encoding_text = " (" + mode["encoding"] + ")"
    else:
        encoding_text = ""
    print("  mode: " + mode["name"] + encoding_text + " - " + mode["determined_by"])
    if mode.get("inconsistency"):
        print("  ! " + mode["inconsistency"])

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