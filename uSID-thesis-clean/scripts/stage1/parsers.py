#!/usr/bin/env python3

"""Stage 1 - readers for the files that declare the network program.

Four kinds of declared source, four parsers:

  frr.conf          the control plane - IS-IS NET, interfaces, SRv6 locator
  deployment/*.sh   the data plane - the local SIDs and the steering policies
                    that are the network program itself
  Dockerfile        the router build - FRR branch, extra version, patches
  topology exec:    what the hosts are told to do at start-up

These are separated from the collectors because parsing a declared file and
assembling the plan are different jobs: a parser turns text into fields and
knows nothing about experiments, while a collector decides which fields belong
in the plan. Keeping them apart is what lets a parser be read - and corrected -
against the file format it claims to understand.

Nothing here reads a running lab.
"""

import ipaddress
import re
from pathlib import Path

from catalogue import behaviour_reference, canonical_behaviour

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
        #
        # `block-len` and `node-len` divide the locator into a Locator-Block and
        # a Locator-Node, which is what a compressed encoding needs in order to
        # know where one CSID ends and the next begins. An uncompressed SRv6
        # locator carries no CSIDs and so declares neither. Both are therefore
        # optional here: requiring them would make an uncompressed locator
        # invisible, and a lab full of invisible locators reads as plain IPv6.
        if inside_locator_block:
            match = re.match(
                r"prefix (\S+)(?:\s+block-len (\d+))?(?:\s+node-len (\d+))?\s*$", line)
            if match:
                locator = {"prefix": match.group(1)}
                if match.group(2):
                    locator["block_len"] = int(match.group(2))
                if match.group(3):
                    locator["node_len"] = int(match.group(3))
                parsed["locator"] = locator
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


