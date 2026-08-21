#!/usr/bin/env python3

import argparse
import logging
import sys
from pathlib import Path

import sys
from pathlib import Path

# The collectors were split by evidence source (cli / packet / control_plane /
# data_plane) but still import each other by bare module name, as they did when
# they shared one directory. Putting the collectors root and each source
# directory on the path keeps those imports working at either depth, so the
# split is a change of layout rather than a rewrite of every call site.
_COLLECTORS = Path(__file__).resolve().parents[1]
_SCRIPTS_ROOT = _COLLECTORS.parent
for _path in (_SCRIPTS_ROOT, _COLLECTORS, _COLLECTORS / "cli", _COLLECTORS / "packet",
              _COLLECTORS / "control_plane", _COLLECTORS / "data_plane"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from experiment_runner import derive_lab_prefix, run_command
from journey_builder import PlanError, load_plan


# These nodes run FRRouting on an ordinary Linux kernel, so whatever the network
# was programmed to do ends up expressed as ordinary kernel state. We ask each
# node the same set of questions and keep what it answers, word for word.
#
# One of these is deliberately not the -6 form. A nexthop *group* object carries
# no address family of its own, so `ip -6 nexthop show` hides exactly the groups
# that routes point at with "nhid", leaving those references unresolvable. The
# family-agnostic listing is a superset of the -6 one, so we ask for that.
ROUTE_LISTING_COMMAND = ("ip", "-6", "route", "show", "table", "all")
RULE_LISTING_COMMAND = ("ip", "-6", "rule", "show")
NEXTHOP_LISTING_COMMAND = ("ip", "nexthop", "show")
SR_TUNSRC_COMMAND = ("ip", "-6", "sr", "tunsrc", "show")
SR_HMAC_COMMAND = ("ip", "-6", "sr", "hmac", "show")

# `ip -6 route` prints a seg6local route as a flat list of keywords. We read the
# keywords rather than the behaviour names, so whatever the dataplane installed
# comes back as whatever it calls itself, and the raw line is always kept.
SEG6_ENCAPSULATIONS = ("seg6local", "seg6 ")
LOCALSID_KEYWORDS = (
    "action", "lblen", "nflen", "table", "vrftable", "nh4", "nh6",
    "iif", "oif", "dev", "srh", "count", "mode",
)
LOCALSID_LIST_KEYWORDS = ("flavors", "segs")

# Some route entries begin with a route type instead of a destination prefix.
ROUTE_TYPES = frozenset({
    "local", "broadcast", "anycast", "multicast", "unicast", "unreachable",
    "blackhole", "prohibit", "throw", "nat",
})

# Keywords that can appear on any route line, each followed by one value.
ROUTE_VALUE_KEYWORDS = (
    "via", "dev", "table", "proto", "metric", "pref", "src", "scope",
    "nhid", "weight", "encap", "mtu", "expires", "error", "from",
)

ROUTE_KEYWORDS = frozenset(
    LOCALSID_KEYWORDS + LOCALSID_LIST_KEYWORDS + ROUTE_VALUE_KEYWORDS
    + ("nexthop",)
)

# `ip -6 rule` prints "PRIORITY:<tab>SELECTORS ACTION". These are the selector
# and action keywords that take a value; a bare action keyword is kept as-is.
RULE_VALUE_KEYWORDS = (
    "from", "to", "iif", "oif", "lookup", "table", "fwmark", "tos", "dsfield",
    "uidrange", "ipproto", "sport", "dport", "goto", "protocol", "suppress_prefixlength",
)
RULE_ACTIONS = ("blackhole", "unreachable", "prohibit")

# `ip nexthop` prints one object per line: either a single nexthop, or a group
# listing the ids of the nexthops it spreads over.
NEXTHOP_VALUE_KEYWORDS = (
    "id", "via", "dev", "scope", "proto", "encap", "table", "protocol", "group",
)
NEXTHOP_FLAGS = ("onlink", "blackhole", "fdb", "dead", "linkdown")


class KernelStateRecord:
    """The kernel state one node reported, as it reported it.

    `collected` says whether the node answered the route listing at all. Nothing
    here judges the state: a node with no local SIDs installed, no policy rules
    beyond the defaults, or no SRv6 source address set, is recorded as exactly
    that. `commands` keeps the account of what was asked and what came back, so
    an empty list can be told apart from a question that was never answered.
    """

    def __init__(self, node, collected=False, localsids=None, lookups=None, error=None,
                 fib=None, rules=None, nexthops=None, sr_config=None, commands=None,
                 policies=None):
        self.node = node
        self.collected = collected
        # We create new empty lists here instead of sharing one default list.
        if localsids is None:
            localsids = []
        if lookups is None:
            lookups = []
        if policies is None:
            policies = []
        if fib is None:
            fib = []
        if rules is None:
            rules = []
        if nexthops is None:
            nexthops = []
        if sr_config is None:
            sr_config = []
        if commands is None:
            commands = []
        self.localsids = localsids
        self.policies = policies
        self.lookups = lookups
        self.fib = fib
        self.rules = rules
        self.nexthops = nexthops
        self.sr_config = sr_config
        self.commands = commands
        self.error = error


def split_route_entries(text):
    """`ip -6 route` output as one logical entry per route.

    A multipath route is printed as a head line followed by indented "nexthop"
    lines. Those continuation lines belong to the entry above them, so we fold
    them back in rather than reading them as routes of their own.
    """
    entries = []

    for line in text.splitlines():
        if not line.strip():
            continue

        # A line that starts with whitespace continues the entry above it.
        is_continuation = line[0].isspace()
        if is_continuation and entries:
            entries[-1] = entries[-1] + " " + line.strip()
        else:
            entries.append(line.strip())

    return entries


def _read_keyword_values(tokens, start, keywords, entry, flags=()):
    """Walk `tokens` from `start`, keeping each known keyword and its value.

    The first occurrence of a keyword is the one that counts. A word can turn up
    again later as somebody else's value - "encap seg6 mode encap" says the
    encapsulation is seg6 and its mode is encap - and reading that second word
    as a keyword would overwrite the real answer with a value. Anything we do
    not recognise is skipped rather than guessed at.
    """
    index = start

    while index < len(tokens):
        token = tokens[index]

        # A known keyword is followed by exactly one value.
        if token in keywords and index + 1 < len(tokens):
            if token not in entry:
                entry[token] = tokens[index + 1]
            index = index + 2

        # A flag stands on its own, with no value after it.
        elif token in flags:
            if token not in entry:
                entry[token] = True
            index = index + 1

        else:
            index = index + 1

    return entry


def is_srv6_route(entry_text):
    """Does this route entry carry an SRv6 encapsulation of any kind?"""
    for marker in SEG6_ENCAPSULATIONS:
        if marker in entry_text:
            return True
    return False


def is_localsid_route(entry_text):
    """Is this route a local SID: a behaviour bound to an address on this node?

    "encap seg6local" is the kernel receiving a SID and acting on it. That is a
    different thing from "encap seg6", which is this node pushing an SRH onto
    traffic it originates or forwards, so the two are never counted together.
    """
    return "seg6local" in entry_text


def is_sr_policy_route(entry_text):
    """Is this route a headend policy: an SRH pushed onto matching traffic?"""
    if is_localsid_route(entry_text):
        return False
    return "seg6 " in entry_text


def parse_route_entry(entry_text):
    """One logical `ip -6 route` entry, read by keyword.

    This is the FIB entry as the kernel printed it: where it points, which
    device it leaves by, which protocol installed it, and - for a multipath
    route - each of the nexthops it spreads over. Nothing is inferred; a route
    with no explicit table keyword is left without one, because that is how the
    node printed it.
    """
    # A multipath route folds several "nexthop ..." segments into one entry.
    segments = entry_text.split(" nexthop ")
    head_tokens = segments[0].split()

    entry = {}
    index = 0

    # Some entries name a route type before the destination prefix.
    if head_tokens and head_tokens[0] in ROUTE_TYPES:
        entry["route_type"] = head_tokens[0]
        index = 1

    if index < len(head_tokens):
        entry["prefix"] = head_tokens[index]
        index = index + 1

    _read_keyword_values(head_tokens, index, ROUTE_VALUE_KEYWORDS, entry)

    # Every remaining segment is one nexthop of a multipath route.
    nexthops = []
    for segment in segments[1:]:
        one_nexthop = {}
        _read_keyword_values(segment.split(), 0, ROUTE_VALUE_KEYWORDS, one_nexthop)
        nexthops.append(one_nexthop)
    if nexthops:
        entry["nexthops"] = nexthops

    entry["srv6_encap"] = is_srv6_route(entry_text)
    entry["raw"] = entry_text
    return entry


def parse_rule_entry(line):
    """One `ip -6 rule` line: its priority, its selectors and its action."""
    entry = {}
    text = line.strip()

    # Rules are printed as "PRIORITY:<tab>SELECTORS ACTION".
    head, separator, rest = text.partition(":")
    if separator and head.strip().isdigit():
        entry["priority"] = head.strip()
        text = rest.strip()

    _read_keyword_values(text.split(), 0, RULE_VALUE_KEYWORDS, entry, RULE_ACTIONS)

    entry["raw"] = line.strip()
    return entry


def parse_nexthop_entry(line):
    """One `ip nexthop` object: a single nexthop, or a group of them.

    A group is printed as "group 33/34/36", which is the kernel telling us which
    nexthop ids a route with that nhid actually spreads over. We keep the group
    string as printed and also split out the member ids so the reference can be
    followed.
    """
    entry = {}
    _read_keyword_values(line.split(), 0, NEXTHOP_VALUE_KEYWORDS, entry, NEXTHOP_FLAGS)

    # Split "33/34/36" into its member ids. A member can carry a weight after a
    # comma ("33,2"), so we keep each member exactly as it was printed.
    group = entry.get("group")
    if group:
        members = []
        for member in group.split("/"):
            if member:
                members.append(member)
        entry["group_members"] = members

    entry["raw"] = line.strip()
    return entry


def parse_sr_setting(line):
    """One line of `ip sr` output: the SRv6 setting this node reports."""
    entry = {}
    tokens = line.split()

    # The first token names the setting ("tunsrc", "hmac"), the rest are
    # keyword/value pairs.
    if tokens:
        entry["setting"] = tokens[0]
    _read_keyword_values(tokens, 1, ("addr", "algo", "key", "id"), entry)

    entry["raw"] = line.strip()
    return entry


def parse_localsid_route(line):
    """One `ip -6 route` line carrying an SRv6 encapsulation, read by keyword."""
    tokens = line.split()
    entry = {"prefix": tokens[0]}

    index = 1
    while index < len(tokens):
        token = tokens[index]

        # A simple keyword is followed by exactly one value.
        if token in LOCALSID_KEYWORDS and index + 1 < len(tokens):
            entry[token] = tokens[index + 1]
            index = index + 2

        # A list keyword is followed by several values until the next keyword.
        elif token in LOCALSID_LIST_KEYWORDS:
            values = []
            index = index + 1
            while index < len(tokens) and tokens[index] not in ROUTE_KEYWORDS:
                current = tokens[index]
                # In "segs 1 [ a b ]" the count and the brackets are just syntax,
                # not real values, so we skip them and keep only the segments.
                is_bracket = current in ("[", "]")
                is_number = current.isdigit()
                if not is_bracket and not is_number:
                    values.append(current)
                index = index + 1
            entry[token] = values

        # Anything else we just skip over.
        else:
            index = index + 1

    entry["raw"] = line.strip()
    return entry


def query_node(container, argv, record, timeout=60):
    """Ask one node one question, and record that we asked it.

    Returns the command output and whether the node answered. A question that
    the node could not answer is written down as such, and the caller carries
    on: a missing answer is recorded absence, never a silent gap.
    """
    command = list(argv)
    result = run_command(["docker", "exec", container] + command, timeout=timeout, check=False)

    answered = result.returncode == 0
    message = None
    if not answered:
        message = result.stderr.strip()
        if not message:
            message = result.stdout.strip()
        if not message:
            message = "command failed"

    record.commands.append({
        "command": " ".join(command),
        "answered": answered,
        "returncode": result.returncode,
        "error": message,
    })

    return result, answered


def collect_kernel_state(lab_prefix, targets):
    """How the Linux kernel on each instrumented node holds the program.

    For each node we ask five questions of the dataplane: what its whole IPv6
    FIB looks like, which policy rules steer a lookup into a table, which
    nexthop objects its routes resolve through, what SRv6 configuration it
    carries, and where it would actually send each address this experiment
    uses. A node that cannot be reached is recorded as not collected, and the
    run continues.
    """
    records = {}

    for node in targets:
        addresses = targets[node]
        record = KernelStateRecord(node=node)
        container = lab_prefix + node

        # Ask the node for its full IPv6 routing table.
        listing, answered = query_node(container, ROUTE_LISTING_COMMAND, record)

        # If that failed, record the error and move on to the next node.
        if not answered:
            message = listing.stderr
            if not message:
                message = listing.stdout
            message = message.strip()
            if not message:
                message = "route listing failed"
            record.error = message
            records[node] = record
            continue

        record.collected = True

        # Every entry in the table is a FIB entry. The entries carrying an SRv6
        # encapsulation are additionally read as either a local SID this node
        # answers to, or a headend policy this node imposes - never as both.
        fib_entries = []
        local_sid_entries = []
        policy_entries = []
        for entry_text in split_route_entries(listing.stdout):
            fib_entries.append(parse_route_entry(entry_text))
            if is_localsid_route(entry_text):
                local_sid_entries.append(parse_localsid_route(entry_text))
            elif is_sr_policy_route(entry_text):
                policy_entries.append(parse_localsid_route(entry_text))
        record.fib = fib_entries
        record.localsids = local_sid_entries
        record.policies = policy_entries

        # Ask which policy rules decide the table a lookup lands in.
        rules, answered = query_node(container, RULE_LISTING_COMMAND, record)
        if answered:
            rule_entries = []
            for line in rules.stdout.splitlines():
                if line.strip():
                    rule_entries.append(parse_rule_entry(line))
            record.rules = rule_entries

        # Ask which nexthop objects the routes above resolve through.
        nexthops, answered = query_node(container, NEXTHOP_LISTING_COMMAND, record)
        if answered:
            nexthop_entries = []
            for line in nexthops.stdout.splitlines():
                if line.strip():
                    nexthop_entries.append(parse_nexthop_entry(line))
            record.nexthops = nexthop_entries

        # Ask what SRv6 configuration the node carries.
        sr_entries = []
        for sr_command in (SR_TUNSRC_COMMAND, SR_HMAC_COMMAND):
            sr_result, answered = query_node(container, sr_command, record)
            if answered:
                for line in sr_result.stdout.splitlines():
                    if line.strip():
                        setting = parse_sr_setting(line)
                        setting["source_command"] = " ".join(sr_command)
                        sr_entries.append(setting)
        record.sr_config = sr_entries

        # For every address of interest, ask the node how it would route it.
        # This is the lookup the kernel actually performs, so where a route and
        # a nexthop group offer several paths, the answer names the one path
        # this node resolved to.
        for address in addresses:
            command = ["ip", "-6", "route", "get", address]
            lookup = run_command(
                ["docker", "exec", container] + command,
                timeout=60,
                check=False,
            )
            resolved = lookup.returncode == 0 and bool(lookup.stdout.strip())
            if resolved:
                result_text = lookup.stdout.strip()
            else:
                result_text = lookup.stderr.strip()
            if not result_text:
                result_text = None

            one_lookup = {
                "address": address,
                "command": " ".join(command),
                "resolved": resolved,
                "result": result_text,
            }

            # Read the resolved path by keyword, the same way a route entry is
            # read, so the device and nexthop it chose can be seen directly.
            if resolved:
                entries = split_route_entries(lookup.stdout)
                if entries:
                    one_lookup["resolution"] = parse_route_entry(entries[0])

            record.lookups.append(one_lookup)

        logging.debug(
            "%s: %d FIB entries, %d local SID(s), %d policy route(s), %d rule(s), "
            "%d nexthop(s), %d address lookup(s)",
            node,
            len(record.fib),
            len(record.localsids),
            len(record.policies),
            len(record.rules),
            len(record.nexthops),
            len(record.lookups),
        )
        records[node] = record

    return records


# --------------------------------------------------------------------------
# Reading the plan
# --------------------------------------------------------------------------

def sr_capable_nodes(plan):
    """Every node the observation plan says carries SRv6.

    The plan states this directly, one node at a time, in
    environment.routing.routers.<node>.srv6. Any node that declares a local SID
    or a headend policy is unioned in as well, so a node whose declaration and
    capability flag disagree is still asked rather than quietly dropped.
    """
    nodes = set()

    environment = plan.get("environment")
    if not environment:
        return nodes

    # The plan's own statement of which nodes are SRv6-capable.
    routing = environment.get("routing")
    if routing:
        routers = routing.get("routers")
        if routers:
            for node in routers:
                settings = routers[node]
                if settings and settings.get("srv6"):
                    nodes.add(node)

    # Anything the plan gives SRv6 state to, whatever the flag above says.
    srv6 = environment.get("srv6")
    if srv6:
        for section in ("localsids", "policies"):
            declared = srv6.get(section)
            if not declared:
                continue
            for node in declared:
                nodes.add(node)

    return nodes


def kernel_state_targets(plan, addresses_by_node=None):
    """The nodes to question, each with the addresses to ask it to resolve.

    Every SRv6-capable node in the plan is questioned, whether or not a journey
    happens to pass through it: a SID that was never installed on an off-path
    node has to be recorded as missing, and it can only be recorded as missing
    if the node was asked. Nodes an experiment instrumented bring their own
    addresses along; the rest are asked for their state alone.
    """
    targets = {}

    for node in sr_capable_nodes(plan):
        targets[node] = []

    if addresses_by_node:
        for node in addresses_by_node:
            addresses = set(targets.get(node, []))
            addresses.update(addresses_by_node[node])
            targets[node] = sorted(addresses)

    return targets


# --------------------------------------------------------------------------
# Running this module on its own
# --------------------------------------------------------------------------

def resolve_plan_path(plan_override, repo_root):
    if plan_override:
        return Path(plan_override).resolve()
    return repo_root / "scripts" / "declaration" / "observation_plan.yaml"


def resolve_output_dir(output_override, repo_root):
    if output_override:
        return Path(output_override).resolve()
    return repo_root / "scripts" / "collectors" / "evidence"


def parse_args():
    parser = argparse.ArgumentParser(
        description="Stage 2: read the kernel state of every SRv6-capable node in the plan."
    )
    parser.add_argument("--plan", help="Path to Stage 1's observation_plan.yaml.")
    parser.add_argument("--output-dir", help="Directory to write Kernel_Evidence.txt into.")
    parser.add_argument(
        "--address",
        action="append",
        help="Extra address to ask every node to resolve. May be repeated.",
    )
    parser.add_argument("--verbose", action="store_true", help="Enable debug logging.")
    return parser.parse_args()


def print_summary(kernel_state, output_path):
    """Report factual collection counts only."""
    reporting = 0
    fib_entries = 0
    local_sids = 0
    policies = 0
    nexthops = 0

    for record in kernel_state.values():
        if record.collected:
            reporting = reporting + 1
            fib_entries = fib_entries + len(record.fib)
            local_sids = local_sids + len(record.localsids)
            policies = policies + len(record.policies)
            nexthops = nexthops + len(record.nexthops)

    print("Stage 2 - Kernel State Collected")
    print("Evidence file      : " + str(output_path))
    print("Nodes reporting    : " + str(reporting) + "/" + str(len(kernel_state)))
    print("FIB entries        : " + str(fib_entries))
    print("Local SIDs         : " + str(local_sids) + " (seg6local routes)")
    print("Headend policies   : " + str(policies) + " (seg6 encap routes)")
    print("Nexthop objects    : " + str(nexthops))


def main():
    args = parse_args()
    if args.verbose:
        level = logging.DEBUG
    else:
        level = logging.INFO
    logging.basicConfig(level=level, format="%(levelname)s: %(message)s")

    # The exporter imports this module for the command names it writes into the
    # evidence header, so we import it here rather than at the top of the file.
    import evidence_exporter as exporter

    try:
        repo_root = Path(__file__).resolve().parents[2]
        plan_path = resolve_plan_path(args.plan, repo_root)
        plan = load_plan(plan_path)

        lab_prefix = derive_lab_prefix(plan["environment"]["topology"], repo_root)

        # Standalone there are no journeys, so the only addresses to resolve are
        # the ones asked for on the command line.
        addresses_by_node = None
        if args.address:
            addresses_by_node = {}
            for node in sr_capable_nodes(plan):
                addresses_by_node[node] = list(args.address)

        targets = kernel_state_targets(plan, addresses_by_node)
        if not targets:
            raise PlanError("The observation plan declares no SRv6-capable nodes.")

        logging.info("Questioning %d SRv6-capable node(s)", len(targets))
        kernel_state = collect_kernel_state(lab_prefix, targets)

        output_dir = resolve_output_dir(args.output_dir, repo_root)
        output_path = exporter.write_kernel_evidence(output_dir, kernel_state)
        print_summary(kernel_state, output_path)
        return 0

    except (PlanError, OSError) as exc:
        logging.error("%s", exc)
        return 1


if __name__ == "__main__":
    sys.exit(main())
