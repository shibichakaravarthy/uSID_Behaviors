#!/usr/bin/env python3
"""Ask every node what it holds, what it forwarded, and what it cost.

This is the third question Stage 2 asks. `evidence_collector` watches the wire,
`kernel_collector` reads the forwarding tables of the SRv6-capable nodes, and
this module completes the picture per node: the routing daemon's own account of
its control plane, the interface counters that say how much actually crossed
each link, and the container statistics that say what the node spent doing it.

Which questions a node is asked is decided from its profile, never from its
name. A node that declares no routing protocol is not asked about adjacencies; a
node that carries no SRv6 state is not asked for locators. A question a node
cannot answer is written down as unanswered and the run continues - the same
rule the rest of Stage 2 follows, because recorded absence and silent omission
are different things.

Nothing here compares anything against expectation. That is Stage 3.
"""

import logging
import subprocess
import time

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

from experiment_runner import ExperimentError, run_command


LOGGER = logging.getLogger(__name__)

# How long any one question may take. Generous, because a loaded lab answers
# slowly, and a slow answer is still an answer.
COMMAND_TIMEOUT = 60
STATS_TIMEOUT = 120

# vtysh exits 0 even when it did not understand the command, printing its
# complaint on stdout instead. These are the prefixes it uses, so an
# unrecognised command on an older or newer FRR is recorded as unanswered rather
# than as an empty but successful answer.
FRR_REJECTION_PREFIXES = ("% Unknown command", "% Command incomplete", "% Ambiguous command")

# The interface listing is asked for once per node and covers every interface,
# so the counters of two interfaces on the same node are read at the same
# instant and can be compared with each other.
INTERFACE_COMMAND = ("ip", "-s", "-d", "link", "show")


class CommandOutput:
    """One question put to one node, and what came back.

    `answered` is about the question, not about the answer: a node that
    correctly reports it has no locators answered the question. Only a command
    that failed, timed out or was not understood is unanswered.
    """

    def __init__(self, section, label, command, answered, output=None, error=None):
        self.section = section
        self.label = label
        self.command = command
        self.answered = answered
        self.output = output
        self.error = error


class NodeObservation:
    """Everything this module collected from one node."""

    def __init__(self, node, container):
        self.node = node
        self.container = container
        self.reachable = False
        self.control_plane = []
        self.interfaces_before = {}
        self.interfaces_after = {}
        self.stats_before = None
        self.stats_after = None
        self.window_seconds = None
        self.error = None


# ---------------------------------------------------------------------------
# Asking one node one question
# ---------------------------------------------------------------------------


def ask(container, argv, timeout=COMMAND_TIMEOUT):
    """Run one command inside one container, and never raise because of it.

    A command that fails is a fact about the node, not a fault in the run, so
    every failure comes back as an unanswered result carrying whatever the node
    said about it.
    """
    command = ["docker", "exec", container] + list(argv)

    try:
        result = run_command(command, timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        return False, None, "timed out after " + str(timeout) + "s"
    except (OSError, subprocess.SubprocessError, ExperimentError) as exc:
        return False, None, str(exc)

    if result.returncode != 0:
        message = result.stderr.strip()
        if not message:
            message = result.stdout.strip()
        if not message:
            message = "command failed with exit code " + str(result.returncode)
        return False, None, message

    return True, result.stdout, None


def _frr_rejected(text):
    """Did vtysh print a complaint instead of an answer?"""
    if not text:
        return False
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        for prefix in FRR_REJECTION_PREFIXES:
            if stripped.startswith(prefix):
                return True
        # Only the first non-empty line can be the complaint.
        return False
    return False


def ask_frr(container, cli_command, timeout=COMMAND_TIMEOUT):
    """Put one command to the routing daemon through vtysh.

    vtysh reports an unrecognised command on stdout with a zero exit code, so
    the reply is inspected as well as the exit code. An FRR build that does not
    carry a command is a real difference between laboratories, and recording it
    as "not understood by this build" is what lets the same collector run
    against a different image without being edited.
    """
    answered, output, error = ask(container, ["vtysh", "-c", cli_command], timeout)

    if answered and _frr_rejected(output):
        first_line = output.strip().splitlines()[0].strip()
        return False, None, first_line + " (not supported by this FRR build)"

    return answered, output, error


# ---------------------------------------------------------------------------
# Deciding what to ask - from the profile, never from the node's name
# ---------------------------------------------------------------------------


def control_plane_questions(profile):
    """The control-plane questions this node's profile justifies asking.

    Each entry is (section, label, kind, command). `kind` selects the transport:
    "frr" goes through vtysh, "shell" runs directly in the container.

    The routing-protocol questions are built from the protocol names the plan
    records, so a laboratory that runs a different IGP asks about that IGP
    without this file being touched. A protocol whose command spelling differs
    is recorded as unanswered rather than guessed at.
    """
    questions = []

    runs_daemon = bool(profile.protocols or profile.srv6 or profile.config_source)

    if runs_daemon:
        questions.append((
            "Routing daemon", "Version and build", "frr", "show version",
        ))
        questions.append((
            "IPv6 routing table", "Full IPv6 RIB", "frr", "show ipv6 route",
        ))
        questions.append((
            "IPv6 routing table", "RIB size by source", "frr", "show ipv6 route summary",
        ))

    # One block of questions per routing protocol the plan says this node runs.
    for protocol in profile.protocols:
        name = str(protocol).strip()
        if not name:
            continue
        questions.append((
            "Routing protocol state", name + " neighbours", "frr",
            "show " + name + " neighbor",
        ))
        questions.append((
            "Routing protocol state", name + " interfaces", "frr",
            "show " + name + " interface",
        ))
        questions.append((
            "Routing protocol state", name + " summary", "frr",
            "show " + name + " summary",
        ))
        questions.append((
            "IPv6 routing table", "Routes learned from " + name, "frr",
            "show ipv6 route " + name,
        ))

    # SRv6 questions only where the plan gives the node SRv6 state.
    if profile.srv6:
        questions.append((
            "SRv6 control plane", "Locators", "frr",
            "show segment-routing srv6 locator",
        ))
        questions.append((
            "SRv6 control plane", "SRv6 manager parameters", "frr",
            "show segment-routing srv6 manager",
        ))
        questions.append((
            "SRv6 control plane", "SID table", "frr",
            "show segment-routing srv6 sid",
        ))

    return questions


# ---------------------------------------------------------------------------
# Interface counters
# ---------------------------------------------------------------------------


def parse_interface_stats(text):
    """`ip -s link show` as one record per interface.

    The counter columns are read from the header line that introduces them
    rather than by position, because the set of columns differs between kernel
    versions and a positional read would silently mislabel them.
    """
    interfaces = {}
    current = None
    pending_columns = None
    pending_direction = None

    for line in text.splitlines():
        if not line.strip():
            continue

        # A line that does not start with whitespace begins a new interface -
        # but only if it looks like one. `ip` prints "1211: eth1@if1210: ...",
        # so both an index and a name must be there. Without that check a line
        # of error text would be read as an interface with no counters, and an
        # invented interface is worse than a missing one.
        if not line[0].isspace():
            tokens = line.split()
            if len(tokens) < 2 or not tokens[0].endswith(":") or not tokens[1].endswith(":"):
                current = None
                pending_columns = None
                pending_direction = None
                continue
            if not tokens[0][:-1].isdigit():
                current = None
                pending_columns = None
                pending_direction = None
                continue

            # "eth1@if1210:" is the interface and the peer it is joined to.
            name = tokens[1].rstrip(":").split("@")[0]
            record = {"interface": name}

            # The remaining words on this line are keyword/value pairs.
            index = 2
            while index + 1 < len(tokens):
                keyword = tokens[index]
                if keyword in ("mtu", "state", "qdisc", "master"):
                    record[keyword] = tokens[index + 1]
                index = index + 1

            interfaces[name] = record
            current = record
            pending_columns = None
            pending_direction = None
            continue

        stripped = line.strip()

        # "RX:  bytes packets errors dropped missed mcast" names the columns of
        # the line that follows it.
        if stripped.startswith("RX:") or stripped.startswith("TX:"):
            pending_direction = stripped[:2].lower()
            pending_columns = stripped[3:].split()
            continue

        # The line after a column header carries the values, in that order.
        if current is not None and pending_columns:
            values = stripped.split()
            position = 0
            for column in pending_columns:
                if position >= len(values):
                    break
                current[pending_direction + "_" + column] = values[position]
                position = position + 1
            pending_columns = None
            pending_direction = None

    return interfaces


def counter_delta(before, after, field):
    """`after - before` for one counter, or None when either is unusable.

    A node whose baseline was never taken, or whose counter is not a number on
    this kernel, yields None rather than a misleading zero.
    """
    if not isinstance(before, dict) or not isinstance(after, dict):
        return None
    start = before.get(field)
    end = after.get(field)
    if start is None or end is None:
        return None
    try:
        difference = int(end) - int(start)
    except (TypeError, ValueError):
        return None
    # A counter that wrapped, or an interface that was recreated, gives a
    # negative difference. That is not a measurement, so it is not reported.
    if difference < 0:
        return None
    return difference


def collect_interface_stats(lab_prefix, profiles):
    """Interface counters for every profiled node, read at one moment."""
    readings = {}

    for node in profiles:
        container = lab_prefix + node
        answered, output, error = ask(container, INTERFACE_COMMAND)
        if answered:
            readings[node] = parse_interface_stats(output)
        else:
            LOGGER.debug("%s: interface counters unavailable (%s)", node, error)
            readings[node] = {}

    return readings


# ---------------------------------------------------------------------------
# Container statistics
# ---------------------------------------------------------------------------


def collect_container_stats(containers):
    """One `docker stats` sample for every container, in a single call.

    Asked once for all containers rather than once each, so the samples share a
    moment and the cost of asking does not grow with the size of the laboratory.

    The network figures Docker reports here cover the container's Docker-managed
    interface only, not the point-to-point links the laboratory forwards over.
    The per-interface counters above are the ones that describe the data plane.
    """
    samples = {}
    if not containers:
        return samples

    command = ["docker", "stats", "--no-stream", "--format", "{{json .}}"] + list(containers)

    try:
        result = run_command(command, timeout=STATS_TIMEOUT, check=False)
    except subprocess.TimeoutExpired:
        LOGGER.warning("docker stats timed out after %ds; resource evidence will be absent",
                       STATS_TIMEOUT)
        return samples
    except (OSError, subprocess.SubprocessError, ExperimentError) as exc:
        LOGGER.warning("docker stats unavailable: %s", exc)
        return samples

    if result.returncode != 0:
        LOGGER.warning("docker stats failed: %s", result.stderr.strip())
        return samples

    import json

    for line in result.stdout.splitlines():
        if not line.strip():
            continue
        try:
            sample = json.loads(line)
        except ValueError:
            LOGGER.debug("unreadable docker stats line: %s", line)
            continue
        name = sample.get("Name")
        if name:
            samples[name] = sample

    return samples


# ---------------------------------------------------------------------------
# The two collection points
# ---------------------------------------------------------------------------


def collect_baseline(lab_prefix, profiles):
    """The reading taken immediately before traffic.

    Interface counters are cumulative since the container started, so a single
    reading afterwards says how much has ever crossed a link, not how much this
    experiment put across it. Bracketing the traffic is what turns the counters
    into evidence about this run.
    """
    containers = []
    for node in profiles:
        containers.append(lab_prefix + node)

    LOGGER.info("Reading pre-traffic counters from %d node(s)", len(profiles))
    return {
        "interfaces": collect_interface_stats(lab_prefix, profiles),
        "stats": collect_container_stats(containers),
        "clock": time.monotonic(),
    }


def collect_node_state(lab_prefix, profiles, baseline=None):
    """Everything this module reports, one record per node.

    Called after the traffic has run, so the counters it reads close the window
    the baseline opened. The control-plane questions are asked here rather than
    before the traffic so that they cannot contaminate the counter window with
    the cost of asking them.
    """
    if baseline is None:
        baseline = {}
    baseline_interfaces = baseline.get("interfaces") or {}
    baseline_stats = baseline.get("stats") or {}
    baseline_clock = baseline.get("clock")

    containers = []
    for node in profiles:
        containers.append(lab_prefix + node)

    after_interfaces = collect_interface_stats(lab_prefix, profiles)
    after_stats = collect_container_stats(containers)

    window = None
    if baseline_clock is not None:
        window = round(time.monotonic() - baseline_clock, 3)

    observations = {}
    for node in profiles:
        profile = profiles[node]
        container = lab_prefix + node
        observation = NodeObservation(node, container)

        observation.interfaces_before = baseline_interfaces.get(node) or {}
        observation.interfaces_after = after_interfaces.get(node) or {}
        observation.stats_before = baseline_stats.get(container)
        observation.stats_after = after_stats.get(container)
        observation.window_seconds = window

        # A node that answered the interface listing is reachable, whatever its
        # routing daemon does or does not support.
        observation.reachable = bool(observation.interfaces_after)

        answered_count = 0
        for question in control_plane_questions(profile):
            section = question[0]
            label = question[1]
            kind = question[2]
            command = question[3]

            if kind == "frr":
                answered, output, error = ask_frr(container, command)
                shown = "vtysh -c '" + command + "'"
            else:
                answered, output, error = ask(container, command)
                shown = " ".join(command)

            if answered:
                answered_count = answered_count + 1
                observation.reachable = True

            observation.control_plane.append(CommandOutput(
                section=section,
                label=label,
                command=shown,
                answered=answered,
                output=output,
                error=error,
            ))

        if not observation.reachable:
            observation.error = "node did not answer any question"

        LOGGER.debug(
            "%s: %d/%d control-plane answers, %d interface(s)",
            node,
            answered_count,
            len(observation.control_plane),
            len(observation.interfaces_after),
        )
        observations[node] = observation

    return observations
