#!/usr/bin/env python3

import logging
import subprocess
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

from common.lab import lab_prefix  # noqa: E402  (path bootstrap must precede this)


# This is our own error type. We raise it when something goes wrong while
# running the experiment against the lab.
class ExperimentError(RuntimeError):
    """Raised when the experiment could not be executed against the lab."""


# This class holds the information needed to generate traffic for one journey.
# It is just a small container for three pieces of text.
class JourneyTraffic:
    """Traffic-generation inputs for one journey."""

    def __init__(self, journey_id, src_host, dst_addr):
        self.journey_id = journey_id
        self.src_host = src_host
        self.dst_addr = dst_addr


# This class holds the result of one traffic run. It only stores counts,
# it does not store any judgement about whether the run was acceptable.
class TrafficResult:
    """What one traffic run actually did - counts only, no verdict."""

    def __init__(self, journey_id, src_host, dst_addr, requested, replies, exit_code):
        self.journey_id = journey_id
        self.src_host = src_host
        self.dst_addr = dst_addr
        self.requested = requested
        self.replies = replies
        self.exit_code = exit_code


def run_command(argv, timeout=120, check=True):
    # Join the list of arguments into one string, only so we can log it nicely.
    command_as_text = " ".join(argv)
    logging.debug("Running command: %s", command_as_text)

    # Actually run the command. capture_output=True means we keep stdout and
    # stderr. text=True means we get strings back instead of raw bytes.
    proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)

    # If the caller asked us to check the result, and the command failed,
    # raise our own error with the details.
    if check and proc.returncode != 0:
        clean_stdout = proc.stdout.strip()
        clean_stderr = proc.stderr.strip()
        error_message = (
            "Command failed (" + str(proc.returncode) + "): " + command_as_text + "\n"
            + "stdout: " + clean_stdout + "\n"
            + "stderr: " + clean_stderr
        )
        raise ExperimentError(error_message)

    return proc


def ensure_container_running(container_name):
    # Ask docker whether this container is running. The -f format string tells
    # docker to print just "true" or "false".
    proc = run_command(
        ["docker", "inspect", "-f", "{{.State.Running}}", container_name],
        timeout=30,
        check=False,
    )

    # If the command failed, or the output was not exactly "true", then the
    # container is not running and we cannot continue.
    if proc.returncode != 0 or proc.stdout.strip() != "true":
        raise ExperimentError("Required container is not running: " + container_name)


def derive_lab_prefix(topology, repo_root):
    """The containerlab name prefix that turns a plan node into a container.

    The lookup itself is shared with preflight - see common/lab.py. Stage 2
    keeps the guard below because it cannot proceed without a name, whereas
    preflight can fall back to the topology's filename.
    """
    topology_name = topology.get("name")
    if not topology_name:
        raise ExperimentError("Unable to derive lab prefix: topology has no name.")

    return lab_prefix(topology_name, repo_root / "topology")


def generate_traffic(lab_prefix, journeys, target_count, interval):
    """Send ICMPv6 echoes for each journey and record how many came back.

    A run that produced no replies at all is an execution failure - the
    experiment did not happen, so there is nothing to observe - and raises. A
    short count is not: it is recorded as-is for Stage 3 to interpret.
    """
    results = []

    for journey in journeys:
        # Build the name of the container that will send the pings.
        container_name = lab_prefix + journey.src_host

        # Make sure that container is actually running before we use it.
        ensure_container_running(container_name)

        logging.info(
            "Generating %d ICMPv6 echo requests for journey %s (%s -> %s)",
            target_count,
            journey.journey_id,
            journey.src_host,
            journey.dst_addr,
        )

        # Work out how long we are willing to wait for the ping command.
        # This mirrors the original timing calculation exactly.
        seconds_per_ping = interval + 2
        if seconds_per_ping < 1:
            seconds_per_ping = 1
        ping_timeout = int(target_count * seconds_per_ping + 30)

        # Build the ping command that runs inside the container. We ping the
        # destination address target_count times, one every "interval" seconds.
        ping_command = [
            "docker",
            "exec",
            container_name,
            "ping",
            "-6",
            "-n",
            "-c",
            str(target_count),
            "-i",
            str(interval),
            "-W",
            "2",
            journey.dst_addr,
        ]

        proc = run_command(ping_command, timeout=ping_timeout, check=False)

        # Count how many replies we got. Each successful reply line from ping
        # contains the text "bytes from". We count those lines.
        replies = 0
        output_lines = proc.stdout.splitlines()
        for line in output_lines:
            if "bytes from" in line:
                replies = replies + 1

        # Zero replies means the experiment did not really run. That is a hard
        # failure, so we raise an error and stop.
        if replies == 0:
            raise ExperimentError(
                "Traffic generation produced no replies for journey "
                + journey.journey_id + " (" + journey.src_host + " -> "
                + journey.dst_addr + "); the experiment did not run."
            )

        # Fewer replies than we asked for is allowed. We just warn about it and
        # keep the real number. Stage 3 will decide what it means.
        if replies < target_count:
            logging.warning(
                "Journey %s: %d/%d echo replies observed",
                journey.journey_id,
                replies,
                target_count,
            )

        # Store the result for this journey.
        one_result = TrafficResult(
            journey_id=journey.journey_id,
            src_host=journey.src_host,
            dst_addr=journey.dst_addr,
            requested=target_count,
            replies=replies,
            exit_code=proc.returncode,
        )
        results.append(one_result)

    return results