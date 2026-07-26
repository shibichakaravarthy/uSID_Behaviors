#!/usr/bin/env python3

import json
import subprocess
from pathlib import Path

MODULE_DIR = Path(__file__).resolve().parent
REPO_ROOT = MODULE_DIR.parents[1]
PHASE1_COLLECTED_DIR = REPO_ROOT / "scripts" / "phase1" / "collected"
PHASE2_RESULTS_DIR = MODULE_DIR / "results"

# The Phase 1 sections Phase 2 reads. policies.json declares the programs;
# the rest resolve their endpoints and locate their containers.
REQUIRED_SECTIONS = ("experiment", "topology", "routers",
                     "localsids", "policies", "hosts")

# How the lab is reached. Both are conventions of the tooling that built the
# lab, not facts about this particular topology: containerlab names a node's
# container "clab-<topology name>-<node name>", and the containers are run by
# a Docker-compatible runtime.
CONTAINER_RUNTIME = "docker"
CONTAINER_NAME_TEMPLATE = "clab-{topology}-{node}"

# Exit codes reported for failures of the exec itself rather than of the
# command inside the container. They follow shell convention so that callers
# can treat them like any other non-zero result.
EXIT_TIMEOUT = 124
EXIT_UNAVAILABLE = 127


class LabError(RuntimeError):
    """The environment description is missing, unreadable or malformed."""


def load_collected(collected_dir=PHASE1_COLLECTED_DIR) -> dict:
    """Read the Phase 1 environment description.

    Fail-closed: a missing section is a hard error rather than an empty
    default, because an absent input would silently reduce the number of
    programs discovered and look like a lab with fewer programs in it. A
    section that parses but is not an object is rejected for the same
    reason — every reader here expects to look names up in it.
    """
    collected_dir = Path(collected_dir)
    if not collected_dir.is_dir():
        raise LabError(f"no Phase 1 artefact directory: {collected_dir}\n"
                       f"run scripts/phase1/info_collector.py first")

    collected = {}
    for section in REQUIRED_SECTIONS:
        artefact = collected_dir / f"{section}.json"
        if not artefact.is_file():
            raise LabError(f"missing Phase 1 artefact: {artefact}\n"
                           f"run scripts/phase1/info_collector.py first")
        try:
            content = json.loads(artefact.read_text())
        except json.JSONDecodeError as exc:
            raise LabError(f"{artefact} is not valid JSON: {exc}")
        except OSError as exc:
            raise LabError(f"cannot read {artefact}: {exc}")
        if not isinstance(content, dict):
            raise LabError(f"{artefact} should hold a JSON object, "
                           f"found {type(content).__name__}")
        collected[section] = content
    return collected


def container_prefix(collected: dict) -> str:
    """Container name prefix for this lab, from the topology's own name.

    Prepending it to a node name gives the name of that node's container.
    """
    topology_name = collected.get("topology", {}).get("name")
    if not topology_name:
        raise LabError("collected topology.json declares no lab name; "
                       "container names cannot be derived from it")
    return CONTAINER_NAME_TEMPLATE.format(topology=topology_name, node="")


def node_exec(prefix: str, node: str, argv, timeout: int = 30):
    """Run a command in a node's container. Returns (exit_code, output).

    Output is stdout and stderr combined, because callers report what a
    command said as one piece of evidence and diagnostics are as much part
    of that as the result.

    Read-only by contract: callers query state or send ordinary traffic.
    Phase 2 installs nothing and modifies no forwarding state.
    """
    argv = [str(argument) for argument in argv]
    if not argv:
        raise ValueError("argv is empty: no command to run")

    command = [CONTAINER_RUNTIME, "exec", prefix + node] + argv
    try:
        completed = subprocess.run(command, capture_output=True, text=True,
                                   timeout=timeout)
    except subprocess.TimeoutExpired:
        return EXIT_TIMEOUT, f"<no reply from {node} within {timeout}s>"
    except OSError as exc:
        return EXIT_UNAVAILABLE, f"<cannot run {CONTAINER_RUNTIME}: {exc}>"
    return completed.returncode, completed.stdout + completed.stderr


def node_is_running(prefix: str, node: str, timeout: int = 10) -> bool:
    """Whether the node's container exists and accepts commands."""
    exit_code, _ = node_exec(prefix, node, ["true"], timeout=timeout)
    return exit_code == 0
