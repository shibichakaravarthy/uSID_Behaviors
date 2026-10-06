"""Shared Containerlab and node command execution helpers.

Every function here either runs a command inside a running lab container
(``docker exec``) or copies a file out of one (``docker cp``). Nothing here
decides what the command output means; that belongs to a later stage.
"""

from __future__ import annotations

import subprocess
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path


class NodeCommandError(RuntimeError):
    """A command issued to a lab node did not complete as expected."""

    def __init__(self, container: str, command: list[str], returncode: int,
                 stdout: str, stderr: str):
        super().__init__(
            f"{container}: {' '.join(command)!r} exited {returncode}: {stderr.strip()}"
        )
        self.container = container
        self.command = command
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


@dataclass(frozen=True)
class CommandResult:
    container: str
    command: list[str]
    returncode: int
    stdout: str
    stderr: str

    def as_record(self) -> dict:
        return {
            "container": self.container,
            "command": self.command,
            "returncode": self.returncode,
            "stdout": self.stdout,
            "stderr": self.stderr,
        }


def container_name(topology_prefix: str, node: str) -> str:
    """The Containerlab container name for *node* in the deployed *topology_prefix* lab."""
    return f"clab-{topology_prefix}-{node}"


def node_is_running(container: str) -> bool:
    proc = subprocess.run(
        ["docker", "inspect", "-f", "{{.State.Running}}", container],
        capture_output=True, text=True,
    )
    return proc.returncode == 0 and proc.stdout.strip() == "true"


def run_in_node(container: str, command: list[str], check: bool = True,
                 timeout: float | None = 30) -> CommandResult:
    """Run *command* inside *container* via ``docker exec`` and return its result."""
    proc = subprocess.run(
        ["docker", "exec", container, *command],
        capture_output=True, text=True, timeout=timeout,
    )
    result = CommandResult(container, command, proc.returncode, proc.stdout, proc.stderr)
    if check and proc.returncode != 0:
        raise NodeCommandError(container, command, proc.returncode, proc.stdout, proc.stderr)
    return result


def delete_routes(container: str, prefixes: Iterable[str],
                  timeout: float | None = 60) -> CommandResult | None:
    """Best-effort removal of *prefixes* from *container* in one ``ip -batch`` pass.

    One ``docker exec`` per node rather than one per prefix: a full sweep names
    every SID the allocation can produce, and issuing those one at a time is
    thousands of execs whose accumulated load is what pushed a single call past
    its timeout. ``-force`` keeps the batch running past the ``No such process``
    a prefix that was never installed answers with, which is the ordinary case
    for a sweep. Returns ``None`` if there was nothing to delete, or if the pass
    timed out - removal is best effort, and a leftover route is caught by the
    read-back verification rather than by this call.
    """
    script = "".join(f"route del {prefix}\n" for prefix in prefixes)
    if not script:
        return None
    command = ["ip", "-6", "-force", "-batch", "-"]
    try:
        proc = subprocess.run(
            ["docker", "exec", "-i", container, *command],
            input=script, capture_output=True, text=True, timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return None
    return CommandResult(container, command, proc.returncode, proc.stdout, proc.stderr)


def run_in_node_background(container: str, command: list[str]) -> subprocess.Popen:
    """Run *command* inside *container* via ``docker exec`` in the background and return the Popen object."""
    return subprocess.Popen(
        ["docker", "exec", container, *command],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    )


def copy_from_node(container: str, remote_path: str, local_path: Path) -> None:
    """``docker cp`` *remote_path* out of *container* to *local_path* on the host."""
    subprocess.run(
        ["docker", "cp", f"{container}:{remote_path}", str(local_path)],
        check=True, capture_output=True, text=True,
    )


def image_of(container: str) -> str:
    proc = subprocess.run(
        ["docker", "inspect", "-f", "{{.Config.Image}}", container],
        capture_output=True, text=True, check=True,
    )
    return proc.stdout.strip()


def image_digest(container: str) -> str:
    proc = subprocess.run(
        ["docker", "inspect", "-f", "{{index .Image}}", container],
        capture_output=True, text=True, check=True,
    )
    return proc.stdout.strip()

