#!/usr/bin/env python3
"""Stage 2 - experiment execution.

Makes the traffic happen against the running lab: docker primitives, lab-prefix
resolution, and ICMPv6 generation. Nothing here reads a packet or judges a
behaviour; it only drives the experiment and reports what it did.
"""

from __future__ import annotations

import json
import logging
import subprocess
from dataclasses import dataclass
from pathlib import Path


class ExperimentError(RuntimeError):
    """Raised when the experiment could not be executed against the lab."""


@dataclass(frozen=True)
class JourneyTraffic:
    """Traffic-generation inputs for one journey."""

    journey_id: str
    src_host: str
    dst_addr: str


@dataclass(frozen=True)
class TrafficResult:
    """What one traffic run actually did - counts only, no verdict.

    Whether the reply count is *acceptable* is not asked here; the numbers are
    recorded and Stage 3 decides what they mean.
    """

    journey_id: str
    src_host: str
    dst_addr: str
    requested: int
    replies: int
    exit_code: int


def run_command(argv: list[str], *, timeout: int = 120, check: bool = True) -> subprocess.CompletedProcess[str]:
    logging.debug("Running command: %s", " ".join(argv))
    proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    if check and proc.returncode != 0:
        raise ExperimentError(
            f"Command failed ({proc.returncode}): {' '.join(argv)}\n"
            f"stdout: {proc.stdout.strip()}\n"
            f"stderr: {proc.stderr.strip()}"
        )
    return proc


def ensure_container_running(container_name: str) -> None:
    proc = run_command(
        ["docker", "inspect", "-f", "{{.State.Running}}", container_name],
        timeout=30,
        check=False,
    )
    if proc.returncode != 0 or proc.stdout.strip() != "true":
        raise ExperimentError(f"Required container is not running: {container_name}")


def derive_lab_prefix(topology: dict, repo_root: Path) -> str:
    """The containerlab name prefix that turns a plan node into a container."""
    topology_name = topology.get("name")
    if not topology_name:
        raise ExperimentError("Unable to derive lab prefix: topology has no name.")

    topology_data_path = repo_root / "topology" / f"clab-{topology_name}" / "topology-data.json"
    if topology_data_path.exists():
        data = json.loads(topology_data_path.read_text(encoding="utf-8"))
        node_values = list((data.get("nodes") or {}).values())
        if node_values:
            longname = node_values[0].get("longname", "")
            shortname = node_values[0].get("shortname", "")
            if longname and shortname and longname.endswith(shortname):
                return longname[: -len(shortname)]
    return f"clab-{topology_name}-"


def generate_traffic(
    lab_prefix: str,
    journeys: list[JourneyTraffic],
    target_count: int,
    interval: float,
) -> list[TrafficResult]:
    """Send ICMPv6 echoes for each journey and record how many came back.

    A run that produced no replies at all is an execution failure - the
    experiment did not happen, so there is nothing to observe - and raises. A
    short count is not: it is recorded as-is for Stage 3 to interpret.
    """
    results: list[TrafficResult] = []
    for journey in journeys:
        container_name = f"{lab_prefix}{journey.src_host}"
        ensure_container_running(container_name)

        logging.info(
            "Generating %d ICMPv6 echo requests for journey %s (%s -> %s)",
            target_count,
            journey.journey_id,
            journey.src_host,
            journey.dst_addr,
        )
        proc = run_command(
            [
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
            ],
            timeout=int(target_count * max(interval + 2, 1) + 30),
            check=False,
        )
        replies = sum(1 for line in proc.stdout.splitlines() if "bytes from" in line)
        if replies == 0:
            raise ExperimentError(
                f"Traffic generation produced no replies for journey {journey.journey_id} "
                f"({journey.src_host} -> {journey.dst_addr}); the experiment did not run."
            )
        if replies < target_count:
            logging.warning(
                "Journey %s: %d/%d echo replies observed", journey.journey_id, replies, target_count
            )

        results.append(
            TrafficResult(
                journey_id=journey.journey_id,
                src_host=journey.src_host,
                dst_addr=journey.dst_addr,
                requested=target_count,
                replies=replies,
                exit_code=proc.returncode,
            )
        )
    return results
