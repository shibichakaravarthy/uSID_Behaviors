"""Stage 6: passive capture, node state and traffic collection (§4.6).

Ordering matters and is enforced by the caller (``srv6obs.run``), not by this
module: ``install.py`` must have already confirmed the declared program
before any function here runs, so no configuration traffic can fall inside a
capture window. Every function is a collector. None of them parses a packet,
none of them decides whether the run "worked", and none of them reads
``expected/`` — an observation is recorded exactly as the lab produced it.
"""

from __future__ import annotations

import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from srv6obs.lab import (
    container_name,
    copy_from_node,
    image_digest,
    image_of,
    run_in_node,
)

# §4.3's node-level evidence set, plus the interface state §4.3 names among
# the qualification conditions ("interfaces present and up, IPv6 addressing
# correct"). Verbatim output is kept for every one of them, so a later parser
# change can never invalidate an archived run.
NODE_STATE_COMMANDS: list[list[str]] = [
    ["ip", "-6", "route", "show", "table", "all"],
    ["ip", "-6", "rule", "show"],
    ["ip", "-6", "sr", "tunsrc", "show"],
    ["ip", "-6", "sr", "hmac", "show"],
    ["ip", "-d", "link", "show"],
    ["ip", "-6", "addr", "show"],
    ["vtysh", "-c", "show isis neighbor"],
    ["vtysh", "-c", "show segment-routing srv6 locator"],
]

# The capture sidecar. It shares the target node's network namespace rather
# than running inside the node, so observation installs nothing into the router
# under study and the node's own software set is unchanged by being observed
# (§4.1 commitment 4: observation is passive).
CAPTURE_IMAGE = "nicolaka/netshoot"


def _command_label(command: list[str]) -> str:
    return "_".join(part for part in command if not part.startswith("-")).replace(" ", "_")


def collect_node_state(topology_prefix: str, nodes: list[str], destination: str,
                        phase: str, out_dir: Path) -> dict[str, Any]:
    """Collect the fixed command set on every node in *nodes*.

    Writes one ``<label>.txt`` per command (verbatim stdout+stderr) under
    ``out_dir/<node>/`` and returns the same data as a JSON-able structure.
    """
    commands = list(NODE_STATE_COMMANDS) + [["ip", "-6", "route", "get", destination]]
    report: dict[str, Any] = {"phase": phase, "nodes": {}}
    for node in nodes:
        container = container_name(topology_prefix, node)
        node_dir = out_dir / node
        node_dir.mkdir(parents=True, exist_ok=True)
        node_report = []
        for command in commands:
            result = run_in_node(container, command, check=False, timeout=15)
            label = _command_label(command)
            (node_dir / f"{label}.txt").write_text(
                f"$ {' '.join(command)}\n"
                f"# returncode: {result.returncode}\n"
                f"{result.stdout}"
                f"{result.stderr}"
            )
            node_report.append(result.as_record())
        report["nodes"][node] = node_report
    return report


@dataclass
class CaptureHandle:
    node: str
    target_container: str
    sidecar: str
    interface: str
    remote_path: str
    start_time: str


class CaptureError(RuntimeError):
    """A planned capture point produced no capture."""


def start_capture(topology_prefix: str, node: str, interface: str, run_id: str) -> CaptureHandle:
    """Start a capture sidecar sharing *node*'s network namespace.

    The sidecar is a separate container run with ``--network container:<node>``,
    so it sees exactly the interfaces the node sees while installing nothing
    into the node itself. Capture is unfiltered (``-s 0``): every frame the
    interface carries is written, so the pcap remains the authoritative raw
    evidence and no selection decision is baked into it (RULES 12).
    """
    target = container_name(topology_prefix, node)
    sidecar = f"srv6obs-cap-{run_id}-{node}-{interface}".lower()
    remote_path = "/capture.pcap"
    subprocess.run(["docker", "rm", "-f", sidecar], capture_output=True, text=True)
    started = subprocess.run(
        ["docker", "run", "-d", "--name", sidecar, "--network", f"container:{target}",
         CAPTURE_IMAGE, "tcpdump", "-i", interface, "-s", "0", "-U", "--immediate-mode",
         "-w", remote_path],
        capture_output=True, text=True,
    )
    if started.returncode != 0:
        raise CaptureError(
            f"could not start a capture sidecar on {node}:{interface}: {started.stderr.strip()}"
        )
    return CaptureHandle(
        node=node, target_container=target, sidecar=sidecar, interface=interface,
        remote_path=remote_path,
        start_time=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    )


def start_captures(topology_prefix: str, points: list[dict[str, Any]], run_id: str,
                    settle_seconds: float = 2.0) -> list[CaptureHandle]:
    """Start every planned capture point, then let them all attach.

    All sidecars are started before the settle wait so the observation window
    is common to every point; a capture that starts after traffic has begun
    would silently under-report at that point.
    """
    handles = [start_capture(topology_prefix, p["node"], p["interface"], run_id) for p in points]
    time.sleep(settle_seconds)
    return handles


def stop_capture(handle: CaptureHandle, captures_dir: Path) -> dict[str, Any]:
    """Stop one sidecar, copy its pcap out, and report capture metadata."""
    subprocess.run(["docker", "kill", "-s", "INT", handle.sidecar], capture_output=True, text=True)
    for _ in range(20):
        state = subprocess.run(
            ["docker", "inspect", "-f", "{{.State.Running}}", handle.sidecar],
            capture_output=True, text=True,
        )
        if state.stdout.strip() != "true":
            break
        time.sleep(0.25)
    stop_time = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    logs = subprocess.run(["docker", "logs", handle.sidecar], capture_output=True, text=True)

    captures_dir.mkdir(parents=True, exist_ok=True)
    local_path = captures_dir / f"{handle.node}_{handle.interface}.pcap"
    copy_from_node(handle.sidecar, handle.remote_path, local_path)
    subprocess.run(["docker", "rm", "-f", handle.sidecar], capture_output=True, text=True)

    if not local_path.is_file() or local_path.stat().st_size == 0:
        raise CaptureError(
            f"planned capture point {handle.node}:{handle.interface} produced no capture file"
        )

    return {
        "node": handle.node,
        "container": handle.target_container,
        "sidecar_container": handle.sidecar,
        "sidecar_image": CAPTURE_IMAGE,
        "interface": handle.interface,
        "file": str(local_path.relative_to(captures_dir.parent.parent)),
        "start_time": handle.start_time,
        "stop_time": stop_time,
        "snaplen": 0,
        "filter": None,
        "size_bytes": local_path.stat().st_size,
        "tcpdump_stderr": (logs.stderr or "") + (logs.stdout or ""),
    }


def stop_captures(handles: list[CaptureHandle], captures_dir: Path) -> list[dict[str, Any]]:
    """Stop every sidecar and copy every pcap out.

    Every handle is stopped even if one of them fails, so no sidecar is left
    running against the lab; the first failure is then raised.
    """
    metadata: list[dict[str, Any]] = []
    failures: list[Exception] = []
    for handle in handles:
        try:
            metadata.append(stop_capture(handle, captures_dir))
        except Exception as exc:  # noqa: BLE001 - collected and re-raised below
            failures.append(exc)
            subprocess.run(["docker", "rm", "-f", handle.sidecar], capture_output=True, text=True)
    if failures:
        raise failures[0]
    return metadata


def generate_traffic(topology_prefix: str, source_node: str, destination: str,
                      traffic: dict[str, Any]) -> dict[str, Any]:
    """Send the declared probe traffic from *source_node* to *destination*.

    Records what was sent and the binary delivery outcome only. Nothing here
    is read by verification (ARCHITECTURE.md §1.2) — the record exists so the
    archived run states what was attempted.
    """
    container = container_name(topology_prefix, source_node)
    count = str(traffic.get("count", 1))
    interval = str(traffic.get("interval_seconds", 1))
    payload = str(traffic.get("payload_bytes", 56))
    command = ["ping", "-6", "-c", count, "-i", interval, "-s", payload, "-W", "5", destination]
    start_time = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    result = run_in_node(container, command, check=False, timeout=60 + int(count) * 2)
    stop_time = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    return {
        "schema": "traffic-record-v1",
        "source_node": source_node,
        "container": container,
        "destination": destination,
        "protocol": traffic.get("protocol", "icmpv6-echo"),
        "command": command,
        "start_time": start_time,
        "stop_time": stop_time,
        "returncode": result.returncode,
        "stdout": result.stdout,
        "stderr": result.stderr,
    }


def collect_environment(topology_prefix: str, nodes: list[str]) -> dict[str, Any]:
    """Host and container versions, recorded, never compared against anything."""
    host = subprocess.run(["uname", "-a"], capture_output=True, text=True)
    kernel_release = subprocess.run(["uname", "-r"], capture_output=True, text=True)
    per_node = {}
    for node in nodes:
        container = container_name(topology_prefix, node)
        frr_version = run_in_node(container, ["vtysh", "-c", "show version"], check=False, timeout=10)
        iproute_version = run_in_node(container, ["ip", "-V"], check=False, timeout=10)
        os_release = run_in_node(container, ["cat", "/etc/os-release"], check=False, timeout=10)
        try:
            image, digest = image_of(container), image_digest(container)
        except subprocess.CalledProcessError:
            image, digest = None, None
        per_node[node] = {
            "container": container,
            # §4.10.3 accepts a result only when software versions were recorded,
            # and ARCHITECTURE.md §4 names the container image digest among them:
            # the image *tag* can be rebuilt in place, so only the digest states
            # which build actually ran.
            "image": image,
            "image_digest": digest,
            "frr_version": frr_version.stdout.splitlines()[0] if frr_version.stdout else None,
            "iproute2_version": iproute_version.stdout.strip() or iproute_version.stderr.strip(),
            "os_release": os_release.stdout,
        }
    capture_image = subprocess.run(
        ["docker", "image", "inspect", "-f", "{{.Id}}", CAPTURE_IMAGE],
        capture_output=True, text=True,
    )
    return {
        "schema": "environment-v1",
        "host": host.stdout.strip(),
        "kernel_release": kernel_release.stdout.strip(),
        "capture_tooling": {
            "image": CAPTURE_IMAGE,
            "image_digest": capture_image.stdout.strip() or None,
            "method": (
                "a sidecar container sharing each observed node's network namespace; nothing is "
                "installed into the observed node"
            ),
        },
        "nodes": per_node,
    }


def main() -> None:
    raise NotImplementedError(
        "observe.py has no standalone CLI; it is called from srv6obs.run as part of one run"
    )


if __name__ == "__main__":
    main()

