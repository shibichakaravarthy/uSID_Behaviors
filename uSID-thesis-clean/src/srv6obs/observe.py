"""Stage 6: passive capture, node state and traffic collection (§4.6).

Ordering matters and is enforced by the caller (``srv6obs.run``), not by this
module: ``install.py`` must have already confirmed the declared program
before any function here runs, so no configuration traffic can fall inside a
capture window. Every function is a collector. None of them parses a packet,
none of them decides whether the run "worked", and none of them reads
``expected/`` — an observation is recorded exactly as the lab produced it.
"""

from __future__ import annotations

import concurrent.futures
import json
import re
import struct
import subprocess
import time
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from srv6obs import probe
from srv6obs.evidence import sha256_bytes, sha256_file
from srv6obs.lab import (
    container_name,
    copy_from_node,
    image_digest,
    image_of,
    run_in_node,
)

#: How many sidecars are started, confirmed or stopped at once. The capture
#: scope is now every interface of every SR-capable node -- 50 points in this
#: laboratory -- and starting those one after another would leave the first
#: capture running for the better part of a minute before the last one attached.
#: The window is common to every point only if they are opened together.
CAPTURE_CONCURRENCY = 16

#: How long a sidecar has to report that its tcpdump is listening before the
#: run is abandoned. A capture that has not attached cannot be made to have
#: been running, so this is a hard stop rather than a warning.
CAPTURE_READY_TIMEOUT_SECONDS = 90.0

#: How long the sender keeps listening after the last request, for replies still
#: in flight. Replaces ping's ``-W``; a reply that arrives later is not counted,
#: and the un-answered sequence is reported as un-answered rather than dropped.
PROBE_FINAL_WAIT_SECONDS = 5.0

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


# ---------------------------------------------------------------------------
# Interface facts, read from the lab before the window opens
# ---------------------------------------------------------------------------

_LINK_LINE = re.compile(r"^(\d+):\s+(\S+?)(?:@\S+)?:\s+<([^>]*)>")
_LINK_STATE = re.compile(r"\bstate\s+(\S+)")
_LINK_MAC = re.compile(r"link/ether\s+([0-9a-fA-F:]{17})")


def interface_facts(topology_prefix: str, node: str, interface: str) -> dict[str, Any]:
    """What the lab says about one interface, immediately before it is captured.

    Recorded rather than assumed: the manifest must state the interface index,
    operational state, MAC and addresses that were true when the capture opened,
    because those are what a later stage resolves observation direction against.
    A field the lab does not give back is recorded as ``None`` and never filled
    in from the topology declaration -- the declaration is a separate source and
    conflating the two would hide a disagreement between them.
    """
    container = container_name(topology_prefix, node)
    link = run_in_node(container, ["ip", "-o", "link", "show", interface],
                       check=False, timeout=10)
    addr = run_in_node(container, ["ip", "-6", "-o", "addr", "show", "dev", interface],
                       check=False, timeout=10)
    facts: dict[str, Any] = {
        "present": link.returncode == 0,
        "interface_index": None,
        "operational_state": None,
        "mac_address": None,
        "ipv6_addresses": [],
        "source": f"ip -o link show {interface} / ip -6 -o addr show dev {interface}",
    }
    if link.returncode == 0:
        header = _LINK_LINE.match(link.stdout.strip())
        if header:
            facts["interface_index"] = int(header.group(1))
        state = _LINK_STATE.search(link.stdout)
        if state:
            facts["operational_state"] = state.group(1)
        mac = _LINK_MAC.search(link.stdout)
        if mac:
            facts["mac_address"] = mac.group(1).lower()
    for line in addr.stdout.splitlines():
        parts = line.split()
        if "inet6" in parts:
            facts["ipv6_addresses"].append(parts[parts.index("inet6") + 1])
    return facts


def discover_interface_facts(topology_prefix: str,
                             points: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """``{"node:interface": facts}`` for every planned capture point."""
    keys = [(p["node"], p["interface"]) for p in points]
    with concurrent.futures.ThreadPoolExecutor(max_workers=CAPTURE_CONCURRENCY) as pool:
        results = list(pool.map(
            lambda key: interface_facts(topology_prefix, key[0], key[1]), keys
        ))
    return {f"{node}:{interface}": facts for (node, interface), facts in zip(keys, results)}


# ---------------------------------------------------------------------------
# Reading a capture file back
# ---------------------------------------------------------------------------

_PCAP_MAGICS = {
    0xA1B2C3D4: ("big", "microseconds"),
    0xD4C3B2A1: ("little", "microseconds"),
    0xA1B23C4D: ("big", "nanoseconds"),
    0x4D3CB2A1: ("little", "nanoseconds"),
}


def pcap_packet_count(path: Path) -> dict[str, Any]:
    """Count the records in a classic pcap file by walking its record headers.

    Deliberately independent of the packet dissectors in ``extract.py``: this is
    the count the *file* carries, used to state how much evidence a capture
    point produced and whether the file can be read at all. It parses no packet
    and interprets nothing. A truncated file is reported as truncated with the
    records that were readable, not as an error, because a partially written
    capture is still evidence of what it did record.
    """
    report: dict[str, Any] = {
        "readable": False, "packet_count": None, "byte_order": None,
        "timestamp_resolution": None, "snaplen_recorded": None,
        "link_type": None, "truncated": False, "error": None,
    }
    try:
        with path.open("rb") as handle:
            header = handle.read(24)
            if len(header) < 24:
                report["error"] = "file is shorter than a pcap file header"
                return report
            magic = struct.unpack(">I", header[0:4])[0]
            if magic not in _PCAP_MAGICS:
                report["error"] = f"unrecognised pcap magic 0x{magic:08x}"
                return report
            byte_order, resolution = _PCAP_MAGICS[magic]
            prefix = ">" if byte_order == "big" else "<"
            _, _, _, _, snaplen, link_type = struct.unpack(prefix + "HHiIII", header[4:24])
            report.update({
                "byte_order": byte_order, "timestamp_resolution": resolution,
                "snaplen_recorded": snaplen, "link_type": link_type,
            })
            count = 0
            while True:
                record = handle.read(16)
                if not record:
                    break
                if len(record) < 16:
                    report["truncated"] = True
                    break
                _, _, captured_length, _ = struct.unpack(prefix + "IIII", record)
                skipped = handle.seek(captured_length, 1)
                if skipped is None:  # pragma: no cover - seek always returns on a real file
                    break
                count += 1
            report["readable"] = True
            report["packet_count"] = count
    except OSError as error:
        report["error"] = f"{type(error).__name__}: {error}"
    return report


# ---------------------------------------------------------------------------
# The capture sidecars
# ---------------------------------------------------------------------------

_TCPDUMP_COUNTS = {
    "packets_captured": re.compile(r"(\d+)\s+packets captured"),
    "packets_received_by_filter": re.compile(r"(\d+)\s+packets received by filter"),
    "packets_dropped_by_kernel": re.compile(r"(\d+)\s+packets dropped by kernel"),
    "packets_dropped_by_interface": re.compile(r"(\d+)\s+packets dropped by interface"),
}


@dataclass
class CaptureHandle:
    node: str
    target_container: str
    sidecar: str
    interface: str
    remote_path: str
    start_time: str
    #: Wall-clock epoch at which ``docker run`` returned for this sidecar.
    start_epoch: float = 0.0
    #: The exact argv, stored so the manifest states the command rather than a
    #: description of it.
    command: list[str] = field(default_factory=list)
    #: When tcpdump reported that it was listening on this interface. ``None``
    #: until the readiness barrier confirms it.
    ready_time: str | None = None
    ready_epoch: float | None = None
    #: What the lab said about the interface just before the capture opened.
    interface_facts: dict[str, Any] = field(default_factory=dict)
    #: Per-point annotation carried through from the capture plan.
    point: dict[str, Any] = field(default_factory=dict)


class CaptureError(RuntimeError):
    """A planned capture point produced no capture."""


def start_capture(topology_prefix: str, node: str, interface: str, run_id: str) -> CaptureHandle:
    """Start a capture sidecar sharing *node*'s network namespace.

    The sidecar is a separate container run with ``--network container:<node>``,
    so it sees exactly the interfaces the node sees while installing nothing
    into the node itself. Capture is unfiltered (``-s 0``, no filter expression):
    every frame the interface carries is written, so the pcap remains the
    authoritative raw evidence and no selection decision is baked into it
    (RULE 10 -- the expected model must not determine what is retained).
    """
    target = container_name(topology_prefix, node)
    sidecar = f"srv6obs-cap-{run_id}-{node}-{interface}".lower()
    remote_path = "/capture.pcap"
    command = [
        "docker", "run", "-d", "--name", sidecar, "--network", f"container:{target}",
        CAPTURE_IMAGE, "tcpdump", "-i", interface, "-s", "0", "-U", "--immediate-mode",
        "-w", remote_path,
    ]
    subprocess.run(["docker", "rm", "-f", sidecar], capture_output=True, text=True)
    started = subprocess.run(command, capture_output=True, text=True)
    if started.returncode != 0:
        raise CaptureError(
            f"could not start a capture sidecar on {node}:{interface}: {started.stderr.strip()}"
        )
    return CaptureHandle(
        node=node, target_container=target, sidecar=sidecar, interface=interface,
        remote_path=remote_path,
        start_time=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        start_epoch=time.time(),
        command=command,
    )


def _sidecar_logs(sidecar: str) -> str:
    logs = subprocess.run(["docker", "logs", sidecar], capture_output=True, text=True)
    return (logs.stdout or "") + (logs.stderr or "")


def _is_listening(logs: str, interface: str) -> bool:
    """Whether tcpdump has announced that it is capturing on *interface*.

    tcpdump writes ``listening on <if>, link-type ...`` to stderr once the
    capture handle is open and activated -- that is, once frames on that
    interface are being written. It is the only self-reported signal that the
    capture is actually running, as opposed to the container merely existing.
    """
    return f"listening on {interface}" in logs


def confirm_captures_running(handles: list[CaptureHandle],
                             timeout: float = CAPTURE_READY_TIMEOUT_SECONDS
                             ) -> dict[str, Any]:
    """Block until every sidecar reports its tcpdump listening, or fail.

    This is the capture-start barrier. Traffic must not be generated until it
    returns: a capture that attaches after the first probe under-reports at that
    point without saying so, and multi-point correlation would then read a
    late-attaching interface as an interface the packet did not cross.

    A sidecar that exits, or that never announces itself within *timeout*, is a
    hard failure. There is no way to make a capture have been running after the
    fact, so the alternative -- proceeding and recording the gap -- would put a
    known-incomplete evidence set into the dataset.
    """
    pending = {handle.sidecar: handle for handle in handles}
    deadline = time.monotonic() + timeout
    failures: list[dict[str, Any]] = []
    while pending and time.monotonic() < deadline:
        for sidecar, handle in list(pending.items()):
            logs = _sidecar_logs(sidecar)
            if _is_listening(logs, handle.interface):
                handle.ready_time = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                handle.ready_epoch = time.time()
                del pending[sidecar]
                continue
            state = subprocess.run(
                ["docker", "inspect", "-f", "{{.State.Running}}", sidecar],
                capture_output=True, text=True,
            )
            if state.stdout.strip() != "true":
                failures.append({
                    "node": handle.node, "interface": handle.interface,
                    "sidecar": sidecar, "reason": "the capture sidecar exited before "
                                                  "tcpdump reported it was listening",
                    "logs": logs.strip(),
                })
                del pending[sidecar]
        if pending:
            time.sleep(0.25)

    for handle in pending.values():
        failures.append({
            "node": handle.node, "interface": handle.interface,
            "sidecar": handle.sidecar,
            "reason": f"tcpdump did not report listening within {timeout:.0f}s",
            "logs": _sidecar_logs(handle.sidecar).strip(),
        })

    ready = [h for h in handles if h.ready_epoch is not None]
    barrier = {
        "schema": "capture-start-barrier-v1",
        "points_planned": len(handles),
        "points_confirmed_running": len(ready),
        "points_not_confirmed": failures,
        # The instant after which every capture point was demonstrably running.
        # Every probe is generated after this, so no probe can predate a capture.
        "barrier_time": (
            time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(max(h.ready_epoch for h in ready)))
            if ready else None
        ),
        "barrier_epoch": max((h.ready_epoch for h in ready), default=None),
        "first_capture_started_epoch": min((h.start_epoch for h in handles), default=None),
        "spread_seconds": (
            round(max(h.ready_epoch for h in ready) - min(h.start_epoch for h in handles), 3)
            if ready else None
        ),
        "confirmation_method": (
            "each sidecar's tcpdump announced 'listening on <interface>' on its own "
            "stderr, read back with docker logs; the container merely existing is not "
            "treated as evidence that the capture had attached"
        ),
    }
    if failures:
        names = ", ".join(f"{f['node']}:{f['interface']}" for f in failures)
        raise CaptureError(
            f"{len(failures)} of {len(handles)} planned capture point(s) were not confirmed "
            f"running before traffic: {names}. No traffic was generated."
        )
    return barrier


def start_captures(topology_prefix: str, points: list[dict[str, Any]], run_id: str,
                    settle_seconds: float = 2.0
                    ) -> tuple[list[CaptureHandle], dict[str, Any]]:
    """Start every planned capture point and confirm all of them are running.

    Returns the handles and the capture-start barrier record. The sidecars are
    started concurrently so that the window is common to every point rather than
    opening across the length of a serial loop, and the barrier is only reported
    once every one of them has said it is listening.
    """
    with concurrent.futures.ThreadPoolExecutor(max_workers=CAPTURE_CONCURRENCY) as pool:
        futures = [
            pool.submit(start_capture, topology_prefix, p["node"], p["interface"], run_id)
            for p in points
        ]
        handles: list[CaptureHandle] = []
        errors: list[BaseException] = []
        for future in futures:
            try:
                handles.append(future.result())
            except BaseException as error:  # noqa: BLE001 - collected, then re-raised
                errors.append(error)
    if errors:
        # Any sidecar that did start must not be left attached to the lab.
        for handle in handles:
            subprocess.run(["docker", "rm", "-f", handle.sidecar], capture_output=True, text=True)
        raise errors[0]

    by_point = {(p["node"], p["interface"]): p for p in points}
    for handle in handles:
        handle.point = by_point.get((handle.node, handle.interface), {})

    barrier = confirm_captures_running(handles)
    # A short settle beyond the barrier: tcpdump announces itself as it activates
    # the handle, and this leaves no doubt that the first frame after it is seen.
    time.sleep(settle_seconds)
    barrier["settle_seconds_after_barrier"] = settle_seconds
    return handles, barrier


def stop_capture(handle: CaptureHandle, captures_dir: Path) -> dict[str, Any]:
    """Stop one sidecar, copy its pcap out, and report the capture's metadata.

    Every §5 field is either read from the lab or recorded as ``None``. Nothing
    is inferred: a capture that produced no packets reports zero packets, which
    is an observation, and a file that cannot be read reports why.
    """
    subprocess.run(["docker", "kill", "-s", "INT", handle.sidecar], capture_output=True, text=True)
    for _ in range(40):
        state = subprocess.run(
            ["docker", "inspect", "-f", "{{.State.Running}}", handle.sidecar],
            capture_output=True, text=True,
        )
        if state.stdout.strip() != "true":
            break
        time.sleep(0.25)
    stop_time = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    stop_epoch = time.time()
    logs = _sidecar_logs(handle.sidecar)

    captures_dir.mkdir(parents=True, exist_ok=True)
    local_path = captures_dir / f"{handle.node}_{handle.interface}.pcap"
    copy_from_node(handle.sidecar, handle.remote_path, local_path)
    subprocess.run(["docker", "rm", "-f", handle.sidecar], capture_output=True, text=True)

    if not local_path.is_file():
        raise CaptureError(
            f"planned capture point {handle.node}:{handle.interface} produced no capture file"
        )

    counts: dict[str, Any] = {name: None for name in _TCPDUMP_COUNTS}
    for name, pattern in _TCPDUMP_COUNTS.items():
        match = pattern.search(logs)
        if match:
            counts[name] = int(match.group(1))

    file_report = pcap_packet_count(local_path)
    point = handle.point or {}
    return {
        # -- identity ------------------------------------------------------
        "node": handle.node,
        "container": handle.target_container,
        "interface": handle.interface,
        "interface_index": handle.interface_facts.get("interface_index"),
        "interface_role": point.get("interface_role"),
        "interface_role_reason": point.get("interface_role_reason"),
        "policy_relation": point.get("policy_relation"),
        "selected_by": point.get("selected_by"),
        "selection_rationale": point.get("rationale"),
        # -- the interface, as the lab reported it before the window opened --
        "interface_operational_state": handle.interface_facts.get("operational_state"),
        "interface_mac": handle.interface_facts.get("mac_address"),
        "local_ipv6_addresses": handle.interface_facts.get("ipv6_addresses") or [],
        "peer_node": point.get("peer_node"),
        "peer_interface": point.get("peer_interface"),
        "peer_source": (
            "declared in the topology file; not read from the lab" if point.get("peer_node")
            else None
        ),
        # -- the capture itself --------------------------------------------
        "sidecar_container": handle.sidecar,
        "sidecar_image": CAPTURE_IMAGE,
        "tool": "tcpdump",
        "capture_command": handle.command,
        "snaplen": 0,
        "filter": None,
        "filter_note": (
            "no capture filter and no snap length: the raw pcap is the authoritative "
            "evidence and nothing about the expected program decides what it retains"
        ),
        "file": str(local_path.relative_to(captures_dir.parent.parent)),
        "file_sha256": sha256_file(local_path),
        "size_bytes": local_path.stat().st_size,
        # -- timing ---------------------------------------------------------
        "start_time": handle.start_time,
        "start_epoch": handle.start_epoch,
        "listening_confirmed_time": handle.ready_time,
        "listening_confirmed_epoch": handle.ready_epoch,
        "stop_time": stop_time,
        "stop_epoch": stop_epoch,
        # -- what came out --------------------------------------------------
        "packet_count": file_report["packet_count"],
        "file_readable": file_report["readable"],
        "file_truncated": file_report["truncated"],
        "file_read_error": file_report["error"],
        "pcap_link_type": file_report["link_type"],
        "pcap_timestamp_resolution": file_report["timestamp_resolution"],
        "tcpdump_counts": counts,
        "tcpdump_stderr": logs,
    }


def stop_captures(handles: list[CaptureHandle], captures_dir: Path) -> list[dict[str, Any]]:
    """Stop every sidecar and copy every pcap out.

    Every handle is stopped even if one of them fails, so no sidecar is left
    running against the lab; the first failure is then raised. Stopping runs
    concurrently for the same reason starting does -- fifty serial stops would
    leave the last interface capturing long after the first stopped, and the
    windows would no longer be comparable.
    """
    metadata: list[dict[str, Any]] = []
    failures: list[Exception] = []

    def stop_one(handle: CaptureHandle) -> dict[str, Any] | Exception:
        try:
            return stop_capture(handle, captures_dir)
        except Exception as exc:  # noqa: BLE001 - collected and re-raised below
            subprocess.run(["docker", "rm", "-f", handle.sidecar], capture_output=True, text=True)
            return exc

    with concurrent.futures.ThreadPoolExecutor(max_workers=CAPTURE_CONCURRENCY) as pool:
        for outcome in pool.map(stop_one, handles):
            if isinstance(outcome, Exception):
                failures.append(outcome)
            else:
                metadata.append(outcome)
    if failures:
        raise failures[0]
    return sorted(metadata, key=lambda record: (record["node"], record["interface"]))


# ---------------------------------------------------------------------------
# The capture manifest
# ---------------------------------------------------------------------------

def capture_tool_version(image: str = CAPTURE_IMAGE) -> dict[str, Any]:
    """The tcpdump and libpcap build the sidecar image carries.

    Read from the image itself rather than named in a constant, so the manifest
    states the tool that actually ran and a rebuilt image cannot silently change
    what an archived run claims.
    """
    result = subprocess.run(
        ["docker", "run", "--rm", "--entrypoint", "tcpdump", image, "--version"],
        capture_output=True, text=True,
    )
    text = ((result.stdout or "") + (result.stderr or "")).strip()
    first = text.splitlines()[0] if text else None
    libpcap = next((line.strip() for line in text.splitlines() if "libpcap" in line), None)
    return {"tool": "tcpdump", "version": first, "libpcap": libpcap, "raw": text or None}


def build_capture_manifest(experiment: str, run_document: dict[str, Any],
                           scope: dict[str, Any] | None,
                           interface_facts: dict[str, dict[str, Any]],
                           barrier: dict[str, Any],
                           captures: list[dict[str, Any]],
                           provenance: dict[str, Any]) -> dict[str, Any]:
    """The authoritative record of what was captured, where, when and how.

    One record per capture file, carrying every field §5 names. A field the lab
    did not give back is ``None``; nothing here is filled in from the topology
    declaration or from the expected program. This file, not the pcap directory
    listing, is what later stages enumerate -- so a capture that was planned and
    did not appear is visible as an absence from a list that says what was
    planned, rather than as a file nobody looked for.
    """
    return {
        "schema": "capture-manifest-v1",
        "experiment": experiment,
        "policy": run_document["policy_id"],
        "representation": run_document["representation"],
        "run_id": run_document["run_id"],
        "run_number": run_document["run_number"],
        "repetition": run_document.get("repetition"),
        "lab_name": run_document["lab_name"],
        "capture_mode": run_document.get("capture_mode"),
        "selection_rule": (scope or {}).get("selection_rule"),
        "capture_scope": scope,
        "capture_tool": capture_tool_version(),
        "sidecar_image": CAPTURE_IMAGE,
        "capture_method": (
            "one tcpdump per interface, in a sidecar container sharing the observed "
            "node's network namespace; nothing is installed into the observed node"
        ),
        "clock": {
            "source": "the container host's clock, shared by every container in the lab",
            "note": (
                "every capture point runs on one host, so packet timestamps across "
                "points are already on a common clock and no offset is applied. Raw "
                "pcap timestamps are never modified; any normalisation happens only in "
                "a derived dataset."
            ),
            "host": provenance.get("host"),
            "kernel_release": provenance.get("kernel_release"),
        },
        "provenance": provenance,
        "capture_start_barrier": barrier,
        "interface_facts_note": (
            "read from the lab immediately before the capture window opened, with "
            "ip -o link show and ip -6 -o addr show"
        ),
        "captures": [
            dict(record, interface_facts=interface_facts.get(
                f"{record['node']}:{record['interface']}", {}))
            for record in captures
        ],
    }


#: The probe sender, run inside the source node.
#:
#: It is deliberately the dumbest component in the chain: it is handed the exact
#: payload bytes to put on the wire, already encoded by ``srv6obs.probe`` on the
#: host, and it neither builds nor interprets a fingerprint. There is therefore
#: no second copy of the wire format that could drift from the first, and what
#: the manifest says was sent is byte-for-byte what the socket wrote.
#:
#: Why not ``ping``. iputils fills its payload with a struct timeval followed by
#: a fixed pattern, and ``-p`` can override only 16 bytes of it. That payload is
#: neither deterministic across runs nor able to carry a per-packet identity, so
#: a captured frame could be tied back to its run only by timestamp proximity --
#: exactly the correlation this project refuses to make (probe.py, "what is not
#: in the payload").
#:
#: Why a raw socket. A SOCK_DGRAM ICMPv6 socket lets the kernel choose the echo
#: identifier, so the run could not state in advance what it would be. With
#: SOCK_RAW the identifier and sequence are ours; the kernel still computes the
#: ICMPv6 checksum for IPPROTO_ICMPV6 sockets, which is why the checksum field
#: is transmitted as zero here.
#:
#: Nothing is installed into the node: the script is fed to the interpreter that
#: is already in the image, over stdin, and no file is written.
PROBE_GENERATOR_SOURCE = r"""
import json, select, socket, struct, sys, time

ECHO_REQUEST, ECHO_REPLY = 128, 129
spec = json.load(sys.stdin)

sock = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
sock.setblocking(False)
if spec.get("source_address"):
    sock.bind((spec["source_address"], 0))

identifier = spec["identifier"]
interval = float(spec["interval_seconds"])
destination = spec["destination"]

sent, replies, errors = [], [], []
pending = {}


def drain(deadline):
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return
        ready, _, _ = select.select([sock], [], [], remaining)
        if not ready:
            return
        try:
            data, peer = sock.recvfrom(65535)
        except OSError as exc:
            errors.append("recvfrom: %s" % exc)
            return
        received_monotonic, received_epoch = time.monotonic(), time.time()
        if len(data) < 8:
            continue
        icmp_type, code, _checksum, reply_id, reply_seq = struct.unpack("!BBHHH", data[:8])
        if icmp_type != ECHO_REPLY or reply_id != identifier:
            continue
        start = pending.pop(reply_seq, None)
        replies.append({
            "icmp_sequence": reply_seq,
            "identifier": reply_id,
            "code": code,
            "from": peer[0],
            "received_epoch": received_epoch,
            "rtt_ms": None if start is None else (received_monotonic - start) * 1000.0,
            "payload_hex": data[8:].hex(),
        })


for entry in spec["packets"]:
    payload = bytes.fromhex(entry["payload_hex"])
    icmp_sequence = entry["sequence"] & 0xFFFF
    # checksum transmitted as zero: the kernel computes it for IPPROTO_ICMPV6
    header = struct.pack("!BBHHH", ECHO_REQUEST, 0, 0, identifier, icmp_sequence)
    frame = header + payload
    scheduled = time.monotonic()
    try:
        pending[icmp_sequence] = scheduled
        written = sock.sendto(frame, (destination, 0, 0, 0))
        sent.append({
            "sequence": entry["sequence"],
            "icmp_sequence": icmp_sequence,
            "packet_id": entry["packet_id"],
            "sent_epoch": time.time(),
            "icmpv6_message_bytes": written,
            "payload_bytes": len(payload),
        })
    except OSError as exc:
        pending.pop(icmp_sequence, None)
        errors.append("sendto seq %d: %s" % (entry["sequence"], exc))
    drain(scheduled + interval)

drain(time.monotonic() + float(spec["final_wait_seconds"]))

json.dump({
    "schema": "probe-generator-result-v1",
    "sent": sent,
    "replies": replies,
    "errors": errors,
    "source_address_bound": spec.get("source_address"),
    "python_version": sys.version.split()[0],
}, sys.stdout)
"""


def _probe_generator_command() -> list[str]:
    """How the sender is invoked inside the node."""
    return ["python3", "-c", PROBE_GENERATOR_SOURCE]


def generate_traffic(topology_prefix: str, source_node: str, destination: str,
                      traffic: dict[str, Any], *,
                      identity: probe.ProbeIdentity, run_id: str,
                      source_address: str | None = None) -> dict[str, Any]:
    """Send the declared probe traffic from *source_node* to *destination*.

    Every packet carries the fingerprint of its own PacketID, encoded here on
    the host and handed to the sender as bytes. The traffic manifest is built
    BEFORE the send loop runs and lists every PacketID that is about to exist,
    so a PacketID is always something the generator declared and never something
    reconstructed from a capture afterwards (requirement §5).

    The record states what was sent and what came back. Delivery is still not
    evidence that any behaviour executed (ARCHITECTURE.md §1.2); the reply data
    is here because the run should say what it observed at its own source, and
    because it is where RTT comes from now that ping's stdout is gone.
    """
    kind = traffic.get("kind", "icmpv6-echo")
    if kind != "icmpv6-echo":
        raise NotImplementedError(
            f"no generator is implemented for traffic kind {kind!r}; only icmpv6-echo "
            "probes carry the fingerprint this project correlates on"
        )
    container = container_name(topology_prefix, source_node)
    count = int(traffic.get("count", 1))
    interval = float(traffic.get("interval_seconds", 1))
    payload_bytes = int(traffic.get("payload_bytes", probe.DEFAULT_PAYLOAD_BYTES))
    first_sequence = int(traffic.get("first_sequence", 1))
    sequences = list(range(first_sequence, first_sequence + count))

    # The identifier is a function of the run identity, so it is stated in the
    # manifest before transmission and is reproducible from the run id alone.
    icmp_identifier = probe_identifier(run_id)
    manifest = probe.build_manifest(
        identity=identity, run_id=run_id, sequences=sequences,
        payload_bytes=payload_bytes, interval_seconds=interval,
        icmp_identifier=icmp_identifier, source_node=source_node,
        source_address=source_address, destination_address=destination,
        protocol="icmpv6-echo",
    )
    duplicates = probe.manifest_duplicates(manifest)
    if duplicates:
        raise RuntimeError(
            f"{run_id}: the traffic manifest would repeat {len(duplicates)} PacketID(s) "
            f"({duplicates[:3]}). A PacketID is never reused (§6); no traffic was sent"
        )

    spec = {
        "destination": destination,
        "source_address": source_address,
        "identifier": icmp_identifier,
        "interval_seconds": interval,
        "final_wait_seconds": PROBE_FINAL_WAIT_SECONDS,
        "packets": [
            {
                "sequence": sequence,
                "packet_id": identity.at_sequence(sequence).packet_id,
                "payload_hex": probe.encode_payload(
                    identity.at_sequence(sequence), payload_bytes).hex(),
            }
            for sequence in sequences
        ],
    }

    start_time = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    start_epoch = time.time()
    result = subprocess.run(
        ["docker", "exec", "-i", container, *_probe_generator_command()],
        input=json.dumps(spec), capture_output=True, text=True,
        timeout=60 + int(count * max(interval, 0.001)) + int(PROBE_FINAL_WAIT_SECONDS) + 30,
    )
    stop_time = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    stop_epoch = time.time()

    generator_result: dict[str, Any] | None = None
    parse_error = None
    if result.stdout.strip():
        try:
            generator_result = json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            parse_error = f"the sender's stdout is not JSON: {exc}"
    if generator_result is None and result.returncode == 0:
        parse_error = parse_error or "the sender produced no output"

    manifest["generation_start"] = start_time
    manifest["generation_end"] = stop_time

    sent = (generator_result or {}).get("sent") or []
    replies = (generator_result or {}).get("replies") or []
    return {
        "schema": "traffic-record-v2",
        "source_node": source_node,
        "container": container,
        "source_address_declared": source_address,
        "destination": destination,
        "protocol": "icmpv6-echo",
        "generator": "srv6obs in-node fingerprinted ICMPv6 echo sender (raw socket)",
        "generator_command": ["docker", "exec", "-i", container, "python3", "-c", "<PROBE_GENERATOR_SOURCE>"],
        "generator_source_sha256": sha256_bytes(PROBE_GENERATOR_SOURCE.encode()),
        "traffic_manifest": manifest,
        "requested_count": count,
        "interval_seconds": interval,
        "payload_bytes": payload_bytes,
        "packets_sent": len(sent),
        "sent": sent,
        "replies": replies,
        "generator_errors": (generator_result or {}).get("errors") or [],
        "generator_parse_error": parse_error,
        "start_time": start_time,
        "stop_time": stop_time,
        "start_epoch": start_epoch,
        "stop_epoch": stop_epoch,
        "returncode": result.returncode,
        "stdout": "" if generator_result is not None else result.stdout,
        "stderr": result.stderr,
    }


def probe_identifier(run_id: str) -> int:
    """The ICMPv6 echo identifier this run uses, derived from its run id.

    A function of the run rather than a process id, so the manifest can state it
    before a packet is sent and a reader can recompute it from the run id alone.
    The high bit is forced on to keep it clear of the low identifiers a kernel
    ping socket hands out.
    """
    return 0x8000 | (zlib.crc32(run_id.encode()) & 0x7FFF)


def summarise_traffic(records: list[dict[str, Any]]) -> dict[str, Any]:
    """RTT samples and delivery counts, from the generator's own record.

    Reads the structured send/reply lists rather than parsing a tool's console
    output, so an unanswered probe is identifiable by sequence instead of only
    by a missing line.
    """
    rtt: list[float] = []
    transmitted = answered = 0
    unanswered: list[str] = []
    for record in records:
        sent = record.get("sent") or []
        replies = record.get("replies") or []
        transmitted += len(sent)
        by_sequence = {reply.get("icmp_sequence"): reply for reply in replies}
        for entry in sent:
            reply = by_sequence.get(entry.get("icmp_sequence"))
            if reply is None:
                unanswered.append(entry.get("packet_id"))
                continue
            answered += 1
            if reply.get("rtt_ms") is not None:
                rtt.append(float(reply["rtt_ms"]))
    return {
        "rtt_samples_ms": rtt,
        "delivery": {
            "transmitted": transmitted,
            "received": answered,
            "loss_fraction": (
                (transmitted - answered) / transmitted if transmitted else None
            ),
            "unanswered_packet_ids": unanswered,
            "note": (
                "delivery of the probe. Never evidence that a behaviour executed, in "
                "either direction"
            ),
        },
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

