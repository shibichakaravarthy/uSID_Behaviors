"""The controlled fault: what is disabled, how, and how it is put back.

Experiment 4 disturbs the execution of an SRv6 network program by removing the
Layer-3 adjacency that ONE declared instruction is bound to. The fault is
therefore chosen from the run plan rather than from a hand-written interface
name: the instruction is located in the policy, the local SID the controller
installed for it is read out of the deployment manifest, and the interface that
SID names in its ``dev`` field is the interface that goes down. If the manifest
and the topology disagree about which interface that is, the run stops rather
than downing an interface nobody predicted.

WHY THE RESTORE IS TWO STEPS
----------------------------
Measured in this laboratory, on R7 (see ``docs/EXP4_TECHNICAL_AUDIT.md``):

    ip link set eth4 down   removes every IPv6 address from the interface AND
                            withdraws the ``seg6local action End.X ... dev eth4``
                            route from the kernel FIB. The instruction stops
                            existing at the node.

    ip link set eth4 up     restores the addresses, because FRR re-applies them
                            from its own configuration. It does NOT restore the
                            local SID: that route was installed imperatively by
                            ``srv6obs.control`` and nothing re-installs it.

So "the link came back" and "the program can execute again" are two different
events here, and collapsing them would make the recovery half of the experiment
an artefact of the injection method rather than an observation of the network.
Both are performed, both are timestamped, and the interval between them is a
window in which the link is administratively up and the instruction is still
absent -- which is the direct evidence for §9's principle that configuration
restoration is not program-execution recovery.

TIMESTAMPS
----------
Every event carries ``epoch_before`` and ``epoch_after`` as floats, taken
immediately either side of the command that causes it. The instant of the
change is not knowable more precisely than that interval, so the interval is
what is recorded; no downstream stage is given a single number pretending to
more precision than the measurement has. The previous implementation recorded
one ``time.strftime`` string -- whole seconds -- and took it before issuing the
command, which at 10 probes per second misplaced up to ten probes on either
side of every phase boundary.
"""

from __future__ import annotations

import re
import time
from pathlib import Path
from typing import Any

from srv6obs.lab import container_name, run_in_node


class FaultError(RuntimeError):
    """The controlled fault cannot be defined, injected or restored as declared."""


#: The `dev <name>` field of an `ip -6 route` line.
_DEV = re.compile(r"\bdev\s+(\S+)")


def _stamp() -> dict[str, Any]:
    return {"epoch": time.time(),
            "monotonic": time.monotonic(),
            "utc": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) +
                   f".{int((time.time() % 1) * 1e6):06d}Z"}


def _bracket(fn) -> dict[str, Any]:
    """Run *fn*, returning its result between two clock readings."""
    before = _stamp()
    result = fn()
    after = _stamp()
    return {
        "epoch_before": before["epoch"],
        "epoch_after": after["epoch"],
        "utc_before": before["utc"],
        "utc_after": after["utc"],
        "monotonic_before": before["monotonic"],
        "monotonic_after": after["monotonic"],
        "command_duration_seconds": after["epoch"] - before["epoch"],
        "result": result,
    }


# ---------------------------------------------------------------------------
# Choosing the fault
# ---------------------------------------------------------------------------

def define_fault(plan: dict[str, Any], deployment_manifest: dict[str, Any],
                 *, instruction_node: str) -> dict[str, Any]:
    """The controlled fault definition, derived from the run's own artefacts.

    *instruction_node* names which declared instruction is to be disturbed. The
    interface is NOT taken from configuration: it is the ``dev`` of the local
    SID route the controller actually installed for that instruction, so the
    fault is bound to the instruction as it exists in the laboratory, and it is
    cross-checked against the topology's own adjacency.
    """
    policy = plan["policy"]
    topology = plan["topology"]
    path_nodes = plan["path"]["nodes"]

    instructions = list(policy.instructions)
    match = [(index, i) for index, i in enumerate(instructions, start=1)
             if i.node == instruction_node]
    if not match:
        raise FaultError(
            f"the fault names instruction node {instruction_node!r}, which {policy.policy_id} "
            f"does not address an instruction to (nodes: "
            f"{', '.join(i.node for i in instructions)})")
    if len(match) > 1:
        raise FaultError(
            f"{policy.policy_id} addresses more than one instruction to {instruction_node!r}; "
            "the fault would not name a single execution step")
    order, instruction = match[0]

    entries = [e for e in deployment_manifest["entries"] if e["node"] == instruction_node]
    if len(entries) != 1:
        raise FaultError(
            f"the deployment manifest carries {len(entries)} local SID(s) for "
            f"{instruction_node}; exactly one is required to bind the fault to an instruction")
    entry = entries[0]

    if entry["behaviour"] not in ("End.X",):
        raise FaultError(
            f"instruction I{order} at {instruction_node} is {entry['behaviour']}, which is not "
            "bound to a single Layer-3 adjacency. Only an adjacency-bound behaviour gives a "
            "link whose removal disables one named instruction")

    interface = entry["interface"]
    if not interface:
        raise FaultError(f"the installed local SID for {instruction_node} names no dev")

    # Cross-check against the topology: the interface the SID names must be the
    # one facing the next node on the derived path.
    if instruction_node in path_nodes:
        position = len(path_nodes) - 1 - path_nodes[::-1].index(instruction_node)
        peer = path_nodes[position + 1] if position + 1 < len(path_nodes) else None
    else:
        peer = None
    if peer is None:
        raise FaultError(
            f"{instruction_node} is not followed by another node on the derived path, so the "
            "adjacency the instruction is bound to cannot be identified")
    expected = topology.interface_toward(instruction_node, peer)
    if expected != interface:
        raise FaultError(
            f"the installed local SID for {instruction_node} says dev {interface} but the "
            f"topology puts {peer} on {expected}; the fault is not injected on an interface "
            "the two sources disagree about")
    peer_interface = topology.interface_toward(peer, instruction_node)

    upstream = path_nodes[position - 1] if position > 0 else None

    return {
        "schema": "exp4-fault-definition-v1",
        "fault_id": f"F1-{policy.policy_id}-{plan['representation']}-{instruction_node}-{interface}",
        "policy_id": policy.policy_id,
        "representation": plan["representation"],
        "instruction": f"I{order}:{entry['behaviour']}@{instruction_node}",
        "instruction_order": order,
        "instruction_node": instruction_node,
        "behaviour": entry["behaviour"],
        "local_sid": entry["sid"],
        "local_sid_prefix": entry["prefix"],
        "local_sid_next_hop": entry["next_hop"],
        "node": instruction_node,
        "interface": interface,
        "peer_node": peer,
        "peer_interface": peer_interface,
        "link": f"{instruction_node}:{interface} <-> {peer}:{peer_interface}",
        "upstream_node": upstream,
        "downstream_node": peer,
        "normal_role": (
            f"during baseline execution instruction I{order} ({entry['behaviour']}) at "
            f"{instruction_node} cross-connects the packet out {interface} to "
            f"{entry['next_hop']} on {peer}, skipping the FIB lookup. The link is therefore "
            f"the adjacency this one instruction is programmed to use, and no other "
            f"instruction of {policy.policy_id} names it"),
        "fault_action": f"ip link set {interface} down, in {instruction_node}'s network namespace",
        "restore_action": (
            f"ip link set {interface} up, then re-assert the local SID exactly as the "
            f"deployment manifest records it, because the link-down withdraws it from the "
            f"kernel FIB and bringing the link up does not put it back"),
        "reason_for_selection": [
            f"the link lies on the derived execution path {' -> '.join(path_nodes)}",
            f"it is the adjacency bound to exactly one declared instruction, I{order}",
            f"the packet state before I{order} is observable at {instruction_node}'s ingress "
            f"from {upstream}, which the capture scope includes",
            f"the packet state after I{order} is observable during baseline at both ends of "
            f"{instruction_node}:{interface} / {peer}:{peer_interface}",
            "injection and restoration are single deterministic commands in one namespace",
            f"downstream observation points at {peer} and beyond remain captured and "
            "operational throughout, so absence of evidence there is separable from "
            "absence of observation",
            f"{instruction_node} keeps its other adjacencies, so neither the IS-IS control "
            "plane nor the management plane of the laboratory is destroyed by the fault",
        ],
        "route_command_to_restore": None,   # filled by restore_instruction
    }


# ---------------------------------------------------------------------------
# Node-local state of the faulted interface and instruction
# ---------------------------------------------------------------------------

def observe_fault_point(topology_prefix: str, fault: dict[str, Any],
                        label: str) -> dict[str, Any]:
    """What the two ends of the faulted link, and the instruction, look like now.

    This is the O_N / O_CP evidence the fault experiment turns on: whether the
    local SID that carries the instruction is present in the node's forwarding
    table at this instant. It is read from the node, never assumed from the fact
    that a command was issued.
    """
    node_container = container_name(topology_prefix, fault["node"])
    peer_container = container_name(topology_prefix, fault["peer_node"])
    stamp = _stamp()

    link = run_in_node(node_container, ["ip", "-o", "link", "show", fault["interface"]],
                       check=False, timeout=10)
    addr = run_in_node(node_container,
                       ["ip", "-6", "-o", "addr", "show", "dev", fault["interface"]],
                       check=False, timeout=10)
    sid = run_in_node(node_container,
                      ["ip", "-6", "route", "show", fault["local_sid_prefix"]],
                      check=False, timeout=10)
    route_to_sid = run_in_node(node_container,
                               ["ip", "-6", "route", "get", fault["local_sid"]],
                               check=False, timeout=10)
    peer_link = run_in_node(peer_container,
                            ["ip", "-o", "link", "show", fault["peer_interface"]],
                            check=False, timeout=10)
    neighbour = run_in_node(node_container, ["vtysh", "-c", "show isis neighbor"],
                            check=False, timeout=15)

    sid_line = sid.stdout.strip()
    sid_present = bool(sid_line) and "seg6local" in sid_line
    dev = _DEV.search(sid_line)
    return {
        "schema": "exp4-fault-point-state-v1",
        "label": label,
        "epoch": stamp["epoch"],
        "utc": stamp["utc"],
        "node": fault["node"],
        "interface": fault["interface"],
        "interface_line": link.stdout.strip(),
        "interface_present": link.returncode == 0,
        "interface_flags": (re.search(r"<([^>]*)>", link.stdout).group(1)
                            if link.returncode == 0 and re.search(r"<([^>]*)>", link.stdout)
                            else None),
        "interface_state": (re.search(r"\bstate\s+(\S+)", link.stdout).group(1)
                            if re.search(r"\bstate\s+(\S+)", link.stdout) else None),
        "interface_ipv6_addresses": [
            parts[parts.index("inet6") + 1]
            for parts in (line.split() for line in addr.stdout.splitlines())
            if "inet6" in parts
        ],
        "peer_node": fault["peer_node"],
        "peer_interface": fault["peer_interface"],
        "peer_interface_line": peer_link.stdout.strip(),
        "peer_interface_state": (re.search(r"\bstate\s+(\S+)", peer_link.stdout).group(1)
                                 if re.search(r"\bstate\s+(\S+)", peer_link.stdout) else None),
        # The instruction itself, as the node holds it right now.
        "local_sid_prefix": fault["local_sid_prefix"],
        "local_sid_installed": sid_present,
        "local_sid_route_line": sid_line or None,
        "local_sid_dev": dev.group(1) if dev else None,
        "route_lookup_for_local_sid": route_to_sid.stdout.strip() or route_to_sid.stderr.strip(),
        "route_lookup_returncode": route_to_sid.returncode,
        "isis_neighbour_output": neighbour.stdout.strip(),
        "isis_peer_adjacency_up": bool(
            re.search(rf"^\s*{re.escape(fault['peer_node'])}\b.*\bUp\b",
                      neighbour.stdout, re.MULTILINE)),
        "evidence_basis": (
            "read from the node with ip -o link show, ip -6 -o addr show, ip -6 route show "
            "<local SID>, ip -6 route get <local SID> and vtysh show isis neighbor at the "
            "instant recorded above. Nothing here is inferred from whether a command was "
            "issued"),
    }


# ---------------------------------------------------------------------------
# Injection and restoration
# ---------------------------------------------------------------------------

def inject(topology_prefix: str, fault: dict[str, Any]) -> dict[str, Any]:
    """Disable the adjacency the declared instruction is bound to."""
    container = container_name(topology_prefix, fault["node"])
    command = ["ip", "link", "set", fault["interface"], "down"]
    record = _bracket(lambda: run_in_node(container, command, check=True).as_record())
    return {
        "schema": "exp4-fault-event-v1",
        "event": "FAULT_INJECTED",
        "fault_id": fault["fault_id"],
        "node": fault["node"],
        "interface": fault["interface"],
        "method": "administrative interface shutdown in the node's own network namespace",
        "command": command,
        **record,
        "state_after_event": observe_fault_point(topology_prefix, fault, "fault_injected"),
    }


def restore_link(topology_prefix: str, fault: dict[str, Any]) -> dict[str, Any]:
    """Step 1 of restoration: put the interface administratively back up.

    Deliberately separate from :func:`restore_instruction`, so the experiment
    can observe the state in which the link is up and the instruction is still
    gone.
    """
    container = container_name(topology_prefix, fault["node"])
    command = ["ip", "link", "set", fault["interface"], "up"]
    record = _bracket(lambda: run_in_node(container, command, check=True).as_record())
    return {
        "schema": "exp4-fault-event-v1",
        "event": "LINK_RESTORED",
        "fault_id": fault["fault_id"],
        "node": fault["node"],
        "interface": fault["interface"],
        "method": "administrative interface enable",
        "command": command,
        **record,
        "state_after_event": observe_fault_point(topology_prefix, fault, "link_restored"),
    }


def restore_instruction(topology_prefix: str, fault: dict[str, Any],
                        deployment_manifest: dict[str, Any]) -> dict[str, Any]:
    """Step 2 of restoration: put the withdrawn local SID back, byte for byte.

    The command is rebuilt from the same deployment manifest entry the
    controller installed before the run, through the same renderer, so the
    restored instruction is the instruction that was there before the fault and
    not a fresh one written here.
    """
    from srv6obs.control import _route_command   # one renderer, not a second copy

    entry = next(e for e in deployment_manifest["entries"] if e["node"] == fault["node"])
    command = _route_command(entry)
    fault["route_command_to_restore"] = command
    container = container_name(topology_prefix, fault["node"])
    record = _bracket(lambda: run_in_node(container, command, check=True).as_record())
    state = observe_fault_point(topology_prefix, fault, "instruction_restored")
    if not state["local_sid_installed"]:
        raise FaultError(
            f"the local SID {fault['local_sid_prefix']} was re-asserted on {fault['node']} but "
            f"the node does not show it; the program was not restored and no recovery "
            "measurement would be meaningful")
    return {
        "schema": "exp4-fault-event-v1",
        "event": "INSTRUCTION_RESTORED",
        "fault_id": fault["fault_id"],
        "node": fault["node"],
        "interface": fault["interface"],
        "method": ("re-assertion of the experiment-owned local SID that the interface "
                   "shutdown withdrew from the kernel FIB, rendered by "
                   "srv6obs.control._route_command from this run's own deployment manifest"),
        "command": command,
        "manifest_entry": entry,
        **record,
        "state_after_event": state,
    }
