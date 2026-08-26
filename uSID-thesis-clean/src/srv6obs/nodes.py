"""Which nodes matter, and what each of them can actually execute.

``topology.py`` answers "what is wired to what". This module answers the two
questions that depend on the *policy* and on what the laboratory was actually
provisioned with:

    installed_behaviours()  which SRv6 behaviours a node really has a local
                            SID for, read from its provisioning script
    policy_nodes()          the subset of the lab one policy involves

The first check exists because of a defect that has already cost this project
real time. Several provisioning scripts contain ``End.X`` routes that are
commented out, and ``experiments/matrix.yaml`` still lists ``End.X`` as part of
the exercised behaviour set. A policy naming ``End.X`` would install, run and
produce a full dataset in which no node ever executed ``End.X`` — the packet
would simply be forwarded by the ``End`` route that covers the rest of the
locator. Nothing downstream could detect that from the capture alone.

So a policy that names a behaviour is checked against the script that would
have to install it, before the lab is touched.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from srv6obs.topology import Topology

# `ip -6 route add <prefix> encap seg6local action <Action> [flavors <f>] ...`
SEG6LOCAL_ACTION = re.compile(r"encap\s+seg6local\s+action\s+([A-Za-z0-9._]+)")

# `ip -6 route add <dst> encap seg6 mode <mode> segs <list> dev <if>` — a
# headend encapsulation policy, which is not a local SID at all.
SEG6_ENCAP = re.compile(r"encap\s+seg6\s+mode\s+([A-Za-z0-9._]+)")


class NodeCapabilityError(RuntimeError):
    """A policy asks a node for a behaviour the laboratory has not installed."""


@dataclass(frozen=True)
class InstalledBehaviour:
    """One SRv6 behaviour a node's provisioning script really installs."""

    behaviour: str          # the kernel action, e.g. "End", "End.DX6"
    compressed: bool        # True when the route carries `flavors next-csid`
    line: str               # the provisioning line, verbatim, as evidence
    line_number: int


def _active_lines(script_text: str) -> list[tuple[int, str]]:
    """The script's real commands: blank and commented lines removed.

    Comments must be stripped before anything is concluded from a script. Every
    provisioning script in this laboratory carries long commented-out example
    routes, and a commented ``End.X`` is precisely a behaviour that is *not*
    installed.

    Shell line-continuations are joined back into one command first. ``fw1.sh``
    and ``ids1.sh`` write their local SID across two lines, with the
    ``flavors next-csid`` half on the second; reading the lines separately would
    report both service nodes as running uncompressed ``End`` under uSID, and a
    uSID service-chaining policy would then be rejected as uninstallable.

    The line number returned is that of the *first* physical line of the
    command, so the evidence reference points at where it starts in the file.
    """
    lines: list[tuple[int, str]] = []
    pending_parts: list[str] = []
    pending_number = 0

    for number, raw in enumerate(script_text.splitlines(), start=1):
        stripped = raw.strip()
        if pending_parts:
            # Mid-continuation: this text belongs to the command that started
            # earlier, so it is appended rather than judged on its own.
            continued = stripped.endswith("\\")
            pending_parts.append(stripped.removesuffix("\\").strip())
            if not continued:
                lines.append((pending_number, " ".join(pending_parts)))
                pending_parts = []
            continue

        if not stripped or stripped.startswith("#"):
            continue
        if stripped.endswith("\\"):
            pending_number = number
            pending_parts = [stripped.removesuffix("\\").strip()]
            continue
        lines.append((number, stripped))

    # A trailing backslash on the last line leaves the command unterminated;
    # keep what was read rather than discarding it silently.
    if pending_parts:
        lines.append((pending_number, " ".join(pending_parts)))
    return lines


def installed_behaviours(topology: Topology, node: str,
                         repo_root: Path) -> list[InstalledBehaviour]:
    """Every local SID behaviour *node*'s provisioning script installs.

    Returns an empty list for a node with no provisioning script — a host, a
    bridge or a CE router. That is a fact about the node, not an error.
    """
    entry = topology.nodes.get(node)
    if entry is None or entry.deployment_script is None:
        return []
    script_text = (repo_root / entry.deployment_script).read_text()

    found: list[InstalledBehaviour] = []
    for number, line in _active_lines(script_text):
        match = SEG6LOCAL_ACTION.search(line)
        if match is None:
            continue
        found.append(InstalledBehaviour(
            behaviour=match.group(1),
            # RFC 9800 NEXT-CSID behaviours are the same kernel action with a
            # flavour attached: `action End flavors next-csid` is uN, not End.
            compressed="next-csid" in line,
            line=line,
            line_number=number,
        ))
    return found


def installs_headend_encapsulation(topology: Topology, node: str,
                                   repo_root: Path) -> bool:
    """Whether *node*'s script installs an `encap seg6` headend policy.

    The headend is not a local SID: it is the node that pushes the segment
    list. ``install.py`` rewrites this policy per run, so what matters here is
    only that the node is provisioned to be a headend at all.
    """
    entry = topology.nodes.get(node)
    if entry is None or entry.deployment_script is None:
        return False
    script_text = (repo_root / entry.deployment_script).read_text()
    return any(SEG6_ENCAP.search(line) for _, line in _active_lines(script_text))


def check_behaviour_is_installed(topology: Topology, node: str, behaviour: str,
                                 allocation: dict[str, Any], repo_root: Path) -> str:
    """Confirm *node* can really execute *behaviour*; return the evidence line.

    *behaviour* is the logical name a policy declares (``End``, ``End.DX6``,
    ``End.DT6``). How that logical name appears in the Linux data plane for this
    representation is read from ``catalogue/sid_allocation.yaml``'s
    ``kernel_local_sid`` table — data, never a branch in this module.
    """
    representation = topology.representation
    entry_name = (
        allocation.get("catalogue_entry", {}).get(representation, {}).get(behaviour)
    )
    if entry_name is None:
        raise NodeCapabilityError(
            f"behaviour {behaviour!r} has no {representation} form in "
            f"catalogue/sid_allocation.yaml (catalogue_entry.{representation})"
        )

    expected = allocation.get("kernel_local_sid", {}).get(entry_name)
    if expected is None:
        raise NodeCapabilityError(
            f"catalogue/sid_allocation.yaml has no kernel_local_sid entry for {entry_name!r}, "
            f"so there is no way to tell whether {node} has it installed"
        )

    wanted_action = expected.get("action")
    wanted_flavor = expected.get("flavor")

    for candidate in installed_behaviours(topology, node, repo_root):
        if candidate.behaviour != wanted_action:
            continue
        # A compressed behaviour needs the flavour on the route; an
        # uncompressed one must not have it, or it is a different behaviour.
        if wanted_flavor == "next-csid" and not candidate.compressed:
            continue
        if wanted_flavor is None and candidate.compressed:
            continue
        return (
            f"{topology.nodes[node].deployment_script}:{candidate.line_number}: "
            f"{candidate.line}"
        )

    installed = sorted({
        (b.behaviour + " (next-csid)" if b.compressed else b.behaviour)
        for b in installed_behaviours(topology, node, repo_root)
    })
    script = topology.nodes[node].deployment_script or "no provisioning script"
    raise NodeCapabilityError(
        f"node {node!r} is not provisioned to execute {behaviour!r} "
        f"({entry_name} = kernel action {wanted_action!r}"
        + (f" with flavor {wanted_flavor!r}" if wanted_flavor else "")
        + f") under representation {representation!r}.\n"
        f"  {script} installs: {', '.join(installed) if installed else 'nothing'}\n"
        f"  Install it in that script, or declare a behaviour the node has. "
        f"A behaviour that is not installed does not fail loudly at run time — the "
        f"packet is forwarded by whatever route does cover the address, and the "
        f"capture cannot tell the difference."
    )


def policy_nodes(topology: Topology, headend: str, behaviour_nodes: list[str],
                 source_node: str, destination_node: str) -> dict[str, list[str]]:
    """The three node sets requirement §7 asks to be kept apart.

    ``involved`` is the ordered set the policy names: the traffic endpoints, the
    headend, and each node an instruction is addressed to. It is *not* the
    packet's path — nodes the packet transits without executing anything are
    added later, by ``capture_plan``, from the topology graph.
    """
    involved: list[str] = []
    for name in [source_node, headend, *behaviour_nodes, destination_node]:
        if name not in involved:
            involved.append(name)

    return {
        "all": topology.all_nodes(),
        "sr_capable": topology.sr_capable_nodes(),
        "involved": involved,
    }
