"""The laboratory topology, read from the declared Containerlab files.

This module replaces the hand-maintained ``catalogue/observation_points.yaml``.
That file listed 13 of the laboratory's 23 nodes, carried no node role and no
SR-capability flag, and had already drifted: ``client1`` is the traffic source
of every experiment and had no entry at all.

Everything here is derived from *declared configuration* only — the Containerlab
topology file and the provisioning scripts it binds into each node. Nothing in
this module runs `docker`, reads a live router, or opens a capture. If a
provisioning script changes, the derived facts change with it, which is the
property we want: the topology description can never disagree with what the lab
was actually built from.

The three questions the pipeline asks of the topology (requirement §7) are
answered by three separate lookups, because conflating them is exactly the
mistake that produced the old file:

    all_nodes()          every container in the lab            (23)
    sr_capable_nodes()   those provisioned with a local SID    (13)
    policy nodes         chosen per policy, in capture_plan.py
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

# Which topology, provisioning and FRR configuration belong to each
# representation. Classic SRv6 and NEXT-CSID/uSID live in *differently named*
# directories, so reading one representation's files while claiming to describe
# the other would silently fabricate a difference between them. This table is
# the single place that mapping is written down.
REPRESENTATIONS: dict[str, dict[str, str]] = {
    "classic": {
        "topology_file": "topology/SRv6_lab.yml",
        "deployment_dir": "deployment/srv6_bash",
        "config_dir": "configs/SRv6",
    },
    "usid": {
        "topology_file": "topology/uSID.yml",
        "deployment_dir": "deployment/usid",
        "config_dir": "configs/uSID",
    },
}


class TopologyError(RuntimeError):
    """The declared topology cannot be read, or does not describe this lab."""


@dataclass(frozen=True)
class Interface:
    """One interface of one node, and the node on the other end of its wire."""

    name: str
    connects_to: str


@dataclass(frozen=True)
class Node:
    """One container in the laboratory, with what the declaration says it is."""

    name: str
    container: str
    image: str | None
    role: str
    sr_capable: bool
    # Why this node was called SR-capable (or not), in words, so that the
    # judgement is auditable instead of merely asserted.
    sr_evidence: str
    deployment_script: str | None
    frr_config: str | None
    interfaces: tuple[Interface, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class Topology:
    """The whole declared laboratory for one representation."""

    representation: str
    lab_name: str
    source_file: str
    deployment_dir: str
    config_dir: str
    nodes: dict[str, Node]

    # -- lookups the rest of the pipeline uses ------------------------------

    def all_nodes(self) -> list[str]:
        """Every container in the lab, sorted."""
        return sorted(self.nodes)

    def sr_capable_nodes(self) -> list[str]:
        """Only the nodes a local SRv6 SID is provisioned on."""
        return sorted(name for name, node in self.nodes.items() if node.sr_capable)

    def neighbours(self, node: str) -> dict[str, str]:
        """``{neighbour name: the local interface facing it}`` for one node."""
        entry = self.nodes.get(node)
        if entry is None:
            return {}
        return {i.connects_to: i.name for i in entry.interfaces}

    def interface_toward(self, node: str, neighbour: str) -> str:
        """The interface on *node* whose wire ends at *neighbour*."""
        interface = self.neighbours(node).get(neighbour)
        if interface is None:
            raise TopologyError(
                f"{self.source_file}: node {node!r} has no interface facing {neighbour!r}"
            )
        return interface

    def adjacency(self) -> dict[str, dict[str, str]]:
        """The whole graph as ``{node: {neighbour: local interface}}``.

        This is the shape the shortest-path search in ``capture_plan`` walks.
        """
        return {name: self.neighbours(name) for name in self.nodes}

    def interfaces_map(self) -> dict[str, dict[str, Any]]:
        """The shape the pre-refactor ``observation_points.yaml`` had.

        Kept so that modules written against that file keep working unchanged
        while the source of the data moves from a hand-written file to this
        derivation. Only the source changes here, not the shape.
        """
        return {
            name: {
                "node_id": name,
                "interfaces": [
                    {"name": i.name, "connects_to": i.connects_to}
                    for i in node.interfaces
                ],
            }
            for name, node in self.nodes.items()
        }

    def require_nodes(self, names: list[str], why: str) -> None:
        """Fail early, with a useful message, if a named node is not in the lab."""
        missing = [name for name in names if name not in self.nodes]
        if missing:
            raise TopologyError(
                f"{why}: node(s) {', '.join(repr(n) for n in missing)} are not in "
                f"{self.source_file}. Known nodes: {', '.join(self.all_nodes())}"
            )


# ---------------------------------------------------------------------------
# Reading the declaration
# ---------------------------------------------------------------------------

def _read_document(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise TopologyError(f"topology file not found: {path}")
    try:
        document = yaml.safe_load(path.read_text())
    except yaml.YAMLError as error:
        raise TopologyError(f"{path}: not readable as YAML: {error}") from error
    if not isinstance(document, dict) or "topology" not in document:
        raise TopologyError(f"{path}: no 'topology:' section; is this a Containerlab file?")
    return document


def _read_interfaces(document: dict[str, Any], path: Path) -> dict[str, list[Interface]]:
    """Turn the flat ``links:`` list into per-node interface lists.

    Containerlab writes each wire once, as ``endpoints: [a:eth1, b:eth2]``.
    Both ends are recorded here, so each node knows every interface it owns and
    which node sits on the far side of it.
    """
    interfaces: dict[str, list[Interface]] = {}
    for link in document["topology"].get("links", []):
        endpoints = link.get("endpoints", [])
        if len(endpoints) != 2:
            raise TopologyError(
                f"{path}: a link has {len(endpoints)} endpoints; expected exactly 2: {link!r}"
            )
        parsed = []
        for endpoint in endpoints:
            if ":" not in endpoint:
                raise TopologyError(f"{path}: endpoint {endpoint!r} is not 'node:interface'")
            node_name, interface_name = endpoint.split(":", 1)
            parsed.append((node_name, interface_name))
        (a_node, a_if), (b_node, b_if) = parsed
        interfaces.setdefault(a_node, []).append(Interface(a_if, b_node))
        interfaces.setdefault(b_node, []).append(Interface(b_if, a_node))
    return interfaces


def _bound_host_paths(entry: dict[str, Any]) -> list[str]:
    """The host-side paths a node's ``binds:`` list mounts into the container."""
    paths = []
    for bind in entry.get("binds", []) or []:
        # A bind reads "host_path:container_path[:options]"; only the first
        # field names a file in this repository.
        paths.append(str(bind).split(":", 1)[0])
    return paths


def _find_deployment_script(entry: dict[str, Any], repo_root: Path,
                            deployment_dir: str) -> Path | None:
    """The provisioning script this node binds in, if it binds one.

    Matched on the bind path rather than on the node's name, because the
    laboratory does not name them identically: the node called ``firewall``
    binds ``deployment/usid/fw1.sh``.
    """
    wanted = deployment_dir.rstrip("/")
    for host_path in _bound_host_paths(entry):
        normalised = host_path.replace("../", "")
        if not normalised.startswith(wanted):
            continue
        candidate = repo_root / normalised
        if candidate.is_file():
            return candidate
    return None


def _find_frr_config(entry: dict[str, Any], repo_root: Path, config_dir: str) -> Path | None:
    """The FRR configuration this node binds in, if it binds one."""
    wanted = config_dir.rstrip("/")
    for host_path in _bound_host_paths(entry):
        normalised = host_path.replace("../", "")
        if not normalised.startswith(wanted) or not normalised.endswith(".conf"):
            continue
        candidate = repo_root / normalised
        if candidate.is_file():
            return candidate
    return None


def _classify(name: str, entry: dict[str, Any], script: Path | None,
              frr_config: Path | None) -> tuple[str, bool, str]:
    """Decide ``(role, sr_capable, evidence)`` from the declaration alone.

    SR-capability is *not* taken from the ``seg6_enabled`` sysctls. Those are
    set on ``ce1`` and ``ce2`` too, which run FRR but have no local SID
    provisioned and execute no behaviour. The honest test is whether the node's
    own provisioning script installs a ``seg6local`` route — that is what makes
    a node able to execute an SRv6 behaviour.
    """
    exec_lines = " ".join(str(line) for line in entry.get("exec", []) or [])

    if script is not None:
        script_text = script.read_text()
        # Comment lines are stripped first: every provisioning script in this
        # laboratory carries long commented-out example routes, and a commented
        # `End.X` is precisely a behaviour that is *not* installed.
        active = "\n".join(
            line for line in script_text.splitlines()
            if line.strip() and not line.strip().startswith("#")
        )
        if "seg6local" in active:
            # The role is read from what the script provisions, never from the
            # bind list: the two topology files bind different sets of helper
            # directories, and a node's role must not change with the
            # representation or the paired Classic/uSID comparison would be
            # comparing two differently labelled fabrics.
            if "End.DX6" in active or "End.DT6" in active:
                role, why = "edge", "installs a decapsulation SID"
            elif "srv6_sfc" in active:
                # The SID-gated nftables service chain both service nodes build.
                role, why = "service", "installs the srv6_sfc service chain"
            else:
                role, why = "core", "installs a transit SID only"
            return role, True, f"{script.name} installs a seg6local local SID and {why}"
        return "core", False, f"{script.name} installs no seg6local route"

    if frr_config is not None:
        return "ce", False, "runs FRR but binds no provisioning script, so has no local SID"

    if "type bridge" in exec_lines:
        return "bridge", False, "declares a Linux bridge in its exec block"

    if "ip -6 addr add" in exec_lines:
        return "endpoint", False, "configures a host address and runs no routing software"

    return "endpoint", False, "no FRR configuration and no provisioning script"


def load_topology(representation: str, repo_root: Path) -> Topology:
    """Read the declared topology for one representation.

    *representation* is ``"classic"`` or ``"usid"``; it selects which
    Containerlab file, provisioning directory and FRR configuration directory
    describe the lab.
    """
    if representation not in REPRESENTATIONS:
        raise TopologyError(
            f"unknown representation {representation!r}; "
            f"expected one of: {', '.join(sorted(REPRESENTATIONS))}"
        )
    paths = REPRESENTATIONS[representation]
    topology_path = repo_root / paths["topology_file"]
    document = _read_document(topology_path)

    lab_name = document.get("name")
    if not lab_name:
        raise TopologyError(f"{topology_path}: has no top-level 'name:'")

    interfaces = _read_interfaces(document, topology_path)
    declared_nodes = document["topology"].get("nodes") or {}

    nodes: dict[str, Node] = {}
    for name, raw_entry in declared_nodes.items():
        entry = dict(raw_entry or {})
        script = _find_deployment_script(entry, repo_root, paths["deployment_dir"])
        frr_config = _find_frr_config(entry, repo_root, paths["config_dir"])
        role, sr_capable, evidence = _classify(name, entry, script, frr_config)
        nodes[name] = Node(
            name=name,
            # Containerlab names every container "clab-<lab name>-<node name>".
            container=f"clab-{lab_name}-{name}",
            image=entry.get("image"),
            role=role,
            sr_capable=sr_capable,
            sr_evidence=evidence,
            deployment_script=(
                str(script.relative_to(repo_root)) if script is not None else None
            ),
            frr_config=(
                str(frr_config.relative_to(repo_root)) if frr_config is not None else None
            ),
            interfaces=tuple(interfaces.get(name, [])),
        )

    # A link may name a node the `nodes:` section never declared. That is a
    # defect in the topology file, not something to paper over.
    wired_only = sorted(set(interfaces) - set(nodes))
    if wired_only:
        raise TopologyError(
            f"{topology_path}: link(s) reference undeclared node(s): {', '.join(wired_only)}"
        )

    return Topology(
        representation=representation,
        lab_name=lab_name,
        source_file=str(topology_path.relative_to(repo_root)),
        deployment_dir=paths["deployment_dir"],
        config_dir=paths["config_dir"],
        nodes=nodes,
    )
