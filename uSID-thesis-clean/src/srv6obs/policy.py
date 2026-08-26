"""Policy definitions: the logical SRv6 network program, and its validation.

A policy file describes *what the network should do*, once, in a way that does
not mention Classic SRv6 or uSID. The SIDs are never written here — they are
derived from the ordered behaviour list by ``represent.py`` using
``catalogue/sid_allocation.yaml``. Writing a SID into a policy file would let
the declaration and the encoder disagree without anything noticing.

This module also owns validation. Everything checkable is checked *before* the
laboratory is touched: a policy that names a node the lab does not have, or a
behaviour a node is not provisioned to execute, must fail at the desk and not
halfway through a capture.

``Instruction`` and ``LogicalProgram`` below are unchanged from the module this
one replaces (``program.py``). ``represent.py``, ``expect.py`` and ``install.py``
consume them exactly as before.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from srv6obs.nodes import NodeCapabilityError, check_behaviour_is_installed
from srv6obs.topology import Topology

POLICY_ID_PATTERN = re.compile(r"^P\d{2}$")

CAPTURE_MODES = ("policy_path", "full_topology")

# Each traffic kind, and the fields it needs. Data rather than a chain of
# if-statements, so adding a generator means adding a row here.
TRAFFIC_KINDS: dict[str, dict[str, Any]] = {
    "icmpv6-echo": {
        "required": ("count", "interval_seconds", "payload_bytes"),
        "purpose": "RTT, packet loss and delivery rate",
    },
    "iperf3-udp": {
        "required": ("bitrate", "duration_seconds"),
        "purpose": "throughput and RFC 3550 jitter",
    },
    "iperf3-tcp": {
        "required": ("duration_seconds",),
        "purpose": "throughput",
    },
}

FAILURE_METHODS = ("ip_link_down",)


class PolicyError(RuntimeError):
    """A policy file is malformed, or does not fit the laboratory."""


# ---------------------------------------------------------------------------
# The logical program (unchanged contract, consumed by represent/expect/install)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Instruction:
    """One logical SRv6 instruction, before it is encoded as a SID."""

    node: str
    behaviour: str
    arguments: dict[str, Any]


@dataclass(frozen=True)
class LogicalProgram:
    """The declared program P, with no representation-specific fields."""

    identifier: str
    endpoints: dict[str, str]
    headend: str
    instructions: tuple[Instruction, ...]
    traffic: dict[str, Any]


# ---------------------------------------------------------------------------
# The policy
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Failure:
    """A declared, reversible link failure (requirement §18)."""

    link: tuple[str, str]
    method: str
    at_seconds: float
    heal_after_seconds: float | None


@dataclass(frozen=True)
class Policy:
    """One canonical thesis policy, as declared in ``policies/P0N.yaml``."""

    policy_id: str
    application: str
    description: str
    representations: tuple[str, ...]
    source_node: str
    destination_node: str
    source_address: str
    destination_address: str
    headend: str
    instructions: tuple[Instruction, ...]
    expected_path: tuple[str, ...] | None
    traffic: tuple[dict[str, Any], ...]
    repetitions: int
    capture_mode: str
    failure: Failure | None
    source_file: str

    def behaviour_nodes(self) -> list[str]:
        """The nodes the policy addresses an instruction to, in order."""
        return [instruction.node for instruction in self.instructions]

    def traffic_of_kind(self, kind: str) -> dict[str, Any] | None:
        """The declared traffic specification of one kind, if there is one."""
        for spec in self.traffic:
            if spec["kind"] == kind:
                return spec
        return None

    def program(self) -> LogicalProgram:
        """The policy as the ``LogicalProgram`` the encoding stages consume.

        ``traffic`` carries the ICMPv6 specification, because that is what
        ``generate_traffic`` and the expected-state walk read. The full traffic
        list stays on the policy, where the performance stage reads it.
        """
        icmp = self.traffic_of_kind("icmpv6-echo") or {}
        return LogicalProgram(
            identifier=self.policy_id,
            endpoints={
                "source": self.source_address,
                "destination": self.destination_address,
            },
            headend=self.headend,
            instructions=self.instructions,
            traffic={
                "protocol": "icmpv6-echo",
                "count": icmp.get("count"),
                "interval_seconds": icmp.get("interval_seconds"),
                "payload_bytes": icmp.get("payload_bytes"),
            },
        )


def _require(document: dict[str, Any], key: str, path: Path) -> Any:
    if key not in document:
        raise PolicyError(f"{path}: required key {key!r} is missing")
    return document[key]


def _behaviour_name(item: dict[str, Any], path: Path, index: int) -> str:
    """Read the behaviour name, accepting either spelling.

    The catalogue and the historical programs use ``behaviour``; requirement
    documents and the CSV column names use ``behavior``. Both are accepted on
    input and the British spelling is used internally, so only one spelling
    ever reaches the catalogue lookup.
    """
    if "behaviour" in item and "behavior" in item:
        raise PolicyError(
            f"{path}: instruction {index} sets both 'behaviour' and 'behavior'; use one"
        )
    for key in ("behaviour", "behavior"):
        if key in item:
            return str(item[key])
    raise PolicyError(f"{path}: instruction {index} has no 'behaviour'")


def _load_failure(raw: Any, path: Path) -> Failure | None:
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise PolicyError(f"{path}: 'failure' must be a mapping")
    link = raw.get("link")
    if not isinstance(link, list) or len(link) != 2:
        raise PolicyError(
            f"{path}: failure.link must be a two-element list naming the link's two nodes"
        )
    method = raw.get("method", "ip_link_down")
    if method not in FAILURE_METHODS:
        raise PolicyError(
            f"{path}: failure.method {method!r} is not implemented; "
            f"supported: {', '.join(FAILURE_METHODS)}"
        )
    at_seconds = raw.get("at_seconds")
    if not isinstance(at_seconds, (int, float)) or at_seconds < 0:
        raise PolicyError(f"{path}: failure.at_seconds must be a number >= 0")
    heal = raw.get("heal_after_seconds")
    if heal is not None and (not isinstance(heal, (int, float)) or heal <= 0):
        raise PolicyError(f"{path}: failure.heal_after_seconds must be a number > 0")
    return Failure(
        link=(str(link[0]), str(link[1])),
        method=method,
        at_seconds=float(at_seconds),
        heal_after_seconds=float(heal) if heal is not None else None,
    )


def load_policy(path: Path) -> Policy:
    """Read and structurally check one ``policy-v1`` file.

    This checks the file against itself — required keys, types, ranges. It does
    not yet check it against the laboratory; ``validate_policy`` does that, once
    a topology has been loaded for a chosen representation.
    """
    if not path.is_file():
        raise PolicyError(f"policy file not found: {path}")
    try:
        document = yaml.safe_load(path.read_text())
    except yaml.YAMLError as error:
        raise PolicyError(f"{path}: not readable as YAML: {error}") from error
    if not isinstance(document, dict):
        raise PolicyError(f"{path}: does not contain a YAML mapping")
    if document.get("schema") != "policy-v1":
        raise PolicyError(
            f"{path}: expected 'schema: policy-v1', found {document.get('schema')!r}"
        )

    policy_id = str(_require(document, "policy_id", path))
    if not POLICY_ID_PATTERN.match(policy_id):
        raise PolicyError(
            f"{path}: policy_id {policy_id!r} must be 'P' followed by two digits, e.g. P01"
        )
    if policy_id != path.stem:
        raise PolicyError(
            f"{path}: policy_id {policy_id!r} does not match the file name {path.stem!r}; "
            "the run directory is named from the policy id, so they must agree"
        )

    representations = _require(document, "representations", path)
    if not isinstance(representations, list) or not representations:
        raise PolicyError(f"{path}: 'representations' must be a non-empty list")

    raw_behaviours = _require(document, "behaviours", path)
    if not isinstance(raw_behaviours, list) or not raw_behaviours:
        raise PolicyError(f"{path}: 'behaviours' must be a non-empty list")
    instructions = []
    for index, item in enumerate(raw_behaviours):
        if not isinstance(item, dict) or "node" not in item:
            raise PolicyError(f"{path}: instruction {index} has no 'node'")
        arguments = item.get("arguments") or {}
        if not isinstance(arguments, dict):
            raise PolicyError(f"{path}: instruction {index} 'arguments' must be a mapping")
        instructions.append(Instruction(
            node=str(item["node"]),
            behaviour=_behaviour_name(item, path, index),
            arguments=dict(arguments),
        ))

    for key in ("source_address", "destination_address"):
        value = _require(document, key, path)
        try:
            ipaddress.IPv6Address(str(value))
        except ValueError as error:
            raise PolicyError(f"{path}: {key} {value!r} is not an IPv6 address: {error}") from error

    raw_traffic = _require(document, "traffic", path)
    if not isinstance(raw_traffic, list) or not raw_traffic:
        raise PolicyError(f"{path}: 'traffic' must be a non-empty list of traffic specifications")
    traffic = []
    for index, spec in enumerate(raw_traffic):
        if not isinstance(spec, dict) or "kind" not in spec:
            raise PolicyError(f"{path}: traffic entry {index} has no 'kind'")
        kind = str(spec["kind"])
        if kind not in TRAFFIC_KINDS:
            raise PolicyError(
                f"{path}: traffic kind {kind!r} is not implemented; "
                f"supported: {', '.join(sorted(TRAFFIC_KINDS))}"
            )
        missing = [f for f in TRAFFIC_KINDS[kind]["required"] if f not in spec]
        if missing:
            raise PolicyError(
                f"{path}: traffic entry {index} ({kind}) is missing: {', '.join(missing)}"
            )
        traffic.append(dict(spec))
    if not any(spec["kind"] == "icmpv6-echo" for spec in traffic):
        raise PolicyError(
            f"{path}: every policy needs an 'icmpv6-echo' traffic specification — it is the "
            "probe the packet correlation and the RTT/loss metrics are built on"
        )

    repetitions = document.get("repetitions", 1)
    if not isinstance(repetitions, int) or repetitions < 1:
        raise PolicyError(f"{path}: 'repetitions' must be a whole number >= 1")

    capture = document.get("capture") or {}
    capture_mode = str(capture.get("mode", "policy_path"))
    if capture_mode not in CAPTURE_MODES:
        raise PolicyError(
            f"{path}: capture.mode {capture_mode!r} is unknown; "
            f"supported: {', '.join(CAPTURE_MODES)}"
        )

    expected_path = document.get("expected_path")
    if expected_path is not None:
        if not isinstance(expected_path, list) or not expected_path:
            raise PolicyError(f"{path}: 'expected_path', when given, must be a non-empty list")
        expected_path = tuple(str(node) for node in expected_path)

    return Policy(
        policy_id=policy_id,
        application=str(document.get("application", "unspecified")),
        description=str(document.get("description", "")).strip(),
        representations=tuple(str(r) for r in representations),
        source_node=str(_require(document, "source_node", path)),
        destination_node=str(_require(document, "destination_node", path)),
        source_address=str(document["source_address"]),
        destination_address=str(document["destination_address"]),
        headend=str(_require(document, "headend", path)),
        instructions=tuple(instructions),
        expected_path=expected_path,
        traffic=tuple(traffic),
        repetitions=repetitions,
        capture_mode=capture_mode,
        failure=_load_failure(document.get("failure"), path),
        source_file=str(path),
    )


def validate_policy(policy: Policy, topology: Topology, catalogue: dict[str, Any],
                    allocation: dict[str, Any], repo_root: Path) -> list[str]:
    """Check one policy against one representation of the laboratory.

    Returns a list of human-readable notes about things that are true but worth
    stating (an unusual capture mode, a failure link with no alternative).
    Anything that would make the run meaningless raises ``PolicyError`` instead.
    """
    notes: list[str] = []
    where = f"{policy.source_file} [{topology.representation}]"

    if topology.representation not in policy.representations:
        raise PolicyError(
            f"{where}: policy {policy.policy_id} does not declare representation "
            f"{topology.representation!r}; it declares: {', '.join(policy.representations)}"
        )

    # -- the nodes the policy names must exist --------------------------------
    named = [policy.source_node, policy.destination_node, policy.headend,
             *policy.behaviour_nodes()]
    topology.require_nodes(named, f"{where}: policy {policy.policy_id}")

    # -- the headend and every instruction node must be SR-capable ------------
    for node in [policy.headend, *policy.behaviour_nodes()]:
        if not topology.nodes[node].sr_capable:
            raise PolicyError(
                f"{where}: node {node!r} is not SR-capable "
                f"({topology.nodes[node].sr_evidence}), so it cannot carry an instruction"
            )

    # -- every declared behaviour must be in the catalogue and installed ------
    # `catalogue` is what expect.load_catalogue returns: the entries themselves,
    # already unwrapped from the file's top-level `catalogue:` key.
    for index, instruction in enumerate(policy.instructions):
        if instruction.behaviour not in catalogue:
            raise PolicyError(
                f"{where}: instruction {index} names behaviour {instruction.behaviour!r}, "
                f"which is not in catalogue/behaviours.yaml"
            )
        try:
            evidence = check_behaviour_is_installed(
                topology, instruction.node, instruction.behaviour, allocation, repo_root
            )
        except NodeCapabilityError as error:
            raise PolicyError(f"{where}: {error}") from error
        notes.append(
            f"{instruction.node} {instruction.behaviour}: installed by {evidence}"
        )

    # -- the headend must be provisioned to push a segment list ---------------
    from srv6obs.nodes import installs_headend_encapsulation
    if not installs_headend_encapsulation(topology, policy.headend, repo_root):
        raise PolicyError(
            f"{where}: headend {policy.headend!r} has no 'encap seg6' policy in "
            f"{topology.nodes[policy.headend].deployment_script}, so it is not "
            "provisioned to push a segment list"
        )

    # -- a declared expected path must be a real walk of the topology ---------
    if policy.expected_path is not None:
        topology.require_nodes(list(policy.expected_path), f"{where}: expected_path")
        for upstream, downstream in zip(policy.expected_path, policy.expected_path[1:]):
            if downstream not in topology.neighbours(upstream):
                raise PolicyError(
                    f"{where}: expected_path claims {upstream} -> {downstream}, "
                    f"but there is no link between them in {topology.source_file}"
                )

    # -- a declared failure must name a real link that has an alternative -----
    if policy.failure is not None:
        first, second = policy.failure.link
        topology.require_nodes([first, second], f"{where}: failure.link")
        if second not in topology.neighbours(first):
            raise PolicyError(
                f"{where}: failure.link {first}-{second} is not a link in "
                f"{topology.source_file}"
            )
        # Cutting a link that is a node's only attachment disconnects it
        # outright. The experiment then measures nothing about SRv6 recovery.
        for node, peer in ((first, second), (second, first)):
            if len(topology.neighbours(node)) == 1:
                raise PolicyError(
                    f"{where}: failure.link {first}-{second} is the only link {node!r} has. "
                    "Cutting it disconnects the node rather than exercising a reroute; "
                    "choose a link whose endpoints have another path."
                )
        if policy.failure.heal_after_seconds is None:
            notes.append(
                "failure has no heal_after_seconds: the link is left down after the run "
                "and must be brought back up before the next experiment"
            )

    if policy.capture_mode == "full_topology":
        notes.append(
            "capture.mode is 'full_topology' (a debugging mode): every interface of every "
            "SR-capable node is captured, which produces far more data than the policy needs"
        )

    return notes
