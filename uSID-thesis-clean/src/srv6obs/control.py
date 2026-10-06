"""Experiment-owned SRv6 lifecycle control.

This module is the only writer of experiment local SIDs and headend policies.
Policy YAML and represent.py remain the sources of logical and encoded state;
this module only renders, installs, reads back, and removes that state.
"""

from __future__ import annotations

import json
import ipaddress
import re
import time
from pathlib import Path
from typing import Any

from srv6obs.expect import catalogue_entry_name
from srv6obs.install import ENCAP_MODE, declared_segments, headend_policy_command
from srv6obs.lab import (NodeCommandError, container_name, delete_routes,
                        node_is_running, run_in_node)
from srv6obs.pipeline import plan_run
from srv6obs.represent import _carrier_address, instruction_micro_sids
from srv6obs.represent import load_allocation
from srv6obs.topology import load_topology


class ControlError(RuntimeError):
    """The requested experiment state cannot be safely activated."""


ACTIVE_FILE = "runtime/active_experiment.json"
MANIFEST_DIR = "runtime/deployments"


def _state_path(root: Path) -> Path:
    return root / ACTIVE_FILE


def _load_state(root: Path) -> dict[str, Any] | None:
    path = _state_path(root)
    return json.loads(path.read_text()) if path.is_file() else None


def _write_json(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def _peer_address(root: Path, topology, node: str, peer: str) -> tuple[str, str]:
    interface = topology.interface_toward(node, peer)
    peer_interface = topology.interface_toward(peer, node)
    peer_config_name = topology.nodes[peer].frr_config
    if peer_config_name is None:
        raise ControlError(f"cannot derive End.X next hop for {node}->{peer}: FRR config missing")
    text = (root / peer_config_name).read_text()
    match = re.search(
        rf"interface\s+{re.escape(peer_interface)}.*?ipv6 address ([^/]+)",
        text,
        re.DOTALL,
    )
    if match is None:
        raise ControlError(f"cannot derive End.X next hop on {node}->{peer} interface {interface}")
    return interface, match.group(1)


def _kernel_local_sid(logical: str, representation: str,
                      allocation: dict[str, Any]) -> dict[str, Any]:
    """The kernel action and flavour the catalogue binds to *logical*.

    Read from ``catalogue_entry`` + ``kernel_local_sid`` rather than decided
    here: the NEXT-CSID form of an instruction is a different catalogue entry
    (``End.X`` -> ``uA``), and which kernel action and flavour that entry maps
    to is catalogue data. Deciding it in this module is how uA came to be
    installed as an unflavoured End.X, which needs an SRH that a single-carrier
    program does not carry.
    """
    entry_name = catalogue_entry_name(logical, representation, allocation)
    try:
        kernel = allocation["kernel_local_sid"][entry_name]
    except KeyError as exc:
        raise ControlError(
            f"catalogue/sid_allocation.yaml has no kernel_local_sid entry for "
            f"{entry_name!r}, so {logical!r} cannot be installed"
        ) from exc
    return {"catalogue_entry": entry_name,
            "action": kernel["action"],
            "flavour": kernel.get("flavor")}


def _sid_entries(plan: dict[str, Any], root: Path) -> list[dict[str, Any]]:
    policy = plan["policy"]
    topology = plan["topology"]
    allocation = plan["allocation"]
    representation = plan["representation"]
    encoding = allocation["representations"][representation]
    entries: list[dict[str, Any]] = []
    carriers = plan["encoding"].get("carriers", [])
    carrier_for: dict[int, tuple[str, list[dict[str, str]]]] = {}
    offset = 0
    for carrier in carriers:
        for index in range(len(carrier["slots"])):
            carrier_for[offset + index] = (carrier["destination_address"], carrier["slots"])
        offset += len(carrier["slots"])

    block_bits = int(encoding["locator_block"].split("/", 1)[1])

    for index, instruction in enumerate(policy.instructions):
        logical = instruction.behaviour
        function = allocation["behaviour_aliases"][representation][logical]
        kernel = _kernel_local_sid(logical, representation, allocation)
        flavour_geometry: dict[str, int] | None = None
        if representation == "classic":
            sid = plan["encoding"]["segment_list"][index]
            prefix = f"{sid}/128"
        else:
            carrier, slots = carrier_for[index]
            if kernel["flavour"] == "next-csid":
                # A NEXT-CSID local SID is the micro-SIDs the instruction
                # itself occupies and nothing beyond them: uN is the node uSID
                # alone, uA is node plus function. Matching on the whole
                # remaining carrier would make the route a per-program exact
                # match rather than a local SID, and nflen must be the width of
                # what this instruction consumes, because that is how far the
                # kernel shifts the argument when the behaviour executes.
                own_micro_sids = instruction_micro_sids(instruction, representation, allocation)
                sid = _carrier_address(
                    encoding["locator_block"].split("::", 1)[0],
                    own_micro_sids, encoding,
                )
                prefix = f"{sid}/{block_bits + 16 * len(own_micro_sids)}"
                flavour_geometry = {"lblen": block_bits,
                                    "nflen": 16 * len(own_micro_sids)}
            else:
                carrier_start = next(
                    start for start in range(index + 1)
                    if carrier_for.get(start, (None,))[0] == carrier
                    and (start == 0 or carrier_for[start - 1][0] != carrier)
                )
                slot_index = index - carrier_start
                micro_sids = [
                    value for slot in slots[slot_index:]
                    for value in (slot["node"], slot["behaviour"])
                    if value != "0000"
                ]
                sid = _carrier_address(
                    encoding["locator_block"].split("::", 1)[0],
                    micro_sids, encoding,
                )
                prefix = f"{sid}/128"
        next_node = policy.destination_node
        path_nodes = plan["path"]["nodes"]
        if instruction.node in path_nodes:
            path_index = len(path_nodes) - 1 - path_nodes[::-1].index(instruction.node)
            if path_index + 1 < len(path_nodes):
                next_node = path_nodes[path_index + 1]
        interface = topology.nodes[instruction.node].interfaces[0].name
        next_hop = instruction.arguments.get("nexthop") or instruction.arguments.get("next_hop")
        if logical == "End.X" and next_node in topology.nodes:
            interface, next_hop = _peer_address(root, topology, instruction.node, next_node)
        arguments = dict(instruction.arguments)
        entry = {
            "node": instruction.node,
            "sid": sid,
            "prefix": prefix,
            "behaviour": logical,
            "catalogue_entry": kernel["catalogue_entry"],
            "kernel_action": kernel["action"],
            "flavour": kernel["flavour"],
            "flavour_geometry": flavour_geometry,
            "next_hop": next_hop,
            "interface": interface,
            "locator": encoding["locator_block"],
            "function": function,
            "argument": arguments,
            "representation": representation,
            "ownership": "experiment-manager",
            "installation_status": "PENDING",
            "verification_status": "PENDING",
        }
        entries.append(entry)
    return entries


def _route_command(entry: dict[str, Any]) -> list[str]:
    command = ["ip", "-6", "route", "replace", entry["prefix"], "encap", "seg6local", "action", entry["kernel_action"]]
    if entry["flavour"]:
        geometry = entry["flavour_geometry"]
        command += ["flavors", entry["flavour"],
                    "lblen", str(geometry["lblen"]), "nflen", str(geometry["nflen"])]
    if entry["next_hop"]:
        command += ["nh6", entry["next_hop"]]
    if entry["behaviour"] == "End.DT6":
        command += ["vrftable", str(entry["argument"].get("vrf_table", 100))]
    command += ["dev", entry["interface"]]
    return command


def _line_matches(entry: dict[str, Any], line: str) -> bool:
    fields = line.split()
    if not fields:
        return False
    try:
        if ipaddress.ip_interface(fields[0]).with_prefixlen != ipaddress.ip_interface(entry["prefix"]).with_prefixlen:
            return False
    except ValueError:
        return False
    required = ["encap", "seg6local", "action", entry["kernel_action"]]
    if any(value not in fields for value in required):
        return False
    if entry["flavour"]:
        geometry = entry["flavour_geometry"]
        expected_flavour = (f"flavors {entry['flavour']} "
                            f"lblen {geometry['lblen']} nflen {geometry['nflen']}")
        if expected_flavour not in " ".join(fields):
            return False
    elif "flavors" in fields:
        return False
    for key in ("next_hop", "interface"):
        if entry[key] and entry[key] not in fields:
            return False
    if entry["behaviour"] == "End.DT6" and str(entry["argument"].get("vrf_table", 100)) not in fields:
        return False
    return True


def _canonical_prefix(value: str) -> str:
    return ipaddress.ip_interface(value).with_prefixlen


def _read_routes(container: str) -> list[str]:
    result = run_in_node(container, ["ip", "-6", "route", "show", "table", "all"], check=True)
    return [line.strip() for line in result.stdout.splitlines() if line.strip()]


def _verify_entries(entries: list[dict[str, Any]], topology_prefix: str) -> dict[str, Any]:
    failures = []
    actual: dict[str, list[str]] = {}
    for entry in entries:
        container = container_name(topology_prefix, entry["node"])
        lines = actual.setdefault(container, _read_routes(container))
        matches = [line for line in lines if _line_matches(entry, line)]
        entry["verification_status"] = "PASS" if len(matches) == 1 else "FAIL"
        entry["actual_routes"] = matches
        if len(matches) != 1:
            failures.append({"entry": entry, "actual_routes": matches})
    expected_prefixes = {
        (entry["node"], _canonical_prefix(entry["prefix"])) for entry in entries
    }
    for entry in entries:
        container = container_name(topology_prefix, entry["node"])
        locator = entry["locator"].split("::", 1)[0]
        for line in actual[container]:
            if "seg6local" not in line or locator not in line:
                continue
            route_prefix = line.split()[0]
            if (entry["node"], _canonical_prefix(route_prefix)) not in expected_prefixes:
                failures.append({"unexpected_route": route_prefix, "node": entry["node"], "line": line})
    return {"passed": not failures, "failures": failures, "actual_routes": actual}


def _verify_headend(plan: dict[str, Any]) -> dict[str, Any]:
    policy = plan["policy"]
    topology = plan["topology"]
    container = container_name(topology.lab_name, policy.headend)
    result = run_in_node(container, ["ip", "-6", "route", "show", f"{policy.destination_address}/128"], check=True)
    line = result.stdout.strip()
    segments = declared_segments(plan["representation"], plan["encoding"])
    expected_segments = [ipaddress.ip_address(s).compressed for s in segments]
    expected = [policy.destination_address, "encap", "seg6", "mode", ENCAP_MODE[plan["representation"]]]
    passed = all(token in line for token in expected) and all(segment in line for segment in expected_segments)
    return {"passed": passed, "expected_segments": expected_segments, "actual_route": line,
        "expected_mode": ENCAP_MODE[plan["representation"]]}


def _clean_known(plan: dict[str, Any] | None, root: Path, topology_prefix: str, topology, allocation: dict[str, Any]) -> dict[str, Any]:
    entries = [] if plan is None else _sid_entries(plan, root)
    prefixes = {entry["prefix"] for entry in entries}
    if plan is not None:
        prefixes.add(f"{plan['policy'].destination_address}/128")
    timed_out: list[str] = []
    for node in topology.sr_capable_nodes():
        container = container_name(topology_prefix, node)
        if not node_is_running(container):
            continue
        if prefixes and delete_routes(container, sorted(prefixes)) is None:
            timed_out.append(node)
    result = {"removed_prefixes": sorted(prefixes)}
    if timed_out:
        result["delete_timeouts"] = timed_out
    return result


def activate(policy_id: str, representation: str, root: Path) -> dict[str, Any]:
    # experiment=None: this stage installs and reads SRv6 state, it transmits
    # no packet, so it makes no claim about which experiment anything belongs
    # to. Defaulting to E1 here made plan_run resolve an identity against the
    # run directory, and any run filed outside an EXP1 tree then aborted with
    # "run plan declares experiment 'E1' but the run is filed under 'EXP5'".
    # The identity a run carries is declared once, by run.execute_run.
    plan = plan_run(policy_id, representation, root, experiment=None)
    topology = plan["topology"]
    prefix = topology.lab_name
    missing = [node for node in plan["nodes"]["involved"] if not node_is_running(container_name(prefix, node))]
    if missing:
        raise ControlError(f"required containers are not running: {', '.join(missing)}")
    clean(root)
    entries = _sid_entries(plan, root)
    try:
        for entry in entries:
            run_in_node(container_name(prefix, entry["node"]), _route_command(entry), check=True)
            entry["installation_status"] = "PASS"
        segments = declared_segments(representation, plan["encoding"])
        command = headend_policy_command(
            plan["policy"].destination_address, representation, segments,
            topology.interface_toward(plan["policy"].headend, plan["path"]["nodes"][1]),
        )
        run_in_node(container_name(prefix, plan["policy"].headend), command, check=True)
    except Exception:
        clean(root)
        raise
    verification = _verify_entries(entries, prefix)
    verification["headend_policy"] = _verify_headend(plan)
    verification["passed"] = verification["passed"] and verification["headend_policy"]["passed"]
    if not verification["passed"]:
        _clean_known(plan, root, prefix, topology, plan["allocation"])
        raise ControlError("PRE-FLIGHT FAILED: exact local SID verification did not pass")
    run_id = f"{policy_id}-{representation}-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}"
    manifest = {
        "schema": "deployment-manifest-v1", "experiment_id": policy_id,
        "policy_id": policy_id, "representation": representation, "run_id": run_id,
        "topology": topology.source_file, "entries": entries,
        "headend_policy": {"node": plan["policy"].headend, "destination": plan["policy"].destination_address,
                            "segments": segments, "mode": ENCAP_MODE[representation], "ownership": "experiment-manager"},
        "verification": verification,
        "status": "ACTIVE",
    }
    manifest_path = root / MANIFEST_DIR / f"{run_id}.json"
    _write_json(manifest_path, manifest)
    _write_json(_state_path(root), {"experiment": "experiment", "policy": policy_id,
                                    "representation": representation, "run_id": run_id,
                                    "status": "ACTIVE", "manifest": str(manifest_path.relative_to(root))})
    return manifest


def deactivate(root: Path) -> dict[str, Any]:
    state = _load_state(root)
    if not state:
        return clean(root)
    manifest = json.loads((root / state["manifest"]).read_text())
    topology = plan_run(manifest["policy_id"], manifest["representation"], root,
                        experiment=None)["topology"]
    prefix = topology.lab_name
    prefixes = {entry["prefix"] for entry in manifest["entries"]}
    prefixes.add(f"{manifest['headend_policy']['destination']}/128")
    timed_out: list[str] = []
    for node in topology.sr_capable_nodes():
        container = container_name(prefix, node)
        if node_is_running(container) and delete_routes(container, sorted(prefixes)) is None:
            timed_out.append(node)
    _write_json(_state_path(root), {"status": "NONE", "previous_run_id": state["run_id"]})
    result = {"status": "NONE", "removed_prefixes": sorted(prefixes)}
    if timed_out:
        result["delete_timeouts"] = timed_out
    return result


def clean(root: Path) -> dict[str, Any]:
    state = _load_state(root)
    if state and state.get("status") == "ACTIVE":
        return deactivate(root)
    allocation = load_allocation(root / "catalogue" / "sid_allocation.yaml")
    removed: list[str] = []
    timed_out: list[str] = []
    for representation in ("classic", "usid"):
        topology = load_topology(representation, root)
        locator = allocation["representations"][representation]["locator_block"].split("::", 1)[0]
        prefixes = {f"{locator}:{identifier}::/48" for identifier in allocation["nodes"].values()}
        # Every function this representation can name, not only the ones with a
        # `functions` entry: End.X's 0005 is a behaviour alias and nothing else,
        # and a sweep that misses it leaves an End.X local SID behind.
        functions = sorted(
            set(allocation["functions"].values())
            | set(allocation["behaviour_aliases"][representation].values())
            | {"0000"}
        )
        for function in functions:
            if representation == "classic":
                prefixes.update(
                    f"{locator}:{identifier}:{function}:0:0:0:0/128"
                    for identifier in allocation["nodes"].values()
                )
            else:
                prefixes.update(
                    f"{locator}:{identifier}:{function}::/128"
                    for identifier in allocation["nodes"].values()
                )
                # uA occupies node plus function, so its local SID is a /64.
                prefixes.update(
                    f"{locator}:{identifier}:{function}::/64"
                    for identifier in allocation["nodes"].values()
                )
        prefixes.update({"fc00:1000:1213::10/128", "fc00:1000:1101::/64"})
        for node in topology.sr_capable_nodes():
            container = container_name(topology.lab_name, node)
            if not node_is_running(container):
                continue
            if delete_routes(container, sorted(prefixes)) is None:
                timed_out.append(f"{representation}:{node}")
        removed.extend(sorted(prefixes))
    _write_json(_state_path(root), {"status": "NONE"})
    result = {"status": "NONE", "removed_prefixes": sorted(set(removed))}
    if timed_out:
        result["delete_timeouts"] = timed_out
    return result


def verify(root: Path) -> dict[str, Any]:
    state = _load_state(root)
    if not state or state.get("status") != "ACTIVE":
        return {"passed": True, "status": "NONE", "message": "no active experiment"}
    manifest = json.loads((root / state["manifest"]).read_text())
    topology = plan_run(manifest["policy_id"], manifest["representation"], root,
                        experiment=None)["topology"]
    result = _verify_entries(manifest["entries"], topology.lab_name)
    plan = plan_run(manifest["policy_id"], manifest["representation"], root,
                    experiment=None)
    result["headend_policy"] = _verify_headend(plan)
    result["passed"] = result["passed"] and result["headend_policy"]["passed"]
    result.update({"status": "ACTIVE", "policy": manifest["policy_id"], "representation": manifest["representation"]})
    return result
