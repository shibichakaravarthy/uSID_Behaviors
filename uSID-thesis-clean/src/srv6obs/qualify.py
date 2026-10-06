"""Stage 5: lab preflight and qualification checks (Thesis §4.3).

§4.3 fixes the condition set: "containers running, interfaces present and up,
IPv6 addressing correct, IS-IS adjacencies established, locators advertised,
local SIDs installed with the expected behaviour association, and capture
interfaces available. A run that fails qualification is discarded and not
analysed, so that a defect in the environment is not recorded as an observation
about SRv6 execution."

Every check here answers "can this run be analysed at all", never "did the
program execute correctly" — that question belongs to stage 11, long after this
stage has finished and only once packet evidence exists. A failed check
discards the run before a single packet is captured.

Nothing in this stage modifies a lab node. Qualification that installed a
missing tool would change the node it is about to observe, and the archived
node state would then describe a node the run itself had altered. Capture
tooling lives in a sidecar container that shares the node's network namespace
(see `observe.py`), so the condition checked here is that the *interface*
exists, not that the node carries a capture binary.
"""

from __future__ import annotations

import re
from typing import Any

from srv6obs.lab import container_name, node_is_running, run_in_node


class QualifyError(RuntimeError):
    """One or more preflight conditions failed; the run is discarded."""

    def __init__(self, report: dict[str, Any]):
        failed = [c["name"] for c in report["checks"] if not c["passed"]]
        super().__init__(f"preflight failed: {', '.join(failed)}")
        self.report = report


def _check(name: str, passed: bool, detail: dict[str, Any], condition: str) -> dict[str, Any]:
    return {"name": name, "passed": bool(passed), "condition": condition, "detail": detail}


def _check_running(topology_prefix: str, node: str) -> dict[str, Any]:
    container = container_name(topology_prefix, node)
    running = node_is_running(container)
    return _check(f"container_running:{node}", running,
                   {"container": container, "running": running},
                   "containers running")


def _check_frr_reachable(topology_prefix: str, node: str) -> dict[str, Any]:
    container = container_name(topology_prefix, node)
    result = run_in_node(container, ["vtysh", "-c", "show version"], check=False, timeout=10)
    return _check(f"frr_reachable:{node}", result.returncode == 0,
                   {"container": container, "returncode": result.returncode, "stdout": result.stdout},
                   "control plane reachable")


def _check_isis_adjacency(topology_prefix: str, node: str) -> dict[str, Any]:
    """IS-IS adjacencies established. vtysh exits 0 even when it did not
    understand the command and prints its complaint on stdout, so the text is
    checked for a rejection as well as the exit status."""
    container = container_name(topology_prefix, node)
    result = run_in_node(container, ["vtysh", "-c", "show isis neighbor"], check=False, timeout=10)
    rejected = bool(re.search(r"unknown command|% ", result.stdout, re.IGNORECASE))
    up = len(re.findall(r"\bUp\b", result.stdout))
    return _check(f"isis_adjacency:{node}", result.returncode == 0 and not rejected and up > 0,
                   {"container": container, "adjacencies_up": up, "vtysh_rejected": rejected,
                    "stdout": result.stdout},
                   "IS-IS adjacencies established")


def _check_locator_advertised(topology_prefix: str, node: str, locator_block: str) -> dict[str, Any]:
    container = container_name(topology_prefix, node)
    result = run_in_node(container, ["vtysh", "-c", "show segment-routing srv6 locator"],
                          check=False, timeout=10)
    rejected = bool(re.search(r"unknown command|% ", result.stdout, re.IGNORECASE))
    prefix = locator_block.split("::", 1)[0]
    present = prefix in result.stdout
    return _check(f"locator_advertised:{node}", result.returncode == 0 and not rejected and present,
                   {"container": container, "locator_block": locator_block,
                    "vtysh_rejected": rejected, "stdout": result.stdout},
                   "locators advertised")


def _check_local_sid(topology_prefix: str, node: str, node_identifier: str,
                      locator_block: str) -> dict[str, Any]:
    """A local SID installed at this node, with a behaviour association.

    Table 4.2: this establishes that the behaviour was *installed*. It is never
    evidence that it ran, and no later stage may treat it as such.
    """
    container = container_name(topology_prefix, node)
    result = run_in_node(container, ["ip", "-6", "route", "show", "table", "all"],
                          check=False, timeout=15)
    prefix = locator_block.split("::", 1)[0]
    local_sids = [
        line.strip() for line in result.stdout.splitlines()
        if "seg6local" in line and prefix in line
    ]
    behaviours = sorted({
        match.group(1) for line in local_sids
        for match in [re.search(r"action (\S+)", line)] if match
    })
    return _check(f"local_sid_installed:{node}", bool(local_sids),
                   {"container": container, "node_identifier": node_identifier,
                    "local_sid_entries": local_sids, "behaviours_associated": behaviours,
                    "note": "installation is not execution (Table 4.2)"},
                   "local SIDs installed with the expected behaviour association")


def _check_capture_interface(topology_prefix: str, node: str, interface: str) -> dict[str, Any]:
    """The planned capture interface exists and is up.

    Nothing is installed to establish this: the interface list is read, and the
    capture itself runs in a sidecar that shares this node's network namespace.
    """
    container = container_name(topology_prefix, node)
    result = run_in_node(container, ["ip", "-o", "link", "show", interface], check=False, timeout=10)
    up = result.returncode == 0 and ("state UP" in result.stdout or "UP," in result.stdout)
    return _check(f"capture_interface_up:{node}:{interface}", up,
                   {"container": container, "interface": interface,
                    "returncode": result.returncode, "stdout": result.stdout.strip()},
                   "capture interfaces available")


def _check_addressing(topology_prefix: str, node: str) -> dict[str, Any]:
    container = container_name(topology_prefix, node)
    result = run_in_node(container, ["ip", "-6", "-o", "addr", "show", "scope", "global"],
                          check=False, timeout=10)
    addresses = [line.strip() for line in result.stdout.splitlines() if line.strip()]
    return _check(f"ipv6_addressing:{node}", bool(addresses),
                   {"container": container, "global_addresses": len(addresses),
                    "stdout": result.stdout},
                   "interfaces present and up, IPv6 addressing correct")


def _check_reachable(topology_prefix: str, source_node: str, destination: str) -> dict[str, Any]:
    """A functional path exists before the run starts.

    This is a qualification probe, not evidence: it runs before any capture
    opens and its outcome is never read by reconstruction or verification.
    Delivery does not show which instructions executed (§4.1 commitment 2).
    """
    container = container_name(topology_prefix, source_node)
    result = run_in_node(container, ["ping", "-6", "-c", "1", "-W", "2", destination],
                          check=False, timeout=10)
    return _check(f"reachable:{source_node}->{destination}", result.returncode == 0,
                   {"container": container, "returncode": result.returncode,
                    "stdout": result.stdout,
                    "note": "qualification only; never read as evidence of execution"},
                   "functional path present before the run")


def run_preflight(
    topology_prefix: str,
    frr_nodes: list[str],
    observation_points: list[tuple[str, str]],
    source_node: str,
    destination: str,
    allocation: dict[str, Any] | None = None,
    representation: str | None = None,
    fault_condition: str = "none",
) -> dict[str, Any]:
    """Run every §4.3 condition and return the report written to raw/preflight.json.

    Raises :class:`QualifyError` if any *disqualifying* condition fails, which
    discards the run.

    Preflight exists so that "a defect in the environment is not recorded as an
    observation about SRv6 execution" (§4.3). A deliberately injected network
    fault is not a defect in the environment — it is the experiment. Under such
    a fault the end-to-end reachability probe is *expected* to fail, and
    discarding the run on that basis would make the four network-fault
    conditions of Table 4.3 unobservable in principle.

    So under a declared network fault the reachability probe still runs and its
    outcome is still recorded, but it does not disqualify. Every other condition
    — containers running, interfaces up, addressing, IS-IS adjacency, locators
    advertised, local SIDs installed, capture interfaces present — still
    disqualifies, because those really would be environment defects and the
    fault is not supposed to have touched them.
    """
    # `none` and the evidence-limitation condition leave the forwarding path
    # intact, so reachability must hold for them exactly as for a baseline.
    reachability_is_expected = fault_condition in ("none", "removed_observation_point")
    locator_block = None
    node_ids: dict[str, str] = {}
    if allocation and representation:
        locator_block = allocation["representations"][representation]["locator_block"]
        node_ids = allocation.get("nodes", {})

    checks: list[dict[str, Any]] = []
    for node in frr_nodes:
        checks.append(_check_running(topology_prefix, node))
        checks.append(_check_frr_reachable(topology_prefix, node))
        checks.append(_check_addressing(topology_prefix, node))
        checks.append(_check_isis_adjacency(topology_prefix, node))
        if locator_block:
            checks.append(_check_locator_advertised(topology_prefix, node, locator_block))
            checks.append(_check_local_sid(topology_prefix, node, node_ids.get(node, ""), locator_block))
    checks.append(_check_running(topology_prefix, source_node))
    for node, interface in observation_points:
        checks.append(_check_running(topology_prefix, node))
        checks.append(_check_capture_interface(topology_prefix, node, interface))
    reachability = _check_reachable(topology_prefix, source_node, destination)
    if not reachability_is_expected:
        reachability["disqualifying"] = False
        reachability["note_fault"] = (
            f"fault condition {fault_condition!r} is a network fault, so a broken forwarding "
            "path is the injected condition rather than an environment defect. The probe's "
            "outcome is recorded; it does not discard the run. Delivery is never evidence of "
            "execution in either direction (§4.1)."
        )
    checks.append(reachability)

    report = {
        "schema": "preflight-v1",
        "condition_set": "Thesis §4.3",
        "checks": checks,
        "passed_count": sum(1 for c in checks if c["passed"]),
        "total_count": len(checks),
        "passed": all(check["passed"] for check in checks
                      if check.get("disqualifying", True)),
        "non_disqualifying_failures": [
            check["name"] for check in checks
            if not check["passed"] and not check.get("disqualifying", True)
        ],
        "fault_condition": fault_condition,
        "note": (
            "A run that fails any condition is discarded and not analysed, so that a defect in "
            "the environment is not recorded as an observation about SRv6 execution (§4.3). "
            "Nothing in this stage modifies a lab node."
        ),
    }
    if not report["passed"]:
        raise QualifyError(report)
    return report


def main() -> None:
    raise NotImplementedError(
        "qualify.py has no standalone CLI; it is called from srv6obs.run as part of one run"
    )


if __name__ == "__main__":
    main()
