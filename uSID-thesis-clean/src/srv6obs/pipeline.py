"""The experiment pipeline: planning, and the dry run.

``plan_run`` performs every step that can be done from declared data alone —
load, validate, derive the representation, derive the path, choose the capture
points, work out where the output will go. It contacts nothing. ``run.py``'s
live stages are wired in on top of this plan in a later step of the refactor;
until then ``--dry-run`` is the only entry point, which is deliberate: the plan
is reviewable before anything touches the laboratory.

Run directories are policy-centric and numbered, never overwritten:

    results/P01/run_001/
    results/P01/run_002/
"""

from __future__ import annotations

import textwrap

import re
from pathlib import Path
from typing import Any

import yaml

from srv6obs import identity, probe, runlog
from srv6obs.capture_plan import build_capture_plan, derive_path
from srv6obs.expect import expected_trace, load_catalogue
from srv6obs.nodes import policy_nodes
from srv6obs.policy import Policy, load_policy, validate_policy
from srv6obs.represent import carrier_capacity, decode, load_allocation, represent
from srv6obs.topology import load_topology

RUN_DIR_PATTERN = re.compile(r"^run_(\d+)$")


class PipelineError(RuntimeError):
    """The run cannot be planned or executed."""


def results_root(repo_root: Path) -> Path:
    return repo_root / "results"


def next_run_number(policy_id: str, repo_root: Path) -> int:
    """The next unused run number for this policy.

    Existing run directories are never reused or renumbered, so a run can only
    ever be added. This is what stops a repeated experiment overwriting the raw
    evidence of an earlier one (requirement §19, §22).
    """
    policy_dir = results_root(repo_root) / policy_id
    if not policy_dir.is_dir():
        return 1
    used = []
    for child in policy_dir.iterdir():
        match = RUN_DIR_PATTERN.match(child.name)
        if match is not None and child.is_dir():
            used.append(int(match.group(1)))
    return max(used) + 1 if used else 1


def run_directory(policy_id: str, run_number: int, repo_root: Path) -> Path:
    return results_root(repo_root) / policy_id / f"run_{run_number:03d}"


def _traffic_plan(policy: Policy) -> list[dict[str, Any]]:
    """What will be sent, and what each generator is there to measure."""
    from srv6obs.policy import TRAFFIC_KINDS

    plan = []
    for spec in policy.traffic:
        kind = spec["kind"]
        entry = {
            "kind": kind,
            "purpose": TRAFFIC_KINDS[kind]["purpose"],
            "from_node": policy.source_node,
            "to_address": policy.destination_address,
            "parameters": {k: v for k, v in spec.items() if k != "kind"},
        }
        if kind == "icmpv6-echo":
            # The measurement window is what the performance stage divides by,
            # so it is stated here rather than inferred afterwards.
            entry["nominal_duration_seconds"] = round(
                spec["count"] * spec["interval_seconds"], 3
            )
        plan.append(entry)
    return plan


def _failure_plan(policy: Policy, topology) -> dict[str, Any] | None:
    if policy.failure is None:
        return None
    first, second = policy.failure.link
    return {
        "link": [first, second],
        "method": policy.failure.method,
        "interface_to_down": f"{first}:{topology.interface_toward(first, second)}",
        "at_seconds_after_traffic_start": policy.failure.at_seconds,
        "heal_after_seconds": policy.failure.heal_after_seconds,
        "reversible": policy.failure.heal_after_seconds is not None,
    }


def plan_run(policy_id: str, representation: str, repo_root: Path,
             run_number: int | None = None,
             experiment: str | None = identity.DEFAULT_EXPERIMENT) -> dict[str, Any]:
    """Everything derivable from declared data, before the lab is touched.

    Raises rather than returning a half-plan: a policy that cannot be validated
    must stop here, not halfway through a capture.
    """
    runlog.step(f"planning {policy_id} [{representation}]")

    policy_path = repo_root / "policies" / f"{policy_id}.yaml"
    policy = load_policy(policy_path)
    runlog.detail(f"loaded {policy_path}")

    topology = load_topology(representation, repo_root)
    runlog.detail(
        f"topology {topology.source_file}: {len(topology.all_nodes())} nodes, "
        f"{len(topology.sr_capable_nodes())} SR-capable"
    )

    catalogue = load_catalogue(repo_root / "catalogue" / "behaviours.yaml")
    allocation = load_allocation(repo_root / "catalogue" / "sid_allocation.yaml")

    notes = validate_policy(policy, topology, catalogue, allocation, repo_root)
    runlog.step(f"policy {policy_id} validated against {topology.source_file}")

    # The representation is derived from the logical program, and immediately
    # decoded back. If decoding does not return the program we started from,
    # the SIDs do not encode this policy and nothing downstream is meaningful.
    program = policy.program()
    encoded = represent(program, representation, allocation)
    decoded = decode(encoded, allocation)
    if decoded != program:
        raise PipelineError(
            f"{policy_id}: the {representation} encoding does not decode back to the "
            "declared program, so the derived SIDs do not represent this policy"
        )
    runlog.detail(f"{representation} encoding verified by decode round-trip")

    # Validate the expected model during planning too. In particular, a classic
    # plan also needs uSID geometry for its representation-size comparison.
    # Catch missing metadata before execute_run creates a run directory.
    expected_trace(program, representation, allocation, catalogue)

    path = derive_path(policy, topology)
    if not path["unique"]:
        runlog.warn(
            f"{policy_id}: the expected path is not unique — one or more legs have "
            "equal-cost alternatives that IS-IS chooses between. Every alternative "
            "is instrumented."
        )
    if path.get("declared_path_note"):
        runlog.warn(path["declared_path_note"])

    plan = build_capture_plan(policy, topology, path)
    runlog.step(
        f"capture plan: {len(plan['points'])} point(s), "
        f"bracketing {len(plan['bracketed_nodes'])} node(s)"
    )

    # A node the policy addresses an instruction to, but which the capture plan
    # cannot bracket, can never have an execution event attributed to it. Say so
    # now rather than letting it surface as missing rows in the dataset.
    unbracketed = [
        node for node in policy.behaviour_nodes()
        if node not in plan["bracketed_nodes"]
    ]
    if unbracketed:
        runlog.warn(
            f"{policy_id}: instruction node(s) {', '.join(unbracketed)} are not bracketed "
            "by this capture plan, so no execution event can be attributed to them"
        )

    number = run_number if run_number is not None else next_run_number(policy_id, repo_root)
    directory = run_directory(policy_id, number, repo_root)

    # The experiment this run belongs to is DECLARED here, in the plan, before
    # anything is contacted -- not read back from the output path afterwards.
    # `resolve` still cross-checks the path when the run is filed under an
    # experiment tree, so the old guarantee is kept and the silent EXP0 that
    # the policy-centric results tree produced is gone.
    experiment_tag = identity.resolve(experiment, directory)

    return {
        "experiment": experiment_tag,
        "experiment_declared": identity.declared(experiment_tag),
        "policy": policy,
        "topology": topology,
        "representation": representation,
        "allocation": allocation,
        "catalogue": catalogue,
        "encoding": encoded,
        "path": path,
        "capture_plan": plan,
        "nodes": policy_nodes(
            topology, policy.headend, policy.behaviour_nodes(),
            policy.source_node, policy.destination_node,
        ),
        "traffic_plan": _traffic_plan(policy),
        "failure_plan": _failure_plan(policy, topology),
        "validation_notes": notes,
        "unbracketed_instruction_nodes": unbracketed,
        "run_number": number,
        "run_directory": str(directory),
        "repetitions": policy.repetitions,
    }


# ---------------------------------------------------------------------------
# Dry-run report
# ---------------------------------------------------------------------------

def _rule(title: str) -> str:
    return f"\n{title}\n{'-' * len(title)}"


def format_dry_run(plan: dict[str, Any]) -> str:
    """The human-readable dry run (requirement §18)."""
    policy: Policy = plan["policy"]
    topology = plan["topology"]
    path = plan["path"]
    capture = plan["capture_plan"]
    encoding = plan["encoding"]

    out: list[str] = []
    out.append("=" * 78)
    out.append(f"DRY RUN — {policy.policy_id} [{plan['representation']}] — nothing is contacted")
    out.append(f"experiment    {plan['experiment']}"
               f"  (declared: {str(plan['experiment_declared']).lower()})")
    out.append("=" * 78)

    out.append(_rule("Policy"))
    out.append(f"  file            {policy.source_file}")
    out.append(f"  application     {policy.application}")
    out.append(f"  description     {policy.description}")
    out.append(f"  source          {policy.source_node} ({policy.source_address})")
    out.append(f"  destination     {policy.destination_node} ({policy.destination_address})")
    out.append(f"  headend         {policy.headend}")
    out.append(f"  instructions    {len(policy.instructions)}")

    out.append(_rule("Topology"))
    out.append(f"  file            {topology.source_file}  (lab '{topology.lab_name}')")
    out.append(f"  all nodes       {len(plan['nodes']['all'])}")
    out.append(f"  SR-capable      {len(plan['nodes']['sr_capable'])}"
               f"  ({', '.join(plan['nodes']['sr_capable'])})")
    out.append(f"  policy involves {', '.join(plan['nodes']['involved'])}")

    out.append(_rule("Behaviours and derived SIDs"))
    out.append("  SIDs are derived from the behaviour list, never declared in the policy.")
    for index, instruction in enumerate(policy.instructions, start=1):
        node = topology.nodes[instruction.node]
        arguments = (
            "  " + ", ".join(f"{k}={v}" for k, v in instruction.arguments.items())
            if instruction.arguments else ""
        )
        out.append(f"  {index}. {instruction.node:9s} {instruction.behaviour:9s} "
                   f"[{node.role}]{arguments}")
    if encoding.get("segment_list"):
        out.append("  segment list:")
        for index, sid in enumerate(encoding["segment_list"]):
            out.append(f"    [{index}] {sid}")
    carriers = encoding.get("carriers", [])
    if carriers:
        capacity = carrier_capacity(plan["allocation"]["representations"]["usid"])
        for carrier_index, carrier in enumerate(carriers):
            # A slot's function is only carried when it is not the transit
            # default 0000, so a transit instruction costs one slot and a
            # bound-function one costs two. That is what fills a carrier.
            micro_sids = [
                value
                for slot in carrier["slots"]
                for value in (slot["node"], slot["behaviour"])
                if value != "0000"
            ]
            out.append(f"  carrier {carrier_index}: {carrier['destination_address']}")
            out.append(f"    {len(micro_sids)} of {capacity} micro-SID slots used"
                       f"  [{' | '.join(micro_sids)}]")
            if len(micro_sids) == capacity:
                out.append("    carrier is exactly full: one more instruction would need "
                           "a second carrier and a larger SRH")

    out.append(_rule("Expected path"))
    out.append(f"  {' -> '.join(path['nodes'])}")
    out.append(f"  hop count       {path['hop_count']}")
    out.append(f"  unique          {path['unique']}")
    if not path["unique"]:
        for leg in path["legs"]:
            if leg["shortest_path_count"] > 1:
                out.append(f"    {leg['from']} -> {leg['to']}: "
                           f"{leg['shortest_path_count']} equal-cost routes, all instrumented")
    if path.get("declared_path_note"):
        out.append(f"  NOTE  {path['declared_path_note']}")

    out.append(_rule(f"Capture points ({capture['mode']})"))
    out.extend(textwrap.wrap(capture["note"], width=76,
                             initial_indent="  ", subsequent_indent="  "))
    scope = capture.get("scope")
    if scope is not None:
        out.append("")
        out.extend(textwrap.wrap(scope["selection_rule"], width=76,
                                 initial_indent="  Selection rule: ",
                                 subsequent_indent="  "))
        out.append("")
        out.append("  Nodes considered, and why each was or was not selected:")
        for entry in scope["nodes_considered"]:
            mark = "CAPTURE" if entry["selected"] else "  skip "
            out.append(f"    {mark}  {entry['node']:14s} {entry['reason']}")
        out.append("")
        out.append("  Interfaces selected, and why:")
    for point in capture["points"]:
        if scope is not None:
            out.append(f"    {point['node']:9s} {point['interface']:6s} "
                       f"{point['interface_role']:15s} {point['policy_relation']:18s} "
                       f"-> {point['capture_file']}")
            out.append(f"      {point['interface_role_reason']}")
        else:
            out.append(f"  {point['node']:9s} {point['interface']:6s} {point['role']:18s} "
                       f"-> {point['capture_file']}")
    if scope is not None:
        out.append("")
        out.append("  Interfaces present but NOT captured, on every selected node:")
        for entry in next(iter(scope["interfaces_excluded_per_node"].values()), []):
            out.append(f"    {entry['interface']:6s} {entry['role']:12s} "
                       f"{entry['excluded_because']}")
        out.append("")
        out.append("  The per-policy relation column above is an annotation applied AFTER")
        out.append("  selection. It records how the prediction relates to an interface; it")
        out.append("  played no part in choosing one.")
    out.append(f"  bracketed nodes  {', '.join(capture['bracketed_nodes'])}")
    if plan["unbracketed_instruction_nodes"]:
        out.append(f"  NOT bracketed    {', '.join(plan['unbracketed_instruction_nodes'])}"
                   "  (no execution event can be attributed to these)")

    out.append(_rule("Traffic"))
    for spec in plan["traffic_plan"]:
        parameters = ", ".join(f"{k}={v}" for k, v in spec["parameters"].items())
        out.append(f"  {spec['kind']:13s} from {spec['from_node']} to {spec['to_address']}")
        out.append(f"                {parameters}")
        out.append(f"                measures: {spec['purpose']}")
        if spec["kind"] == "icmpv6-echo":
            # What every one of those packets will be called, and where the
            # identity will live. Stated before the run so a reader can check
            # that no SRv6 field carries it.
            first = probe.ProbeIdentity(
                experiment=plan["experiment"],
                policy_id=plan["policy"].policy_id,
                representation=plan["representation"],
                run_number=plan["run_number"], sequence=1,
            )
            last = first.at_sequence(spec["parameters"]["count"])
            out.append(f"                fingerprint: {probe.FINGERPRINT_FORMAT}, "
                       f"{probe.HEADER_SIZE}-byte header in the ICMPv6 payload")
            out.append(f"                PacketIDs:   {first.packet_id} .. {last.packet_id}")
            out.append("                identity is carried in the payload only; no IPv6, "
                       "SRH or uSID field is used for it")

    out.append(_rule("Repetitions"))
    out.append(f"  {plan['repetitions']} run(s) of this policy under this representation")
    out.append(f"  next run number  run_{plan['run_number']:03d}")

    out.append(_rule("Failure"))
    if plan["failure_plan"] is None:
        out.append("  none declared")
    else:
        failure = plan["failure_plan"]
        out.append(f"  link            {failure['link'][0]} - {failure['link'][1]}")
        out.append(f"  method          {failure['method']} on {failure['interface_to_down']}")
        out.append(f"  at              {failure['at_seconds_after_traffic_start']}s "
                   "after traffic start")
        out.append(f"  heal after      {failure['heal_after_seconds']}s"
                   if failure["reversible"] else
                   "  heal after      NOT DECLARED — the link stays down after the run")

    out.append(_rule("Output"))
    out.append(f"  {plan['run_directory']}/")
    for subdirectory in ("raw/pcaps", "raw/node_state", "raw/performance", "raw/commands",
                         "processed", "reports"):
        out.append(f"    {subdirectory}/")
    out.append("    experiment.log")

    if plan["validation_notes"]:
        out.append(_rule("Validation evidence"))
        for note in plan["validation_notes"]:
            out.append(f"  {note}")

    out.append("")
    out.append("Dry run only: no container was contacted, no router state changed,")
    out.append("no capture started and no traffic generated.")
    return "\n".join(out)
