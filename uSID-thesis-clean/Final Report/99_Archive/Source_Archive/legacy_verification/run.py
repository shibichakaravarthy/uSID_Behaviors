"""Stages 1-6: one run, from a declared experiment to a self-contained run
directory of raw evidence.

This is the orchestrator ``run.sh`` calls. It sequences the modules that own
each stage — it does not itself decide anything about a packet. Stages 7-11
(extract, correlate, reconstruct, classify, verify) are out of scope here and
are never imported.

Ordering matches ARCHITECTURE.md §2: stage 3 (Texp) completes and is hashed
into run.yaml — written to disk — before stage 6 (Observe) opens any capture,
and stage 4 (Install) is confirmed before stage 6 starts, so no configuration
traffic can fall inside a capture window.
"""

from __future__ import annotations

import argparse
import datetime
import json
import shutil
import sys
from pathlib import Path
from typing import Any

import yaml

from srv6obs import collect, evidence
from srv6obs.expect import expected_trace, load_catalogue
from srv6obs.install import InstallError, install_program
from archive.legacy_loader import LogicalProgram, load_logical_program
from srv6obs.qualify import QualifyError, run_preflight
from srv6obs.represent import decode, load_allocation, represent

REPO_ROOT = Path(__file__).resolve().parents[2]

TOPOLOGY_FILE = {
    "classic": "topology/SRv6_lab.yml",
    "usid": "topology/uSID.yml",
}
TOPOLOGY_PREFIX = {
    "classic": "srv6-lab",
    "usid": "uSID-lab",
}
DEPLOYMENT_DIR = {
    "classic": "deployment/srv6_bash",
    "usid": "deployment/usid",
}
CONFIG_DIR = {
    "classic": "configs/SRv6",
    "usid": "configs/uSID",
}


class DeclareError(RuntimeError):
    """The declared program references something the lab does not define."""


def load_experiment(path: Path) -> dict[str, Any]:
    document = yaml.safe_load(path.read_text())
    if document.get("schema") != "experiment-v1":
        raise ValueError(f"{path}: expected schema experiment-v1")
    return document


def validate_program_against_lab(program: LogicalProgram, allocation: dict[str, Any],
                                  observation_points: dict[str, Any]) -> None:
    """Stage 1 fail condition: a node/behaviour/address the lab does not define."""
    known_nodes = set(allocation["nodes"]) | {program.headend}
    for instruction in program.instructions:
        if instruction.node not in known_nodes:
            raise DeclareError(f"program names node {instruction.node!r}, unknown to the lab's SID allocation")
        if instruction.node not in observation_points:
            raise DeclareError(f"program names node {instruction.node!r}, absent from catalogue/observation_points.yaml")
    if program.headend not in observation_points:
        raise DeclareError(f"headend {program.headend!r} is absent from catalogue/observation_points.yaml")


def _adjacency(observation_points: dict[str, Any]) -> dict[str, dict[str, str]]:
    """node -> {neighbour: local interface}, from the declared topology map."""
    graph: dict[str, dict[str, str]] = {}
    for node, entry in observation_points.items():
        graph[node] = {
            interface["connects_to"]: interface["name"]
            for interface in entry.get("interfaces", [])
        }
    return graph


def _shortest_paths(graph: dict[str, dict[str, str]], source: str, target: str) -> list[list[str]]:
    """Every shortest path from *source* to *target*, by breadth-first search.

    All of them are returned, not one: where the Clos fabric offers equal-cost
    paths the hop count is determined but the specific route is not, and that
    is the same ambiguity §4.7 requires to be classified U rather than resolved
    by picking a candidate.
    """
    if source == target:
        return [[source]]
    frontier = [[source]]
    seen = {source: 0}
    complete: list[list[str]] = []
    depth = 0
    while frontier and not complete:
        depth += 1
        nxt: list[list[str]] = []
        for path in frontier:
            for neighbour in graph.get(path[-1], {}):
                if seen.get(neighbour, depth) < depth:
                    continue
                seen.setdefault(neighbour, depth)
                extended = path + [neighbour]
                if neighbour == target:
                    complete.append(extended)
                else:
                    nxt.append(extended)
        frontier = nxt
    return complete


def expected_path(program: LogicalProgram, observation_points: dict[str, Any]) -> dict[str, Any]:
    """The node sequence N_0 -> N_1 -> ... -> N_h a packet is expected to take.

    Derived from the declared topology graph and the declared waypoints — the
    headend followed by each instruction node in order — never hand-maintained
    and never taken from a capture. This is where the path length ``h`` of
    Table 4.5 comes from, so that ``h`` is a property of the path the declared
    segment list realises rather than a label attached to a program identifier.

    Where a leg has more than one shortest path the ambiguity is recorded
    rather than resolved: the hop count is determined, the specific route is
    not, and §4.7 classifies exactly that situation as not establishable.
    """
    graph = _adjacency(observation_points)
    waypoints = [program.headend] + [instruction.node for instruction in program.instructions]
    nodes: list[str] = [waypoints[0]]
    legs = []
    for start, end in zip(waypoints, waypoints[1:]):
        candidates = _shortest_paths(graph, start, end)
        if not candidates:
            raise DeclareError(
                f"the declared topology has no path from {start!r} to {end!r}; the program "
                "names a waypoint the lab cannot reach"
            )
        legs.append({
            "from": start, "to": end,
            "hops": len(candidates[0]) - 1,
            "shortest_path_count": len(candidates),
            "path": candidates[0],
            "equal_cost_alternatives": candidates[1:] if len(candidates) > 1 else [],
        })
        nodes.extend(candidates[0][1:])
    ambiguous = [leg for leg in legs if leg["shortest_path_count"] > 1]
    return {
        "waypoints": waypoints,
        "nodes": nodes,
        "h": len(nodes) - 1,
        "legs": legs,
        "unique": not ambiguous,
        "note": (
            "derived by breadth-first shortest path over the declared topology graph. "
            + ("Every leg has exactly one shortest path." if not ambiguous else
                f"{len(ambiguous)} leg(s) have equal-cost alternatives; the realised route is chosen "
                "by IS-IS SPF and is not determined by the declaration. Every alternative is recorded.")
        ),
    }


def _interface_toward(node: str, neighbour: str, observation_points: dict[str, Any]) -> str:
    interfaces = observation_points.get(node, {}).get("interfaces", [])
    match = next((i for i in interfaces if i["connects_to"] == neighbour), None)
    if match is None:
        raise DeclareError(
            f"no interface from {node} to {neighbour} in catalogue/observation_points.yaml"
        )
    return match["name"]


def build_observation_plan(program: LogicalProgram, observation_points: dict[str, Any],
                            condition: str, path: dict[str, Any]) -> dict[str, Any]:
    """The capture points the observation condition selects (§4.6).

    ``multi``   one point per link of the expected path. Consecutive links then
                share exactly one node, so every node on the path is bracketed
                by an arriving and a departing capture (Table 4.2).

    ``multi`` is the only condition. A one-point plan brackets no node and so
    can attribute execution to none; it was carried as a control for Eq. 4.17
    and was withdrawn from the study together with that equation.
    """
    if condition == "multi":
        # Every link of every equal-cost candidate path, not only of the one
        # BFS happened to enumerate first. Where IS-IS SPF may pick either of
        # two routes, instrumenting one of them and finding nothing there would
        # be an instrumentation gap reported as an observability result.
        points = []
        seen: set[tuple[str, str]] = set()
        for leg in path["legs"]:
            for candidate in [leg["path"], *leg["equal_cost_alternatives"]]:
                for upstream, downstream in zip(candidate, candidate[1:]):
                    interface = _interface_toward(upstream, downstream, observation_points)
                    if (upstream, interface) in seen:
                        continue
                    seen.add((upstream, interface))
                    points.append({
                        "node": upstream,
                        "interface": interface,
                        "on_primary_path": candidate is leg["path"],
                        "rationale": (
                            f"the {upstream}-{downstream} link of the {leg['from']}->{leg['to']} leg"
                            + ("" if candidate is leg["path"] else " (equal-cost alternative)")
                            + "; together with the neighbouring links it brackets the node between them"
                        ),
                    })
        # §4.6 names the ingress and the egress node among the observation
        # points. A capture on the path's first and last links alone brackets
        # neither: the headend's encapsulation is only visible with a capture on
        # the link the packet arrives on, and the egress node's decapsulation
        # only with a capture on the link it leaves on. Both are the links to
        # those nodes' off-path neighbours.
        for endpoint, role in ((path["nodes"][0], "domain_ingress"),
                                (path["nodes"][-1], "domain_egress")):
            on_path = set(path["nodes"])
            for interface in observation_points.get(endpoint, {}).get("interfaces", []):
                if interface["connects_to"] in on_path:
                    continue
                if (endpoint, interface["name"]) in seen:
                    continue
                seen.add((endpoint, interface["name"]))
                points.append({
                    "node": endpoint,
                    "interface": interface["name"],
                    "on_primary_path": False,
                    "role": role,
                    "rationale": (
                        f"the {endpoint}-{interface['connects_to']} link, off the SR path; with the "
                        f"first/last path link it brackets {endpoint} itself (§4.6 names the ingress "
                        "and egress nodes among the observation points)"
                    ),
                })
        if not points:
            raise DeclareError("the expected path has no links to observe")
        return {
            "schema": "observation-plan-v1",
            "condition": "multi",
            "expected_path": path,
            "points": points,
            "note": (
                "One capture per link of the expected path. Two captures on the same link bracket "
                "nothing; two captures on adjacent links bracket the node between them."
            ),
        }

    raise DeclareError(f"unknown observation condition {condition!r}; expected 'multi'")


def apply_observation_fault(plan: dict[str, Any], fault_condition: str,
                             faults: dict[str, Any], path: dict[str, Any]) -> dict[str, Any]:
    """Apply the one Table 4.3 condition that is a change to the *observation*,
    not to the network.

    `removed_observation_point` removes one configured capture point and leaves
    the lab completely untouched — that is the whole point of the condition. It
    is the critical row of Table 4.3: a procedure that returned FAIL here could
    not tell a defective network from a partially instrumented one. The point
    removed is the one bracketing the first declared instruction's node, so a
    transition that would otherwise be established becomes unestablishable.

    The network-fault conditions are not applied here, because none of them is a
    change to the observation. `incorrect_sid` is rendered by stage 4, which owns
    the headend policy, and passes through this function untouched. The three
    that mutate node-local state away from the headend are refused by stage 4
    rather than run with the mutation silently skipped, which would archive a
    baseline run under a fault label.
    """
    if fault_condition == "none":
        return plan

    definition = faults["faults"].get(fault_condition)
    if definition is None:
        raise DeclareError(f"fault condition {fault_condition!r} is not defined in experiments/faults.yaml")

    if fault_condition != "removed_observation_point":
        # Every other condition mutates installed state rather than the
        # observation plan, so this stage leaves the plan alone and lets stage 4
        # decide. Stage 4 renders the ones it owns and refuses the rest; that
        # decision lives with the stage that would have to roll the mutation
        # back, not here.
        return plan

    if len(path["nodes"]) < 3:
        raise DeclareError("the expected path is too short to remove an observation point from")
    target = path["waypoints"][1] if len(path["waypoints"]) > 1 else path["nodes"][1]
    remaining = [point for point in plan["points"] if point["node"] != target]
    removed = [point for point in plan["points"] if point["node"] == target]
    if not removed:
        raise DeclareError(
            f"no configured observation point sits at {target!r}; there is nothing to remove"
        )
    mutated = dict(plan)
    mutated["points"] = remaining
    mutated["fault_condition"] = fault_condition
    mutated["removed_points"] = removed
    mutated["fault_note"] = (
        f"Table 4.3, evidence limitation: {len(removed)} configured capture point(s) at {target} were "
        "removed from the plan. The network is unchanged — no command was issued to any node. The "
        "predicted verdict is INCONCLUSIVE: missing evidence is not failure (§4.1, §4.8)."
    )
    return mutated


def run_id_for(experiment_id: str, representation: str) -> str:
    timestamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"{experiment_id}_{representation}_{timestamp}"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("experiment", type=Path, help="path to an experiment-v1 YAML file")
    parser.add_argument("--representation", default=None,
                         help="one of the experiment's declared representations; default: the first")
    parser.add_argument("--runs-dir", type=Path, default=REPO_ROOT / "runs")
    parser.add_argument("--no-analyse", action="store_true",
                         help="stop after stage 6; stages 7-11 can then be run later from the archive")
    args = parser.parse_args()

    experiment_path = args.experiment.resolve()
    experiment = load_experiment(experiment_path)
    representation = args.representation or experiment["representations"][0]
    if representation not in experiment["representations"]:
        raise SystemExit(f"representation {representation!r} is not declared by experiment {experiment['id']!r}")

    topology_prefix = TOPOLOGY_PREFIX[representation]
    program_path = (REPO_ROOT / "experiments" / experiment["logical_program"]).resolve()
    program = load_logical_program(program_path)

    allocation = load_allocation(REPO_ROOT / "catalogue/sid_allocation.yaml")
    catalogue = load_catalogue(REPO_ROOT / "catalogue/behaviours.yaml")
    observation_points = yaml.safe_load(
        (REPO_ROOT / "catalogue/observation_points.yaml").read_text()
    )["points"]

    validate_program_against_lab(program, allocation, observation_points)
    path = expected_path(program, observation_points)
    plan = build_observation_plan(
        program, observation_points, experiment["observation_condition"], path
    )
    faults = yaml.safe_load((REPO_ROOT / "experiments" / "faults.yaml").read_text())
    plan = apply_observation_fault(plan, experiment["fault_condition"], faults, path)

    run_id = run_id_for(experiment["id"], representation)
    run_dir = evidence.new_run_dir(args.runs_dir, run_id)
    print(f"run directory: {run_dir}")

    run_record: dict[str, Any] = {
        "schema": "run-v1",
        "run_id": run_id,
        "experiment": experiment["id"],
        "program": program.identifier,
        "representation": representation,
        "observation_condition": experiment["observation_condition"],
        "fault_condition": experiment["fault_condition"],
        "predicted_verdict": experiment["predicted_verdict"],
        "program_length_n": len(program.instructions),
        "path_length_h": path["h"],
        "expected_path_unique": path["unique"],
        "observation_point_count": len(plan["points"]),
        "started_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "stages_completed": [],
    }

    try:
        # ---- Stage 1: Declare ----
        for src in [
            experiment_path,
            program_path,
            REPO_ROOT / "catalogue/behaviours.yaml",
            REPO_ROOT / "catalogue/sid_allocation.yaml",
            REPO_ROOT / "catalogue/observation_points.yaml",
            REPO_ROOT / "experiments/faults.yaml",
            REPO_ROOT / TOPOLOGY_FILE[representation],
            REPO_ROOT / CONFIG_DIR[representation],
            REPO_ROOT / DEPLOYMENT_DIR[representation],
        ]:
            evidence.freeze_file(src, run_dir / "inputs", REPO_ROOT)
        evidence.write_yaml(run_dir / "inputs" / "observation_plan.yaml", plan)
        run_record["stages_completed"].append("declare")

        # ---- Stage 2: Represent ----
        rep_classic = represent(program, "classic", allocation)
        rep_usid = represent(program, "usid", allocation)
        dec_classic = decode(rep_classic, allocation)
        dec_usid = decode(rep_usid, allocation)
        equivalence = {
            "schema": "equivalence-v1",
            "dec_classic_equals_program": dec_classic == program,
            "dec_usid_equals_program": dec_usid == program,
            "dec_classic_equals_dec_usid": dec_classic == dec_usid,
        }
        equivalence["holds"] = all(equivalence[k] for k in (
            "dec_classic_equals_program", "dec_usid_equals_program", "dec_classic_equals_dec_usid"
        ))
        evidence.write_json(run_dir / "expected/representation.json",
                             {"classic": rep_classic, "usid": rep_usid})
        evidence.write_json(run_dir / "expected/equivalence.json", equivalence)
        if not equivalence["holds"]:
            raise DeclareError("rep/dec equivalence (Eq. 4.4) does not hold; classic and usid "
                                "are not two representations of the same program")
        run_record["stages_completed"].append("represent")

        # ---- Stage 3: Expect ----
        texp = expected_trace(program, representation, allocation, catalogue)
        texp_hash = evidence.write_json(run_dir / "expected/Texp.json", texp)
        run_record["texp_sha256"] = texp_hash
        run_record["texp_generated_at"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
        run_record["stages_completed"].append("expect")
        # Written to disk here, before anything opens a capture, so that "the
        # expected model was generated before observation" (§4.10.3) is
        # checkable from the archive rather than asserted by this code: the
        # hash and its timestamp exist in run.yaml before the first frame does.
        evidence.write_yaml(run_dir / "run.yaml", run_record)

        # ---- Stage 4: Install ----
        # The headend egress interface is derived from the topology graph and
        # the expected path, never hardcoded: it is the interface facing the
        # first node the declared program's path traverses.
        rep_for_run = rep_classic if representation == "classic" else rep_usid
        headend_egress = _interface_toward(
            program.headend, path["nodes"][1], observation_points
        )
        apply_record = install_program(
            topology_prefix=topology_prefix,
            headend=program.headend,
            destination=program.endpoints["destination"],
            representation=representation,
            representation_doc=rep_for_run,
            egress_interface=headend_egress,
            fault_condition=experiment["fault_condition"],
            allocation=allocation,
        )
        evidence.write_text(
            run_dir / "installed/commands.txt",
            "# headend encapsulation policy issued by stage 4 (src/srv6obs/install.py),\n"
            "# rendered from rep(P, E) and confirmed by reading the node back:\n"
            f"{apply_record['install_command']}\n"
            f"{apply_record['confirm_command']}\n",
        )
        evidence.write_json(run_dir / "installed/apply.log", apply_record)
        run_record["stages_completed"].append("install")

        # ---- Stage 5: Qualify ----
        frr_nodes = [program.headend] + [i.node for i in program.instructions]
        frr_nodes = list(dict.fromkeys(frr_nodes))
        preflight = run_preflight(
            topology_prefix=topology_prefix,
            frr_nodes=frr_nodes,
            observation_points=[(p["node"], p["interface"]) for p in plan["points"]],
            source_node=experiment["traffic_source_node"],
            destination=program.endpoints["destination"],
            allocation=allocation,
            representation=representation,
            fault_condition=experiment["fault_condition"],
        )
        evidence.write_json(run_dir / "raw/preflight.json", preflight)
        run_record["stages_completed"].append("qualify")

        # ---- Stage 6: Observe ----
        node_state_nodes = list(dict.fromkeys(
            frr_nodes + [point["node"] for point in plan["points"]] + path["nodes"]
        ))
        pre_state = collect.collect_node_state(
            topology_prefix, node_state_nodes, program.endpoints["destination"],
            "pre", run_dir / "raw/node_state/pre",
        )
        evidence.write_json(run_dir / "raw/node_state/pre/summary.json", pre_state)

        captures = collect.start_captures(topology_prefix, plan["points"], run_id)

        traffic_record = collect.generate_traffic(
            topology_prefix, experiment["traffic_source_node"],
            program.endpoints["destination"], program.traffic,
        )
        evidence.write_json(
            run_dir / f"raw/traffic/{experiment['traffic_source_node']}.json", traffic_record
        )

        capture_meta = collect.stop_captures(captures, run_dir / "raw/captures")
        evidence.write_json(run_dir / "raw/captures/index.json", {
            "captures": capture_meta,
            "observation_condition": plan["condition"],
            "planned_points": plan["points"],
        })

        post_state = collect.collect_node_state(
            topology_prefix, node_state_nodes, program.endpoints["destination"],
            "post", run_dir / "raw/node_state/post",
        )
        evidence.write_json(run_dir / "raw/node_state/post/summary.json", post_state)

        environment = collect.collect_environment(topology_prefix, node_state_nodes)
        evidence.write_json(run_dir / "raw/environment.json", environment)
        run_record["stages_completed"].append("observe")

        run_record["status"] = "raw_evidence_collected"
    except (DeclareError, QualifyError, InstallError, collect.CaptureError) as exc:
        run_record["status"] = "discarded"
        run_record["discard_reason"] = str(exc)
        evidence.write_yaml(run_dir / "run.yaml", run_record)
        evidence.write_manifest(run_dir)
        print(f"RUN DISCARDED: {exc}", file=sys.stderr)
        raise SystemExit(1)

    run_record["finished_at"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
    evidence.write_yaml(run_dir / "run.yaml", run_record)
    manifest_path = evidence.write_manifest(run_dir)
    # Frozen here, before any derived artefact exists, so that "no raw file was
    # altered by the analysis" stays checkable after stages 7-11 have run.
    shutil.copy2(manifest_path, run_dir / "manifest.raw.sha256")
    print(f"raw evidence collected: {run_dir}")
    print(f"manifest: {manifest_path}")

    if not args.no_analyse:
        from srv6obs.analyse import analyse_run

        print(json.dumps(analyse_run(run_dir), indent=2))


if __name__ == "__main__":
    main()
