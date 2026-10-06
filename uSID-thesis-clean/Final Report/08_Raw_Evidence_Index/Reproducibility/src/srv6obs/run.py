"""The live run: every stage of the active pipeline, in order, for one run.

``pipeline.plan_run`` has already done everything derivable from declared data
(steps 1-6). This module performs the steps that need the laboratory and the
steps that read what the laboratory produced (steps 7-13):

     7  policy installation, preflight qualification, packet/node capture
     8  raw evidence collection
     9  packet parsing and normalization   (extract.py)
    10  deterministic correlation          (correlate.py)
    11  execution-event reconstruction     (events.py)
    12  normalized dataset derivation      (events.py)
    13  execution-event metrics            (report.py, across runs)

Ordering is enforced here rather than inside the stages: the program is
installed and confirmed *before* any capture opens, so no configuration traffic
can fall inside an observation window; node state is read before and after the
window, never during it.

A run directory is created once and never reused. If a stage fails, what was
collected up to that point stays on disk and the run is marked incomplete —
a partial run that says so is worth more than a run that silently omits a stage.
"""

from __future__ import annotations

import json
import time
import traceback
from pathlib import Path
from typing import Any

import yaml

from srv6obs import (
    control, correlate, events, extract, fiber, identity, journey, observe, probe,
    qualify, runlog,
)
from srv6obs.evidence import freeze_file, sha256_file, write_json, write_manifest, write_yaml
from srv6obs.performance import compute_rtt_summary
from srv6obs.expect import expected_trace
from srv6obs.pipeline import PipelineError, plan_run

#: Created up front so a stage never has to decide whether its output directory
#: exists, and so an aborted run still has a legible, complete-looking skeleton.
RUN_SUBDIRS = (
    "inputs",
    "expected",
    "installed",
    "raw/pcaps",
    "raw/node_state/pre",
    "raw/node_state/post",
    "raw/performance",
    "raw/traffic",
    "raw/commands",
    "derived",
    "reports",
)


#: The results tree is policy-centric (``results/<policy>/run_NNN``), so no path
#: component names an experiment.  Experiment identity is therefore DECLARED in
#: the run plan and frozen into ``run.yaml`` before the laboratory is contacted;
#: :func:`srv6obs.identity.resolve` still cross-checks a run that happens to be
#: filed under an experiment tree.  See :mod:`srv6obs.identity`.


class RunError(RuntimeError):
    """The run could not be carried out against the laboratory."""


def experiment_of(run_dir: Path) -> str | None:
    """The experiment this run declared, read back from its own ``run.yaml``.

    Kept as a function so a completed run directory can be asked its identity
    without re-deriving it.  A run written before the identity was declared
    reads back as ``EXP0`` rather than being reinterpreted as E1 (§5: record
    unknown rather than invent).
    """
    return identity.of_run(run_dir)


def _freeze_inputs(plan: dict[str, Any], run_dir: Path, repo_root: Path) -> dict[str, Any]:
    """Copy every declared input into ``inputs/`` and hash it.

    A run must be interpretable from its own stored artefacts: reconstructing it
    a year later must use the catalogue and policy *that run* declared, not
    whatever the working tree says then.
    """
    policy = plan["policy"]
    topology = plan["topology"]
    inputs_dir = run_dir / "inputs"
    frozen = [
        freeze_file(repo_root / policy.source_file, inputs_dir, repo_root),
        freeze_file(repo_root / topology.source_file, inputs_dir, repo_root),
        freeze_file(repo_root / "catalogue" / "behaviours.yaml", inputs_dir, repo_root),
        freeze_file(repo_root / "catalogue" / "sid_allocation.yaml", inputs_dir, repo_root),
    ]

    # The observation plan is the capture plan as declared for this run: which
    # points were planned, and the topology adjacency needed to decide, later,
    # which of them bracket a node.
    observation_plan = {
        "schema": "observation-plan-v2",
        "policy_id": policy.policy_id,
        "representation": plan["representation"],
        "mode": plan["capture_plan"]["mode"],
        "condition": "multi",
        "points": plan["capture_plan"]["points"],
        "bracketed_nodes": plan["capture_plan"]["bracketed_nodes"],
        "unbracketed_instruction_nodes": plan["unbracketed_instruction_nodes"],
        "expected_path": plan["path"],
        "note": plan["capture_plan"]["note"],
        # Which nodes were considered, which were selected, which interfaces
        # were excluded, and the rule that decided all three. Frozen with the
        # run so the scope is reproducible from the run's own artefacts.
        "scope": plan["capture_plan"].get("scope"),
    }
    write_yaml(inputs_dir / "observation_plan.yaml", observation_plan)

    # observation_points.yaml is derived from the same topology the run loaded,
    # so the adjacency the reconstruction stage reads is this run's adjacency.
    write_yaml(inputs_dir / "catalogue" / "observation_points.yaml", {
        "schema": "observation-points-v1",
        "derived_from": topology.source_file,
        "points": topology.interfaces_map(),
    })

    program = policy.program()
    write_yaml(inputs_dir / "program.yaml", {
        "schema": "logical-program-v1",
        "identifier": program.identifier,
        "instructions": [
            {"node": i.node, "behaviour": i.behaviour, "arguments": dict(i.arguments)}
            for i in program.instructions
        ],
    })
    return {"frozen_files": frozen}


def _write_expected(plan: dict[str, Any], run_dir: Path) -> None:
    """Step 5: the expected execution model, generated before anything is observed."""
    trace = expected_trace(
        plan["policy"].program(), plan["representation"],
        plan["allocation"], plan["catalogue"],
    )
    write_json(run_dir / "expected" / "expected_execution.json", trace)
    write_json(run_dir / "expected" / "representation.json", plan["encoding"])


def execute_run(policy_id: str, representation: str, repo_root: Path,
                repetition: int = 1,
                traffic_overrides: dict[str, Any] | None = None,
                experiment: str | None = identity.DEFAULT_EXPERIMENT) -> dict[str, Any]:
    """Carry out one complete run and return its summary.

    *traffic_overrides* replaces fields of the declared ICMPv6 probe
    specification for this run only, and exists for one caller:
    ``srv6obs.probe_check``, which sends a short burst to validate the
    correlation instrument before an experiment starts (§27). The override is
    recorded in the run's own traffic record and manifest, so a run that used
    one says so. An experiment run passes nothing here and sends exactly what
    its policy declares.
    """
    plan = plan_run(policy_id, representation, repo_root, experiment=experiment)
    policy = plan["policy"]
    topology = plan["topology"]
    prefix = topology.lab_name
    run_number = plan["run_number"]
    run_dir = Path(plan["run_directory"])
    run_id = f"{policy_id}-{representation}-run_{run_number:03d}"
    # Declared by the plan, before anything is contacted. This single value is
    # what the probe payloads, the traffic manifest, the capture manifest and
    # run.yaml all carry, so no two links of the chain can disagree.
    experiment = plan["experiment"]

    if run_dir.exists():
        raise RunError(f"run directory already exists and is never reused: {run_dir}")
    for subdirectory in RUN_SUBDIRS:
        (run_dir / subdirectory).mkdir(parents=True, exist_ok=True)

    runlog.start(log_path=run_dir / "experiment.log", verbose=True)
    runlog.step(f"run {run_id} -> {run_dir}")

    capture_points = plan["capture_plan"]["points"]
    observation_nodes = sorted({point["node"] for point in capture_points})
    state_nodes = sorted(set(observation_nodes) | set(plan["nodes"]["involved"]))
    frr_nodes = [n for n in policy.behaviour_nodes() if topology.nodes[n].sr_capable]

    # run.yaml is written before the lab is touched so that an aborted run is
    # still identifiable and still reconstructible from its own directory.
    run_document = {
        "schema": "run-v2",
        "run_id": run_id,
        # The experiment identity, written before transmission and never
        # rewritten afterwards. Everything downstream reads it from here.
        "experiment": experiment,
        "experiment_declared": plan["experiment_declared"],
        "policy_id": policy_id,
        "representation": representation,
        "lab_name": prefix,
        "run_number": run_number,
        "repetition": repetition,
        "started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "topology_file": topology.source_file,
        "policy_file": policy.source_file,
        "node_roles": {name: node.role for name, node in topology.nodes.items()},
        "sr_capable_nodes": topology.sr_capable_nodes(),
        "observation_nodes": observation_nodes,
        "bracketed_nodes": plan["capture_plan"]["bracketed_nodes"],
        "capture_mode": plan["capture_plan"]["mode"],
        "capture_points_planned": len(capture_points),
        "status": "in_progress",
    }
    write_yaml(run_dir / "run.yaml", run_document)

    summary: dict[str, Any] = {"run_id": run_id, "run_directory": str(run_dir)}
    controller_active = False
    try:
        # -- steps 1-6: declared data, frozen ------------------------------
        _freeze_inputs(plan, run_dir, repo_root)
        _write_expected(plan, run_dir)
        runlog.step("inputs frozen; expected execution model written")

        # -- step 7a: activate and verify experiment-owned state ------------
        deployment_manifest = control.activate(policy_id, representation, repo_root)
        write_json(run_dir / "deployment_manifest.json", deployment_manifest)
        controller_active = True
        runlog.step("experiment-owned SRv6 state installed and verified")

        # -- step 7b: preflight qualification ------------------------------
        # Before anything is installed, so an environment defect is caught as
        # an environment defect and not recorded as an observation about SRv6.
        preflight = qualify.run_preflight(
            topology_prefix=prefix,
            frr_nodes=frr_nodes,
            observation_points=[(p["node"], p["interface"]) for p in capture_points],
            source_node=policy.source_node,
            destination=policy.destination_address,
            allocation=plan["allocation"],
            representation=representation,
            fault_condition="none",
        )
        write_json(run_dir / "raw" / "preflight.json", preflight)
        runlog.step(f"preflight passed {preflight['passed_count']}/{preflight['total_count']}")

        # -- step 7c: mandatory controlled fiber environment --------------
        # This occurs after base qualification and before capture/traffic.
        # Fiber configuration is environment control evidence, never SRv6
        # execution evidence.
        fiber_metadata = fiber.apply_and_verify(repo_root, representation,
                                                 run_dir / "raw" / "fiber_model")
        run_document["fiber_model"] = fiber_metadata
        summary["fiber_model"] = fiber_metadata
        runlog.step(f"fiber model verified on {fiber_metadata['verified_impairments']} interface(s)")
        post_fiber_preflight = qualify.run_preflight(
            topology_prefix=prefix, frr_nodes=frr_nodes,
            observation_points=[(p["node"], p["interface"]) for p in capture_points],
            source_node=policy.source_node, destination=policy.destination_address,
            allocation=plan["allocation"], representation=representation,
            fault_condition="none")
        write_json(run_dir / "raw" / "post_fiber_preflight.json", post_fiber_preflight)
        if not post_fiber_preflight["passed"]:
            raise RunError("FIBER_MODEL_VERIFICATION_FAILED: topology did not qualify after fiber application")

        # -- step 7d: environment and pre-capture node state ---------------
        write_json(run_dir / "raw" / "environment.json",
                   observe.collect_environment(prefix, state_nodes))
        observe.collect_node_state(prefix, state_nodes, policy.destination_address,
                                   "pre", run_dir / "raw" / "node_state" / "pre")
        runlog.step(f"pre-capture node state collected on {len(state_nodes)} node(s)")

        # -- step 7d: the observation window -------------------------------
        # The order below is the whole point of this block and is not an
        # implementation detail: discover the interfaces, read their state from
        # the lab, open every capture, confirm every one of them is actually
        # listening, and only then generate traffic. A capture that attaches
        # after the first probe under-reports at that point without saying so,
        # and multi-point correlation would read the gap as a path fact.
        interface_facts = observe.discover_interface_facts(prefix, capture_points)
        down = [
            key for key, facts in interface_facts.items()
            if not facts["present"] or facts["operational_state"] not in ("UP", "UNKNOWN")
        ]
        runlog.step(
            f"{len(interface_facts)} capture interface(s) inspected; "
            f"{len(interface_facts) - len(down)} up"
        )
        if down:
            # Recorded on the interface facts and carried into the manifest;
            # preflight has already failed the run if a planned interface is
            # absent, so this is the state at the instant the window opened.
            runlog.warn(f"capture interface(s) not UP at window open: {', '.join(sorted(down))}")

        handles, barrier = observe.start_captures(prefix, capture_points, run_id.lower())
        for handle in handles:
            handle.interface_facts = interface_facts.get(f"{handle.node}:{handle.interface}", {})
        runlog.step(
            f"capture-start barrier reached: {barrier['points_confirmed_running']}/"
            f"{barrier['points_planned']} point(s) confirmed listening in "
            f"{barrier['spread_seconds']}s; generating traffic"
        )
        # The identity every probe of this run carries. Built here, from the
        # run's own declared facts, and used both to encode the payloads and to
        # write the manifest -- so the manifest and the wire cannot disagree
        # about what a packet is called.
        probe_identity = probe.ProbeIdentity(
            experiment=experiment,
            policy_id=policy_id,
            representation=representation,
            run_number=run_number,
            sequence=0,
        )
        traffic_records = []
        for spec in policy.traffic:
            if traffic_overrides and spec.get("kind") == "icmpv6-echo":
                spec = {**spec, **traffic_overrides}
            traffic_records.append(observe.generate_traffic(
                prefix, policy.source_node, policy.destination_address, spec,
                identity=probe_identity, run_id=run_id,
                source_address=policy.source_address,
            ))
        capture_metadata = observe.stop_captures(handles, run_dir / "raw" / "pcaps")
        runlog.step("observation window closed; all captures copied out")

        # -- step 7e: post-capture node state ------------------------------
        observe.collect_node_state(prefix, state_nodes, policy.destination_address,
                                   "post", run_dir / "raw" / "node_state" / "post")

        # -- step 8: raw evidence indexed ----------------------------------
        environment = json.loads((run_dir / "raw" / "environment.json").read_text())
        manifest = observe.build_capture_manifest(
            experiment=experiment,
            run_document=run_document,
            scope=plan["capture_plan"].get("scope"),
            interface_facts=interface_facts,
            barrier=barrier,
            captures=capture_metadata,
            provenance={
                "topology_file": topology.source_file,
                "topology_sha256": sha256_file(repo_root / topology.source_file),
                "policy_file": policy.source_file,
                "policy_sha256": sha256_file(repo_root / policy.source_file),
                "deployment_dir": topology.deployment_dir,
                "config_dir": topology.config_dir,
                "host": environment.get("host"),
                "kernel_release": environment.get("kernel_release"),
            },
        )
        write_json(run_dir / "raw" / "pcaps" / "capture_manifest.json", manifest)
        summary["capture_manifest"] = "raw/pcaps/capture_manifest.json"
        write_json(run_dir / "raw" / "traffic" / "traffic.json", {
            "schema": "traffic-v1",
            "run_id": run_id,
            "records": traffic_records,
            "note": "what was attempted. Delivery is never evidence that a behaviour executed.",
        })
        # §26: one traffic manifest per run, listing every PacketID generated.
        # Written beside the traffic record rather than inside it so it can be
        # read on its own by the correlation and coverage stages.
        write_json(run_dir / "raw" / "traffic" / "traffic_manifest.json", {
            "schema": "traffic-manifests-v1",
            "run_id": run_id,
            "manifests": [r["traffic_manifest"] for r in traffic_records
                          if r.get("traffic_manifest")],
        })
        traffic_summary = observe.summarise_traffic(traffic_records)
        rtt = traffic_summary["rtt_samples_ms"]
        performance = {
            "schema": "performance-v1",
            "run_id": run_id,
            "rtt_samples_ms": rtt,
            "rtt_summary_ms": compute_rtt_summary(rtt),
            "delivery": traffic_summary["delivery"],
        }
        write_json(run_dir / "raw" / "performance" / "performance.json", performance)
        mean_rtt = performance["rtt_summary_ms"].get("mean_rtt")
        runlog.step(
            f"{performance['delivery']['transmitted']} probe(s) sent, "
            f"{len(rtt)} RTT sample(s), mean "
            + (f"{mean_rtt:.3f} ms" if mean_rtt is not None else "undefined")
        )

        # -- step 9: packet parsing and normalization ----------------------
        extraction = extract.extract_run(run_dir)
        runlog.step(f"parsed {extraction['frames_written']} frame(s) from "
                    f"{len(capture_metadata)} capture(s)")

        # -- step 10: deterministic correlation ----------------------------
        correlation = correlate.correlate_run(run_dir)
        runlog.step(
            f"correlated {correlation['distinct_packet_ids']} packet(s): "
            f"{correlation['correlation_counts']['unique']} unique, "
            f"{correlation['correlation_counts']['ambiguous']} ambiguous"
        )

        # -- steps 11-12: execution events and the normalized dataset ------
        event_summary = events.reconstruct_events(run_dir)
        runlog.step(f"reconstructed {event_summary['execution_events']} execution event(s) "
                    f"across {len(event_summary['events_per_node'])} node(s)")

        # -- step 12b: capture completeness and the observed journey -------
        # After correlation, because "which interfaces saw a probe" is an
        # answer about correlated observations and not about raw frame counts.
        journey_summary = journey.build_journey(run_dir)
        runlog.step(
            f"capture completeness: {journey_summary['capture_files_produced']}/"
            f"{journey_summary['interfaces_selected']} file(s), "
            f"{journey_summary['interfaces_with_probe_observations']} interface(s) with probe "
            f"observations, {journey_summary['interfaces_zero_packets']} with zero packets"
        )
        if journey_summary["observed_path_modal"]:
            runlog.step("observed forward path: "
                        + " -> ".join(journey_summary["observed_path_modal"]))
        for name, count in sorted(journey_summary["findings"].items()):
            runlog.detail(f"observation finding {name}: {count}")

        summary.update({
            "status": "complete",
            "preflight": {"passed": preflight["passed"],
                          "checks": preflight["total_count"]},
            "post_fiber_preflight": {"passed": post_fiber_preflight["passed"],
                                       "checks": post_fiber_preflight["total_count"]},
            "captures": len(capture_metadata),
            "frames": extraction["frames_written"],
            "correlation": correlation["correlation_counts"],
            "performance": performance["rtt_summary_ms"],
            "delivery": performance["delivery"],
            "events": event_summary,
            "capture_completeness": {
                "interfaces_selected": journey_summary["interfaces_selected"],
                "capture_files_produced": journey_summary["capture_files_produced"],
                "captures_missing": journey_summary["captures_missing"],
                "interfaces_zero_packets": journey_summary["interfaces_zero_packets"],
                "interfaces_with_probe_observations":
                    journey_summary["interfaces_with_probe_observations"],
            },
            "observed_path": journey_summary["observed_path_modal"],
            "observation_findings": journey_summary["findings"],
        })
        run_document["status"] = "complete"

    except Exception as error:  # noqa: BLE001 - recorded on disk, then re-raised
        run_document["status"] = "failed"
        run_document["failure"] = {
            "stage_error": f"{type(error).__name__}: {error}",
            "traceback": traceback.format_exc(),
        }
        summary.update({"status": "failed", "error": f"{type(error).__name__}: {error}"})
        runlog.warn(f"run {run_id} failed: {type(error).__name__}: {error}")
        raise
    finally:
        if controller_active:
            try:
                cleanup = control.deactivate(repo_root)
                write_json(run_dir / "cleanup.json", cleanup)
            except Exception as cleanup_error:  # noqa: BLE001
                runlog.warn(f"experiment cleanup failed: {cleanup_error}")
        run_document["finished"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        write_yaml(run_dir / "run.yaml", run_document)
        write_json(run_dir / "run_summary.json", summary)
        write_manifest(run_dir)
        
        # Generate Excel reports. The reconstructed events are written by
        # events.py as execution_events.jsonl; this read named events.jsonl,
        # which no stage writes, so every workbook was built from an empty
        # event list. The local `import json` shadowed the module-level one for
        # the whole function and is not needed.
        events_list = []
        events_file = run_dir / "derived" / "execution_events.jsonl"
        if events_file.exists():
            with open(events_file, "r") as f:
                for line in f:
                    if line.strip():
                        events_list.append(json.loads(line))
        
        from srv6obs.excel import write_run_report, update_master_report
        write_run_report(summary, events_list, run_dir / "reports" / f"run_report_{run_id}.xlsx")
        
        # Find the root of results to write the master report
        # run_dir is results/P01/run_001
        results_root = run_dir.parent.parent
        update_master_report(summary, events_list, results_root / "master_report.xlsx")

    return summary


def execute_policy(policy_id: str, representation: str, repo_root: Path,
                   repetitions: int | None = None,
                   traffic_overrides: dict[str, Any] | None = None,
                   experiment: str | None = identity.DEFAULT_EXPERIMENT,
                   ) -> list[dict[str, Any]]:
    """Run one policy under one representation, repeated as the policy declares.

    Each repetition is its own numbered run directory. Repetition is what makes
    the consistency metrics meaningful, so a repeated run is never folded into
    an earlier one.

    *experiment* and *traffic_overrides* are forwarded to every repetition.
    They used to be dropped here, so a caller that declared an experiment for a
    repeated run silently got the default one instead - the identity chain must
    carry the experiment the operator declared, not the one this function
    happens to default to.
    """
    # experiment=None: this plan is read only for the declared repetition
    # count. Asserting an identity here would conflict with a run filed
    # under a different experiment's tree; each repetition declares its own.
    plan = plan_run(policy_id, representation, repo_root, experiment=None)
    count = repetitions if repetitions is not None else plan["repetitions"]
    summaries = []
    for index in range(1, count + 1):
        runlog.step(f"{policy_id} [{representation}] repetition {index}/{count}")
        summaries.append(execute_run(policy_id, representation, repo_root,
                                     repetition=index,
                                     traffic_overrides=traffic_overrides,
                                     experiment=experiment))
    return summaries


def main() -> None:
    raise NotImplementedError(
        "run.py has no standalone CLI; it is called from run_experiment.py"
    )


if __name__ == "__main__":
    main()
