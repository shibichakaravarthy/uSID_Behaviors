#!/usr/bin/env python3
"""Experiment 4 — the live run.

This is Experiment 1's pipeline with a controlled fault placed inside the
observation window. That is deliberate and it is the whole design: Experiment 1
asks what undisturbed execution looks like, Experiment 4 asks what happens to
those same observable states when the program is disturbed, and the two are only
comparable if the second observes the first's object with the first's
instrument. Every stage below -- freeze, expected model, activation, preflight,
fiber model, capture scope, probe generation, extraction, correlation, event
reconstruction, journey -- is the stage ``srv6obs.run.execute_run`` performs,
called in the same order, with the same arguments.

WHAT IS DIFFERENT, AND ONLY THIS
--------------------------------
1. The experiment identity declared to the planner is ``E4``, so every probe
   payload carries EXP4 and no derived table has to relabel anything.
2. The probe generator runs on its own thread, because the fault has to be
   injected while it is still sending. It is the SAME generator
   (``observe.generate_traffic``), sending the SAME policy-declared traffic;
   only the count is scaled to the phase schedule. The previous implementation
   replaced it with ``ping``, which carries no fingerprint: that run's
   correlation summary reports ``frames_by_fingerprint_status: {absent: 1390}``
   and ``distinct_logical_probe_ids: 0``, so no observation could be tied to a
   generated PacketID at all.
3. The capture points are the policy's declared domain-wide scope, exactly as
   Experiment 1 uses. The previous implementation listed 15 points by hand;
   the reconstruction could then bracket only 2 of the 13 SR-capable nodes and
   rejected 389 observation pairs as "not bracketed", which is why its fault
   analysis had almost no execution events to compare.
4. Node state is read at five points, not two: before the window, during the
   fault, after the link alone is restored, after the instruction is restored,
   and after the window. Those are the O_CP/O_N observations of the three
   phases; two snapshots cannot describe three states.
"""

from __future__ import annotations

import argparse
import json
import sys
import threading
import time
import traceback
from pathlib import Path
from typing import Any

import yaml

from srv6obs import (
    control, correlate, events, extract, fiber, identity, install, journey,
    observe, probe, qualify, runlog,
)
from srv6obs.evidence import sha256_file, write_json, write_manifest, write_yaml
from srv6obs.performance import compute_rtt_summary
from srv6obs.pipeline import plan_run, format_dry_run
from srv6obs.run import RUN_SUBDIRS, RunError, _freeze_inputs, _write_expected

from srv6obs.experiments.exp4 import fault as fault_module
from srv6obs.experiments.exp4.config import load_exp4_config

REPO_ROOT = Path(__file__).resolve().parents[4]
EXP4_DIR = REPO_ROOT / "results" / "EXP4"

#: The experiment tag every EXP4 probe carries. Declared, never inferred.
EXPERIMENT = "E4"

#: Seconds of probe traffic beyond the declared phase schedule. Covers the
#: fault-event commands, which sit between phases and each take a measurable
#: fraction of a second, so the stream is still running when the last phase
#: ends. Probes sent after the schedule's end are recovery-phase probes like
#: any other and are analysed, not trimmed.
PROBE_STREAM_MARGIN_SECONDS = 12.0

#: Extra run subdirectories EXP4 needs beyond the canonical set.
EXP4_SUBDIRS = ("raw/node_state/fault", "raw/node_state/link_restored",
                "raw/node_state/restored", "raw/fault", "metrics", "figures")


class _TrafficThread(threading.Thread):
    """The policy's own probe generator, on a thread, so the fault can be
    injected while it is still sending.

    ``observe.generate_traffic`` blocks for the whole send loop because it hands
    the encoded payloads to an in-node sender and waits for its JSON result.
    Running it here changes nothing about what goes on the wire: the payloads
    are encoded on the host before the thread starts, the manifest is written
    before transmission, and the record that comes back is the generator's own.
    """

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(name="exp4-probe-generator", daemon=True)
        self._kwargs = kwargs
        self.record: dict[str, Any] | None = None
        self.error: BaseException | None = None

    def run(self) -> None:
        try:
            self.record = observe.generate_traffic(**self._kwargs)
        except BaseException as error:      # noqa: BLE001 - re-raised on the main thread
            self.error = error


class _StateSnapshotThread(threading.Thread):
    """A mid-phase node-state read, off the phase's own clock.

    ``observe.collect_node_state`` runs eleven commands on each of fifteen nodes
    and takes the better part of ten seconds. Performing it inside a phase's
    sleep does not merely lengthen that phase: it pushes every later phase past
    the end of the probe stream, which in the first smoke run left the whole
    RECOVERY window with no traffic in it at all. The read is passive -- it
    changes nothing in the lab -- so it is safe to overlap with the phase it
    describes, and the phase boundaries stay where the schedule puts them.
    """

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(name=f"exp4-node-state-{kwargs.get('phase')}", daemon=True)
        self._kwargs = kwargs
        self.error: BaseException | None = None

    def run(self) -> None:
        try:
            observe.collect_node_state(**self._kwargs)
        except BaseException as error:      # noqa: BLE001 - reported, never fatal
            self.error = error


def _next_run_number(policy_id: str, representation: str) -> int:
    condition = EXP4_DIR / policy_id / representation
    if not condition.is_dir():
        return 1
    used = [int(child.name.split("_")[-1]) for child in condition.iterdir()
            if child.is_dir() and child.name.startswith(f"{policy_id}-{representation}-run_")]
    return max(used) + 1 if used else 1


def execute_exp4_run(config_path: Path, representation: str,
                     repo_root: Path = REPO_ROOT) -> dict[str, Any]:
    """Carry out one complete Experiment 4 run and return its summary."""
    config_document = yaml.safe_load(Path(config_path).read_text())
    config = load_exp4_config(config_document)
    policy_id = config.policy_id

    run_number = _next_run_number(policy_id, representation)
    plan = plan_run(policy_id, representation, repo_root,
                    run_number=run_number, experiment=EXPERIMENT)
    policy = plan["policy"]
    topology = plan["topology"]
    prefix = topology.lab_name
    experiment = plan["experiment"]

    run_id = f"{policy_id}-{representation}-run_{run_number:03d}"
    run_dir = EXP4_DIR / policy_id / representation / run_id
    if run_dir.exists():
        raise RunError(f"run directory already exists and is never reused: {run_dir}")
    for subdirectory in (*RUN_SUBDIRS, *EXP4_SUBDIRS):
        (run_dir / subdirectory).mkdir(parents=True, exist_ok=True)

    runlog.start(log_path=run_dir / "experiment.log", verbose=True)
    runlog.step(f"run {run_id} -> {run_dir}")

    capture_points = plan["capture_plan"]["points"]
    observation_nodes = sorted({point["node"] for point in capture_points})
    state_nodes = sorted(set(observation_nodes) | set(plan["nodes"]["involved"]))
    frr_nodes = [n for n in policy.behaviour_nodes() if topology.nodes[n].sr_capable]

    run_document: dict[str, Any] = {
        "schema": "run-exp4-v3",
        "run_id": run_id,
        "experiment": experiment,
        "experiment_declared": plan["experiment_declared"],
        "policy_id": policy_id,
        "representation": representation,
        "lab_name": prefix,
        "run_number": run_number,
        "repetition": run_number,
        "started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "topology_file": topology.source_file,
        "policy_file": policy.source_file,
        "node_roles": {name: node.role for name, node in topology.nodes.items()},
        "sr_capable_nodes": topology.sr_capable_nodes(),
        "observation_nodes": observation_nodes,
        "bracketed_nodes": plan["capture_plan"]["bracketed_nodes"],
        "capture_mode": plan["capture_plan"]["mode"],
        "capture_points_planned": len(capture_points),
        "exp4_config": config_document,
        "status": "in_progress",
    }
    write_yaml(run_dir / "run.yaml", run_document)

    summary: dict[str, Any] = {"run_id": run_id, "run_directory": str(run_dir),
                               "experiment": experiment, "policy_id": policy_id,
                               "representation": representation}
    controller_active = False
    fault_events: list[dict[str, Any]] = []
    fault_definition: dict[str, Any] | None = None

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

        # -- step 7a': the controlled fault, derived from what was installed
        fault_definition = fault_module.define_fault(
            plan, deployment_manifest, instruction_node=config.fault_instruction_node)
        write_json(run_dir / "raw" / "fault" / "fault_definition.json", fault_definition)
        runlog.step(f"controlled fault defined: {fault_definition['instruction']} via "
                    f"{fault_definition['link']}")

        # -- step 7b: preflight qualification ------------------------------
        preflight = qualify.run_preflight(
            topology_prefix=prefix, frr_nodes=frr_nodes,
            observation_points=[(p["node"], p["interface"]) for p in capture_points],
            source_node=policy.source_node, destination=policy.destination_address,
            allocation=plan["allocation"], representation=representation,
            fault_condition="none")
        write_json(run_dir / "raw" / "preflight.json", preflight)
        if not preflight["passed"]:
            raise RunError(
                f"preflight failed {preflight['passed_count']}/{preflight['total_count']}: "
                "an environment defect must not be recorded as an observation about SRv6")
        runlog.step(f"preflight passed {preflight['passed_count']}/{preflight['total_count']}")

        # -- step 7c: the controlled fiber environment ---------------------
        fiber_metadata = fiber.apply_and_verify(repo_root, representation,
                                                run_dir / "raw" / "fiber_model")
        run_document["fiber_model"] = fiber_metadata
        summary["fiber_model"] = fiber_metadata
        post_fiber_preflight = qualify.run_preflight(
            topology_prefix=prefix, frr_nodes=frr_nodes,
            observation_points=[(p["node"], p["interface"]) for p in capture_points],
            source_node=policy.source_node, destination=policy.destination_address,
            allocation=plan["allocation"], representation=representation,
            fault_condition="none")
        write_json(run_dir / "raw" / "post_fiber_preflight.json", post_fiber_preflight)
        if not post_fiber_preflight["passed"]:
            raise RunError("FIBER_MODEL_VERIFICATION_FAILED: topology did not qualify "
                           "after fiber application")
        runlog.step(f"fiber model verified on "
                    f"{fiber_metadata['verified_impairments']} interface(s)")

        # -- step 7d: environment and pre-window node state ----------------
        write_json(run_dir / "raw" / "environment.json",
                   observe.collect_environment(prefix, state_nodes))
        observe.collect_node_state(prefix, state_nodes, policy.destination_address,
                                   "pre", run_dir / "raw" / "node_state" / "pre")
        runlog.step(f"pre-window node state collected on {len(state_nodes)} node(s)")

        # -- step 7e: the observation window -------------------------------
        interface_facts = observe.discover_interface_facts(prefix, capture_points)
        down = [key for key, facts in interface_facts.items()
                if not facts["present"]
                or facts["operational_state"] not in ("UP", "UNKNOWN")]
        if down:
            runlog.warn(f"capture interface(s) not UP at window open: {', '.join(sorted(down))}")
        handles, barrier = observe.start_captures(prefix, capture_points, run_id.lower())
        for handle in handles:
            handle.interface_facts = interface_facts.get(
                f"{handle.node}:{handle.interface}", {})
        runlog.step(
            f"capture-start barrier reached: {barrier['points_confirmed_running']}/"
            f"{barrier['points_planned']} point(s) confirmed listening in "
            f"{barrier['spread_seconds']}s")

        probe_identity = probe.ProbeIdentity(
            experiment=experiment, policy_id=policy_id, representation=representation,
            run_number=run_number, sequence=0)

        # The traffic is the policy's own, with only the count scaled so that
        # the generator keeps sending across all three phases.
        icmp_spec = next(s for s in policy.traffic if s["kind"] == "icmpv6-echo")
        interval = float(icmp_spec["interval_seconds"])
        # The declared schedule, plus a margin. Each fault-event command costs
        # a measurable fraction of a second (its own bracket records how much),
        # and the phases are driven from absolute deadlines below, so the probe
        # stream has to outlast the schedule rather than end level with it. It
        # ending early is not a harmless rounding error: in the first smoke run
        # the generator stopped at the LINK_RESTORED boundary and the RECOVERY
        # window contained no probes at all.
        planned_seconds = config.total_traffic_duration + PROBE_STREAM_MARGIN_SECONDS
        spec = {**icmp_spec, "count": int(round(planned_seconds / interval))}
        summary["traffic_specification"] = spec
        summary["probe_stream_planned_seconds"] = planned_seconds

        thread = _TrafficThread(
            topology_prefix=prefix, source_node=policy.source_node,
            destination=policy.destination_address, traffic=spec,
            identity=probe_identity, run_id=run_id,
            source_address=policy.source_address)

        window_open = time.time()
        thread.start()
        runlog.step(f"generating {spec['count']} fingerprinted probe(s) at "
                    f"{interval}s intervals across the phase schedule")

        # Phase boundaries are absolute deadlines measured from the instant the
        # probe stream started, never cumulative sleeps: a sleep-based schedule
        # silently absorbs the duration of every command issued between phases
        # and drifts away from the traffic it is supposed to be labelling.
        def hold_until(offset: float, label: str) -> None:
            remaining = (window_open + offset) - time.time()
            if remaining < 0:
                runlog.warn(f"phase {label} overran its deadline by {-remaining:.3f}s; "
                            "the phase boundary is the recorded event timestamp, not this "
                            "schedule, so the analysis is unaffected")
                return
            time.sleep(remaining)

        snapshot: _StateSnapshotThread | None = None

        def snapshot_state(phase: str) -> None:
            """Start a passive node-state read that overlaps the phase it describes."""
            nonlocal snapshot
            if snapshot is not None:
                snapshot.join(timeout=120)
                if snapshot.error is not None:
                    runlog.warn(f"node-state snapshot failed: {snapshot.error}")
            snapshot = _StateSnapshotThread(
                topology_prefix=prefix, nodes=state_nodes,
                destination=policy.destination_address, phase=phase,
                out_dir=run_dir / "raw" / "node_state" / phase)
            snapshot.start()

        # ---- PHASE A: NORMAL -----------------------------------------
        runlog.step(f"phase NORMAL: {config.baseline_duration}s of undisturbed execution")
        hold_until(config.baseline_duration, "NORMAL")

        # ---- fault injection ------------------------------------------
        state_before = fault_module.observe_fault_point(prefix, fault_definition,
                                                        "before_fault")
        if (state_before["interface_state"] != "UP"
                or not state_before["local_sid_installed"]):
            raise RunError(
                "MANDATORY_BASELINE_FAULT_POINT_NOT_ESTABLISHED: the selected interface "
                "must be operational and its declared instruction installed immediately "
                "before fault injection")
        injection = fault_module.inject(prefix, fault_definition)
        injection["state_before_event"] = state_before
        injected_state = injection["state_after_event"]
        if (injected_state["interface_state"] != "DOWN"
                or injected_state["local_sid_installed"]):
            raise RunError(
                "FAULT_SELF_CHECK_FAILED: command completion did not independently "
                "establish interface DOWN and faulted instruction absent")
        fault_events.append(injection)
        runlog.step(f"FAULT INJECTED at {injection['utc_after']}: "
                    f"{fault_definition['node']}:{fault_definition['interface']} down "
                    f"(local SID now installed: "
                    f"{injection['state_after_event']['local_sid_installed']})")

        # ---- PHASE B: FAULT -------------------------------------------
        runlog.step(f"phase FAULT: {config.fault_duration}s with the adjacency removed")
        snapshot_state("fault")
        hold_until(config.baseline_duration + config.fault_duration, "FAULT")

        # ---- restoration step 1: the link only -------------------------
        link_restored = fault_module.restore_link(prefix, fault_definition)
        link_only_state = link_restored["state_after_event"]
        if (link_only_state["interface_state"] != "UP"
                or link_only_state["local_sid_installed"]):
            raise RunError(
                "LINK_ONLY_SELF_CHECK_FAILED: the required intermediate state is "
                "interface UP with the faulted instruction still absent")
        fault_events.append(link_restored)
        runlog.step(f"LINK RESTORED at {link_restored['utc_after']}: interface state "
                    f"{link_restored['state_after_event']['interface_state']}, local SID "
                    f"installed: {link_restored['state_after_event']['local_sid_installed']}")

        runlog.step(f"phase LINK_RESTORED_ONLY: {config.link_only_duration}s with the "
                    "interface up and the instruction not yet re-asserted")
        snapshot_state("link_restored")
        hold_until(config.baseline_duration + config.fault_duration
                   + config.link_only_duration, "LINK_RESTORED_ONLY")

        # ---- restoration step 2: the instruction ------------------------
        instruction_restored = fault_module.restore_instruction(
            prefix, fault_definition, deployment_manifest)
        fault_events.append(instruction_restored)
        runlog.step(f"INSTRUCTION RESTORED at {instruction_restored['utc_after']}: "
                    f"{fault_definition['local_sid_prefix']} re-asserted and confirmed present")

        # ---- PHASE C: RECOVERY -----------------------------------------
        # The recovery window runs to the end of the probe stream rather than
        # for a fixed period, so every probe the generator sends after the
        # instruction was restored is recovery evidence and none is discarded.
        runlog.step(f"phase RECOVERY: at least {config.recovery_duration}s after full "
                    "restoration, running to the end of the probe stream")
        snapshot_state("restored")
        hold_until(config.total_traffic_duration, "RECOVERY")

        thread.join(timeout=180)
        if thread.is_alive():
            raise RunError("the probe generator did not finish within 180s of the "
                           "declared schedule")
        if snapshot is not None:
            snapshot.join(timeout=120)
            if snapshot.error is not None:
                runlog.warn(f"node-state snapshot failed: {snapshot.error}")
        if thread.error is not None:
            raise thread.error
        traffic_record = thread.record
        window_close = time.time()

        capture_metadata = observe.stop_captures(handles, run_dir / "raw" / "pcaps")
        runlog.step("observation window closed; all captures copied out")

        # -- step 7f: post-window node state -------------------------------
        observe.collect_node_state(prefix, state_nodes, policy.destination_address,
                                   "post", run_dir / "raw" / "node_state" / "post")

        # -- the fault manifest: every timestamp of the controlled fault ----
        fault_manifest = {
            "schema": "exp4-fault-manifest-v1",
            "run_id": run_id,
            "experiment": experiment,
            "fault": fault_definition,
            "phase_schedule_declared_seconds": {
                "baseline": config.baseline_duration,
                "fault": config.fault_duration,
                "link_restored_only": config.link_only_duration,
                "recovery": config.recovery_duration,
            },
            "window_open_epoch": window_open,
            "window_close_epoch": window_close,
            "events": fault_events,
            "timestamp_basis": (
                "float UNIX epoch read on the host immediately before and immediately "
                "after each command. The host clock is the clock every capture point "
                "timestamps against, so no offset is applied. The instant of a change is "
                "not knowable more precisely than the interval its command occupied, and "
                "that interval is what is recorded"),
            "t_failure_uncertainty_seconds":
                fault_events[0]["epoch_after"] - fault_events[0]["epoch_before"],
        }
        write_json(run_dir / "raw" / "fault" / "fault_manifest.json", fault_manifest)

        # -- step 8: raw evidence indexed ----------------------------------
        environment = json.loads((run_dir / "raw" / "environment.json").read_text())
        manifest = observe.build_capture_manifest(
            experiment=experiment, run_document=run_document,
            scope=plan["capture_plan"].get("scope"),
            interface_facts=interface_facts, barrier=barrier, captures=capture_metadata,
            provenance={
                "topology_file": topology.source_file,
                "topology_sha256": sha256_file(repo_root / topology.source_file),
                "policy_file": policy.source_file,
                "policy_sha256": sha256_file(repo_root / policy.source_file),
                "deployment_dir": topology.deployment_dir,
                "config_dir": topology.config_dir,
                "host": environment.get("host"),
                "kernel_release": environment.get("kernel_release"),
            })
        write_json(run_dir / "raw" / "pcaps" / "capture_manifest.json", manifest)
        write_json(run_dir / "raw" / "traffic" / "traffic.json", {
            "schema": "traffic-v1", "run_id": run_id, "records": [traffic_record],
            "note": "what was attempted. Delivery is never evidence that a behaviour executed.",
        })
        write_json(run_dir / "raw" / "traffic" / "traffic_manifest.json", {
            "schema": "traffic-manifests-v1", "run_id": run_id,
            "manifests": [traffic_record["traffic_manifest"]],
        })
        traffic_summary = observe.summarise_traffic([traffic_record])
        rtt = traffic_summary["rtt_samples_ms"]
        performance = {
            "schema": "performance-v1", "run_id": run_id, "rtt_samples_ms": rtt,
            "rtt_summary_ms": compute_rtt_summary(rtt),
            "delivery": traffic_summary["delivery"],
        }
        write_json(run_dir / "raw" / "performance" / "performance.json", performance)
        runlog.step(f"{performance['delivery']['transmitted']} probe(s) sent, "
                    f"{performance['delivery']['received']} answered at the source")

        # -- steps 9-12: the standard derivation ---------------------------
        extraction = extract.extract_run(run_dir)
        runlog.step(f"parsed {extraction['frames_written']} frame(s) from "
                    f"{len(capture_metadata)} capture(s)")
        correlation = correlate.correlate_run(run_dir)
        runlog.step(f"correlated {correlation['distinct_packet_ids']} packet(s): "
                    f"{correlation['correlation_counts']['unique']} unique, "
                    f"{correlation['correlation_counts']['ambiguous']} ambiguous")
        event_summary = events.reconstruct_events(run_dir)
        runlog.step(f"reconstructed {event_summary['execution_events']} execution event(s) "
                    f"across {len(event_summary['events_per_node'])} node(s)")
        journey_summary = journey.build_journey(run_dir)
        runlog.step(f"capture completeness: {journey_summary['capture_files_produced']}/"
                    f"{journey_summary['interfaces_selected']} file(s), "
                    f"{journey_summary['interfaces_with_probe_observations']} interface(s) "
                    "with probe observations")

        summary.update({
            "status": "complete",
            "preflight": {"passed": preflight["passed"], "checks": preflight["total_count"]},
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
            "fault_manifest": "raw/fault/fault_manifest.json",
        })
        run_document["status"] = "complete"

    except Exception as error:      # noqa: BLE001 - recorded on disk, then re-raised
        run_document["status"] = "failed"
        run_document["failure"] = {"stage_error": f"{type(error).__name__}: {error}",
                                   "traceback": traceback.format_exc()}
        summary.update({"status": "failed", "error": f"{type(error).__name__}: {error}",
                        "traceback": traceback.format_exc()})
        runlog.warn(f"run {run_id} failed: {type(error).__name__}: {error}")
        raise
    finally:
        # The fault is put back before anything else, whatever happened, so a
        # failed run never leaves the laboratory with an interface down.
        if fault_definition is not None:
            try:
                repair = fault_module.observe_fault_point(prefix, fault_definition, "cleanup")
                if repair["interface_state"] == "DOWN" or not repair["local_sid_installed"]:
                    runlog.warn("restoring the faulted link and instruction during cleanup")
                    fault_module.restore_link(prefix, fault_definition)
                    control.activate(policy_id, representation, repo_root)
                write_json(run_dir / "raw" / "fault" / "cleanup_state.json",
                           fault_module.observe_fault_point(prefix, fault_definition,
                                                            "after_cleanup"))
            except Exception as repair_error:   # noqa: BLE001
                runlog.warn(f"fault cleanup failed: {repair_error}")
        if controller_active:
            try:
                write_json(run_dir / "cleanup.json", control.deactivate(repo_root))
            except Exception as cleanup_error:  # noqa: BLE001
                runlog.warn(f"experiment cleanup failed: {cleanup_error}")
        run_document["finished"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        write_yaml(run_dir / "run.yaml", run_document)
        write_json(run_dir / "run_summary.json", summary)
        # FileHandler buffering must be drained before experiment.log is
        # hashed; otherwise normal process shutdown can invalidate the newly
        # written manifest without any post-run mutation.
        runlog.flush()
        write_manifest(run_dir)

    return summary


def do_analyse(run_dirs: list[Path], target_per_representation: int = 20) -> int:
    from srv6obs.experiments.exp4.analysis import analyse_exp4_run
    from srv6obs.experiments.exp4.campaign import write_final_outputs

    results = []
    for run_dir in run_dirs:
        runlog.step(f"analysing {run_dir}")
        results.append(analyse_exp4_run(run_dir))
    campaign = write_final_outputs(results, EXP4_DIR, target_per_representation)
    print(f"  workbook: {EXP4_DIR / 'EXP4_Master_Analysis.xlsx'}")
    print(f"  report:   {EXP4_DIR / 'EXP4_Technical_Report.md'}")
    print(f"  status:   {campaign['status']}")
    return 0


def discover_runs() -> list[Path]:
    return sorted(
        {events_file.parents[1]
         for events_file in EXP4_DIR.rglob("derived/execution_events.jsonl")
         if "archive" not in events_file.parts})


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    run_parser = subparsers.add_parser("run", help="Execute one EXP4 run")
    run_parser.add_argument("--config", default=str(
        REPO_ROOT / "experiments" / "EXP4" / "config" / "exp4_config.yaml"))
    run_parser.add_argument("--representation", choices=["classic", "usid"], required=True)
    run_parser.add_argument("--dry-run", action="store_true")

    subparsers.add_parser("analyse-all",
                          help="Analyse every EXP4 run with evidence into one "
                               "workbook, figure set and report")
    campaign_parser = subparsers.add_parser(
        "campaign", help="Run independent trials until each representation reaches a target")
    campaign_parser.add_argument("--config", default=str(
        REPO_ROOT / "experiments" / "EXP4" / "config" / "exp4_config.yaml"))
    campaign_parser.add_argument("--target-per-representation", type=int, default=20)
    campaign_parser.add_argument("--max-extra-attempts", type=int, default=5)

    args = parser.parse_args()
    runlog.start(log_path=None, verbose=True)

    if args.command == "run":
        if args.dry_run:
            document = yaml.safe_load(Path(args.config).read_text())
            plan = plan_run(document["experiment"]["policy"], args.representation,
                            REPO_ROOT, experiment=EXPERIMENT)
            print(format_dry_run(plan))
            return 0
        execute_exp4_run(Path(args.config), args.representation)
        return 0
    if args.command == "analyse-all":
        run_dirs = discover_runs()
        if not run_dirs:
            print(f"error: no run under {EXP4_DIR} carries reconstructed execution events",
                  file=sys.stderr)
            return 1
        return do_analyse(run_dirs)
    if args.command == "campaign":
        from srv6obs.experiments.exp4.analysis import analyse_exp4_run
        from srv6obs.experiments.exp4.campaign import build_campaign

        target = args.target_per_representation
        if target < 1:
            parser.error("--target-per-representation must be positive")
        attempts = {"classic": 0, "usid": 0}
        while True:
            run_dirs = discover_runs()
            results = [analyse_exp4_run(path) for path in run_dirs]
            accounting = build_campaign(results, target)
            counts = accounting["valid_by_representation"]
            needed = [rep for rep in ("classic", "usid") if counts.get(rep, 0) < target]
            if not needed:
                return do_analyse(discover_runs(), target)
            representation = min(needed, key=lambda rep: counts.get(rep, 0))
            if attempts[representation] >= target + args.max_extra_attempts:
                runlog.warn(f"campaign stopped: {representation} exceeded its extra-attempt "
                            "limit without reaching the valid-run target")
                return do_analyse(discover_runs(), target)
            attempts[representation] += 1
            execute_exp4_run(Path(args.config), representation)
    return 1


if __name__ == "__main__":
    sys.exit(main())
