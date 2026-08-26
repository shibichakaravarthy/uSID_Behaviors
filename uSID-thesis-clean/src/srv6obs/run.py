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

from srv6obs import correlate, events, extract, install, observe, qualify, runlog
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


class RunError(RuntimeError):
    """The run could not be carried out against the laboratory."""


def _rtt_values(ping_stdout: str) -> list[float]:
    """The per-probe RTTs ping reported, in milliseconds.

    Parsed from the individual reply lines rather than ping's own summary, so
    the distribution is available and not only its mean.
    """
    values = []
    for line in ping_stdout.splitlines():
        marker = "time="
        if "bytes from" not in line or marker not in line:
            continue
        try:
            values.append(float(line.split(marker, 1)[1].split()[0]))
        except (IndexError, ValueError):
            continue
    return values


def _delivery(ping_stdout: str) -> dict[str, Any]:
    """Transmitted/received counts from ping's summary line.

    Recorded because the run should state what was attempted. Delivery is never
    evidence that any behaviour executed, in either direction.
    """
    for line in ping_stdout.splitlines():
        if "packets transmitted" in line:
            parts = line.replace(",", " ").split()
            try:
                transmitted = int(parts[0])
                received = int(parts[parts.index("received") - 1])
            except (ValueError, IndexError):
                break
            return {
                "transmitted": transmitted,
                "received": received,
                "loss_fraction": (
                    (transmitted - received) / transmitted if transmitted else None
                ),
            }
    return {"transmitted": None, "received": None, "loss_fraction": None}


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
        "schema": "observation-plan-v1",
        "policy_id": policy.policy_id,
        "representation": plan["representation"],
        "mode": plan["capture_plan"]["mode"],
        "condition": "multi",
        "points": plan["capture_plan"]["points"],
        "bracketed_nodes": plan["capture_plan"]["bracketed_nodes"],
        "unbracketed_instruction_nodes": plan["unbracketed_instruction_nodes"],
        "expected_path": plan["path"],
        "note": plan["capture_plan"]["note"],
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
                repetition: int = 1) -> dict[str, Any]:
    """Carry out one complete run and return its summary."""
    plan = plan_run(policy_id, representation, repo_root)
    policy = plan["policy"]
    topology = plan["topology"]
    prefix = topology.lab_name
    run_number = plan["run_number"]
    run_dir = Path(plan["run_directory"])
    run_id = f"{policy_id}-{representation}-run_{run_number:03d}"

    if run_dir.exists():
        raise RunError(f"run directory already exists and is never reused: {run_dir}")
    for subdirectory in RUN_SUBDIRS:
        (run_dir / subdirectory).mkdir(parents=True, exist_ok=True)

    runlog.start(log_path=run_dir / "experiment.log", verbose=True)
    runlog.step(f"run {run_id} -> {run_dir}")

    capture_points = plan["capture_plan"]["points"]
    observation_nodes = sorted({point["node"] for point in capture_points})
    state_nodes = sorted(set(observation_nodes) | set(plan["nodes"]["involved"]))
    frr_nodes = [n for n in plan["nodes"]["involved"] if topology.nodes[n].sr_capable]

    # run.yaml is written before the lab is touched so that an aborted run is
    # still identifiable and still reconstructible from its own directory.
    run_document = {
        "schema": "run-v1",
        "run_id": run_id,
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
        "status": "in_progress",
    }
    write_yaml(run_dir / "run.yaml", run_document)

    summary: dict[str, Any] = {"run_id": run_id, "run_directory": str(run_dir)}
    try:
        # -- steps 1-6: declared data, frozen ------------------------------
        _freeze_inputs(plan, run_dir, repo_root)
        _write_expected(plan, run_dir)
        runlog.step("inputs frozen; expected execution model written")

        # -- step 7a: preflight qualification ------------------------------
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

        # -- step 7b: install the declared program -------------------------
        first_hop = plan["path"]["nodes"][1]
        installed = install.install_program(
            topology_prefix=prefix,
            headend=policy.headend,
            destination=policy.destination_address,
            representation=representation,
            representation_doc=plan["encoding"],
            egress_interface=topology.interface_toward(policy.headend, first_hop),
            fault_condition="none",
            allocation=plan["allocation"],
        )
        write_json(run_dir / "installed" / "apply.log.json", installed)
        runlog.step(
            f"headend policy installed at {policy.headend} "
            f"({installed['encapsulation_mode']}) and confirmed by read-back"
        )

        # -- step 7c: environment and pre-capture node state ---------------
        write_json(run_dir / "raw" / "environment.json",
                   observe.collect_environment(prefix, state_nodes))
        observe.collect_node_state(prefix, state_nodes, policy.destination_address,
                                   "pre", run_dir / "raw" / "node_state" / "pre")
        runlog.step(f"pre-capture node state collected on {len(state_nodes)} node(s)")

        # -- step 7d: the observation window -------------------------------
        # Captures are all started, then allowed to settle, before any traffic
        # is generated: a capture that attaches after the first probe would
        # under-report at that point without saying so.
        handles = observe.start_captures(prefix, capture_points, run_id.lower())
        runlog.step(f"{len(handles)} capture(s) running; generating traffic")
        traffic_records = []
        for spec in policy.traffic:
            traffic_records.append(observe.generate_traffic(
                prefix, policy.source_node, policy.destination_address, spec
            ))
        capture_metadata = observe.stop_captures(handles, run_dir / "raw" / "pcaps")
        runlog.step("observation window closed; all captures copied out")

        # -- step 7e: post-capture node state ------------------------------
        observe.collect_node_state(prefix, state_nodes, policy.destination_address,
                                   "post", run_dir / "raw" / "node_state" / "post")

        # -- step 8: raw evidence indexed ----------------------------------
        write_json(run_dir / "raw" / "pcaps" / "index.json", {
            "schema": "capture-index-v1",
            "run_id": run_id,
            "captures": capture_metadata,
        })
        write_json(run_dir / "raw" / "traffic" / "traffic.json", {
            "schema": "traffic-v1",
            "run_id": run_id,
            "records": traffic_records,
            "note": "what was attempted. Delivery is never evidence that a behaviour executed.",
        })
        rtt = _rtt_values("\n".join(r["stdout"] for r in traffic_records))
        performance = {
            "schema": "performance-v1",
            "run_id": run_id,
            "rtt_samples_ms": rtt,
            "rtt_summary_ms": compute_rtt_summary(rtt),
            "delivery": _delivery("\n".join(r["stdout"] for r in traffic_records)),
        }
        write_json(run_dir / "raw" / "performance" / "performance.json", performance)
        runlog.step(
            f"{len(rtt)} RTT sample(s), mean {performance['rtt_summary_ms']['mean_rtt']:.3f} ms"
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

        summary.update({
            "status": "complete",
            "preflight": {"passed": preflight["passed"],
                          "checks": preflight["total_count"]},
            "captures": len(capture_metadata),
            "frames": extraction["frames_written"],
            "correlation": correlation["correlation_counts"],
            "performance": performance["rtt_summary_ms"],
            "delivery": performance["delivery"],
            "events": event_summary,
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
        run_document["finished"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        write_yaml(run_dir / "run.yaml", run_document)
        write_json(run_dir / "run_summary.json", summary)
        write_manifest(run_dir)
        
        # Generate Excel reports
        import json
        events_list = []
        events_file = run_dir / "derived" / "events.jsonl"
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
                   repetitions: int | None = None) -> list[dict[str, Any]]:
    """Run one policy under one representation, repeated as the policy declares.

    Each repetition is its own numbered run directory. Repetition is what makes
    the consistency metrics meaningful, so a repeated run is never folded into
    an earlier one.
    """
    plan = plan_run(policy_id, representation, repo_root)
    count = repetitions if repetitions is not None else plan["repetitions"]
    summaries = []
    for index in range(1, count + 1):
        runlog.step(f"{policy_id} [{representation}] repetition {index}/{count}")
        summaries.append(execute_run(policy_id, representation, repo_root, repetition=index))
    return summaries


def main() -> None:
    raise NotImplementedError(
        "run.py has no standalone CLI; it is called from run_experiment.py"
    )


if __name__ == "__main__":
    main()
