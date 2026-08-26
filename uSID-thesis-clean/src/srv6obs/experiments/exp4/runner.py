"""Runner for Experiment 4."""

import argparse
import sys
import time
import json
import yaml
from pathlib import Path
from typing import Any

import signal

from srv6obs import correlate, events, extract, install, observe, qualify, runlog
from srv6obs.evidence import freeze_file, write_json, write_manifest, write_yaml
from srv6obs.pipeline import PipelineError, plan_run, format_dry_run
from srv6obs.run import RUN_SUBDIRS, RunError, _freeze_inputs, _write_expected
from srv6obs.lab import run_in_node_background, container_name

from srv6obs.experiments.exp4.config import load_exp4_config
from srv6obs.experiments.exp4.failure import inject_link_failure, restore_link_failure

# We will import analysis, excel, and figures in the analysis function.
# For now, build the execution runner.

def generate_background_traffic(topology_prefix: str, source_node: str, destination: str,
                                protocol: str, count: int, interval: float, payload: int) -> dict[str, Any]:
    """Start traffic generation in the background."""
    container = container_name(topology_prefix, source_node)
    cmd = ["ping", "-6", "-c", str(count), "-i", str(interval), "-s", str(payload), destination]
    start_time = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    
    proc = run_in_node_background(container, cmd)
    
    return {
        "proc": proc,
        "record": {
            "schema": "traffic-record-v1",
            "source_node": source_node,
            "container": container,
            "destination": destination,
            "protocol": protocol,
            "command": cmd,
            "start_time": start_time,
        }
    }

def stop_background_traffic(traffic_ctx: dict[str, Any]) -> dict[str, Any]:
    """Stop the background traffic generation and retrieve the final record."""
    proc = traffic_ctx["proc"]
    record = traffic_ctx["record"]
    
    # Send SIGINT to let ping print its summary
    proc.send_signal(signal.SIGINT)
    
    try:
        stdout, stderr = proc.communicate(timeout=10)
    except Exception:
        proc.kill()
        stdout, stderr = proc.communicate()
        
    record["stop_time"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    record["returncode"] = proc.returncode
    record["stdout"] = stdout
    record["stderr"] = stderr
    return record


def execute_exp4_run(config_path: Path, representation: str, repo_root: Path) -> dict[str, Any]:
    """Execute Experiment 4 with the given configuration."""
    with open(config_path) as f:
        config_doc = yaml.safe_load(f)
    config = load_exp4_config(config_doc)
    
    policy_id = config.policy_id
    plan = plan_run(policy_id, representation, repo_root)
    policy = plan["policy"]
    topology = plan["topology"]
    prefix = topology.lab_name
    run_number = plan["run_number"]
    
    # Custom EXP4 directory structure
    results_dir = repo_root / "results" / "EXP4" / policy_id / representation
    run_dir = results_dir / f"run_{time.strftime('%Y%m%d_%H%M%S')}"
    run_id = f"exp4-{policy_id}-{representation}-run_{run_number:03d}"

    if run_dir.exists():
        raise RunError(f"run directory already exists: {run_dir}")
    
    for subdirectory in RUN_SUBDIRS:
        (run_dir / subdirectory).mkdir(parents=True, exist_ok=True)
    (run_dir / "events").mkdir(parents=True, exist_ok=True)
    (run_dir / "metrics").mkdir(parents=True, exist_ok=True)
    (run_dir / "figures").mkdir(parents=True, exist_ok=True)

    runlog.start(log_path=run_dir / "experiment.log", verbose=True)
    runlog.step(f"run {run_id} -> {run_dir}")

    capture_points = config.capture_points
    observation_nodes = sorted({point["node"] for point in capture_points})
    state_nodes = sorted(set(observation_nodes) | set(plan["nodes"]["involved"]))
    frr_nodes = [n for n in plan["nodes"]["involved"] if topology.nodes[n].sr_capable]

    run_document = {
        "schema": "run-exp4-v1",
        "run_id": run_id,
        "policy_id": policy_id,
        "representation": representation,
        "lab_name": prefix,
        "status": "in_progress",
    }
    write_yaml(run_dir / "run.yaml", run_document)
    
    summary: dict[str, Any] = {"run_id": run_id, "run_directory": str(run_dir)}
    
    try:
        # 1-6. Freeze & Expected
        _freeze_inputs(plan, run_dir, repo_root)
        _write_expected(plan, run_dir)
        runlog.step("inputs frozen; expected execution model written")

        # 7a. Preflight
        preflight = qualify.run_preflight(
            topology_prefix=prefix, frr_nodes=frr_nodes,
            observation_points=[(p["node"], p["interface"]) for p in capture_points],
            source_node=policy.source_node, destination=policy.destination_address,
            allocation=plan["allocation"], representation=representation, fault_condition="none"
        )
        write_json(run_dir / "raw" / "preflight.json", preflight)
        if preflight["passed_count"] != preflight["total_count"]:
            runlog.warn("Preflight qualification failed")
            raise RunError("Preflight failed. Cannot proceed with EXP4.")
        runlog.step(f"preflight passed {preflight['passed_count']}/{preflight['total_count']}")

        # 7b. Install Program
        first_hop = plan["path"]["nodes"][1]
        installed = install.install_program(
            topology_prefix=prefix, headend=policy.headend,
            destination=policy.destination_address, representation=representation,
            representation_doc=plan["encoding"],
            egress_interface=topology.interface_toward(policy.headend, first_hop),
            fault_condition="none", allocation=plan["allocation"],
        )
        write_json(run_dir / "installed" / "apply.log.json", installed)
        runlog.step(f"headend policy installed at {policy.headend}")

        # 7c. Collect pre-state
        write_json(run_dir / "raw" / "environment.json", observe.collect_environment(prefix, state_nodes))
        observe.collect_node_state(prefix, state_nodes, policy.destination_address, "pre", run_dir / "raw" / "node_state" / "pre")

        # 7d. The Experiment 4 Timeline
        handles = observe.start_captures(prefix, capture_points, run_id.lower())
        runlog.step(f"{len(handles)} capture(s) running; generating continuous traffic")
        
        # Calculate large ping count based on total duration
        total_duration = config.baseline_duration + config.failure_duration + config.recovery_observation_duration + 5
        ping_count = int(total_duration / config.traffic_packet_rate)
        
        traffic_ctx = generate_background_traffic(
            prefix, config.traffic_source, config.traffic_destination,
            config.traffic_protocol, ping_count, config.traffic_packet_rate, config.traffic_packet_size
        )
        
        # PHASE B: Baseline
        runlog.step(f"Baseline observation for {config.baseline_duration}s...")
        time.sleep(config.baseline_duration)
        
        # PHASE C: Failure Injection
        runlog.step(f"Injecting link failure: {config.failed_node} interface {config.failed_interface}")
        failure_record = inject_link_failure(prefix, config.failed_node, config.failed_interface)
        write_json(run_dir / "raw" / "failure_injection.json", failure_record)
        
        # PHASE D: Failure Observation
        runlog.step(f"Failure observation for {config.failure_duration}s...")
        time.sleep(config.failure_duration)
        
        # PHASE E: Recovery (Link Restoration)
        runlog.step(f"Restoring link failure: {config.failed_node} interface {config.failed_interface}")
        restoration_record = restore_link_failure(prefix, config.failed_node, config.failed_interface)
        write_json(run_dir / "raw" / "failure_restoration.json", restoration_record)
        
        # PHASE F: Post-Recovery Observation
        runlog.step(f"Post-recovery observation for {config.recovery_observation_duration}s...")
        time.sleep(config.recovery_observation_duration)
        
        # Stop traffic and captures
        final_traffic = stop_background_traffic(traffic_ctx)
        write_json(run_dir / "raw" / "traffic" / "traffic.json", {
            "schema": "traffic-exp4-v1",
            "run_id": run_id,
            "records": [final_traffic],
        })
        runlog.step("Traffic stopped.")
        
        capture_metadata = observe.stop_captures(handles, run_dir / "raw" / "pcaps")
        runlog.step("Captures stopped.")

        # 7e. Post-state
        observe.collect_node_state(prefix, state_nodes, policy.destination_address, "post", run_dir / "raw" / "node_state" / "post")
        
        write_json(run_dir / "raw" / "pcaps" / "index.json", {
            "schema": "capture-index-v1",
            "run_id": run_id,
            "captures": capture_metadata,
        })

        # 8-12. Standard pipeline extraction, correlation, events
        extraction = extract.extract_run(run_dir)
        correlation = correlate.correlate_run(run_dir)
        event_summary = events.reconstruct_events(run_dir)
        
        summary.update({
            "status": "complete",
            "captures": len(capture_metadata),
            "correlation": correlation["correlation_counts"],
            "events": event_summary,
            "failure_record": failure_record,
            "restoration_record": restoration_record,
            "config": config_doc,
        })
        run_document["status"] = "complete"

        # 13. EXP4 Specific Analysis (to be implemented)
        from srv6obs.experiments.exp4.analysis import run_exp4_analysis
        analysis_result = run_exp4_analysis(run_dir, summary)
        
        from srv6obs.experiments.exp4.excel import write_exp4_excel
        write_exp4_excel(run_dir, analysis_result)
        
        from srv6obs.experiments.exp4.figures import write_exp4_figures
        write_exp4_figures(run_dir, analysis_result)
        
        from srv6obs.experiments.exp4.report import write_exp4_report
        write_exp4_report(run_dir, analysis_result)
        
    except Exception as error:
        run_document["status"] = "failed"
        run_document["failure"] = {"error": str(error)}
        summary.update({"status": "failed", "error": str(error)})
        runlog.warn(f"EXP4 run failed: {error}")
        raise
    finally:
        run_document["finished"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        write_yaml(run_dir / "run.yaml", run_document)
        write_json(run_dir / "run_summary.json", summary)
        write_manifest(run_dir)

    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Experiment 4")
    parser.add_argument("--config", required=True, help="Path to EXP4 YAML config")
    parser.add_argument("--representation", choices=["classic", "usid"], required=True)
    parser.add_argument("--dry-run", action="store_true", help="Validate plan without execution")
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parent.parent.parent.parent.parent
    
    if args.dry_run:
        with open(args.config) as f:
            c = yaml.safe_load(f)
        plan = plan_run(c["topology"]["policy"], args.representation, repo_root)
        print(format_dry_run(plan))
        return 0

    execute_exp4_run(Path(args.config), args.representation, repo_root)
    return 0

if __name__ == "__main__":
    sys.exit(main())
