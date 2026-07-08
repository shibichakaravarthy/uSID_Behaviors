"""orchestration/run_behavior.py — one behavior, end to end.

    Registry -> Experiment Generator -> Expected State Generator
      -> Deployment -> Installation Verification -> Traffic Execution
      -> Observation -> Characterization -> Verification
      -> Evidence Collection -> Report -> Verified Behavior Library

Requires the BVE rig to be running:

    sudo containerlab deploy -t topology/behavior_lab.clab.yml

Usage:
    python3 -m orchestration.run_behavior BH001 --method iproute2   # Run B
    python3 -m orchestration.run_behavior BH001 --method frr        # Run A

A failed installation gate is not an error: the run completes with
verdict NOT_SUPPORTED and full evidence (that is the Run A finding).
"""

import argparse
import logging
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from common import (EXPERIMENTS_DIR, RESULTS_ROOT, read_json, run_id)
from generation.generator import generate_experiment, generate_expected
from deployment.deploy import cleanup, deploy
from deployment.install_verifier import verify_installation
from execution.injector import inject_vectors, preflight_injection
from observation.observers import (PacketObserver, observe_interfaces,
                                   observe_routing, observe_system,
                                   observe_topology, preflight_capture)
from characterization.characterize import characterize
from verification.verify import verify
from reporting.report import (update_library, write_evidence_index,
                              write_manifest, write_report)


def run_behavior(behavior_id: str, method: str,
                 results_root: Path = RESULTS_ROOT,
                 keep_deployment: bool = False) -> Path:
    run_dir = results_root / behavior_id / f"{run_id()}_{method}"
    run_dir.mkdir(parents=True, exist_ok=False)
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s",
        handlers=[logging.FileHandler(run_dir / "logs.txt"),
                  logging.StreamHandler()])
    log = logging.getLogger("bve")
    log.info("run %s: behavior %s, method %s", run_dir.name, behavior_id,
             method)

    # 1-2  experiment + expected model (generated, never hand-edited)
    experiment_path = generate_experiment(behavior_id)
    experiment = read_json(experiment_path)
    generate_expected(experiment_path, run_dir, method)
    expected = read_json(run_dir / "expected.json")
    rig = experiment["rig"]
    prefix, dut = rig["lab_prefix"], rig["dut"]["node"]
    nodes = list(rig["nodes"])
    log.info("experiment + expected model generated")

    # rig sanity + manifest context
    topo = observe_topology(run_dir, prefix, nodes, "pre")
    if not topo["all_running"]:
        raise RuntimeError(
            f"rig not fully running ({topo['nodes']}); deploy it with: "
            f"sudo containerlab deploy -t {rig['topology_file']}")
    system = observe_system(run_dir, prefix, dut, "pre")
    write_manifest(run_dir, behavior_id, method, system, topo,
                   experiment_path)

    # capability preflights: fail fast BEFORE deployment if the rig
    # cannot inject (tester python3 + AF_PACKET) or capture (sidecar
    # tcpdump) — a run that cannot produce evidence must not start
    preflight_injection(prefix, rig["injection"]["node"],
                        rig["injection"]["iface"])
    preflight_capture()
    log.info("capability preflights passed (injection + capture)")

    # 3  deployment (fresh state: clean first)
    cleanup(experiment)
    deploy(experiment, method, run_dir)
    log.info("behavior deployed via %s", method)

    # 4  installation gate
    gate = verify_installation(expected, run_dir)
    log.info("installation gate: %s",
             "PASSED" if gate["gate_passed"] else "FAILED")

    if gate["gate_passed"]:
        # 5-6  observation window + traffic execution
        observe_routing(run_dir, prefix, dut, "pre",
                        [expected["installation"]["route_get_target"]])
        observe_interfaces(run_dir, prefix, nodes, "pre")
        capture = PacketObserver(prefix, rig["capture_points"])
        capture.start()
        try:
            injection = inject_vectors(experiment, run_dir)
            log.info("injection done: %d vectors, all replay rc=0: %s",
                     len(injection["vectors"]),
                     injection["all_rc_zero"])
        finally:
            capture.stop_and_collect(run_dir)
        observe_interfaces(run_dir, prefix, nodes, "post")
        observe_routing(run_dir, prefix, dut, "post",
                        [expected["installation"]["route_get_target"]])
        observe_system(run_dir, prefix, dut, "post")
        observe_topology(run_dir, prefix, nodes, "post")

        # 7  characterization (expectation-blind)
        ingress = f"{dut}:{rig['dut']['ingress_iface']}"
        egress = f"{dut}:{rig['dut']['egress_iface']}"
        characterize(run_dir, ingress, egress)
        log.info("characterization written")
    else:
        log.info("gate failed: skipping traffic (verdict will be "
                 "NOT_SUPPORTED); deployment evidence retained")

    # 8-10  verification, evidence index, report, library
    verify(run_dir)
    write_evidence_index(run_dir)
    write_report(run_dir)
    update_library(run_dir, results_root)
    verdict = read_json(run_dir / "comparison.json")["verdict"]
    log.info("verdict: %s  (report: %s)", verdict, run_dir / "report.md")

    if not keep_deployment:
        cleanup(experiment, run_dir)
        log.info("behavior state cleaned from DUT")
    return run_dir


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("behavior_id")
    ap.add_argument("--method", default="iproute2",
                    choices=["iproute2", "frr"])
    ap.add_argument("--keep-deployment", action="store_true",
                    help="leave the behavior installed on the DUT")
    a = ap.parse_args()
    out = run_behavior(a.behavior_id, a.method,
                       keep_deployment=a.keep_deployment)
    print(out)
