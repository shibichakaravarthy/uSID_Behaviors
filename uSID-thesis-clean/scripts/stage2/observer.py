#!/usr/bin/env python3
"""Stage 2 - observation controller.

    read plan
        -> build journey        (journey_builder)
        -> run experiment       (experiment_runner)
        -> collect evidence     (evidence_collector)
        -> export evidence      (evidence_exporter)

This module only sequences the stage. It owns no path arithmetic, no capture
mechanics and no output format, and it never decides whether what was observed
was correct - that is Stage 3.
"""

import argparse
import logging
import subprocess
import sys
from pathlib import Path

import evidence_collector as collector
import evidence_exporter as exporter
import experiment_runner as runner
import kernel_collector
from journey_builder import (
    PlanError,
    build_journeys,
    collect_unique_interfaces,
    load_plan,
    routing_state_targets,
)

DEFAULT_PING_TARGET = 20
DEFAULT_PING_INTERVAL = 0.2


class RuntimePaths:
    """A small container for the paths this stage works with."""

    def __init__(self, repo_root, plan_path, output_dir, pcap_dir):
        self.repo_root = repo_root
        self.plan_path = plan_path
        self.output_dir = output_dir
        self.pcap_dir = pcap_dir


def configure_logging(verbose):
    # Show debug messages when verbose is on, otherwise only info and above.
    if verbose:
        level = logging.DEBUG
    else:
        level = logging.INFO
    logging.basicConfig(level=level, format="%(levelname)s: %(message)s")


def resolve_paths(plan_override, output_override):
    # The repo root is three levels up from this file's folder.
    repo_root = Path(__file__).resolve().parents[2]

    # Use the plan path the user gave, or the default location under the repo.
    if plan_override:
        plan_path = Path(plan_override).resolve()
    else:
        plan_path = repo_root / "scripts" / "stage1" / "observation_plan.yaml"

    # Use the output directory the user gave, or the default under the repo.
    if output_override:
        output_dir = Path(output_override).resolve()
    else:
        output_dir = repo_root / "scripts" / "stage2" / "evidence"

    pcap_dir = output_dir / "pcaps"

    return RuntimePaths(
        repo_root=repo_root,
        plan_path=plan_path,
        output_dir=output_dir,
        pcap_dir=pcap_dir,
    )


def parse_args():
    parser = argparse.ArgumentParser(
        description="Stage 2: run the declared experiments and collect packet evidence."
    )
    parser.add_argument("--plan", help="Path to Stage 1's observation_plan.yaml.")
    parser.add_argument("--output-dir", help="Directory for the evidence package and pcaps/.")
    parser.add_argument(
        "--target-count",
        type=int,
        default=DEFAULT_PING_TARGET,
        help="Number of ICMPv6 echo requests to send per journey.",
    )
    parser.add_argument(
        "--interval",
        type=float,
        default=DEFAULT_PING_INTERVAL,
        help="Interval between ICMPv6 echo requests.",
    )
    parser.add_argument("--verbose", action="store_true", help="Enable debug logging.")
    return parser.parse_args()


def main():
    args = parse_args()
    configure_logging(args.verbose)

    # We keep the capture session here so the "finally" block can clean it up.
    session = None

    try:
        paths = resolve_paths(args.plan, args.output_dir)
        plan = load_plan(paths.plan_path)

        journeys = build_journeys(plan)
        capture_interfaces = collect_unique_interfaces(journeys)
        if not capture_interfaces:
            raise PlanError("The observation plan implies no capture interfaces.")

        # Work out the container name prefix used by this lab.
        topology = plan["environment"]["topology"]
        lab_prefix = runner.derive_lab_prefix(topology, paths.repo_root)

        # Build the list of traffic jobs, one per journey.
        traffic_matrix = []
        for journey in journeys:
            traffic_job = runner.JourneyTraffic(
                journey_id=journey.id,
                src_host=journey.traffic["src_host"],
                dst_addr=journey.traffic["dst_addr"],
            )
            traffic_matrix.append(traffic_job)

        # Clear old pcaps and make sure the capture tooling is available.
        collector.cleanup_output_dir(paths.pcap_dir)
        collector.preflight_capture_tooling()

        # Start the captures, generate the traffic, then stop and read them.
        session = collector.CaptureSession(
            lab_prefix=lab_prefix,
            output_dir=paths.pcap_dir,
            interfaces=capture_interfaces,
        )
        session.start()
        traffic_results = runner.generate_traffic(
            lab_prefix, traffic_matrix, args.target_count, args.interval
        )
        session.stop_and_collect()
        session.inspect_pcaps()

        # Ask every SRv6-capable node what its own kernel holds. This is the
        # node's account of itself, collected alongside the wire evidence and
        # never compared against it here. Nodes an experiment instrumented also
        # get asked how they would route that experiment's addresses.
        kernel_targets = kernel_collector.kernel_state_targets(
            plan, routing_state_targets(journeys)
        )
        kernel_state = kernel_collector.collect_kernel_state(lab_prefix, kernel_targets)

        # Write out the evidence files and print a short summary.
        package_path = exporter.write_evidence_package(
            output_dir=paths.output_dir,
            records=session.records,
            kernel_state=kernel_state,
        )
        exporter.print_summary(
            journeys, session.records, traffic_results, package_path, kernel_state
        )
        return 0

    except (PlanError, runner.ExperimentError, OSError, subprocess.SubprocessError) as exc:
        logging.error("%s", exc)
        return 1

    finally:
        # Best-effort cleanup: if any capture was started but some files were
        # never collected, try one more time to stop and collect the sidecars.
        if session:
            any_started = False
            for record in session.records.values():
                if record.started:
                    any_started = True
                    break

            if any_started:
                any_missing = False
                for record in session.records.values():
                    if not record.file_created:
                        any_missing = True
                        break

                if any_missing:
                    try:
                        session.stop_and_collect()
                    except Exception:
                        # Teardown is best-effort; log at debug level and move on.
                        logging.debug("Sidecar teardown failed", exc_info=True)


if __name__ == "__main__":
    sys.exit(main())