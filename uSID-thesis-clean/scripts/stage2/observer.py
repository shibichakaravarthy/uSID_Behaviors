#!/usr/bin/env python3
"""Stage 2 - observation controller.

    read plan
        -> build journey        (journey_builder)
        -> run experiment       (experiment_runner)
        -> collect evidence     (evidence_collector)
        -> export evidence      (evidence_exporter)

This module sequences the stage and owns nothing else: no path arithmetic, no
capture mechanics, no output format. It never decides whether what was observed
was correct - that is Stage 3.
"""

from __future__ import annotations

import argparse
import logging
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

import yaml

import evidence_collector as collector
import evidence_exporter as exporter
import experiment_runner as runner
from journey_builder import PlanError, build_journeys, collect_unique_interfaces

DEFAULT_PING_TARGET = 20
DEFAULT_PING_INTERVAL = 0.2


@dataclass(frozen=True)
class RuntimePaths:
    repo_root: Path
    plan_path: Path
    output_dir: Path
    pcap_dir: Path


def configure_logging(verbose: bool) -> None:
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(levelname)s: %(message)s",
    )


def resolve_paths(plan_override: str | None, output_override: str | None) -> RuntimePaths:
    repo_root = Path(__file__).resolve().parents[2]
    plan_path = (
        Path(plan_override).resolve()
        if plan_override
        else repo_root / "scripts" / "stage1" / "observation_plan.yaml"
    )
    output_dir = (
        Path(output_override).resolve()
        if output_override
        else repo_root / "scripts" / "stage2" / "evidence"
    )
    return RuntimePaths(
        repo_root=repo_root,
        plan_path=plan_path,
        output_dir=output_dir,
        pcap_dir=output_dir / "pcaps",
    )


def load_plan(path: Path) -> dict:
    if not path.exists():
        raise PlanError(f"Observation plan not found: {path}")
    try:
        plan = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise PlanError(f"Invalid YAML in {path}") from exc
    if not isinstance(plan, dict):
        raise PlanError(f"Observation plan is not a mapping: {path}")
    return plan


def parse_args() -> argparse.Namespace:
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


def main() -> int:
    args = parse_args()
    configure_logging(args.verbose)
    session: collector.CaptureSession | None = None

    try:
        paths = resolve_paths(args.plan, args.output_dir)
        plan = load_plan(paths.plan_path)

        journeys = build_journeys(plan)
        capture_interfaces = collect_unique_interfaces(journeys)
        if not capture_interfaces:
            raise PlanError("The observation plan implies no capture interfaces.")

        lab_prefix = runner.derive_lab_prefix(plan["environment"]["topology"], paths.repo_root)
        traffic_matrix = [
            runner.JourneyTraffic(
                journey_id=journey.id,
                src_host=journey.traffic["src_host"],
                dst_addr=journey.traffic["dst_addr"],
            )
            for journey in journeys
        ]

        collector.cleanup_output_dir(paths.pcap_dir)
        collector.preflight_capture_tooling()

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

        package_path = exporter.write_evidence_package(
            plan_path=paths.plan_path,
            repo_root=paths.repo_root,
            output_dir=paths.output_dir,
            pcap_dir=paths.pcap_dir,
            journeys=journeys,
            traffic_results=traffic_results,
            records=session.records,
        )
        exporter.print_summary(journeys, session.records, traffic_results, package_path)
        return 0
    except (PlanError, runner.ExperimentError, OSError, subprocess.SubprocessError) as exc:
        logging.error("%s", exc)
        return 1
    finally:
        if session and any(record.started for record in session.records.values()):
            if any(not record.file_created for record in session.records.values()):
                try:
                    session.stop_and_collect()
                except Exception:  # best-effort teardown of the sidecars
                    logging.debug("Sidecar teardown failed", exc_info=True)


if __name__ == "__main__":
    sys.exit(main())
