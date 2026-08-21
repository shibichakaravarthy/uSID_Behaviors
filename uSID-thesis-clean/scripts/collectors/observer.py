#!/usr/bin/env python3
"""Stage 2 - observation controller.

    read plan
        -> build journey        (journey_builder)
        -> run experiment       (experiment_runner)
        -> collect evidence     (evidence_collector)
        -> export evidence      (evidence_exporter)
        -> observe every node   (node_profile, node_collector, node_exporter)

This module only sequences the stage. It owns no path arithmetic, no capture
mechanics and no output format, and it never decides whether what was observed
was correct - that is Stage 3.

The last step widens the stage from "look at the packet where it matters" to
"ask every node what it held while the packet crossed it". It writes only its own
per-node text files and adds nothing to the evidence package, so Stage 3 and
Stage 4 read exactly what they read before.
"""

import argparse
import logging
import subprocess
import sys
from pathlib import Path

import sys
from pathlib import Path

# The collectors were split by evidence source (cli / packet / control_plane /
# data_plane) but still import each other by bare module name, as they did when
# they shared one directory. Putting the collectors root and each source
# directory on the path keeps those imports working at either depth, so the
# split is a change of layout rather than a rewrite of every call site.
_COLLECTORS = Path(__file__).resolve().parents[0]
_SCRIPTS_ROOT = _COLLECTORS.parent
for _path in (_SCRIPTS_ROOT, _COLLECTORS, _COLLECTORS / "cli", _COLLECTORS / "packet",
              _COLLECTORS / "control_plane", _COLLECTORS / "data_plane"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import evidence_collector as collector
import evidence_exporter as exporter
import experiment_runner as runner
import kernel_collector
import node_collector
import node_exporter
from journey_builder import (
    PlanError,
    build_journeys,
    collect_unique_interfaces,
    load_plan,
    routing_state_targets,
)
from node_profile import build_node_profiles, lab_profile

DEFAULT_PING_TARGET = 20
DEFAULT_PING_INTERVAL = 0.2

# The evidence package and the pcaps belong together in one folder; the per-node
# folders are siblings of it, so a run directory reads as one folder per node
# plus the machine-readable evidence the later stages consume.
EVIDENCE_DIR_NAME = "evidence"


class RuntimePaths:
    """A small container for the paths this stage works with."""

    def __init__(self, repo_root, plan_path, output_dir, pcap_dir, nodes_dir):
        self.repo_root = repo_root
        self.plan_path = plan_path
        self.output_dir = output_dir
        self.pcap_dir = pcap_dir
        self.nodes_dir = nodes_dir


def configure_logging(verbose):
    # Show debug messages when verbose is on, otherwise only info and above.
    if verbose:
        level = logging.DEBUG
    else:
        level = logging.INFO
    logging.basicConfig(level=level, format="%(levelname)s: %(message)s")


def resolve_paths(plan_override, output_override, nodes_override=None):
    # The repo root is three levels up from this file's folder.
    repo_root = Path(__file__).resolve().parents[2]

    # Use the plan path the user gave, or the default location under the repo.
    if plan_override:
        plan_path = Path(plan_override).resolve()
    else:
        plan_path = repo_root / "scripts" / "declaration" / "observation_plan.yaml"

    # Use the output directory the user gave, or the default under the repo.
    if output_override:
        output_dir = Path(output_override).resolve()
    else:
        output_dir = repo_root / "scripts" / "collectors" / "evidence"

    pcap_dir = output_dir / "pcaps"

    # The per-node folders sit beside the evidence folder rather than inside it,
    # so a run directory holds one folder per node next to the stage artefacts.
    # When the caller points the evidence somewhere else entirely, the node
    # folders follow it rather than guessing at a parent.
    if nodes_override:
        nodes_dir = Path(nodes_override).resolve()
    elif output_dir.name == EVIDENCE_DIR_NAME:
        nodes_dir = output_dir.parent
    else:
        nodes_dir = output_dir

    return RuntimePaths(
        repo_root=repo_root,
        plan_path=plan_path,
        output_dir=output_dir,
        pcap_dir=pcap_dir,
        nodes_dir=nodes_dir,
    )


def guarded(description, function, *arguments):
    """Run one per-node observation step; never let it end the stage.

    The per-node evidence is an extension to Stage 2, not part of its contract
    with Stage 3: the evidence package, the pcaps and the JSON Lines files are
    what the later stages read. A fault in the extension - an unreachable node,
    a docker subcommand missing on this host, an unreadable answer - must
    therefore cost this run its per-node folders and nothing else, which is why
    the catch here is deliberately broad and is logged in full.
    """
    try:
        return function(*arguments)
    except Exception:  # noqa: BLE001 - see the docstring above
        logging.warning("per-node observation: %s failed; continuing", description)
        logging.debug("per-node observation traceback", exc_info=True)
        return None


def parse_args():
    parser = argparse.ArgumentParser(
        description="Stage 2: run the declared experiments and collect packet evidence."
    )
    parser.add_argument("--plan", help="Path to Stage 1's observation_plan.yaml.")
    parser.add_argument("--output-dir", help="Directory for the evidence package and pcaps/.")
    parser.add_argument(
        "--nodes-dir",
        help="Directory to write the per-node evidence folders into "
             "(default: beside the evidence directory).",
    )
    parser.add_argument(
        "--skip-node-evidence",
        action="store_true",
        help="Do not collect or write the per-node ControlPlane/DataPlane/Resource files.",
    )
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
        paths = resolve_paths(args.plan, args.output_dir, args.nodes_dir)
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

        # Which nodes exist, what each one is, and therefore what is worth
        # asking it. Derived from the plan and the journeys, so a different
        # laboratory profiles differently without this module changing.
        node_profiles = {}
        lab = {}
        if not args.skip_node_evidence:
            node_profiles = build_node_profiles(plan, journeys)
            lab = lab_profile(plan)
            logging.info("Per-node observation: %d node(s) to question", len(node_profiles))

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

        # Interface counters are cumulative, so they are read once here and once
        # after the traffic. The difference is what this experiment put across
        # each link; a single reading would only say what the container has ever
        # forwarded.
        node_baseline = None
        if node_profiles:
            node_baseline = guarded(
                "pre-traffic counters",
                node_collector.collect_baseline,
                lab_prefix,
                node_profiles,
            )

        traffic_results = runner.generate_traffic(
            lab_prefix, traffic_matrix, args.target_count, args.interval
        )
        session.stop_and_collect()

        # Asked with the captures already stopped, so questioning the nodes
        # cannot appear in the evidence as traffic.
        node_observations = None
        if node_profiles:
            node_observations = guarded(
                "node state",
                node_collector.collect_node_state,
                lab_prefix,
                node_profiles,
                node_baseline,
            )

        session.inspect_pcaps()

        # Ask every SRv6-capable node what its own kernel holds. This is the
        # node's account of itself, collected alongside the wire evidence and
        # never compared against it here. Nodes an experiment instrumented also
        # get asked how they would route that experiment's addresses.
        kernel_targets = kernel_collector.kernel_state_targets(
            plan, routing_state_targets(journeys)
        )
        kernel_state = kernel_collector.collect_kernel_state(lab_prefix, kernel_targets)

        # Write out the evidence files and print a short summary. The JSON Lines
        # files carry every packet; the package document carries the shape of
        # the run, and is the file Stage 3 reads.
        exporter.write_evidence_package(
            output_dir=paths.output_dir,
            records=session.records,
            kernel_state=kernel_state,
        )
        package_path = exporter.write_package_document(
            output_dir=paths.output_dir,
            journeys=journeys,
            records=session.records,
            traffic_results=traffic_results,
            kernel_state=kernel_state,
            plan_path=paths.plan_path,
        )
        exporter.print_summary(
            journeys, session.records, traffic_results, package_path, kernel_state
        )

        # The same run, written out once per node. It reuses the kernel state
        # and the capture records already collected above rather than asking the
        # lab a second time, so the per-node files and the evidence package
        # describe one observation rather than two.
        if node_profiles and node_observations:
            written = guarded(
                "per-node evidence",
                node_exporter.write_node_evidence,
                paths.nodes_dir,
                node_profiles,
                node_observations,
                lab,
                kernel_state,
                session.records,
            )
            if written is not None:
                print("")
                node_exporter.print_summary(
                    node_profiles, node_observations, written, paths.nodes_dir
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