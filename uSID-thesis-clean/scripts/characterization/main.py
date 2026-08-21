#!/usr/bin/env python3

import argparse
import logging
import sys
from pathlib import Path

import behaviour_registry
import interpreter
import plan_loader
import profile_exporter as exporter
import report_loader as loader

LOGGER = logging.getLogger("characterization")

PROFILE_FILENAME = "network_program_profile.yaml"
REPORT_FILENAME = "characterization_report.md"

_HERE = Path(__file__).resolve().parent
_PROJECT_ROOT = _HERE.parent.parent
_DEFAULT_REPORT = _HERE.parent / "verification" / "verification_report.yaml"
_DEFAULT_PLAN = _HERE.parent / "declaration" / "observation_plan.yaml"
_DEFAULT_CATALOGUE = _HERE.parent / "declaration" / "behaviour_catalogue.yaml"


def parse_arguments(argv=None):
    """Parse the command line."""
    parser = argparse.ArgumentParser(description="Stage 4 - interpret a verified SRv6 network program")
    parser.add_argument("--report", type=Path, default=_DEFAULT_REPORT, help="Stage 3 verification report")
    parser.add_argument("--plan", type=Path, default=_DEFAULT_PLAN, help="Stage 1 observation plan")
    parser.add_argument("--registry", type=Path, default=_HERE / "behaviour_registry.yaml", help="Stage 4 behaviour registry")
    parser.add_argument("--catalogue", type=Path, default=_DEFAULT_CATALOGUE, help="Stage 1 RFC behaviour catalogue")
    parser.add_argument("--output-dir", type=Path, default=_HERE, help="directory to write both outputs into")
    parser.add_argument("--verbose", action="store_true", help="log every extraction decision")
    return parser.parse_args(argv)


def _source_name(report_path):
    """Render the report path relative to the project, for traceability."""
    try:
        relative = report_path.resolve().relative_to(_PROJECT_ROOT)
        return str(relative)
    except (ValueError, OSError):
        return str(report_path)


def run(report_path, plan_path, registry_path, catalogue_path, output_dir):
    """Read the permitted inputs, interpret every experiment, and write outputs.

    Args:
        report_path: the Stage 3 verification report.
        output_dir: the directory both outputs are written into.

    Returns:
        One interpretation per verified experiment.

    Raises:
        Stage4Error: a permitted input could not be read or parsed.
    """
    document = loader.load_document(report_path)
    plan_document = plan_loader.load_plan(plan_path)
    plans = plan_loader.extract_programs(plan_document)
    registry = behaviour_registry.BehaviourRegistry.load(catalogue_path, registry_path)

    # Interpret every experiment in the report, one at a time.
    profiles_list = []
    for experiment in loader.extract_experiments(document):
        matching_plan = plans.get(experiment.identifier)
        profile = interpreter.interpret(matching_plan, experiment, registry)
        profiles_list.append(profile)
    profiles = tuple(profiles_list)

    plan_source = _source_name(plan_path)
    report_source = _source_name(report_path)
    status = loader.source_status(document)

    profile_document = exporter.build_document(profiles, plan_source, report_source, status)
    exporter.write_yaml(output_dir / PROFILE_FILENAME, profile_document)

    report_text = exporter.render_report(profiles, profile_document["network_program_profile"])
    exporter.write_text(output_dir / REPORT_FILENAME, report_text)
    return profiles


def _summarise(profiles):
    """Log one line per interpreted program."""
    for profile in profiles:
        LOGGER.info(
            "%s: %s (%s)",
            profile["experiment"], profile["network_program"]["network_function"],
            profile["verification_status"],
        )


def main(argv=None):
    """Entry point.

    Returns:
        0 when both outputs were written, 2 on any Stage 4 error.
    """
    arguments = parse_arguments(argv)
    if arguments.verbose:
        log_level = logging.DEBUG
    else:
        log_level = logging.INFO
    logging.basicConfig(
        level=log_level,
        format="%(levelname)s %(name)s: %(message)s",
    )
    try:
        profiles = run(arguments.report, arguments.plan, arguments.registry, arguments.catalogue, arguments.output_dir)
    except loader.Stage4Error as error:
        LOGGER.error("%s", error)
        return 2
    _summarise(profiles)
    LOGGER.info("interpreted %d network program(s)", len(profiles))
    return 0


if __name__ == "__main__":
    sys.exit(main())