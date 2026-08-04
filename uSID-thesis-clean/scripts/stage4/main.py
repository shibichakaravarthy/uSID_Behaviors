#!/usr/bin/env python3
"""Stage 4 - Network Program Characterization.

    verification_report.yaml -> network_program_profile.yaml + characterization_report.md

Stage 4 reads one file and one file only. It does not read the plan, the
evidence package, the router configuration, the topology, or any capture; it does
not connect to a lab. Everything it says was already established in Stage 3, and
its whole job is to turn those verified observations into a structured
description of the network program that was executed.

Usage:
    python3 main.py
    python3 main.py --report ../stage3/verification_report.yaml --output-dir .
"""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

import utils
from characterizer import CharacterizationResult, characterize

LOGGER = logging.getLogger("stage4")

PROFILE_FILENAME = "network_program_profile.yaml"
REPORT_FILENAME = "characterization_report.md"


def _default_report(here: Path) -> Path:
    """Where Stage 3 leaves its report, relative to this file."""
    return here.parent / "stage3" / "verification_report.yaml"


def parse_arguments(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse the command line.

    Args:
        argv: arguments to parse, or None to read `sys.argv`.

    Returns:
        The parsed arguments.
    """
    here = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(description="Stage 4 - characterize a verified SRv6 network program")
    parser.add_argument("--report", type=Path, default=_default_report(here), help="verification_report.yaml to read")
    parser.add_argument("--output-dir", type=Path, default=here, help="directory to write both outputs into")
    parser.add_argument("--verbose", action="store_true", help="log every extraction decision")
    return parser.parse_args(argv)


def run(report_path: Path, output_dir: Path) -> CharacterizationResult:
    """Load the report, characterize it, and write both outputs.

    Args:
        report_path: the Stage 3 verification report.
        output_dir: the directory both outputs are written into.

    Returns:
        The characterization result.

    Raises:
        Stage4Error: the report could not be read, parsed, or characterized.
    """
    document = utils.load_yaml_document(report_path)
    project_root = Path(__file__).resolve().parent.parent.parent
    result = characterize(document, utils.relative_to(report_path, project_root))
    utils.write_yaml_document(output_dir / PROFILE_FILENAME, result.document)
    utils.write_text(output_dir / REPORT_FILENAME, result.markdown)
    return result


def _summarise(result: CharacterizationResult) -> None:
    """Log one line per characterized program."""
    for profile in result.profiles:
        LOGGER.info(
            "%s: %s - %s (%s)",
            profile.experiment,
            profile.program_name,
            profile.network_function,
            profile.verification_status,
        )


def main(argv: list[str] | None = None) -> int:
    """Entry point.

    Returns:
        0 when both outputs were written, 2 on any Stage 4 error.
    """
    arguments = parse_arguments(argv)
    utils.configure_logging(arguments.verbose)
    try:
        result = run(arguments.report, arguments.output_dir)
    except utils.Stage4Error as error:
        LOGGER.error("%s", error)
        return 2
    _summarise(result)
    return 0


if __name__ == "__main__":
    sys.exit(main())
