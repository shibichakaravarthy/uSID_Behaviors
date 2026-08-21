#!/usr/bin/env python3

import logging
import sys
from pathlib import Path
from typing import Any

_SCRIPTS_ROOT = Path(__file__).resolve().parents[1]
if str(_SCRIPTS_ROOT) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_ROOT))

from common import documents  # noqa: E402  (path bootstrap must precede this)
from common.markdown import bullets, table  # noqa: E402
from report_loader import OutputError  # noqa: E402

LOGGER = logging.getLogger(__name__)

_NOTE = "Stage 4 consumes the Observation Plan and Stage 3 verified results only. It performs no new verification."


# --------------------------------------------------------------------------
# the YAML profile
# --------------------------------------------------------------------------


def _profile_block(profile):
    """Render one profile as the mapping written to the profile document."""
    return profile


def build_document(profiles, plan_source, verification_source, source_status):
    """Assemble the complete `network_program_profile.yaml` document."""
    # Count how many programs reached PASS.
    verified_count = 0
    for profile in profiles:
        if profile["verification_status"] == "PASS":
            verified_count = verified_count + 1

    # Collect every category from every program, keep the unique ones, sort them.
    all_categories = []
    for profile in profiles:
        for category in profile["program_categories"]:
            if category not in all_categories:
                all_categories.append(category)
    all_categories.sort()

    # Render each profile block into the list of programs.
    program_blocks = []
    for profile in profiles:
        program_blocks.append(_profile_block(profile))

    return {
        "network_program_profile": documents.provenance(
            stage="Stage 4 - Network Program Behaviour Interpretation",
            produced_by="scripts/characterization/main.py",
            inputs={"observation_plan": plan_source, "verified_results": verification_source},
            note=_NOTE,
            source_status=source_status,
        ),
        "summary": {
            "programs": len(profiles),
            "verified": verified_count,
            "categories": all_categories,
        },
        "programs": program_blocks,
    }


# --------------------------------------------------------------------------
# the Markdown report
# --------------------------------------------------------------------------


def _preamble(metadata, count):
    """The title block: where this came from and what it covers."""
    inputs = metadata.get("inputs", {})
    observation_plan = inputs.get("observation_plan", "unknown")
    verified_results = inputs.get("verified_results", "unknown")
    source_status = metadata.get("source_status", "unknown")
    generated = metadata.get("generated", "unknown")
    return [
        "# Network Program Behaviour Interpretation",
        "",
        "- **Observation plan:** `" + observation_plan + "`",
        "- **Verified results:** `" + verified_results + "`",
        "- **Source status:** " + source_status,
        "- **Generated:** " + generated,
        "- **Programs interpreted:** " + str(count),
        "",
        "This report interprets only the Stage 1 plan and Stage 3 verified results. It performs no new verification.",
        "",
    ]


def _overview_table(profiles):
    """One row per program: what it was, and how far verification got."""
    rows = []
    for profile in profiles:
        rows.append((
            profile["experiment"],
            profile["network_program"]["network_function"],
            ", ".join(profile["program_categories"]),
            profile["verification_status"],
        ))
    header = ["Experiment", "Network function", "Categories", "Status"]
    return ["## Programs", ""] + table(header, rows)


def _verification_table(profile):
    """The Stage 3 rules underneath one program, with their reasons."""
    rows = []
    for outcome in profile["verification_rules"]:
        rows.append((outcome["rule"], outcome["status"], outcome["reason"]))
    body = table(
        ["Rule", "Status", "Reason"],
        rows,
        empty="_The verification report carries no rule for this experiment._",
    )
    return ["### Verification", ""] + body


def _program_block(profile):
    """One program: its heading, its verification, and its six sections."""
    categories = ", ".join(profile["program_categories"])
    lines = [
        "## " + profile["experiment"],
        "",
        "- **Verification status:** " + profile["verification_status"],
        "- **Program categories:** " + categories,
        "",
    ]
    lines = lines + _verification_table(profile)

    network_program = profile["network_program"]

    # The forwarding path is joined with arrows; if it is empty the join gives
    # an empty string, and we then fall back to "not asserted".
    joined_path = " → ".join(network_program["forwarding_path"])
    forwarding_path_text = "Forwarding path: " + (joined_path or "not asserted")

    network_program_body = [
        network_program["execution_semantics"],
        "Instruction chain: " + network_program["instruction_chain"],
        forwarding_path_text,
    ]

    # Build the behaviour interpretation bullet lines.
    behaviour_lines = []
    for item in profile["behaviour_interpretations"]:
        behaviour_line = (item["name"] + " (" + item["rfc"] + "): " + item["program_semantics"]
                          + " Forwarding: " + item["forwarding_semantics"] + ".")
        behaviour_lines.append(behaviour_line)

    # Each section is a title paired with its body lines, kept in order.
    sections = [
        ("Network Program", network_program_body),
        ("Packet Evolution", bullets(profile["packet_evolution"])),
        ("Behaviour Interpretation", bullets(behaviour_lines)),
        ("Network Function", [network_program["network_function"]]),
        ("Research Insight", [profile["research_insight"]]),
    ]

    for section in sections:
        title = section[0]
        body = section[1]
        lines.append("### " + title)
        lines.append("")
        lines = lines + body
        lines.append("")
    return lines


def render_report(profiles, metadata):
    """Render the complete `characterization_report.md`."""
    lines = _preamble(metadata, len(profiles))
    if not profiles:
        LOGGER.warning("rendering a report with no programs")
        tail = lines + ["_No program could be characterized._", ""]
        return "\n".join(tail)
    lines = lines + _overview_table(profiles)
    for profile in profiles:
        lines = lines + _program_block(profile)
    LOGGER.debug("rendered %d program section(s)", len(profiles))
    return "\n".join(lines).rstrip() + "\n"


# --------------------------------------------------------------------------
# writing
# --------------------------------------------------------------------------


def write_text(path, text):
    """Write `text` to `path`, creating the parent directory if needed.

    Raises:
        OutputError: the file could not be written.
    """
    documents.write_text(path, text, error=OutputError)


def write_yaml(path, document):
    """Serialise `document` to `path`, preserving key order.

    Raises:
        OutputError: the file could not be written.
    """
    documents.write_yaml(path, document, error=OutputError)