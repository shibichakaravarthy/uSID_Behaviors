#!/usr/bin/env python3
"""Stage 4 - the Markdown characterization report.

The report is the readable face of `network_program_profile.yaml` and carries
nothing the profile does not. A single program is rendered under the six section
headings; several programs are rendered one section per program, so the document
stays navigable when a run characterizes more than one experiment.
"""

from __future__ import annotations

import logging
from collections.abc import Sequence
from typing import Any

from models import NetworkProgramProfile

LOGGER = logging.getLogger(__name__)

Program = tuple[NetworkProgramProfile, str]


def _heading(level: int, text: str) -> str:
    """Render a Markdown heading at `level`."""
    return f"{'#' * level} {text}"


def _bullets(items: Sequence[str]) -> list[str]:
    """Render a Markdown bullet list, or a placeholder when there is nothing."""
    if not items:
        return ["_Nothing recorded._"]
    return [f"- {item}" for item in items]


def _status_badge(profile: NetworkProgramProfile) -> str:
    """Render the verification status as a short phrase."""
    if profile.verified:
        return f"verified ({profile.verification_status})"
    return f"not fully verified ({profile.verification_status})"


def _preamble(metadata: dict[str, Any], programs: Sequence[Program]) -> list[str]:
    """The title block: where this came from and what it covers."""
    lines = [
        _heading(1, "Network Program Characterization"),
        "",
        f"- **Source:** `{metadata.get('input', 'unknown')}`",
        f"- **Source status:** {metadata.get('source_status', 'unknown')}",
        f"- **Generated:** {metadata.get('generated', 'unknown')}",
        f"- **Programs characterized:** {len(programs)}",
        "",
        "This report restates evidence already verified in Stage 3. It performs no verification of its own",
        "and introduces no fact absent from the verification report.",
        "",
    ]
    return lines


def _overview_table(programs: Sequence[Program]) -> list[str]:
    """One row per program: what it was, and how far verification got."""
    lines = [_heading(2, "Programs"), "", "| Experiment | Program | Policy | Status |", "| --- | --- | --- | --- |"]
    for profile, _ in programs:
        lines.append(
            f"| {profile.experiment} | {profile.program_name} | {profile.policy} | {_status_badge(profile)} |"
        )
    lines.append("")
    return lines


def _sections(profile: NetworkProgramProfile, insight: str, level: int) -> list[str]:
    """The six characterization sections of one program."""
    lines: list[str] = []
    blocks: list[tuple[str, list[str]]] = [
        ("Network Function", [profile.network_function]),
        ("Behaviour Chain", _bullets(list(profile.behaviour_chain))),
        ("Packet Behaviour", _bullets(list(profile.packet_behaviour))),
        ("Forwarding Behaviour", [profile.forwarding_behaviour]),
        ("Programming Behaviour", [profile.programming_behaviour]),
        ("Research Insight", [insight]),
    ]
    for title, body in blocks:
        lines.append(_heading(level, title))
        lines.append("")
        lines.extend(body)
        lines.append("")
    return lines


def _program_block(profile: NetworkProgramProfile, insight: str, level: int) -> list[str]:
    """One program, with its own heading when the report holds several."""
    lines: list[str] = []
    if level > 2:
        lines.append(_heading(2, f"{profile.experiment} - {profile.program_name}"))
        lines.append("")
        lines.append(f"- **Verification:** {_status_badge(profile)}")
        lines.append(f"- **Classification:** {', '.join(profile.classification.categories)}")
        lines.append("")
    lines.extend(_sections(profile, insight, level))
    return lines


def render_report(programs: Sequence[Program], metadata: dict[str, Any]) -> str:
    """Render the complete `characterization_report.md`.

    Args:
        programs: each characterized profile paired with its research paragraph.
        metadata: the header block of the profile document.

    Returns:
        The report as Markdown text.
    """
    if not programs:
        LOGGER.warning("rendering a report with no programs")
        return "\n".join(_preamble(metadata, programs) + ["_No program could be characterized._", ""])
    level = 2 if len(programs) == 1 else 3
    lines = _preamble(metadata, programs)
    if level > 2:
        lines.extend(_overview_table(programs))
    for profile, insight in programs:
        lines.extend(_program_block(profile, insight, level))
    LOGGER.debug("rendered %d program section(s)", len(programs))
    return "\n".join(lines).rstrip() + "\n"
