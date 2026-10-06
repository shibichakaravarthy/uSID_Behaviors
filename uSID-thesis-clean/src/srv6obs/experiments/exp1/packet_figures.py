"""Experiment 1 — packet-observation figures (§19, §20, §21, §22).

Presentation only. Every number drawn is read from ``packet_report``'s rows,
which are themselves a view over ``derived/``; nothing here recomputes a
quantity the pipeline owns, and nothing here draws a value the tables do not
also state.

Three figures, three questions:

``EXP1_Packet_Journey.png``   where did ONE packet go, and what state was it in
                              at each observation? The node order is the
                              reconstructed one — from wire crossings — never
                              the configured path.
``EXP1_Packet_Coverage.png``  per run, how many generated packets were observed
                              and how well correlated. Counts, not a verdict.
``EXP1_Policy_Packet_Summary.png``  the same, per declared condition, so Classic
                              and uSID stand side by side.

Readability rule, from §20: the journey figure carries the fields that identify
the transformation (DA, SL, SRH, HL, length, and the uSID carrier where there is
one) and nothing else. The complete per-observation field set is in
``packet_observations.csv`` and in the workbook, which is where a reader who
needs every column should look.
"""

from __future__ import annotations

import textwrap
from pathlib import Path
from typing import Any

import matplotlib
matplotlib.use("Agg")
import matplotlib.patches as mpatches
import matplotlib.pyplot as plt

from srv6obs.experiments.exp1.packet_report import (
    FULLY_CORRELATED,
    NOT_CORRELATED,
    NOT_OBSERVED,
    PARTIALLY_CORRELATED,
)

#: One colour per correlation state, on a white surface. Green and red are the
#: two a reader will compare most often and are separated well beyond Delta-E 20
#: under both normal vision and protanopia; the middle two are distinguishable
#: from each other and from both ends by lightness as well as hue, so the figure
#: survives being printed in greyscale.
STATE_COLOURS = {
    FULLY_CORRELATED: "#1b6b3a",       # green
    PARTIALLY_CORRELATED: "#d98c00",   # amber
    NOT_CORRELATED: "#7d4bab",         # violet
    NOT_OBSERVED: "#a01c2e",           # red
}

STATE_LABELS = {
    FULLY_CORRELATED: "fully correlated",
    PARTIALLY_CORRELATED: "partially correlated",
    NOT_CORRELATED: "observed, not correlated",
    NOT_OBSERVED: "generated, not observed",
}

_STATE_ORDER = (FULLY_CORRELATED, PARTIALLY_CORRELATED, NOT_CORRELATED, NOT_OBSERVED)


def _no_data(axes, message: str) -> None:
    """What a figure says when it has nothing to draw. It never draws zero."""
    axes.text(0.5, 0.5, textwrap.fill(message, 60), ha="center", va="center",
              fontsize=10, color="#555555", transform=axes.transAxes)
    axes.set_axis_off()


# ---------------------------------------------------------------------------
# §19/§20 — one packet's observed journey
# ---------------------------------------------------------------------------

def packet_journey_figure(journey_rows: list[dict[str, Any]], logical_probe_id: str,
                          path: Path) -> Path:
    """Draw the observed journey of one LogicalProbeID.

    Rows arrive in observation order and are drawn in that order. Where the same
    node appears twice — a hairpin, or both ends of one wire — it is drawn twice,
    because collapsing repeats would hide exactly the thing a domain-wide
    capture exists to make visible.
    """
    rows = [row for row in journey_rows if row["Logical_Probe_ID"] == logical_probe_id]
    rows.sort(key=lambda row: row["Order"])
    path.parent.mkdir(parents=True, exist_ok=True)

    if not rows:
        figure, axes = plt.subplots(figsize=(8, 3))
        _no_data(axes, f"no observation carries the fingerprint {logical_probe_id}")
        figure.savefig(path, dpi=200, bbox_inches="tight")
        plt.close(figure)
        return path

    height = max(3.2, 1.15 * len(rows) + 1.9)
    figure, axes = plt.subplots(figsize=(11.5, height))
    axes.set_xlim(0, 1)
    axes.set_ylim(0, len(rows) + 0.6)
    axes.set_axis_off()

    for index, row in enumerate(rows):
        y = len(rows) - index - 0.2
        node_label = f"{row['Node']}/{row['Interface']}  ({row['Direction']})"
        axes.add_patch(mpatches.FancyBboxPatch(
            (0.03, y - 0.30), 0.30, 0.60, boxstyle="round,pad=0.012",
            facecolor="#e8eef5", edgecolor="#33506e", linewidth=1.0))
        axes.text(0.18, y, node_label, ha="center", va="center", fontsize=9.5,
                  fontweight="bold", color="#17293d")

        srh = row["SRH"]
        state = (
            f"DA {row['DA']}\n"
            f"SL {row['SL']}   SRH {srh}"
            + (f" ({row['SRH_Size_Bytes']} B)" if row.get("SRH_Size_Bytes") else "")
            + f"   HL {row['HL']}   {row['Length']} B"
        )
        if row.get("Active_uSID"):
            state += f"\nactive uSID {row['Active_uSID']}   carrier {row['uSID_Carrier']}"
        axes.text(0.36, y, state, ha="left", va="center", fontsize=8.6,
                  family="monospace", color="#1d1d1d")

        if index < len(rows) - 1:
            axes.annotate("", xy=(0.18, y - 0.62), xytext=(0.18, y - 0.32),
                          arrowprops=dict(arrowstyle="-|>", color="#33506e", linewidth=1.2))

    axes.set_title(
        f"Observed journey — {logical_probe_id}\n"
        "order and node sequence reconstructed from the observations; "
        "not the configured path",
        fontsize=11, loc="left", pad=14)
    figure.savefig(path, dpi=200, bbox_inches="tight")
    plt.close(figure)
    return path


# ---------------------------------------------------------------------------
# §21 — coverage per run
# ---------------------------------------------------------------------------

def _stacked_states(axes, labels: list[str], rows: list[dict[str, Any]],
                    field_of: dict[str, str]) -> None:
    left = [0.0] * len(rows)
    for state in _STATE_ORDER:
        values = [row.get(field_of[state], 0) or 0 for row in rows]
        axes.barh(labels, values, left=left, height=0.55, color=STATE_COLOURS[state],
                  edgecolor="white", linewidth=0.6, label=STATE_LABELS[state])
        left = [a + b for a, b in zip(left, values)]
    widest = max(left) if left else 0
    for index, total in enumerate(left):
        if total:
            axes.text(total + widest * 0.015, index, f"{int(total)}",
                      va="center", fontsize=8.5, color="#333333")
    # Room at the right for the count labels, so the widest bar's total is not
    # written off the edge of the axis.
    if widest:
        axes.set_xlim(0, widest * 1.10)


def packet_coverage_figure(coverage_rows: list[dict[str, Any]], path: Path) -> Path:
    """§21's statistics, one stacked bar per run."""
    path.parent.mkdir(parents=True, exist_ok=True)
    rows = [row for row in coverage_rows if row.get("Generated") or row.get("Observed")]
    figure, axes = plt.subplots(figsize=(11, max(3.0, 0.44 * len(rows) + 2.4)))
    if not rows:
        _no_data(axes, "no run under this experiment carries a traffic manifest or a "
                       "fingerprinted observation, so there is nothing to count")
        figure.savefig(path, dpi=200, bbox_inches="tight")
        plt.close(figure)
        return path

    labels = [f"{row['Policy']} · {row['Representation']} · {row['Run_ID']}" for row in rows]
    _stacked_states(axes, labels, rows, {
        FULLY_CORRELATED: "Fully_Correlated",
        PARTIALLY_CORRELATED: "Partially_Correlated",
        NOT_CORRELATED: "Not_Correlated",
        NOT_OBSERVED: "Not_Observed",
    })
    axes.set_xlabel("probe packets generated (forward direction)")
    axes.invert_yaxis()
    axes.grid(axis="x", linestyle=":", linewidth=0.6, alpha=0.5)
    axes.set_axisbelow(True)
    axes.legend(loc="upper center", bbox_to_anchor=(0.5, -0.16), ncol=4,
                fontsize=8.5, frameon=False)
    axes.set_title(
        "Packet coverage per run — observation statistics, not a verdict",
        fontsize=11, loc="left", pad=12)
    figure.savefig(path, dpi=200, bbox_inches="tight")
    plt.close(figure)
    return path


# ---------------------------------------------------------------------------
# §22 — per declared condition
# ---------------------------------------------------------------------------

def policy_summary_figure(summary_rows: list[dict[str, Any]], path: Path) -> Path:
    """One stacked bar per declared (policy, representation).

    A condition declared with no run is drawn as an empty bar and annotated,
    rather than left out of the axis: the gap in the experiment is part of what
    the figure reports.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    figure, axes = plt.subplots(figsize=(10.5, max(3.0, 0.52 * len(summary_rows) + 2.4)))
    if not summary_rows:
        _no_data(axes, "no condition is declared in policies/, so there is nothing to summarise")
        figure.savefig(path, dpi=200, bbox_inches="tight")
        plt.close(figure)
        return path

    labels = [f"{row['Policy']} · {row['Representation']}" for row in summary_rows]
    _stacked_states(axes, labels, summary_rows, {
        FULLY_CORRELATED: "Fully_Correlated",
        PARTIALLY_CORRELATED: "Partially_Correlated",
        NOT_CORRELATED: "Not_Correlated",
        NOT_OBSERVED: "Not_Observed",
    })
    for index, row in enumerate(summary_rows):
        if not row.get("Runs"):
            axes.text(0.0, index, "  no run carries evidence for this declared condition",
                      va="center", fontsize=8.5, color="#a01c2e")
    axes.set_xlabel("probe packets generated (forward direction), summed over runs")
    axes.invert_yaxis()
    axes.grid(axis="x", linestyle=":", linewidth=0.6, alpha=0.5)
    axes.set_axisbelow(True)
    axes.legend(loc="upper center", bbox_to_anchor=(0.5, -0.16), ncol=4,
                fontsize=8.5, frameon=False)
    axes.set_title(
        "Packet coverage per declared condition — every policy in policies/, run or not",
        fontsize=11, loc="left", pad=12)
    figure.savefig(path, dpi=200, bbox_inches="tight")
    plt.close(figure)
    return path


def generate_packet_figures(report: dict[str, Any], journey_rows: list[dict[str, Any]],
                            figures_dir: Path) -> list[Path]:
    """The three §30 figures. The journey figure draws the first packet that has
    one; a caller wanting another passes its own rows to ``packet_journey_figure``."""
    figures_dir = Path(figures_dir)
    figures_dir.mkdir(parents=True, exist_ok=True)
    written = [
        packet_coverage_figure(report["coverage"], figures_dir / "EXP1_Packet_Coverage.png"),
        policy_summary_figure(report["policy_summary"],
                              figures_dir / "EXP1_Policy_Packet_Summary.png"),
    ]
    # The forward direction, where there is one: it is the direction the policy
    # programs, and the one whose journey is evidence about that program (§13).
    requests = [row["Logical_Probe_ID"] for row in journey_rows
                if str(row["Logical_Probe_ID"]).endswith(":REQ")]
    first = (requests or [row["Logical_Probe_ID"] for row in journey_rows] or ["none"])[0]
    written.append(packet_journey_figure(
        journey_rows, first, figures_dir / "EXP1_Packet_Journey.png"))
    return written
