"""Four figures. Each answers one research question, and no other.

Every figure is drawn from a figure-data table that was written to disk first,
so the number on the page and the number in the workbook are the same object
rather than two computations that agree. The shared thesis figure identity
(:mod:`srv6obs.final.style`) is reused, so Chapter 5 looks like Chapter 4.

No pass/fail colouring, no traffic lights, no composite score. The axes carry
measured variables with their units in the label.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import matplotlib.pyplot as plt
import numpy as np

from srv6obs.final import style
from srv6obs.final.workbook import _typed, read_csv

CLASSIC, USID = style.CLASSIC, style.USID
LABEL = style.REPRESENTATION_LABEL
POLICY_ORDER = ("P01", "P02", "P03")
POLICY_TITLE = {"P01": "P01  traffic steering",
                "P02": "P02  service chaining",
                "P03": "P03  VRF-aware routing"}


def _rows(path: Path) -> list[dict[str, Any]]:
    """The figure-data table, with cells typed the way the workbook types them.

    ``read_csv`` returns strings; an empty cell must stay ``None`` here and
    never become 0, or a figure would plot a missing measurement as a zero one.
    """
    _, raw = read_csv(path)
    return [{key: _typed(value) for key, value in row.items()} for row in raw]


def _save(fig, out: Path, name: str) -> list[Path]:
    out.mkdir(parents=True, exist_ok=True)
    style.fit_to_column(fig)
    written = []
    for suffix in ("png", "pdf", "svg"):
        path = out / f"{name}.{suffix}"
        fig.savefig(path, dpi=style.DPI if suffix == "png" else None)
        written.append(path)
    plt.close(fig)
    return written


# ---------------------------------------------------------------------------
# Figure 1 — measured representation / overhead comparison
# ---------------------------------------------------------------------------

def figure_01(data: Path, out: Path, name: str) -> list[Path]:
    """How much packet representation does each encoding need for the same program?

    Two panels, because SR-program bytes and total encapsulation overhead are
    different quantities and must not share an axis. Both are measured; the
    dashed rule marks the 24 bytes of the outer IPv6 header that are NOT
    program representation and are identical in both arms.
    """
    style.apply()
    rows = _rows(data)
    by = {(row["policy_id"], row["representation"]): row for row in rows}

    fig, axes = plt.subplots(1, 2, figsize=(style.A4_TEXT_WIDTH_IN, 2.9))
    x = np.arange(len(POLICY_ORDER))
    width = 0.36

    panels = (
        ("sr_program_bytes", "SR-program representation (bytes)",
         "Bytes carrying the program"),
        ("overhead_bytes", "Total encapsulation overhead (bytes)",
         "Bytes added to the packet"),
    )
    for ax, (column, title, subtitle) in zip(axes, panels):
        for offset, representation, colour in ((-width / 2, "classic", CLASSIC),
                                               (width / 2, "usid", USID)):
            values = [by[(policy, representation)][column] for policy in POLICY_ORDER]
            bars = ax.bar(x + offset, values, width, color=colour,
                          label=LABEL[representation],
                          edgecolor=style.SURFACE, linewidth=0.8)
            ax.bar_label(bars, fmt="%d", padding=2, fontsize=6.8,
                         color=style.INK_SECONDARY)
        ax.set_xticks(x)
        ax.set_xticklabels([f"{p}\n{by[(p, 'classic')]['logical_instructions_N']} instr."
                            for p in POLICY_ORDER])
        ax.set_ylabel(title)
        style.panel_label(ax, "a" if column == "sr_program_bytes" else "b", subtitle)
        style.yticks_only_grid(ax)
        ax.margins(y=0.20)

    # The floor of panel (b): the part of the overhead that is NOT program
    # representation. Marked, and explained in the caption rather than in an
    # annotation that would have to sit on top of a bar.
    generic = by[("P01", "classic")]["generic_encapsulation_bytes"]
    axes[1].axhline(generic, color=style.INK_MUTED, linewidth=0.9,
                    linestyle=(0, (3, 2)), zorder=4)

    handles, labels = axes[0].get_legend_handles_labels()
    fig.legend(handles, labels, loc="upper center", ncol=2,
               bbox_to_anchor=(0.5, 1.06))
    counts = sorted(row["observations_N"] for row in rows)
    style.caption(fig, f"Measured within single frames, over {counts[0]:,}–"
                       f"{counts[-1]:,} encapsulated observations per condition; "
                       "every observation of a condition gave the same value "
                       "(standard deviation 0 B), so each bar is an exact repeated "
                       "measurement, not a central tendency. Panels (a) and (b) are "
                       "different quantities and are deliberately not on one axis. "
                       f"The dashed rule in (b) is the {generic:.0f} B of outer IPv6 "
                       "header that is identical in both arms and is not program "
                       f"representation. Source: figure_data/{data.name}.")
    return _save(fig, out, name)


# ---------------------------------------------------------------------------
# Figure 2 — execution-state progression
# ---------------------------------------------------------------------------

def figure_02(data: Path, out: Path, name: str) -> list[Path]:
    """How does the observable execution signature differ, step by step?

    Three policy columns, two tracks each. The upper track is Segments Left as
    it is actually observed; the lower is the active segment, written as a short
    label whose full value is in the figure-data table. The point the figure has
    to make is visual: Classic steps down the Segments Left axis at every
    instruction, uSID does not move on it at all until a carrier boundary, and
    the progression that Classic shows in Segments Left, uSID shows in the
    Destination Address instead.
    """
    style.apply()
    rows = _rows(data)

    fig, axes = plt.subplots(2, 3, figsize=(style.A4_TEXT_WIDTH_IN, 4.2),
                             sharex="col", height_ratios=[1.0, 1.25])
    # The lower panels carry per-column node tick labels, so the columns need
    # room between them or one column's labels land on the next column's axes.
    fig.subplots_adjust(wspace=0.52, hspace=0.22)

    for column, policy in enumerate(POLICY_ORDER):
        top, bottom = axes[0][column], axes[1][column]
        selected = [row for row in rows if row["policy_id"] == policy]
        steps = sorted({row["logical_step"] for row in selected})

        for representation, colour in (("classic", CLASSIC), ("usid", USID)):
            arm = {row["logical_step"]: row for row in selected
                   if row["representation"] == representation}
            sl = [arm[s]["segments_left_after"] if s in arm else None for s in steps]
            drawn = [(s, v) for s, v in zip(steps, sl) if v is not None]
            if drawn:
                top.plot([s for s, _ in drawn], [v for _, v in drawn],
                         marker=style.REPRESENTATION_MARKER[representation],
                         linestyle=style.REPRESENTATION_LINESTYLE[representation],
                         color=colour, label=LABEL[representation])
            absent = [s for s, v in zip(steps, sl) if v is None]
            if absent:
                top.plot(absent, [-0.35] * len(absent), marker="x", linestyle="none",
                         color=colour, markersize=4.5)

            index = [arm[s]["active_segment_index"] if s in arm else None for s in steps]
            drawn = [(s, v) for s, v in zip(steps, index) if v is not None]
            if drawn:
                bottom.step([s for s, _ in drawn], [v for _, v in drawn],
                            where="post",
                            linestyle=style.REPRESENTATION_LINESTYLE[representation],
                            color=colour, marker=style.REPRESENTATION_MARKER[representation])

        boundaries = sorted({row["logical_step"] for row in selected
                             if row["representation"] == "usid"
                             and row["carrier_boundary"]})
        for step in boundaries:
            for ax in (top, bottom):
                ax.axvline(step, color=style.INK_MUTED, linewidth=0.7,
                           linestyle=(0, (1, 2)), zorder=0)

        top.set_title(POLICY_TITLE[policy], color=style.INK, loc="left", fontsize=8.0)
        top.set_xticks(steps)
        bottom.set_xticks(steps)
        bottom.set_xlabel("Logical instruction index")
        for ax in (top, bottom):
            style.yticks_only_grid(ax)
        top.set_ylim(-0.7, max(4.2, top.get_ylim()[1]))
        # The y axis is the position in the LOGICAL program, so both arms share
        # it; the small per-arm offset in active_segment_index only keeps the two
        # tracks from hiding one another.
        labels = {row["logical_step"]: row["active_segment_label"] for row in selected}
        bottom.set_yticks(sorted(labels))
        bottom.set_yticklabels([labels[k] for k in sorted(labels)], fontsize=6.6)
        bottom.set_ylim(min(labels) - 0.6, max(labels) + 0.6)

    axes[0][0].set_ylabel("Segments Left\n(after execution)")
    axes[1][0].set_ylabel("Active segment\n(node it addresses)")

    handles, labels_ = axes[0][0].get_legend_handles_labels()
    fig.legend(handles, labels_, loc="upper center", ncol=2, bbox_to_anchor=(0.5, 1.04))
    style.caption(fig, "Upper panels: Classic decrements Segments Left at every "
                       "instruction; uSID does not move on that axis at all until a "
                       "carrier boundary (dotted rule), where the exhausted carrier is "
                       "replaced from the SRH and Segments Left decrements. A cross "
                       "below the axis means the packet carries no Segments Left field "
                       "— P03-uSID has no SRH at any step. Lower panels: both arms "
                       "make the same active segment active in the same order, which "
                       "is the observational counterpart of Decode(R_C(P)) = "
                       "Decode(R_U(P)); the two tracks are drawn with a small offset "
                       "so both stay visible. Node names stand for the full 128-bit "
                       f"addresses, which are in figure_data/{data.name}. Every one of "
                       "the 1 000 executions of each step gave the same values.")
    return _save(fig, out, name)


# ---------------------------------------------------------------------------
# Figure 3 — program-state observability
# ---------------------------------------------------------------------------

def figure_03(data: Path, out: Path, name: str) -> list[Path]:
    """How much of the logical program state can be reconstructed externally?

    Packet-local coverage as a filled bar, distributed coverage as the open
    extension above it, so the reader sees the level and the gain without a
    second panel. Denominators are printed on the axis, because a percentage
    without one is not a measurement.
    """
    style.apply()
    rows = _rows(data)
    by = {(row["policy_id"], row["representation"]): row for row in rows}
    policies = [p for p in POLICY_ORDER if (p, "classic") in by]

    fig, ax = plt.subplots(figsize=(style.A4_TEXT_WIDTH_IN, 2.9))
    x = np.arange(len(policies))
    width = 0.36

    for offset, representation, colour in ((-width / 2, "classic", CLASSIC),
                                           (width / 2, "usid", USID)):
        local = [by[(p, representation)]["packet_local_coverage_percent"] for p in policies]
        dist = [by[(p, representation)]["distributed_coverage_percent"] for p in policies]
        gain = [d - l for d, l in zip(dist, local)]
        ax.bar(x + offset, local, width, color=colour, edgecolor=style.SURFACE,
               linewidth=0.8, label=f"{LABEL[representation]} — packet-local")
        ax.bar(x + offset, gain, width, bottom=local, facecolor="none",
               edgecolor=colour, linewidth=1.0, linestyle=(0, (2, 1.4)),
               label=f"{LABEL[representation]} — added by distributed evidence")
        for xi, l, d in zip(x + offset, local, dist):
            ax.text(xi, l - 3.5, f"{l:.0f}", ha="center", va="top", fontsize=6.6,
                    color=style.SURFACE, fontweight="bold")
            ax.text(xi, d + 1.5, f"{d:.0f}", ha="center", va="bottom", fontsize=6.6,
                    color=style.INK_SECONDARY)

    ax.set_xticks(x)
    ax.set_xticklabels([f"{p}\n{by[(p, 'classic')]['applicable_pairs_N']} applicable "
                        f"states" for p in policies])
    ax.set_ylabel("Externally reconstructable\nlogical program states (%)")
    ax.set_ylim(0, 116)
    ax.set_yticks([0, 25, 50, 75, 100])
    style.yticks_only_grid(ax)
    ax.legend(loc="lower center", bbox_to_anchor=(0.5, 1.01), ncol=2, fontsize=6.8)
    style.caption(fig, "A state counts as reconstructable only where a field value on "
                       "the wire establishes it; the policy definition is never used as "
                       "evidence. Denominator: instruction x question pairs the question "
                       "applies to. Per-question detail and the evidence for every "
                       f"count are in figure_data/{data.name} and 05_Observability.")
    return _save(fig, out, name)


# ---------------------------------------------------------------------------
# Figure 4 — representation size against observability
# ---------------------------------------------------------------------------

def figure_04(data: Path, out: Path, name: str) -> list[Path]:
    """The synthesis: measured representation bytes against reconstructable state.

    Six points, one per condition. No trend line: six points, three of them
    paired by a design variable, do not support a regression, and drawing one
    would assert a relationship the data cannot carry. The paired connector is
    a reading aid between the two representations of one policy, not a fit.
    """
    style.apply()
    rows = _rows(data)
    by = {(row["policy_id"], row["representation"]): row for row in rows}

    fig, ax = plt.subplots(figsize=(style.A4_TEXT_WIDTH_IN, 3.1))

    for policy in POLICY_ORDER:
        pair = [by[(policy, r)] for r in ("classic", "usid") if (policy, r) in by]
        if len(pair) == 2:
            ax.plot([p["sr_program_bytes"] for p in pair],
                    [p["packet_local_coverage_percent"] for p in pair],
                    color=style.INK_MUTED, linewidth=0.7, linestyle=(0, (2, 2)),
                    zorder=1)
    # Two conditions can land on the same point — P01-uSID and P02-uSID both
    # encode their program in two carriers and cost the same 40 B — so labels are
    # stacked when they would otherwise print on top of one another.
    occupied: dict[tuple[int, int], int] = {}
    for representation, colour in (("classic", CLASSIC), ("usid", USID)):
        selected = [by[(p, representation)] for p in POLICY_ORDER
                    if (p, representation) in by]
        ax.scatter([row["sr_program_bytes"] for row in selected],
                   [row["packet_local_coverage_percent"] for row in selected],
                   s=52, color=colour, marker=style.REPRESENTATION_MARKER[representation],
                   label=LABEL[representation], zorder=3,
                   edgecolor=style.SURFACE, linewidth=0.8)
        for row in selected:
            x, y = row["sr_program_bytes"], row["packet_local_coverage_percent"]
            slot = (round(x / 6), round(y / 4))
            level = occupied.get(slot, 0)
            occupied[slot] = level + 1
            ax.annotate(row["policy_id"], (x, y), textcoords="offset points",
                        xytext=(8, -2.5 - 9.5 * level), fontsize=7.0,
                        color=style.INK_SECONDARY)

    distributed = {row["distributed_coverage_percent"] for row in rows}
    if len(distributed) == 1:
        level = distributed.pop()
        ax.axhline(level, color=style.INK_MUTED, linewidth=0.8, linestyle=(0, (4, 2)))
        ax.annotate(f"distributed evidence: {level:.0f} % for every condition",
                    xy=(ax.get_xlim()[1], level), xytext=(-4, 4),
                    textcoords="offset points", fontsize=6.6,
                    color=style.INK_SECONDARY, va="bottom", ha="right")

    ax.set_xlabel("Measured SRv6 program-representation overhead (bytes)")
    ax.set_ylabel("Externally reconstructable program state,\npacket-local evidence (%)")
    ax.set_ylim(0, 108)
    style.yticks_only_grid(ax)
    ax.legend(loc="lower right")
    style.caption(fig, "Six conditions, no fitted line: the sample is three policies "
                       "under two encodings and cannot support a regression. The dashed "
                       "connector pairs the two representations of one policy and is a "
                       "reading aid, not a fit. The association is between representation "
                       "compactness and packet-local execution-state visibility; nothing "
                       f"here establishes causation. Source: figure_data/{data.name}.")
    return _save(fig, out, name)
