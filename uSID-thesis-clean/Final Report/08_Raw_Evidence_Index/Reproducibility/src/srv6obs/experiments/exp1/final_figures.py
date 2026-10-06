"""The five Experiment 1 figures.

Each function here receives the rows of one figure-data CSV and draws them.
None of them opens a capture, groups an event or computes a rate: if a number
appears on a page it was read from the figure-data file, which was cut from a
canonical table, which was aggregated from the master event dataset.

A missing value stays missing.  An empty cell is drawn as an explicit state —
NOT COMPARABLE, NOT OBSERVABLE or N/A — never as a zero, and never in the same
visual language as a measured 0%.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import matplotlib
matplotlib.use("Agg")
import matplotlib.patches as mpatches  # noqa: E402
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.lines import Line2D  # noqa: E402
from matplotlib.ticker import PercentFormatter  # noqa: E402

DPI = 300

# --- the one palette every figure shares -----------------------------------
# The two representation hues are the validated colour-blind-safe pair used
# across the whole thesis; Classic is blue and uSID is orange in every figure.
CLASSIC = "#3B6FB6"
USID = "#D76A3A"
REPRESENTATION_COLOUR = {"classic": CLASSIC, "usid": USID}
REPRESENTATION_LABEL = {"classic": "Classic SRv6", "usid": "NEXT-CSID / uSID"}
REPRESENTATION_MARKER = {"classic": "o", "usid": "s"}

INK = "#202124"
INK_SOFT = "#5F6368"
INK_FAINT = "#8A8D91"
GRID = "#D9D9D9"
RULE = "#C4C7CA"
SURFACE = "#ffffff"

#: The five levels, each with a restrained tint used only for its block or
#: header. The tints are ordered lightly enough that black text stays legible.
LEVEL_ORDER = ("O_CP", "O_N", "O_DP", "O_P", "O_NW")
LEVEL_TITLE = {
    "O_CP": "O$_{CP}$  Control plane",
    "O_N": "O$_{N}$  Node",
    "O_DP": "O$_{DP}$  Data plane",
    "O_P": "O$_{P}$  Packet",
    "O_NW": "O$_{NW}$  Network effect",
}
LEVEL_QUESTION = {
    "O_CP": "What program state was installed here?",
    "O_N": "Where was the change localised?",
    "O_DP": "What forwarding context existed?",
    "O_P": "What packet state changed?",
    "O_NW": "What happened to this packet next?",
}
LEVEL_FILL = {"O_CP": "#eaf0f8", "O_N": "#e9f2e6", "O_DP": "#fdf0e2",
              "O_P": "#efe8f5", "O_NW": "#fbeaec"}
LEVEL_EDGE = {"O_CP": "#4a7ab5", "O_N": "#5a9c4a", "O_DP": "#d98a3a",
              "O_P": "#8a5fa8", "O_NW": "#c25563"}

#: Non-numeric cell states. Each is visually distinct from a measured 0%: they
#: are unfilled or hatched, never a pale tint of the numeric ramp.
STATE_STYLE = {
    "NOT COMPARABLE": {"facecolor": "#ffffff", "hatch": "////", "edgecolor": "#8f8f8f",
                       "text": "n.c."},
    "NOT OBSERVABLE": {"facecolor": "#eeeeec", "hatch": "....", "edgecolor": "#a8a8a4",
                       "text": "n.o."},
    # Cross-hatch, not a mirrored diagonal: at print size a back-slash fill
    # and a forward-slash fill are hard to tell apart, and these two states
    # mean different things.
    "N/A": {"facecolor": "#fafaf8", "hatch": "xxxx", "edgecolor": "#c9c9c4",
            "text": "n/a"},
}


def _state_cell(axes, x: float, y: float, state: str) -> None:
    """Draw one non-numeric cell, with its label legible over the hatch."""
    spec = STATE_STYLE.get(state, STATE_STYLE["N/A"])
    axes.add_patch(mpatches.Rectangle(
        (x, y), 1, 1, facecolor=spec["facecolor"], edgecolor=spec["edgecolor"],
        hatch=spec["hatch"], linewidth=0.7))
    axes.text(x + 0.5, y + 0.5, spec["text"], ha="center", va="center", fontsize=7.2,
              color=INK_SOFT,
              bbox=dict(boxstyle="round,pad=0.16", facecolor=SURFACE,
                        edgecolor="none", alpha=0.92))


def style() -> None:
    plt.rcParams.update({
        "font.family": "DejaVu Sans",
        "font.size": 8.5,
        "axes.edgecolor": RULE,
        "axes.linewidth": 0.8,
        "axes.labelcolor": INK,
        "axes.labelsize": 9,
        "axes.titlesize": 10.5,
        "axes.titleweight": "bold",
        "axes.titlecolor": INK,
        "text.color": INK,
        "xtick.color": INK_SOFT,
        "ytick.color": INK_SOFT,
        "xtick.labelsize": 8,
        "ytick.labelsize": 8,
        "legend.fontsize": 8,
        "legend.frameon": False,
        "figure.facecolor": SURFACE,
        "savefig.facecolor": SURFACE,
        "grid.color": GRID,
        "grid.linewidth": 0.6,
    })


def save(figure: plt.Figure, path: Path) -> list[Path]:
    """Raster for the draft, two vector formats for the printed thesis.

    PNG is written at 300 dpi. PDF is the thesis format; SVG is written beside
    it so a figure can be corrected in a vector editor without being redrawn.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    written = []
    for target in (path.with_suffix(".png"), path.with_suffix(".pdf"),
                   path.with_suffix(".svg")):
        figure.savefig(target, dpi=DPI, bbox_inches="tight")
        written.append(target)
    plt.close(figure)
    return written


def number(value: Any) -> float | None:
    """A number, or ``None``.  An empty cell never becomes 0."""
    if value in ("", None):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def integer(value: Any) -> int | None:
    result = number(value)
    return None if result is None else int(result)


def _ramp(fraction: float) -> tuple[str, str]:
    """``(fill, text)`` on the single-hue ordinal ramp used for percentages.

    One hue, ordered by lightness, so the scale reads correctly in greyscale
    and to a colour-blind reader; the text flips to white only where the fill
    is dark enough to need it.
    """
    stops = ["#f2f7fd", "#d8e7f8", "#b3d0f0", "#7fb0e4", "#4a8cd4", "#2a78d6",
             "#1c5aa6"]
    index = min(int(fraction * (len(stops) - 1) + 0.5), len(stops) - 1)
    return stops[index], ("#ffffff" if index >= 4 else INK)


# ---------------------------------------------------------------------------
# Figure 1 — one real measured five-level execution event
# ---------------------------------------------------------------------------

def figure_one(rows: list[dict[str, Any]], path: Path) -> list[Path]:
    """Five complementary evidence views of one correlated execution event.

    Laid out as five blocks around a central identity strip rather than as a
    chain, because the levels are not five sequential causes.  The only arrows
    drawn are the ones inside O$_P$ (before -> after) and the one inside
    O$_{NW}$ (this node -> the next observation), which are real orderings.
    """
    style()
    by_level: dict[str, list[tuple[str, str]]] = {}
    for row in rows:
        by_level.setdefault(row["level"], []).append((row["item"], row["value"]))
    identity = dict(by_level.get("identity", []))

    figure = plt.figure(figsize=(11.2, 7.4))
    figure.patch.set_facecolor(SURFACE)
    axes = figure.add_axes([0, 0, 1, 1])
    axes.set_xlim(0, 100)
    axes.set_ylim(0, 100)
    axes.axis("off")

    axes.text(50, 97.4, "Five-Level Observation of One SRv6 Execution Event",
              ha="center", va="top", fontsize=13.5, fontweight="bold", color=INK)
    axes.text(50, 93.4,
              f"one correlated packet, {identity.get('instruction', '')} "
              f"under {identity.get('representation', '')}, policy "
              f"{identity.get('policy', '')}",
              ha="center", va="top", fontsize=9.5, color=INK_SOFT)

    # --- the identity strip: the one event all five blocks describe --------
    strip = mpatches.FancyBboxPatch(
        (6, 82.5), 88, 7.2, boxstyle="round,pad=0.35,rounding_size=0.7",
        facecolor="#f6f6f4", edgecolor=RULE, linewidth=0.9)
    axes.add_patch(strip)
    axes.text(50, 87.9, "O N E   C O R R E L A T E D   E X E C U T I O N   E V E N T", ha="center", va="center",
              fontsize=8.2, fontweight="bold", color=INK)
    axes.text(50, 84.9,
              f"PacketID {identity.get('PacketID', '')}   ·   "
              f"node {identity.get('node', '')}   ·   "
              f"program step {identity.get('program step', '')}   ·   "
              f"{identity.get('experiment', '')}",
              ha="center", va="center", fontsize=8.4, color=INK_SOFT, family="monospace")

    # --- five blocks -------------------------------------------------------
    # Row 1: the three context/localisation levels. Row 2: the two levels that
    # carry the measured transformation and its consequence, given more width
    # because their values are the long ones.
    boxes = {
        "O_CP": (6.0, 47.0, 28.0, 30.0, 26),
        "O_N": (36.0, 47.0, 28.0, 30.0, 26),
        "O_DP": (66.0, 47.0, 28.0, 30.0, 26),
        "O_P": (6.0, 12.0, 43.0, 29.0, 46),
        "O_NW": (51.0, 12.0, 43.0, 29.0, 46),
    }
    for level, (x, y, width, height, budget) in boxes.items():
        items = by_level.get(level, [])
        block = mpatches.FancyBboxPatch(
            (x, y), width, height, boxstyle="round,pad=0.4,rounding_size=0.8",
            facecolor=LEVEL_FILL[level], edgecolor=LEVEL_EDGE[level], linewidth=1.3)
        axes.add_patch(block)
        axes.text(x + 1.6, y + height - 2.4, LEVEL_TITLE[level], ha="left", va="top",
                  fontsize=9.6, fontweight="bold", color=INK)
        axes.text(x + 1.6, y + height - 5.6, LEVEL_QUESTION[level], ha="left", va="top",
                  fontsize=7.6, color=INK_SOFT, style="italic")
        # Line spacing follows the content: a fixed step overflows the box as
        # soon as one level gains a row, and a value printed outside its own
        # block is worse than a slightly tighter block. The step never grows
        # beyond the design spacing, so a short block still looks like the
        # others.
        top = y + height - 8.8
        available = top - (y + 1.8)
        step = min(3.05, available / max(len(items), 1))
        for index, (item, value) in enumerate(items):
            text = str(value)
            if len(text) > budget:
                text = text[:budget - 3] + "..."
            line_y = top - index * step
            axes.text(x + 1.6, line_y, item, ha="left", va="top", fontsize=7.2,
                      color=INK_SOFT)
            axes.text(x + width - 1.6, line_y, text, ha="right", va="top",
                      fontsize=7.2, color=INK, family="monospace")

    # --- association, not causation ---------------------------------------
    # A dashed bus per row, joined outside the blocks so no connector crosses a
    # value. These are not arrows: nothing here flows from one level to another.
    for bus_y, members in ((79.6, ("O_CP", "O_N", "O_DP")),
                           (44.0, ("O_P", "O_NW"))):
        axes.plot([7.5, 92.5], [bus_y, bus_y], color=RULE, linewidth=0.8,
                  linestyle=(0, (3, 3)), zorder=0)
        for level in members:
            x, y, width, height, _ = boxes[level]
            axes.plot([x + width / 2, x + width / 2], [y + height, bus_y],
                      color=RULE, linewidth=0.8, linestyle=(0, (3, 3)), zorder=0)
    axes.plot([50, 50], [79.6, 82.3], color=RULE, linewidth=0.8,
              linestyle=(0, (3, 3)), zorder=0)
    for edge in (7.5, 92.5):
        axes.plot([edge, edge], [44.0, 79.6], color=RULE, linewidth=0.8,
                  linestyle=(0, (3, 3)), zorder=0)
    axes.text(50, 42.6,
              "dashed lines mark association with the same event, "
              "not a sequence of causes",
              ha="center", va="center", fontsize=7.4, color=INK_FAINT, style="italic",
              bbox=dict(boxstyle="round,pad=0.3", facecolor=SURFACE,
                        edgecolor="none"))
    axes.text(50, 9.4,
              "Packet transformation localises the event; End versus End.X "
              "attribution additionally requires O$_{CP}$/O$_{DP}$ context.",
              ha="center", va="top", fontsize=8.0, color=INK)
    axes.text(50, 5.6,
              "Ingress and egress are ordered by capture timestamp. Frame numbers "
              "index one capture file each and never establish order across files.",
              ha="center", va="top", fontsize=7.2, color=INK_SOFT, style="italic")
    return save(figure, path)


# ---------------------------------------------------------------------------
# Figure 2 — the five-level observability matrix
# ---------------------------------------------------------------------------

def figure_two(rows: list[dict[str, Any]], path: Path) -> list[Path]:
    """Evidence coverage per behaviour x representation, across the five levels."""
    style()
    labels: list[str] = []
    for row in rows:
        if row["row_label"] not in labels:
            labels.append(row["row_label"])
    cells = {(row["row_label"], row["level"]): row for row in rows}
    events = {row["row_label"]: integer(row["N_events"]) for row in rows}

    height = 1.05 + 0.46 * len(labels)
    figure, axes = plt.subplots(figsize=(8.6, height))
    axes.set_xlim(0, len(LEVEL_ORDER))
    axes.set_ylim(0, len(labels))
    axes.invert_yaxis()

    for row_index, label in enumerate(labels):
        for column_index, level in enumerate(LEVEL_ORDER):
            record = cells.get((label, level))
            x, y = column_index, row_index
            if record is None or record["state"] == "N/A":
                _state_cell(axes, x, y, "N/A")
                continue
            percent = number(record["coverage_percent"])
            fill, text_colour = _ramp((percent or 0) / 100)
            axes.add_patch(mpatches.Rectangle(
                (x, y), 1, 1, facecolor=fill, edgecolor=SURFACE, linewidth=1.4))
            axes.text(x + 0.5, y + 0.42, f"{percent:.0f}%", ha="center", va="center",
                      fontsize=8.6, color=text_colour, fontweight="bold")
            axes.text(x + 0.5, y + 0.72,
                      f"{integer(record['established_N'])}/{integer(record['eligible_N'])}",
                      ha="center", va="center", fontsize=6.4, color=text_colour)

    axes.set_xticks([i + 0.5 for i in range(len(LEVEL_ORDER))])
    axes.set_xticklabels(["O$_{CP}$\ncontrol\nplane", "O$_{N}$\nnode",
                          "O$_{DP}$\ndata\nplane", "O$_{P}$\npacket",
                          "O$_{NW}$\nnetwork\neffect"], fontsize=8)
    axes.xaxis.set_ticks_position("top")
    axes.set_yticks([i + 0.5 for i in range(len(labels))])
    axes.set_yticklabels([f"{label}   (N={events.get(label)})" for label in labels],
                         fontsize=8.2)
    for spine in axes.spines.values():
        spine.set_visible(False)
    axes.tick_params(length=0)
    axes.set_title("Five-Level Evidence Completeness Across SRv6 Execution Events",
                   pad=46, loc="left")
    figure.text(0.5, -0.075,
                "each cell: evidence completeness = established / eligible executions at "
                "that level; the counts are printed beneath the percentage.\n"
                "100% means the applicable evidence level was established, not that "
                "behaviour correctness was proven. This figure measures observation, "
                "not correctness.\n"
                "O$_{NW}$ is N/A at a terminal instruction, where no later in-domain "
                "successor observation is scientifically applicable.",
                ha="center", va="top", fontsize=7.6, color=INK_SOFT)

    legend = [
        mpatches.Patch(facecolor=_ramp(1.0)[0], edgecolor=SURFACE,
                       label="evidence established (100%)"),
        mpatches.Patch(facecolor=_ramp(0.5)[0], edgecolor=SURFACE,
                       label="partially established (1-99%)"),
        mpatches.Patch(facecolor=_ramp(0.0)[0], edgecolor=RULE,
                       label="missing required evidence (0%)"),
        mpatches.Patch(facecolor=STATE_STYLE["N/A"]["facecolor"],
                       edgecolor=STATE_STYLE["N/A"]["edgecolor"],
                       hatch=STATE_STYLE["N/A"]["hatch"],
                       label="not applicable (never counted as 0)"),
    ]
    axes.legend(handles=legend, loc="upper center", bbox_to_anchor=(0.5, -0.045),
                ncol=4, handlelength=1.3, columnspacing=1.4)
    return save(figure, path)


# ---------------------------------------------------------------------------
# Figure 3 — observable packet-state transformation signatures
# ---------------------------------------------------------------------------

#: uSID program-state fields decoded from the IPv6 Destination Address rather
#: than read from a header of their own. They co-vary by construction, so they
#: are marked in every figure that shows them beside real header fields.
DERIVED_FROM_DA = ("micro-SID carrier", "active micro-SID", "micro-SID position",
                   "remaining micro-SIDs", "carrier", "active_micro_sid",
                   "micro_sid_position", "remaining_micro_sids")


def _is_derived_from_da(name: str) -> bool:
    lowered = str(name).lower().replace("_", " ")
    return any(token.lower().replace("_", " ") in lowered for token in DERIVED_FROM_DA)


def derived_field_label(name: str) -> str:
    """The tick label for a field, marked if it is decoded from the IPv6 DA."""
    return f"\u25c6 {name}" if _is_derived_from_da(name) else name


def _mark_derived_fields(axes, fields, *, note_y: float) -> None:
    """Explain the marker carried by the uSID semantic field labels.

    The marker lives in the tick label itself (see :func:`derived_field_label`)
    rather than being drawn beside it: a glyph positioned in axis fractions
    lands on top of the label text as soon as the label is long enough, which
    is exactly what happened to these four.
    """
    if not any(_is_derived_from_da(name) for name in fields):
        return
    axes.text(0.0, note_y,
              "\u25c6 Derived NEXT-CSID state decoded from IPv6 DA \u2014 these are "
              "not independent physical protocol headers;\n"
              "    all four are read from the single IPv6 Destination Address and "
              "co-vary by construction.",
              transform=axes.transAxes, ha="left", va="top",
              fontsize=7.2, color=INK_SOFT)


def _end_vs_endx_note(rows: list[dict[str, Any]]) -> str | None:
    """The measured Classic End / End.X comparison, or nothing if unmeasured.

    Not an assertion: the two columns' per-field observation states and change
    rates are compared here and the sentence reports what the comparison found.
    If either behaviour was not exercised under Classic there is no comparison
    and no sentence is drawn.
    """
    def column(label: str) -> dict[str, tuple[str, str]]:
        return {row["field"]: (row["state"],
                               "" if row["change_percent"] in ("", None)
                               else f"{float(row['change_percent']):.0f}")
                for row in rows if row["column_label"] == label}

    end, endx = column("End-C"), column("End.X-C")
    if not end or not endx:
        return None
    shared = sorted(set(end) & set(endx))
    if not shared:
        return None
    differing = [field for field in shared if end[field] != endx[field]]
    if differing:
        return ("Measured: O$_P$(End) and O$_P$(End.X) differ under Classic on "
                f"{len(differing)} of {len(shared)} compared fields "
                f"({', '.join(differing[:3])}).")
    return (f"Measured result: O$_P$(End) $\\approx$ O$_P$(End.X) \u2014 identical "
            f"observation state and change rate on all {len(shared)} measured Classic "
            "packet fields.\n"
            "Packet-state transformation alone does not uniquely distinguish End from "
            "End.X; O$_{CP}$/O$_{DP}$ provide the required forwarding context.")


def figure_three(rows: list[dict[str, Any]], path: Path) -> list[Path]:
    """Change rate per packet field, per behaviour and representation."""
    style()
    columns: list[str] = []
    for row in rows:
        if row["column_label"] not in columns:
            columns.append(row["column_label"])
    fields: list[str] = []
    for row in rows:
        if row["field"] not in fields:
            fields.append(row["field"])
    cells = {(row["field"], row["column_label"]): row for row in rows}
    events = {row["column_label"]: integer(row["N_events"]) for row in rows}

    figure, axes = plt.subplots(figsize=(1.35 + 0.92 * len(columns),
                                         1.4 + 0.42 * len(fields)))
    axes.set_xlim(0, len(columns))
    axes.set_ylim(0, len(fields))
    axes.invert_yaxis()

    for row_index, field in enumerate(fields):
        for column_index, column in enumerate(columns):
            record = cells.get((field, column))
            x, y = column_index, row_index
            if record is None:
                _state_cell(axes, x, y, "N/A")
                continue
            state = record["state"]
            if state != "COMPARABLE":
                _state_cell(axes, x, y, state)
                continue
            percent = number(record["change_percent"])
            fill, text_colour = _ramp((percent or 0) / 100)
            axes.add_patch(mpatches.Rectangle(
                (x, y), 1, 1, facecolor=fill, edgecolor=SURFACE, linewidth=1.4))
            axes.text(x + 0.5, y + 0.5, f"{percent:.0f}%", ha="center", va="center",
                      fontsize=8, color=text_colour,
                      fontweight="bold" if percent in (0.0, 100.0) else "normal")

    axes.set_xticks([i + 0.5 for i in range(len(columns))])
    axes.set_xticklabels([f"{column}\nN={events.get(column)}" for column in columns],
                         fontsize=8.4)
    axes.xaxis.set_ticks_position("top")
    axes.set_yticks([i + 0.5 for i in range(len(fields))])
    axes.set_yticklabels([derived_field_label(name) for name in fields], fontsize=8)
    for spine in axes.spines.values():
        spine.set_visible(False)
    axes.tick_params(length=0)
    axes.set_title("Observable Packet-State Transformation Signatures of SRv6 Behaviours",
                   pad=40, loc="left")

    legend = [
        mpatches.Patch(facecolor=_ramp(1.0)[0], edgecolor=SURFACE,
                       label="100% of comparable events changed"),
        mpatches.Patch(facecolor=_ramp(0.5)[0], edgecolor=SURFACE, label="1-99%"),
        mpatches.Patch(facecolor=_ramp(0.0)[0], edgecolor=RULE,
                       label="0% (measured: comparable, unchanged)"),
        mpatches.Patch(facecolor=STATE_STYLE["NOT COMPARABLE"]["facecolor"],
                       edgecolor=STATE_STYLE["NOT COMPARABLE"]["edgecolor"],
                       hatch=STATE_STYLE["NOT COMPARABLE"]["hatch"],
                       label="n.c.  not comparable (header created/removed)"),
        mpatches.Patch(facecolor=STATE_STYLE["NOT OBSERVABLE"]["facecolor"],
                       edgecolor=STATE_STYLE["NOT OBSERVABLE"]["edgecolor"],
                       hatch=STATE_STYLE["NOT OBSERVABLE"]["hatch"],
                       label="n.o.  not observable (field absent both sides)"),
        mpatches.Patch(facecolor=STATE_STYLE["N/A"]["facecolor"],
                       edgecolor=STATE_STYLE["N/A"]["edgecolor"],
                       hatch=STATE_STYLE["N/A"]["hatch"],
                       label="n/a  not applicable to this encoding"),
    ]
    axes.legend(handles=legend, loc="upper left", bbox_to_anchor=(0, -0.03),
                ncol=2, handlelength=1.3, columnspacing=1.6, labelspacing=0.45)
    # The four uSID program-state fields are not independent wire headers: they
    # are decoded from the single IPv6 Destination Address. Marking them keeps a
    # reader from counting one observation four times.
    _mark_derived_fields(axes, fields, note_y=-0.175)
    note = _end_vs_endx_note(rows)
    if note:
        axes.text(0.0, -0.235, note, transform=axes.transAxes, ha="left", va="top",
                  fontsize=7.4, color=INK)
    return save(figure, path)


# ---------------------------------------------------------------------------
# Figure 4 — observed program-state evolution
# ---------------------------------------------------------------------------

def figure_four(rows: list[dict[str, Any]], policy: str, path: Path) -> list[Path]:
    """How the packet-carried program advances, Classic beside uSID.

    Each instruction is drawn as the observed before -> after transition of the
    state the packet carries.  A state the packet did not carry is not plotted;
    it is written in the panel as an explicit absence, so no missing Segments
    Left is ever drawn at zero.
    """
    style()
    panels = [("classic", "(a) Classic SRv6"), ("usid", "(b) NEXT-CSID / uSID")]
    figure, axes_pair = plt.subplots(
        1, 2, figsize=(11.4, 4.5),
        gridspec_kw={"wspace": 0.22})

    for axes, (representation, panel_title) in zip(axes_pair, panels):
        members = sorted(
            [row for row in rows if row["representation"] == representation],
            key=lambda row: integer(row["observed_program_step"]) or 0)
        axes.set_facecolor(SURFACE)
        axes.set_title(panel_title, loc="left", fontsize=10, pad=9)
        axes.grid(axis="y", linestyle=":", linewidth=0.6, zorder=0)
        axes.set_axisbelow(True)
        for spine in ("top", "right"):
            axes.spines[spine].set_visible(False)

        if not members:
            axes.text(0.5, 0.5, "not exercised in the admitted corpus",
                      ha="center", va="center", transform=axes.transAxes,
                      fontsize=9, color=INK_FAINT, style="italic")
            axes.set_xticks([])
            axes.set_yticks([])
            continue

        colour = REPRESENTATION_COLOUR[representation]
        marker = REPRESENTATION_MARKER[representation]
        # Classic carries its program in the segment list, so Segments Left is
        # the state that advances. uSID carries it inside the destination
        # address, so the micro-SIDs still ahead of the pointer are.
        if representation == "classic":
            before_key, after_key = "segments_left_before", "segments_left_after"
            state_key = "segments_left_state"
            axes.set_ylabel("Segments Left (observed)")
        else:
            before_key, after_key = ("remaining_microsids_before",
                                     "remaining_microsids_after")
            state_key = "microsid_position_state"
            axes.set_ylabel("Micro-SIDs remaining in carrier (observed)")

        # Fix the data range first: the absence notes are placed relative to the
        # axis, so the axis has to be settled before they are drawn.
        values = [number(row[key]) for row in members
                  for key in (before_key, after_key)]
        observed = [value for value in values if value is not None]
        if observed:
            span = max(observed) - min(observed)
            axes.set_ylim(-0.45, max(observed) + max(0.6, 0.22 * span))

        positions, labels, absent, boundaries = [], [], [], []
        for index, row in enumerate(members):
            before = number(row[before_key])
            after = number(row[after_key])
            positions.append(index)
            labels.append(f"{row['observed_program_step']}. {row['behaviour']}\n"
                          f"{row['node']}")
            if before is None and after is None:
                absent.append((index, row))
                continue
            if before is not None and after is not None:
                axes.annotate(
                    "", xy=(index, after), xytext=(index, before),
                    arrowprops=dict(arrowstyle="-|>", color=colour, linewidth=1.6,
                                    shrinkA=1.5, shrinkB=1.5, mutation_scale=9))
            for value, filled in ((before, False), (after, True)):
                if value is None:
                    continue
                axes.plot(index, value, marker=marker, markersize=6.4,
                          markerfacecolor=colour if filled else SURFACE,
                          markeredgecolor=colour, markeredgewidth=1.4, zorder=3)
            # One side of the pair absent is the SRH being created or removed at
            # this step. Marked, so a lone hollow or filled marker is never read
            # as a state that stayed put.
            if (before is None) != (after is None):
                present = before if after is None else after
                axes.plot(index, present, marker="x", markersize=7.5,
                          markeredgecolor=INK_FAINT, markeredgewidth=1.3, zorder=4)
                # Place the note away from the axis it is nearest, so it never
                # lands on the sample-size annotation in the bottom corner.
                low, high = axes.get_ylim()
                above = present <= low + 0.5 * (high - low)
                axes.annotate(
                    "SRH removed" if after is None else "SRH created",
                    xy=(index, present), xytext=(0, 13 if above else -13),
                    textcoords="offset points", ha="center",
                    va="bottom" if above else "top",
                    fontsize=6.4, color=INK_FAINT, style="italic")
            if row.get("carrier_boundary") == "CARRIER BOUNDARY":
                boundaries.append(index)

        for index, row in absent:
            axes.text(index, 0.5, "no SRH\nobserved" if representation == "classic"
                      else "no carrier\nobserved",
                      ha="center", va="bottom", fontsize=6.8, color=INK_FAINT,
                      style="italic", transform=axes.get_xaxis_transform())
            axes.plot(index, 0.5, marker="x", markersize=6, color=INK_FAINT,
                      transform=axes.get_xaxis_transform(), zorder=3)

        axes.set_xticks(positions)
        axes.set_xticklabels(labels, fontsize=7.2)
        axes.set_xlim(-0.6, len(members) - 0.4)
        axes.set_xlabel("Observed logical program step", labelpad=6)
        # The program state is a count and never goes below zero, so the axis
        # is not allowed to imply that it could.
        for index in boundaries:
            axes.axvline(index - 0.5, color=INK, linewidth=1.1,
                         linestyle=(0, (4, 3)), zorder=1)
            axes.annotate("carrier\nboundary", xy=(index - 0.5, 1.0),
                          xycoords=axes.get_xaxis_transform(), xytext=(3, -3),
                          textcoords="offset points", ha="left", va="top",
                          fontsize=6.6, color=INK, fontweight="bold")
        events = sum(integer(row["N_events"]) or 0 for row in members)
        axes.text(0.99, 0.015, f"N = {events} execution events",
                  transform=axes.transAxes, ha="right", va="bottom",
                  fontsize=7.2, color=INK_FAINT,
                  bbox=dict(boxstyle="round,pad=0.2", facecolor=SURFACE,
                            edgecolor="none", alpha=0.9))

    figure.suptitle("Observed Program-State Evolution: Classic SRv6 and NEXT-CSID/uSID",
                    x=0.5, y=1.045, fontsize=12, fontweight="bold")
    figure.text(0.5, 0.975, f"policy {policy}, the same logical program under both "
                            "representations",
                ha="center", fontsize=8.5, color=INK_SOFT)
    figure.text(0.5, -0.055,
                "The y-axis quantities are representation-specific and must not be "
                "numerically compared across panels: Classic advances through Segments "
                "Left,\nNEXT-CSID/uSID through the micro-SIDs remaining in the active "
                "carrier. A state the packet did not carry is written as an explicit "
                "absence, never plotted at a numeric value.",
                ha="center", va="top", fontsize=7.4, color=INK_SOFT)
    handles = [
        Line2D([], [], marker="o", linestyle="none", markerfacecolor=SURFACE,
               markeredgecolor=INK_SOFT, markersize=6.4, label="state on ingress"),
        Line2D([], [], marker="o", linestyle="none", markerfacecolor=INK_SOFT,
               markeredgecolor=INK_SOFT, markersize=6.4, label="state on egress"),
        Line2D([], [], color=INK, linestyle=(0, (4, 3)),
               label="carrier boundary (a segment-list entry consumed)"),
        Line2D([], [], marker="x", linestyle="none", color=INK_FAINT,
               label="state not carried by the packet (never plotted as 0)"),
    ]
    figure.legend(handles=handles, loc="upper center", bbox_to_anchor=(0.5, -0.175),
                  ncol=4, handlelength=1.4)
    return save(figure, path)


# ---------------------------------------------------------------------------
# Figure 5 — PTD and STC
# ---------------------------------------------------------------------------

def _legacy_figure_five(rows: list[dict[str, Any]], path: Path) -> list[Path]:
    """Mean PTD and STC in paired, behaviour-level bar panels.

    Bars make the Classic/uSID pair at each behaviour immediately readable.
    They deliberately do not turn a header boundary into a zero-height bar:
    creation/removal compares different logical headers, so both metric panels
    show the explicit non-comparable state instead.
    """
    style()
    figure, (top, bottom) = plt.subplots(
        2, 1, figsize=(12.4, 8.2), sharex=True,
        gridspec_kw={"hspace": 0.30})

    behaviours = []
    for row in rows:
        if row["behaviour"] not in behaviours:
            behaviours.append(row["behaviour"])
    by_key = {(row["behaviour"], row["representation"]): row for row in rows}
    positions = list(range(len(behaviours)))
    width = 0.34
    offset = {"classic": -width / 2, "usid": width / 2}

    panels = (
        (top, "mean_STC", "Mean State Transition Count (STC)",
         "Mean changed comparable fields per execution", "{:.2f}"),
        (bottom, "mean_PTD", "Mean Packet Transformation Density (PTD)",
         "Mean PTD (%)", "{:.1%}"),
    )
    for axes, metric, panel_title, axis_label, value_format in panels:
        axes.set_facecolor(SURFACE)
        axes.grid(axis="y", linestyle="-", linewidth=0.55, alpha=0.8, zorder=0)
        axes.set_axisbelow(True)
        for spine in ("top", "right"):
            axes.spines[spine].set_visible(False)

        numeric_values = [number(row.get(metric)) for row in rows
                          if row.get("comparability_state") == "COMPARABLE"]
        numeric_values = [value for value in numeric_values if value is not None]
        maximum = max(numeric_values, default=1.0)
        axes.set_ylim(0, maximum * 1.34)

        for representation in ("classic", "usid"):
            for index, behaviour in enumerate(behaviours):
                row = by_key.get((behaviour, representation))
                if row is None:
                    continue
                x = index + offset[representation]
                if row.get("comparability_state") != "COMPARABLE":
                    # A compact dashed mark is visually separate from both a
                    # measured zero and a missing row. The direction states why
                    # the same-header field metric is not defined here.
                    axes.plot([x - width * 0.28, x + width * 0.28],
                              [maximum * 0.055, maximum * 0.055],
                              color=INK_FAINT, linewidth=1.0,
                              linestyle=(0, (5, 3)), zorder=3)
                    if representation == "classic":
                        direction = str(row.get("non_comparable_direction") or
                                        "header boundary")
                        axes.text(index, maximum * 0.10, f"N/C\n{direction}",
                                  ha="center", va="bottom", fontsize=6.6,
                                  color=INK_FAINT, linespacing=1.1)
                    continue

                value = number(row.get(metric))
                if value is None:
                    continue
                colour = REPRESENTATION_COLOUR[representation]
                hatch = "///" if representation == "usid" else None
                face = colour if representation == "classic" else "#FBE9E1"
                axes.bar(x, value, width=width, facecolor=face, edgecolor=colour,
                         linewidth=1.15, hatch=hatch, zorder=2)
                axes.text(x, value + maximum * 0.035, value_format.format(value),
                          ha="center", va="bottom", fontsize=7.2,
                          color=INK_SOFT, rotation=90)

        axes.set_ylabel(axis_label)
        axes.set_title(panel_title, fontsize=10.5, pad=8)

    bottom.yaxis.set_major_formatter(PercentFormatter(xmax=1.0, decimals=0))

    bottom.set_xticks(positions)
    bottom.set_xticklabels(behaviours, fontsize=8.5)
    bottom.set_xlim(-0.65, len(behaviours) - 0.35)

    figure.suptitle("Observable Packet Transformation: Classic SRv6 vs uSID",
                    x=0.5, y=0.985, fontsize=13, fontweight="bold")
    figure.text(0.5, 0.955,
                "Behaviour-level means; N/C marks a header boundary, not zero change",
                ha="center", va="top", fontsize=8.6, color=INK_SOFT)

    # The denominators differ between the encodings, and a reader comparing two
    # PTD values across them would otherwise not know it.
    by_representation: dict[str, list[float]] = {}
    for row in rows:
        if row.get("comparability_state") != "COMPARABLE":
            continue
        value = number(row["PTD_denominator_fields"])
        if value is not None:
            by_representation.setdefault(row["representation"], []).append(value)
    denominators = [
        f"{REPRESENTATION_LABEL[name]} "
        + (f"{min(values):.1f}" if min(values) == max(values)
           else f"{min(values):.1f}-{max(values):.1f}")
        for name, values in sorted(by_representation.items())]
    figure.text(
        0.5, 0.018,
        "Both PTD and STC are representation-specific summaries because the observable "
        "state model includes encoding-specific semantic variables.\n"
        "PTD denominators differ by encoding (mean comparable fields \u2014 "
        + "; ".join(denominators)
        + "). Entries marked N/C create or remove a header; the two sides are "
        "different logical headers, so no numeric PTD/STC is asserted.",
        ha="center", va="bottom", fontsize=7.0, color=INK_SOFT)

    handles = [
        mpatches.Patch(
            facecolor=(REPRESENTATION_COLOUR[key] if key == "classic" else "#FBE9E1"),
            edgecolor=REPRESENTATION_COLOUR[key], hatch=("///" if key == "usid" else None),
            label=REPRESENTATION_LABEL[key]) for key in ("classic", "usid")
    ] + [
        Line2D([], [], color=INK_FAINT, linewidth=1.0, linestyle=(0, (5, 3)),
               label="N/C: header created or removed"),
    ]
    figure.legend(handles=handles, loc="upper center", bbox_to_anchor=(0.5, 0.925),
                  ncol=3, handlelength=1.8)
    figure.subplots_adjust(left=0.09, right=0.985, top=0.86, bottom=0.14)
    return save(figure, path)


# ---------------------------------------------------------------------------
# Figure 5 — field-level T_F; Figure 7 — structural T_S
# ---------------------------------------------------------------------------

def figure_five(rows: list[dict[str, Any]], path: Path) -> list[Path]:
    """PTD_rep, PTD_common and STC_F for same-layer conditions only."""
    style()
    logical = []
    for row in rows:
        key = (row["Policy"], row["ProgramStep"], row["Behaviour"], row["Node"])
        if key not in logical:
            logical.append(key)
    logical.sort(key=lambda key: (key[0], integer(key[1]) or 0, key[3]))
    by_key = {(row["Policy"], row["ProgramStep"], row["Behaviour"], row["Node"],
               row["Representation"]): row for row in rows}
    x = list(range(len(logical)))
    width = 0.18

    figure, (top, bottom) = plt.subplots(
        2, 1, figsize=(13.2, 8.4), sharex=True,
        gridspec_kw={"hspace": 0.26})
    for axes in (top, bottom):
        axes.set_facecolor(SURFACE)
        axes.grid(axis="y", linewidth=0.55, zorder=0)
        axes.set_axisbelow(True)
        for spine in ("top", "right"):
            axes.spines[spine].set_visible(False)

    for rep_index, representation in enumerate(("classic", "usid")):
        colour = REPRESENTATION_COLOUR[representation]
        rep_offset = (-0.27 if representation == "classic" else 0.27)
        # Panel b carries one bar per representation, so the pair is drawn
        # flush against the category centre instead of the panel-a offsets.
        stc_width = width * 1.65
        stc_offset = (-stc_width / 2 if representation == "classic"
                      else stc_width / 2)
        for index, key in enumerate(logical):
            row = by_key.get((*key, representation))
            if row is None:
                continue
            ptd_rep = number(row.get("Median_PTD_Rep"))
            ptd_common = number(row.get("Median_PTD_Common"))
            stc = number(row.get("Median_STC_Field"))
            if ptd_rep is not None:
                top.bar(index + rep_offset - width / 2, ptd_rep, width=width,
                        facecolor=colour, edgecolor=colour, linewidth=1.0, zorder=3)
            if ptd_common is not None:
                top.bar(index + rep_offset + width / 2, ptd_common, width=width,
                        facecolor=SURFACE, edgecolor=colour, hatch="///",
                        linewidth=1.0, zorder=3)
            if stc is not None:
                bottom.bar(index + stc_offset, stc, width=stc_width,
                           facecolor=colour if representation == "classic" else "#FBE9E1",
                           edgecolor=colour,
                           hatch="///" if representation == "usid" else None,
                           linewidth=1.0, zorder=3)
                bottom.text(index + stc_offset, stc + 0.10, f"{stc:g}",
                            ha="center", va="bottom", fontsize=6.3,
                            color=INK_SOFT, rotation=90)

    top.set_ylim(0, 1.04)
    top.yaxis.set_major_formatter(PercentFormatter(xmax=1.0, decimals=0))
    top.set_ylabel("Median field density (%)")
    top.set_title("a  Field-level density: representation schema and common schema",
                  loc="left", fontsize=10.5)
    bottom.set_ylim(0, max([number(row.get("Median_STC_Field")) or 0 for row in rows],
                           default=1) * 1.30)
    bottom.set_ylabel("Median STC$_F$ [state variables]")
    bottom.set_title("b  Field-level state transition count",
                     loc="left", fontsize=10.5)
    bottom.set_xticks(x)
    bottom.set_xticklabels(
        [f"{policy} I{step}\n{behaviour}@{node}"
         for policy, step, behaviour, node in logical],
        rotation=36, ha="right", rotation_mode="anchor", fontsize=6.7)

    handles = [
        mpatches.Patch(facecolor=CLASSIC, edgecolor=CLASSIC,
                       label="Classic PTD_rep / STC_F"),
        mpatches.Patch(facecolor="#FBE9E1", edgecolor=USID, hatch="///",
                       label="uSID PTD_rep / STC_F"),
        mpatches.Patch(facecolor=SURFACE, edgecolor=INK_SOFT, hatch="///",
                       label="PTD_common (same semantic field universe)"),
    ]
    figure.legend(handles=handles, loc="upper center", bbox_to_anchor=(0.5, 0.925),
                  ncol=3)
    figure.suptitle("Field-Level Packet Transformation of In-Place SRv6 Behaviours",
                    y=0.985, fontsize=13, fontweight="bold")
    figure.text(
        0.5, 0.018,
        "Only events with N_comparable > 0 are drawn. Each category is one configured "
        "policy × program-step condition; no carrier/SRH contexts are pooled. "
        "PTD_rep describes its representation state model; PTD_common is the fixed "
        "cross-representation view.",
        ha="center", va="bottom", fontsize=7.0, color=INK_SOFT)
    figure.subplots_adjust(left=0.075, right=0.99, top=0.86, bottom=0.24)
    return save(figure, path)


def figure_seven(rows: list[dict[str, Any]], path: Path) -> list[Path]:
    """Separate-unit panels for measured boundary transformations T_S."""
    style()
    labels = [f"{row['Policy']} I{row['ProgramStep']}\n{row['Behaviour']}\n"
              f"{row['Representation']}" for row in rows]
    x = list(range(len(rows)))
    colours = [REPRESENTATION_COLOUR[row["Representation"]] for row in rows]
    hatches = ["///" if row["Representation"] == "usid" else None for row in rows]
    figure, axes = plt.subplots(2, 2, figsize=(13.2, 8.8),
                               gridspec_kw={"hspace": 0.46, "wspace": 0.24})
    panels = (
        (axes[0, 0], "DeltaEncapDepth", "a  Encapsulation-depth transition",
         "$\\Delta D_{encap}$ [layers]"),
        (axes[0, 1], "Median_STC_Structural", "b  Structural transition count",
         "Median STC$_S$ [properties]"),
        (axes[1, 0], "Median_STD", "c  Structural transformation density",
         "Median STD (%)"),
        (axes[1, 1], "DeltaPacketLength", "d  Observed wire-length transition",
         "$\\Delta L_{pkt}$ [bytes]"),
    )
    for axes_item, column, title, ylabel in panels:
        values = [number(row.get(column)) for row in rows]
        for index, (value, colour, hatch) in enumerate(zip(values, colours, hatches)):
            if value is None:
                continue
            axes_item.bar(index, value, width=0.66,
                          facecolor=(colour if hatch is None else "#FBE9E1"),
                          edgecolor=colour, hatch=hatch, linewidth=1.0, zorder=3)
            offset = max([abs(v) for v in values if v is not None], default=1) * 0.04
            axes_item.text(index, value + (offset if value >= 0 else -offset),
                           (f"{value:.1%}" if column == "Median_STD" else f"{value:g}"),
                           ha="center", va="bottom" if value >= 0 else "top",
                           fontsize=6.3, color=INK_SOFT, rotation=90)
        axes_item.axhline(0, color=RULE, linewidth=0.8)
        axes_item.grid(axis="y", linewidth=0.55, zorder=0)
        axes_item.set_axisbelow(True)
        axes_item.set_title(title, loc="left", fontsize=9.5)
        axes_item.set_ylabel(ylabel)
        axes_item.set_xticks(x)
        axes_item.set_xticklabels(labels, rotation=38, ha="right",
                                  rotation_mode="anchor", fontsize=5.8)
        for spine in ("top", "right"):
            axes_item.spines[spine].set_visible(False)
        if column == "Median_STD":
            axes_item.yaxis.set_major_formatter(PercentFormatter(xmax=1.0, decimals=0))
            axes_item.set_ylim(0, 1.08)

    for index, row in enumerate(rows):
        axes[0, 0].text(index, 0.03, str(row.get("SRHTransition") or ""),
                        transform=axes[0, 0].get_xaxis_transform(), rotation=90,
                        ha="center", va="bottom", fontsize=5.5, color=INK_FAINT)
    figure.suptitle("Structural Packet Transformation at SRv6 Encapsulation Boundaries",
                    y=0.987, fontsize=13, fontweight="bold")
    figure.text(
        0.5, 0.018,
        "All values are derived from the two captured frames of one correlated event. "
        "Signed length deltas describe observable structure, not overhead performance. "
        "Field PTD/STC is not plotted because the outer headers are different objects.",
        ha="center", va="bottom", fontsize=7.0, color=INK_SOFT)
    figure.subplots_adjust(left=0.07, right=0.99, top=0.91, bottom=0.22)
    return save(figure, path)


# ---------------------------------------------------------------------------
# Figure 6 — P01/P02/P03 execution-program comparison
# ---------------------------------------------------------------------------

def figure_six(rows: list[dict[str, Any]], path: Path) -> list[Path]:
    """Graph the packet-carried program counter for all three policies.

    Classic exposes advancement through Segments Left. NEXT-CSID/uSID exposes
    it through the active DA carrier, represented here by micro-SIDs remaining;
    its SRH Segments Left is overlaid where the packet actually carried an SRH.
    """
    style()
    policies = sorted({row["policy_id"] for row in rows})
    policy_title = {
        "P01": "Traffic engineering",
        "P02": "Ordered service chaining",
        "P03": "VRF-aware policy routing",
    }
    # The complete, fixed SR-capable observation domain. Every panel uses these
    # same node positions, including nodes at which a given policy did not
    # execute an instruction.
    sr_capable_nodes = (
        "edge1", "ids1", "R1", "R2", "R3", "R4", "R5", "R6",
        "R7", "R8", "R9", "firewall", "edge4")
    node_x = {node: index for index, node in enumerate(sr_capable_nodes)}
    fixed_state_max = 10
    figure, axes_grid = plt.subplots(
        len(policies), 2, figsize=(11.7, 10.0),
        gridspec_kw={"hspace": 0.78, "wspace": 0.24})
    if len(policies) == 1:
        axes_grid = [axes_grid]

    def draw_values(axes, members: list[dict[str, Any]], values: list[float | None],
                    *, colour: str, marker: str, label: str,
                    linestyle: Any = "-") -> None:
        xs = [node_x[row["node"]] for row in members]
        line_x = [x for x, value in zip(xs, values) if value is not None]
        line_y = [value for value in values if value is not None]
        if line_x:
            axes.plot(line_x, line_y, color=colour, linewidth=1.55,
                      linestyle=linestyle, marker=marker, markersize=5.8,
                      markerfacecolor=colour, markeredgecolor=SURFACE,
                      markeredgewidth=0.9, label=label, zorder=3,
                      clip_on=False)

    def draw_series(axes, members: list[dict[str, Any]], *, after_key: str, colour: str,
                    marker: str, label: str, linestyle: Any = "-") -> None:
        draw_values(axes, members, [number(row.get(after_key)) for row in members],
                    colour=colour, marker=marker, label=label,
                    linestyle=linestyle)

    for row_index, policy in enumerate(policies):
        for column_index, representation in enumerate(("classic", "usid")):
            axes = axes_grid[row_index][column_index]
            members = sorted(
                [row for row in rows if row["policy_id"] == policy
                 and row["representation"] == representation],
                key=lambda row: integer(row["observed_program_step"]) or 0)
            xs = [node_x[row["node"]] for row in members]
            axes.set_facecolor("#fbfbfa")
            axes.grid(axis="y", linestyle=":", linewidth=0.65)
            axes.set_axisbelow(True)
            for spine in ("top", "right"):
                axes.spines[spine].set_visible(False)
            axes.set_xticks(range(len(sr_capable_nodes)))
            axes.set_xticklabels(sr_capable_nodes, fontsize=6.6, rotation=42,
                                 ha="right", rotation_mode="anchor")
            axes.set_xlim(-0.48, len(sr_capable_nodes) - 0.52)
            axes.set_xlabel("All SR-capable nodes (markers identify execution)", fontsize=8)
            axes.tick_params(axis="y", labelsize=7.2)
            axes.set_ylim(0, fixed_state_max)
            axes.set_yticks(range(0, fixed_state_max + 1))

            # Hop Limit is plotted as a consumed count so it shares the fixed
            # 0–10 count axis without hiding the raw value. The first observed
            # outer Hop Limit after H.Encaps is the per-condition baseline;
            # decapsulation removes that outer header, so the terminal value is
            # unavailable rather than reset to zero.
            hop_baseline = number(members[0].get("hop_limit_after"))
            hop_consumed = []
            for row in members:
                observed = number(row.get("hop_limit_after"))
                hop_consumed.append(
                    None if row["behaviour"] in ("End.DX6", "End.DT6")
                    or hop_baseline is None or observed is None
                    else hop_baseline - observed)

            if representation == "classic":
                draw_series(
                    axes, members, after_key="segments_left_after",
                    colour=CLASSIC, marker="o",
                    label="Segments Left after Iᵢ")
                axes.set_ylabel("Fixed count scale (0–10)\nSL / Hop Limit consumed",
                                fontsize=8)
                # The terminal behaviour removes the outer header/program state.
                terminal = members[-1]
                if number(terminal.get("segments_left_after")) is None:
                    axes.plot(node_x[terminal["node"]], 0.38, marker="x", color=INK_FAINT,
                              markersize=6.5, markeredgewidth=1.2)
            else:
                draw_series(
                    axes, members, after_key="remaining_microsids_after",
                    colour=USID, marker="s",
                    label="Micro-SIDs remaining after Iᵢ")
                sl_present = any(number(row.get("segments_left_after")) is not None
                                 for row in members)
                if sl_present:
                    draw_series(
                        axes, members, after_key="segments_left_after",
                        colour=INK_SOFT, marker="^",
                        label="SRH Segments Left after Iᵢ", linestyle=(0, (3, 2)))
                else:
                    axes.text(0.02, 0.90, "No SRH carried: Segments Left unobservable",
                              transform=axes.transAxes, ha="left", va="bottom",
                              fontsize=6.7, color=INK_FAINT, style="italic")
                for row in members:
                    if row.get("carrier_boundary") == "CARRIER BOUNDARY":
                        x = node_x[row["node"]]
                        axes.axvline(x, color=INK, linewidth=0.9,
                                     linestyle=(0, (3, 2)), zorder=1)
                        axes.text(x, 0.97, "carrier boundary\nSL decrements",
                                  transform=axes.get_xaxis_transform(), ha="center",
                                  va="top", fontsize=6.1, color=INK)
                axes.set_ylabel("Fixed count scale (0–10)\ncarrier / Hop Limit consumed",
                                fontsize=8)
                terminal = members[-1]
                if number(terminal.get("remaining_microsids_after")) is None:
                    axes.plot(node_x[terminal["node"]], 0.38, marker="x", color=INK_FAINT,
                              markersize=6.5, markeredgewidth=1.2)

            draw_values(
                axes, members, hop_consumed, colour="#2E8B57", marker="D",
                label="Hop Limit consumed since H.Encaps", linestyle=(0, (5, 2)))

            if row_index == 0:
                title = ("Classic SRv6 — full-SID program"
                         if representation == "classic" else
                         "NEXT-CSID/uSID — compressed DA-carried program")
                axes.set_title(title, fontsize=9.2, fontweight="bold",
                               color=REPRESENTATION_COLOUR[representation], pad=10)
            if column_index == 0:
                axes.text(0.0, 1.17,
                          f"{policy} — {policy_title.get(policy, 'network program')}",
                          transform=axes.transAxes, ha="left", va="bottom",
                          fontsize=9.5, fontweight="bold", color=INK)

    handles = [
        Line2D([], [], color=CLASSIC, marker="o", markerfacecolor=CLASSIC,
               label="Classic: Segments Left after execution"),
        Line2D([], [], color=USID, marker="s", markerfacecolor=USID,
               label="uSID: micro-SIDs remaining in active DA carrier"),
        Line2D([], [], color=INK_SOFT, marker="^", linestyle=(0, (3, 2)),
               label="uSID SRH: Segments Left (when present)"),
        Line2D([], [], color="#2E8B57", marker="D", linestyle=(0, (5, 2)),
               label="Hop Limit consumed since H.Encaps"),
        Line2D([], [], color=INK_FAINT, marker="x", linestyle="none",
               label="outer program state removed at decapsulation"),
    ]
    figure.legend(handles=handles, loc="lower center", bbox_to_anchor=(0.5, 0.060),
                  ncol=3, fontsize=7.1, columnspacing=1.5, handletextpad=0.6)
    figure.suptitle("Execution of SRv6 Network Programs: Packet-Carried State Progression",
                    y=0.988, fontsize=13.2, fontweight="bold", color=INK)
    figure.text(
        0.5, 0.956,
        "Every panel uses the same complete SR-capable node axis; marker shapes "
        "show the observed packet-carried state after execution at participating nodes",
        ha="center", fontsize=8.5, color=INK_SOFT)
    figure.text(
        0.5, 0.018,
        "N=1,000 correlated executions per instruction position (10 runs × 100 probes). "
        "A flat uSID Segments Left trace does not mean the program stopped: carrier state advances in the IPv6 Destination Address.",
        ha="center", fontsize=7.0, color=INK_SOFT)
    figure.subplots_adjust(left=0.075, right=0.985, top=0.875, bottom=0.205)
    return save(figure, path)
