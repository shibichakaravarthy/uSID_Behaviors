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
        # Classic exposes the SRH index directly. uSID's logical suffix is a
        # policy-aware derivation from the observed DA because active SID widths
        # are mixed (16 and 32 bits) in this corpus.
        if representation == "classic":
            before_key, after_key = "segments_left_before", "segments_left_after"
            state_key = "segments_left_state"
            axes.set_ylabel("Segments Left (observed)")
        else:
            before_key, after_key = (
                "logical_program_instructions_remaining_before",
                "logical_program_instructions_remaining_after")
            state_key = "logical_state_state"
            axes.set_ylabel("Logical instructions remaining\n(derived from DA + geometry)")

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
                      else "no SRv6 DA\nobserved",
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
                "Left,\nNEXT-CSID/uSID through the policy-aware logical suffix decoded "
                "from the DA. A state the packet did not carry is written as an explicit "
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
        [f"{policy} " + ("S0 / EH" if str(step) == "0" else f"S{step} / I{step}") + f"\n{behaviour}@{node}"
         for policy, step, behaviour, node in logical],
        rotation=36, ha="right", rotation_mode="anchor", fontsize=6.7)

    handles = [
        mpatches.Patch(facecolor=CLASSIC, edgecolor=CLASSIC,
                       label="Classic PTD_rep / STC_F"),
        mpatches.Patch(facecolor="#FBE9E1", edgecolor=USID, hatch="///",
                       label="NEXT‑CSID PTD_rep / STC_F"),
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
    # Generate panel labels with execution‑stage notation
    labels = [
        f"{row['Policy']} " + (
            "S0 / EH" if str(row['ProgramStep']) == "0" else f"S{row['ProgramStep']} / I{row['ProgramStep']}"
        ) + f"\n{row['Behaviour']}\n{row['Representation']}"
        for row in rows
    ]

    x = list(range(len(rows)))
    colours = [REPRESENTATION_COLOUR[row["Representation"]] for row in rows]
    hatches = ["///" if row["Representation"] == "usid" else None for row in rows]
    figure, axes = plt.subplots(2, 2, figsize=(14, 10),
                               gridspec_kw={"hspace": 0.5, "wspace": 0.3})
    panels = (
        (axes[0, 0], "DeltaEncapDepth", "a  Encapsulation‑depth transition",
         r"$\Delta D_{encap}$ [layers]"),
        (axes[0, 1], "Median_STC_Structural", "b  Structural transition count",
         "Median STC$_S$ [properties]"),
        (axes[1, 0], "Median_STD", "c  Structural transformation density",
         "Median STD (%)"),
        (axes[1, 1], "DeltaPacketLength", "d  Observed wire‑length transition",
         r"$\Delta L_{pkt}$ [bytes]"),
    )
    for axes_item, column, title, ylabel in panels:
        values = [number(row.get(column)) for row in rows]
        for index, (value, colour, hatch) in enumerate(zip(values, colours, hatches)):
            if value is None:
                continue
            axes_item.bar(index, value, width=0.78,
                           facecolor=(colour if hatch is None else "#FBE9E1"),
                           edgecolor=colour, hatch=hatch, linewidth=1.0, zorder=3)
            offset = max([abs(v) for v in values if v is not None], default=1) * 0.04
            axes_item.text(index, value + (offset if value >= 0 else -offset),
                           (f"{value:.1%}" if column == "Median_STD" else f"{value:g}"),
                           ha="center", va="bottom" if value >= 0 else "top",
                           fontsize=7.0, color=INK_SOFT, rotation=90)
        axes_item.axhline(0, color=RULE, linewidth=0.8)
        axes_item.grid(axis="y", linewidth=0.55, zorder=0)
        axes_item.set_axisbelow(True)
        axes_item.set_title(title, loc="left", fontsize=10)
        axes_item.set_ylabel(ylabel, fontsize=8)
        axes_item.set_xticks(x)
        axes_item.set_xticklabels(labels, rotation=35, ha="right",
                                   rotation_mode="anchor", fontsize=7.0)
        for spine in ("top", "right"):
            axes_item.spines[spine].set_visible(False)
        if column == "Median_STD":
            axes_item.yaxis.set_major_formatter(PercentFormatter(xmax=1.0, decimals=0))
            axes_item.set_ylim(0, 1.08)
    # Add legend for representation types
    legend_handles = [
        mpatches.Patch(facecolor=CLASSIC, edgecolor=CLASSIC, label="Classic"),
        mpatches.Patch(facecolor="#FBE9E1", edgecolor=USID, hatch="///", label="NEXT‑CSID")
    ]
    figure.legend(handles=legend_handles, loc="upper right", fontsize=7)ize=7)s_item.set_ylim(0, 1.08)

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

#: The two secondary hues of Figure 6, re-stepped from the earlier
#: ``#2E8B57`` / ``#5F6368`` pair. That pair collided under simulated colour
#: vision deficiency — green against grey separated by only ΔE 2.9 (OKLab×100)
#: for a deuteranope, and green against the uSID orange by 3.9 for a
#: protanope. The pair below holds ΔE ≥ 11.2 across deuteran, protan and
#: tritan simulation and ≥ 16.7 for normal vision, at ≥ 3.0 contrast on white.
#: Each series additionally carries its own marker and dash pattern, so
#: identity never rests on hue alone.
HOP_GREEN = "#4FA46A"
SRH_GREY = "#4A4E52"

#: Subscript digits for the instruction index Iᵢ printed on the step axis.
_SUBSCRIPT = "₀₁₂₃₄₅₆₇₈₉"

#: The behaviours that strip the outer header, ending the packet-carried
#: program. Their Hop Limit belongs to the inner packet and is not comparable
#: with the outer count, so it is left unplotted rather than drawn as a reset.
_DECAP = ("End.DX6", "End.DT6", "End.DT4", "End.DX4")


def _hop_consumed(members: list[dict[str, Any]]) -> list[float | None]:
    """Outer Hop Limit spent since H.Encaps, one value per observed step.

    The first observed outer Hop Limit after H.Encaps is the per-condition
    baseline. Decapsulation removes the header that carried it, so the
    terminal value is unavailable — never a reset to zero.
    """
    baseline = number(members[0].get("hop_limit_after")) if members else None
    consumed = []
    for row in members:
        observed = number(row.get("hop_limit_after"))
        consumed.append(
            None if row["behaviour"] in _DECAP
            or baseline is None or observed is None
            else baseline - observed)
    return consumed


def figure_six(rows: list[dict[str, Any]], path: Path) -> list[Path]:
    """Graph the packet-carried program counter for all three policies.

    One panel per (policy, representation). The x axis is the observed
    execution program itself — only the nodes at which an instruction was
    actually executed, in the order they executed — so the trace reads left to
    right without doubling back over nodes the packet never visited.

    Classic exposes advancement through Segments Left. NEXT-CSID/uSID exposes
    it through the policy-aware logical suffix decoded from the active DA;
    its SRH Segments Left is overlaid where the packet
    actually carried an SRH. Hop Limit consumed is drawn in both columns as
    the representation-independent reference against which the two program
    counters are read.
    """
    style()
    plt.rcParams.update({
        "font.size": 10.5,
        "axes.labelsize": 10.5,
        "xtick.labelsize": 9.5,
        "ytick.labelsize": 10,
        "legend.fontsize": 10.5,
    })
    policies = sorted({row["policy_id"] for row in rows})
    policy_title = {
        "P01": "Traffic engineering",
        "P02": "Ordered service chaining",
        "P03": "VRF-aware policy routing",
    }
    column_title = {
        "classic": "Classic SRv6 — full-SID program",
        "usid": "NEXT-CSID / uSID — compressed DA-carried program",
    }

    def executed(policy: str, representation: str) -> list[dict[str, Any]]:
        """The observed execution program: executing nodes only, in order."""
        return sorted(
            [row for row in rows if row["policy_id"] == policy
             and row["representation"] == representation],
            key=lambda row: integer(row["observed_program_step"]) or 0)

    # One shared count scale across all six panels, so a step in P01 is the
    # same vertical distance as a step in P02. The ceiling is taken from the
    # data, not fixed at an arbitrary 10 that would leave every panel empty
    # in its top third.
    ceiling = 0.0
    for policy in policies:
        for representation in ("classic", "usid"):
            members = executed(policy, representation)
            if not members:
                continue
            values = [number(row.get(key)) for row in members
                      for key in ("segments_left_after",
                                  "logical_program_instructions_remaining_after")]
            values += _hop_consumed(members)
            ceiling = max([ceiling] + [v for v in values if v is not None])
    # Headroom above the highest trace for the numeric labels and, in the two
    # panels that have one, the carrier-boundary callout.
    top = ceiling + 2.8
    y_ticks = range(0, int(ceiling) + 2)

    figure, axes_grid = plt.subplots(
        len(policies), 2, figsize=(15.0, 12.2),
        gridspec_kw={"hspace": 0.62, "wspace": 0.20})
    if len(policies) == 1:
        axes_grid = [axes_grid]

    def draw(axes, values: list[float | None], *, colour: str, marker: str,
             linestyle: Any, linewidth: float, markersize: float,
             zorder: float) -> None:
        points = [(x, v) for x, v in enumerate(values) if v is not None]
        if not points:
            return
        axes.plot([x for x, _ in points], [v for _, v in points],
                  color=colour, linewidth=linewidth, linestyle=linestyle,
                  marker=marker, markersize=markersize,
                  markerfacecolor=colour, markeredgecolor=SURFACE,
                  markeredgewidth=1.1, zorder=zorder, clip_on=False,
                  solid_capstyle="round")

    def annotate(axes, values: list[float | None],
                 others: list[list[float | None]], *, colour: str) -> None:
        """Print the value of the primary series at every executed step.

        The label goes above the point unless another series sits in the way,
        in which case it drops below; a white halo keeps it legible where the
        traces cross.
        """
        for x, value in enumerate(values):
            if value is None:
                continue
            neighbours = [series[x] for series in others
                          if series[x] is not None]
            above = any(0.0 <= other - value <= 1.2 for other in neighbours)
            below = any(0.0 <= value - other <= 1.2 for other in neighbours)
            if not above and value + 0.9 <= top:
                offset, align = 0.44, "bottom"
            elif not below and value - 0.9 >= 0:
                offset, align = -0.44, "top"
            else:
                offset, align = 0.44, "bottom"
            axes.text(x, value + offset, f"{value:g}", ha="center", va=align,
                      fontsize=10, fontweight="bold", color=colour, zorder=7,
                      bbox=dict(boxstyle="round,pad=0.16", facecolor=SURFACE,
                                edgecolor="none", alpha=0.88))

    for row_index, policy in enumerate(policies):
        for column_index, representation in enumerate(("classic", "usid")):
            axes = axes_grid[row_index][column_index]
            members = executed(policy, representation)
            steps = len(members)

            axes.set_facecolor(SURFACE)
            axes.set_axisbelow(True)
            axes.grid(axis="y", linestyle=":", linewidth=0.75, color=GRID)
            # A hairline at each executed step, lighter than the grid and
            # solid, so it is never mistaken for a carrier-boundary rule.
            for x in range(steps):
                axes.axvline(x, color="#EDEEF0", linewidth=0.9, zorder=0)
            for spine in ("top", "right"):
                axes.spines[spine].set_visible(False)

            axes.set_xticks(range(steps))
            axes.set_xticklabels(
                [f"I{_SUBSCRIPT[index]}  {row['node']}\n{row['behaviour']}"
                 for index, row in enumerate(members)],
                fontsize=9.5, linespacing=1.45)
            axes.set_xlim(-0.55, steps - 0.45)
            axes.set_ylim(0, top)
            axes.set_yticks(y_ticks)
            if row_index == len(policies) - 1:
                axes.set_xlabel(
                    "Observed execution program (executing nodes only)",
                    fontsize=10.5, labelpad=9, color=INK_SOFT)

            hop = _hop_consumed(members)
            if representation == "classic":
                primary = [number(row.get("segments_left_after"))
                           for row in members]
                secondary: list[list[float | None]] = []
                primary_colour, primary_marker = CLASSIC, "o"
                axes.set_ylabel("Segments Left  /\nHop Limit consumed",
                                fontsize=10.5, labelpad=8, linespacing=1.5)
            else:
                primary = [number(row.get(
                    "logical_program_instructions_remaining_after"))
                           for row in members]
                srh = [number(row.get("segments_left_after"))
                       for row in members]
                secondary = [srh] if any(v is not None for v in srh) else []
                primary_colour, primary_marker = USID, "s"
                axes.set_ylabel("Logical instructions remaining\n(derived) / Hop Limit consumed",
                                fontsize=10.5, labelpad=8, linespacing=1.5)
                if not secondary:
                    axes.text(
                        0.015, 0.955,
                        "No SRH carried — Segments Left is not observable here",
                        transform=axes.transAxes, ha="left", va="top",
                        fontsize=9.5, color=INK_SOFT, style="italic")

            # Reference series first, so the primary program counter and its
            # numbers sit on top of everything they cross.
            draw(axes, hop, colour=HOP_GREEN, marker="D",
                 linestyle=(0, (6.5, 2.6)), linewidth=1.9, markersize=7.0,
                 zorder=2)
            for series in secondary:
                draw(axes, series, colour=SRH_GREY, marker="^",
                     linestyle=(0, (2.6, 2.2)), linewidth=2.0, markersize=7.8,
                     zorder=3)
            draw(axes, primary, colour=primary_colour, marker=primary_marker,
                 linestyle="-", linewidth=2.9, markersize=9.4, zorder=4)
            annotate(axes, primary, secondary + [hop], colour=primary_colour)

            # The terminal instruction strips the outer header: the program
            # counter is removed, not driven to zero.
            if members and primary[-1] is None:
                axes.plot(steps - 1, 0, marker="x", color=INK_FAINT,
                          markersize=10, markeredgewidth=2.0, zorder=5,
                          clip_on=False)

            for index, row in enumerate(members):
                if row.get("carrier_boundary") != "CARRIER BOUNDARY":
                    continue
                axes.axvline(index, color=INK, linewidth=1.4,
                             linestyle=(0, (4.5, 3)), zorder=1.5)
                to_left = index > (steps - 1) / 2
                axes.annotate(
                    "CARRIER BOUNDARY\n"
                    f"new DA carrier installed at {row['node']}",
                    xy=(index, top * 0.99), xycoords="data",
                    xytext=(-13 if to_left else 13, 0),
                    textcoords="offset points",
                    ha="right" if to_left else "left", va="top",
                    fontsize=9.0, color=INK, linespacing=1.35,
                    bbox=dict(boxstyle="round,pad=0.38", facecolor="#F5F2EE",
                              edgecolor=USID, linewidth=1.0),
                    arrowprops=dict(arrowstyle="-", color=INK_SOFT,
                                    linewidth=1.0, shrinkA=0, shrinkB=1))

            if row_index == 0:
                axes.set_title(column_title[representation], fontsize=12.0,
                               fontweight="bold",
                               color=REPRESENTATION_COLOUR[representation],
                               pad=14)
            if column_index == 0:
                axes.text(0.0, 1.30 if row_index == 0 else 1.12,
                          f"{policy} — "
                          f"{policy_title.get(policy, 'network program')}",
                          transform=axes.transAxes, ha="left", va="bottom",
                          fontsize=12.5, fontweight="bold", color=INK)

    handles = [
        Line2D([], [], color=CLASSIC, marker="o", markerfacecolor=CLASSIC,
               markersize=9, linewidth=2.9, markeredgecolor=SURFACE,
               label="Classic: Segments Left after execution"),
        Line2D([], [], color=USID, marker="s", markerfacecolor=USID,
               markersize=9, linewidth=2.9, markeredgecolor=SURFACE,
               label="NEXT‑CSID: logical instructions remaining (derived from DA + geometry)"),
        Line2D([], [], color=SRH_GREY, marker="^", markerfacecolor=SRH_GREY,
               markersize=8, linewidth=2.0, linestyle=(0, (2.6, 2.2)),
               markeredgecolor=SURFACE,
               label="uSID SRH: Segments Left (only where an SRH is carried)"),
        Line2D([], [] , color=HOP_GREEN, marker="D", markerfacecolor=HOP_GREEN,
               markersize=7.5, linewidth=1.9, linestyle=(0, (6.5, 2.6)),
               markeredgecolor=SURFACE,
               label="Hop Limit consumed since H.Encaps / H.Encaps.Red"),
        Line2D([], [], color=INK, linewidth=1.4, linestyle=(0, (4.5, 3)),
               label="carrier boundary"),
        Line2D([], [], color=INK_FAINT, marker="x", linestyle="none",
               markersize=9, markeredgewidth=2.0,
               label="outer program state removed at decapsulation"),
    ]
    figure.legend(handles=handles, loc="lower center",
                  bbox_to_anchor=(0.5, 0.052), ncol=3, fontsize=10.5,
                  columnspacing=2.2, handletextpad=0.8, handlelength=2.8,
                  labelspacing=0.75)
    figure.suptitle(
        "Execution of SRv6 Network Programs: Packet-Carried State Progression",
        y=0.983, fontsize=16, fontweight="bold", color=INK)
    figure.text(
        0.5, 0.955,
        "Each panel plots only the nodes at which an instruction was observed "
        "to execute, in execution order (S₀ … Sₙ); all six panels share one "
        "count scale",
        ha="center", fontsize=11, color=INK_SOFT)
    figure.text(
        0.5, 0.018,
        "N = 1,000 correlated executions per instruction position "
        "(10 runs × 100 probes). A flat uSID Segments Left trace does not mean "
        "the program stopped: carrier state advances inside the IPv6 "
        "Destination Address, and only a carrier boundary decrements an SRH.",
        ha="center", fontsize=10, color=INK_SOFT)
    figure.subplots_adjust(left=0.062, right=0.988, top=0.885, bottom=0.175)
    return save(figure, path)
