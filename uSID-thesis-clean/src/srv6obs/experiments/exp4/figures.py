"""The Experiment 4 figures.

Four figures, each drawn ONLY from the ``10_Figure_Data_*`` tables the workbook
carries, which are themselves written from the analysis objects. No value is
typed here and none is recomputed here: if a figure and a table disagree, one of
them was edited by hand, and this module is written so that cannot be this one.

COLOUR
------
Four phase colours, assigned by identity and never by rank or by "goodness":

    NORMAL              #2a78d6  blue
    FAULT               #eb6834  orange
    LINK_RESTORED_ONLY  #4a3aa7  violet
    RECOVERY            #1baf7a  aqua

Validated as a set on all six pairs against the light chart surface: worst
colour-vision-deficient separation Delta-E 9.2 (target >= 8), worst
normal-vision separation 16.3 (floor 15), contrast 4.30 / 3.12 / 8.33 / 2.74 : 1.
Aqua sits below the 3:1 contrast preference, so every phase band carries a
visible text label and no phase is identified by colour alone. Deliberately NOT
a red/amber/green set: those read as good/bad, and "the program executed a
different instruction sequence" is a finding, not a failure grade.

Magnitude is encoded with a single blue ramp, light to dark, never a rainbow.
The two representations are separated by panel (small multiples), never by hue,
so the phase colours mean the same thing in every panel of every figure.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.colors import LinearSegmentedColormap
from matplotlib.lines import Line2D
from matplotlib.patches import FancyArrowPatch, Rectangle

from srv6obs.experiments.exp4.analysis import LINK_ONLY, PHASES
from srv6obs.experiments.exp4.excel import sheet_figure_data
from srv6obs.experiments.exp1 import five_level

PHASE_COLOUR = {
    "NORMAL": "#2a78d6",
    "FAULT": "#eb6834",
    LINK_ONLY: "#4a3aa7",
    "RECOVERY": "#1baf7a",
}
PHASE_LABEL = {
    "NORMAL": "NORMAL",
    "FAULT": "FAULT",
    LINK_ONLY: "LINK RESTORED,\nINSTRUCTION NOT",
    "RECOVERY": "RECOVERY",
}
SURFACE = "#fcfcfb"
INK = "#0b0b0b"
INK_2 = "#52514e"
INK_MUTED = "#8a8880"
GRID = "#e4e3df"

#: One hue, light to dark, from the reference sequential ramp. Magnitude only.
BLUE_RAMP = LinearSegmentedColormap.from_list(
    "srv6obs-blue", ["#f2f7fe", "#cde2fb", "#9ec5f4", "#5598e7", "#2a78d6",
                     "#256abf", "#184f95", "#0d366b"])

matplotlib.rcParams.update({
    "figure.facecolor": SURFACE,
    "axes.facecolor": SURFACE,
    "savefig.facecolor": SURFACE,
    "font.family": "DejaVu Sans",
    "font.size": 9,
    "axes.edgecolor": INK_2,
    "axes.labelcolor": INK,
    "text.color": INK,
    "xtick.color": INK_2,
    "ytick.color": INK_2,
    "axes.linewidth": 0.8,
    "axes.grid": False,
    "legend.frameon": False,
    "pdf.fonttype": 42,
    "svg.fonttype": "none",
})

#: Publication resolution, plus a vector copy of every figure.
FORMATS = (("png", {"dpi": 400}), ("pdf", {}), ("svg", {}))


def _save(figure, out_dir: Path, stem: str) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    written = []
    for suffix, options in FORMATS:
        path = out_dir / f"{stem}.{suffix}"
        figure.savefig(path, bbox_inches="tight", **options)
        written.append(path)
    plt.close(figure)
    return written


def _tidy(axis) -> None:
    axis.spines["top"].set_visible(False)
    axis.spines["right"].set_visible(False)
    axis.set_axisbelow(True)


def _conditions(rows: list[dict[str, Any]]) -> list[str]:
    seen: list[str] = []
    for row in rows:
        if row["Condition"] not in seen:
            seen.append(row["Condition"])
    return seen


# ---------------------------------------------------------------------------
# Figure 1 — fault and recovery timeline
# ---------------------------------------------------------------------------

def figure_1_timeline(data: list[dict[str, Any]], out_dir: Path) -> list[Path]:
    """The principal figure: execution, delivery and the four recorded events.

    Two axes per condition. The tall one carries how much of the program each
    probe observably executed; the short strip under it carries whether that
    probe was delivered end to end. They are separate axes rather than one,
    because "the program executed four of five instructions" and "the probe came
    back" are different measurements on different scales, and putting them on
    one y-axis would be a dual-axis chart in disguise.

    The event labels are staggered in a dedicated band above the panels.
    ``t_restore`` and ``t_recovered`` are ~0.03 s apart at a 75-second scale, so
    they are drawn once with an inset that resolves them; overprinting them at
    full scale is how the first draft rendered four legible labels as one
    illegible smear.
    """
    conditions = _conditions([r for r in data if r["Phase"] != "MARKER"])
    height = 3.7 * len(conditions)
    figure = plt.figure(figsize=(11.0, height))
    # One outer row per condition, generously spaced, and a tight inner pair
    # inside each. A single flat gridspec cannot do both: whatever spacing
    # separates the conditions also separates each panel from its own delivery
    # strip, and the first draft's compromise put the second condition's title
    # on top of the first condition's strip.
    outer = figure.add_gridspec(len(conditions), 1, hspace=0.34,
                                top=0.855, bottom=0.11)

    for index, condition in enumerate(conditions):
        inner = outer[index].subgridspec(2, 1, height_ratios=[6, 1], hspace=0.10)
        main = figure.add_subplot(inner[0, 0])
        strip = figure.add_subplot(inner[1, 0], sharex=main)

        probes = [r for r in data
                  if r["Condition"] == condition and r["Phase"] != "MARKER"
                  and r.get("t - t_failure (s)") is not None]
        markers = {r["PacketID"].split(":", 1)[1]: r["t - t_failure (s)"]
                   for r in data if r["Condition"] == condition and r["Phase"] == "MARKER"}
        left_edge = min(r["t - t_failure (s)"] for r in probes)
        right_edge = max(r["t - t_failure (s)"] for r in probes)
        edges = [left_edge, markers.get("t_failure", 0.0),
                 markers.get("t_link_restored"), markers.get("t_restore"), right_edge]

        for axis in (main, strip):
            for phase, left, right in zip(PHASES, edges[:-1], edges[1:]):
                axis.axvspan(left, right, color=PHASE_COLOUR[phase], alpha=0.07, lw=0)
            for name, style in (("t_failure", "-"), ("t_link_restored", (0, (5, 3))),
                                ("t_restore", "-")):
                if name in markers:
                    axis.axvline(markers[name], color=INK_2, lw=1.0, ls=style, zorder=4)

        for phase in PHASES:
            group = [r for r in probes if r["Phase"] == phase]
            if not group:
                continue
            colour = PHASE_COLOUR[phase]
            main.scatter([r["t - t_failure (s)"] for r in group],
                         [r["Observable execution depth D_obs"] for r in group],
                         s=9, color=colour, marker="o", linewidths=0, zorder=3)
            for delivered, value in ((True, 1), (False, 0)):
                subset = [r for r in group if bool(r["Delivered"]) is delivered]
                if not subset:
                    continue
                strip.scatter([r["t - t_failure (s)"] for r in subset],
                              [value] * len(subset), s=7,
                              color=colour if delivered else SURFACE,
                              edgecolors=colour, linewidths=0.6,
                              marker="o", zorder=3)

        main.set_ylim(-0.4, 5.4)
        main.set_yticks(range(6))
        main.set_ylabel("declared instructions\nexternally established", fontsize=8.5)
        main.grid(axis="y", color=GRID, lw=0.7)
        main.set_title(condition, loc="left", fontsize=10.5, fontweight="bold", pad=5)
        main.tick_params(labelbottom=False)
        _tidy(main)

        strip.set_ylim(-0.7, 1.7)
        strip.set_yticks([0, 1])
        strip.set_yticklabels(["lost", "delivered"], fontsize=7.5)
        strip.set_ylabel("probe\ndelivery", fontsize=8, labelpad=8)
        _tidy(strip)
        if index < len(conditions) - 1:
            strip.tick_params(labelbottom=False)

        # The inset resolves t_restore from t_recovered.
        if "t_recovered" in markers and "t_restore" in markers:
            inset = main.inset_axes([0.62, 0.26, 0.29, 0.42])
            centre = markers["t_restore"]
            span = 0.45
            near = [r for r in probes
                    if centre - span <= r["t - t_failure (s)"] <= centre + span]
            for phase in PHASES:
                group = [r for r in near if r["Phase"] == phase]
                if group:
                    inset.scatter([r["t - t_failure (s)"] - centre for r in group],
                                  [r["Observable execution depth D_obs"] for r in group],
                                  s=26, color=PHASE_COLOUR[phase], linewidths=0, zorder=3)
            inset.axvline(0.0, color=INK_2, lw=1.0)
            inset.axvline(markers["t_recovered"] - centre, color=INK_2, lw=1.0,
                          ls=(0, (1, 2)))
            inset.set_xlim(-span, span)
            inset.set_ylim(-0.4, 5.6)
            inset.set_yticks([0, 5])
            inset.tick_params(labelsize=6.5, length=2)
            inset.set_xlabel("seconds either side of $t_{restore}$", fontsize=6.5,
                             labelpad=1)
            inset.set_title(
                f"$T_{{recovery}}$ = {markers['t_recovered'] - centre:.3f} s",
                fontsize=7.5, fontweight="bold", color=INK, pad=3)
            inset.set_facecolor("#ffffff")
            for spine in inset.spines.values():
                spine.set_color(GRID)
            main.indicate_inset_zoom(inset, edgecolor=INK_MUTED, lw=0.8, alpha=0.7)

    strip.set_xlabel("$t - t_{failure}$  (seconds)", fontsize=9.5)

    # The event band: one row of labels above every panel, staggered so that
    # two events a fraction of a second apart do not overprint.
    params = outer.get_subplot_params(figure)
    band = figure.add_axes([params.left, 0.868, params.right - params.left, 0.058])
    band.axis("off")
    band.set_xlim(left_edge, right_edge)
    band.set_ylim(0, 1)
    labels = [("t_failure", "$t_{failure}$\nadjacency removed", 0.10),
              ("t_link_restored", "$t_{link\\ restored}$\ninterface up again", 0.62),
              ("t_restore", "$t_{restore}$\ninstruction re-asserted", 0.10)]
    for name, text, level in labels:
        if name not in markers:
            continue
        band.annotate(text, xy=(markers[name], 0.0), xytext=(markers[name], level),
                      ha="center", va="bottom", fontsize=7.5, color=INK_2,
                      linespacing=1.35,
                      arrowprops=dict(arrowstyle="-", color=INK_MUTED, lw=0.7,
                                      shrinkA=0, shrinkB=0))

    figure.legend(handles=[
        Line2D([], [], marker="o", ls="none", color=INK_2, markersize=4,
               label="delivered end to end"),
        Line2D([], [], marker="o", ls="none", markerfacecolor=SURFACE,
               markeredgecolor=INK_2, markersize=4.5, label="not delivered"),
    ] + [Line2D([], [], marker="s", ls="none", color=PHASE_COLOUR[p], markersize=6,
                label=PHASE_LABEL[p].replace("\n", " ")) for p in PHASES],
        loc="lower center", bbox_to_anchor=(0.5, -0.012), ncols=6, fontsize=7.5,
        handletextpad=0.4, columnspacing=1.5)

    figure.suptitle(
        "Figure 1  Observable execution of the SRv6 program across the controlled fault",
        x=0.012, ha="left", fontsize=12, fontweight="bold", y=0.985)
    figure.text(0.012, -0.055,
                "Each point is one correlated probe, at its transmission time relative to "
                "the fault. Height is how many of the program's five declared instructions "
                "the correlated evidence\nestablished for that probe; the strip below each "
                "panel is whether that same probe was delivered. Phase boundaries are the "
                "recorded fault-event timestamps, not the declared schedule.",
                ha="left", fontsize=7.5, color=INK_2, linespacing=1.5,
                transform=figure.transFigure)
    return _save(figure, out_dir, "EXP4_Figure_1_Fault_Recovery_Timeline")


# ---------------------------------------------------------------------------
# Figure 2 — the execution matrix
# ---------------------------------------------------------------------------

def figure_2_execution_matrix(data: list[dict[str, Any]], out_dir: Path) -> list[Path]:
    conditions = _conditions(data)
    instructions = []
    for row in data:
        if row["Instruction"] not in instructions:
            instructions.append(row["Instruction"])
    instructions.sort(key=lambda name: int(name.split(":")[0][1:]))

    figure, axes = plt.subplots(len(conditions), 1,
                                figsize=(10.2, 2.9 * len(conditions)), squeeze=False,
                                gridspec_kw={"hspace": 0.62})
    axes = axes[:, 0]
    for axis, condition in zip(axes, conditions):
        grid = []
        for phase in PHASES:
            grid.append([
                next((r["Fraction established"] for r in data
                      if r["Condition"] == condition and r["Phase"] == phase
                      and r["Instruction"] == instruction), 0.0) or 0.0
                for instruction in instructions])
        image = axis.imshow(grid, cmap=BLUE_RAMP, vmin=0, vmax=1, aspect="auto")
        for row_index, phase in enumerate(PHASES):
            for column_index, instruction in enumerate(instructions):
                value = grid[row_index][column_index]
                axis.text(column_index, row_index, f"{value:.2f}", ha="center",
                          va="center", fontsize=8.5,
                          color="#ffffff" if value > 0.55 else INK)
        faulted = next((i for i, instruction in enumerate(instructions)
                        if any(r["Is the faulted instruction"] for r in data
                               if r["Condition"] == condition
                               and r["Instruction"] == instruction)), None)
        if faulted is not None:
            axis.add_patch(Rectangle((faulted - 0.5, -0.5), 1, len(PHASES),
                                     fill=False, edgecolor="#eb6834", lw=2.0,
                                     zorder=5))
            # Above the matrix, not below it: below is where the instruction
            # names live, and the first draft printed this caption straight
            # through them.
            axis.annotate("adjacency removed here",
                          xy=(faulted, -0.5), xytext=(faulted, -1.05),
                          ha="center", va="bottom", fontsize=7.5, color="#eb6834",
                          fontweight="bold", annotation_clip=False,
                          arrowprops=dict(arrowstyle="-|>", color="#eb6834", lw=1.0,
                                          shrinkA=1, shrinkB=1))
        axis.set_xticks(range(len(instructions)))
        axis.set_xticklabels(instructions, fontsize=8.5)
        axis.set_yticks(range(len(PHASES)))
        axis.set_yticklabels([PHASE_LABEL[p].replace("\n", " ") for p in PHASES],
                             fontsize=8.5)
        for tick, phase in zip(axis.get_yticklabels(), PHASES):
            tick.set_color(PHASE_COLOUR[phase])
            tick.set_fontweight("bold")
        axis.set_title(condition, loc="left", fontsize=10.5, fontweight="bold", pad=26)
        for spine in axis.spines.values():
            spine.set_visible(False)
        axis.tick_params(length=0)

    bar = figure.colorbar(image, ax=axes.tolist(), fraction=0.024, pad=0.02,
                          aspect=28)
    bar.set_label("fraction of the phase's probes\nestablishing that instruction",
                  fontsize=8)
    bar.outline.set_visible(False)
    figure.suptitle("Figure 2  Where the observable execution stops matching the baseline",
                    x=0.012, ha="left", fontsize=11.5, fontweight="bold", y=1.02)
    figure.text(0.012, -0.02,
                "Columns are the program's declared instructions in program order; rows are "
                "the four observation phases. A column that goes to 0.00 is an instruction "
                "no probe of\nthat phase executed observably: the leftmost such column is "
                "the first divergent instruction j*, and the column to its left is the last "
                "externally established one.",
                ha="left", fontsize=7.5, color=INK_2, linespacing=1.5)
    return _save(figure, out_dir, "EXP4_Figure_2_Execution_Signature_Matrix")


# ---------------------------------------------------------------------------
# Figure 3 — packet state around the faulted instruction
# ---------------------------------------------------------------------------

def figure_3_state_transformation(data: list[dict[str, Any]],
                                  out_dir: Path) -> list[Path]:
    conditions = _conditions(data)
    figure, axes = plt.subplots(1, len(conditions),
                                figsize=(6.2 * len(conditions), 6.0), squeeze=False)
    axes = axes[0]

    for axis, condition in zip(axes, conditions):
        rows = [r for r in data if r["Condition"] == condition]
        instruction = rows[0]["Instruction"]
        # The fields worth showing are the ones this representation can carry.
        fields = [f for f in ("Destination address", "Segments Left", "SRH present",
                              "uSID Destination Address carrier",
                              "Leading 16-bit carrier storage group")
                  if any(r["Field"] == f and r["X_before"] not in
                         ("NOT_APPLICABLE", "NOT_OBSERVED") for r in rows)]
        axis.set_xlim(0, 10)
        axis.set_ylim(0, len(PHASES) * 2.5)
        axis.axis("off")
        axis.set_title(f"{condition}\n{instruction}", loc="left", fontsize=10,
                       fontweight="bold", pad=10, linespacing=1.4)

        for index, phase in enumerate(PHASES):
            base = (len(PHASES) - 1 - index) * 2.5 + 0.15
            colour = PHASE_COLOUR[phase]
            axis.text(0.05, base + 1.95, PHASE_LABEL[phase].replace("\n", " "),
                      fontsize=8.5, fontweight="bold", color=colour)
            per_field = {r["Field"]: r for r in rows if r["Phase"] == phase}
            established = any(
                per_field.get(f, {}).get("X_after") not in (None, "NOT_OBSERVED")
                for f in fields)

            def card(x_left: float, width: float, side: str) -> None:
                axis.add_patch(Rectangle(
                    (x_left, base + 0.05), width, 1.75, transform=axis.transData,
                    facecolor=colour if side == "before" else (
                        colour if established else SURFACE),
                    alpha=0.10 if established or side == "before" else 1.0,
                    edgecolor=colour, lw=1.1,
                    linestyle="-" if established or side == "before" else (0, (3, 2)),
                    zorder=1))
                lines = []
                for field in fields:
                    row = per_field.get(field, {})
                    value = row.get("X_before" if side == "before" else "X_after",
                                    "NOT_OBSERVED")
                    text = str(value)
                    if len(text) > 30:
                        text = text[:29] + "…"
                    lines.append(f"{field}: {text}")
                axis.text(x_left + 0.12, base + 1.62, "\n".join(lines), fontsize=6.6,
                          va="top", ha="left", color=INK, linespacing=1.55,
                          family="DejaVu Sans Mono", zorder=2)

            card(0.05, 4.3, "before")
            card(5.65, 4.3, "after")
            arrow = FancyArrowPatch((4.5, base + 0.92), (5.5, base + 0.92),
                                    arrowstyle="-|>", mutation_scale=11,
                                    color=colour if established else INK_MUTED,
                                    lw=1.4, linestyle="-" if established else (0, (2, 2)))
            axis.add_patch(arrow)
            axis.text(5.0, base + 1.08,
                      per_field.get(fields[0], {}).get("Observed transition", ""),
                      ha="center", va="bottom", fontsize=6.2,
                      color=colour if established else INK_MUTED, fontweight="bold")
        axis.text(2.2, len(PHASES) * 2.5 - 0.28, "$X^{before}$  (arriving)",
                  ha="center", fontsize=8, color=INK_2)
        axis.text(7.8, len(PHASES) * 2.5 - 0.28, "$X^{after}$  (leaving)",
                  ha="center", fontsize=8, color=INK_2)

    figure.suptitle("Figure 3  Packet state either side of the disturbed instruction",
                    x=0.012, ha="left", fontsize=11.5, fontweight="bold", y=1.0)
    figure.text(0.012, -0.015,
                "One representative probe per phase. A dashed outline is a state that was "
                "not established: during FAULT and LINK RESTORED the probe was observed "
                "arriving at the\nnode in the state on the left, and was not observed "
                "leaving it on any captured interface of the SRv6 domain.",
                ha="left", fontsize=7.5, color=INK_2, linespacing=1.5)
    figure.tight_layout()
    return _save(figure, out_dir, "EXP4_Figure_3_Packet_State_At_Faulted_Instruction")


# ---------------------------------------------------------------------------
# Figure 4 — five-level observability
# ---------------------------------------------------------------------------

def figure_4_five_level(data: list[dict[str, Any]], out_dir: Path) -> list[Path]:
    conditions = _conditions(data)
    levels = [f"O_{level}" for level in five_level.LEVELS]
    figure, axes = plt.subplots(1, len(conditions),
                                figsize=(5.6 * len(conditions), 3.6),
                                sharey=True, squeeze=False)
    axes = axes[0]
    width = 0.2
    for axis, condition in zip(axes, conditions):
        for offset, phase in enumerate(PHASES):
            values = [
                next((r["Instructions with evidence"] for r in data
                      if r["Condition"] == condition and r["Phase"] == phase
                      and r["Level"] == level), 0)
                for level in levels]
            positions = [i + (offset - 1.5) * width for i in range(len(levels))]
            bars = axis.bar(positions, values, width=width * 0.88,
                            color=PHASE_COLOUR[phase], linewidth=0,
                            label=PHASE_LABEL[phase].replace("\n", " "))
            for rectangle, value in zip(bars, values):
                axis.text(rectangle.get_x() + rectangle.get_width() / 2,
                          value + 0.08, str(value), ha="center", va="bottom",
                          fontsize=6.8, color=INK_2)
        axis.set_xticks(range(len(levels)))
        axis.set_xticklabels(levels, fontsize=9)
        axis.set_title(condition, loc="left", fontsize=10, fontweight="bold", pad=8)
        axis.grid(axis="y", color=GRID, lw=0.7)
        axis.set_ylim(0, 6.0)
        _tidy(axis)
    axes[0].set_ylabel("declared instructions the level\ncould produce evidence about",
                       fontsize=8.5)
    axes[0].axhline(5, color=INK_MUTED, lw=0.8, ls=(0, (4, 3)))
    axes[0].text(-0.45, 5.12, "all 5 instructions of the program", fontsize=7,
                 color=INK_MUTED)
    axes[-1].legend(fontsize=7.5, ncols=2, loc="upper right", handletextpad=0.5,
                    columnspacing=1.2)
    figure.suptitle("Figure 4  Which observation levels still describe the program "
                    "during the fault",
                    x=0.012, ha="left", fontsize=11.5, fontweight="bold", y=1.03)
    figure.text(0.012, -0.10,
                "The control-plane level reads the node's own forwarding table and keeps "
                "describing every instruction throughout, including the one that was "
                "withdrawn. The four\npacket-derived levels collapse to the instructions "
                "upstream of the execution boundary, because there is no packet downstream "
                "of it to observe.",
                ha="left", fontsize=7.5, color=INK_2, linespacing=1.5)
    figure.tight_layout()
    return _save(figure, out_dir, "EXP4_Figure_4_Five_Level_Observability")


# ---------------------------------------------------------------------------

def write_exp4_figures(results: list[dict[str, Any]], out_dir: Path) -> list[Path]:
    out_dir = Path(out_dir)
    data = sheet_figure_data(results)
    written: list[Path] = []
    written += figure_1_timeline(data["F1"], out_dir)
    written += figure_2_execution_matrix(data["F2"], out_dir)
    written += figure_3_state_transformation(data["F3"], out_dir)
    written += figure_4_five_level(data["F4"], out_dir)
    return written
