"""Shared figure identity for every final thesis figure.

One place defines the palette, the type, the mark weights and the export, so
Classic and uSID look the same in Chapter 5 whichever figure they appear in.

Palette provenance
------------------
The categorical hues are the validated reference palette; the pairs actually
used were re-validated against this document's white surface with the six
computable checks (OKLCH lightness band, chroma floor, protan/deutan Delta E,
unsimulated Delta E, WCAG contrast):

    representation pair (blue, orange), all pairs   CVD dE 24.7, normal dE 33.6, PASS
    three-slot categorical, all pairs               CVD dE  9.2, normal dE 24.0, PASS

Evidence strength is an ORDERED quantity, so it takes an ordinal one-hue ramp
rather than categorical hues; CONTRADICTED is a status (it means "bad") and
takes the reserved critical red; NOT_EXERCISED is neutral grey and is always
also carried by a hatch, so no reader depends on colour alone.
"""

from __future__ import annotations

from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.colors import LinearSegmentedColormap

# --- surfaces and ink ------------------------------------------------------
SURFACE = "#ffffff"
INK = "#0b0b0b"
INK_SECONDARY = "#52514e"
INK_MUTED = "#898781"
GRID = "#e1e0d9"
AXIS = "#c3c2b7"

# --- categorical: the two representations ----------------------------------
CLASSIC = "#2a78d6"
USID = "#eb6834"
REPRESENTATION_COLOUR = {"classic": CLASSIC, "usid": USID}
REPRESENTATION_LABEL = {"classic": "Classic SRv6", "usid": "NEXT-CSID / uSID"}
REPRESENTATION_MARKER = {"classic": "o", "usid": "s"}
REPRESENTATION_LINESTYLE = {"classic": "-", "usid": "--"}
REPRESENTATION_HATCH = {"classic": "///", "usid": "\\\\\\"}
REPRESENTATION_ORDER = ("classic", "usid")

# --- categorical: the three policies (never used in the same axes as the
#     representation hues; policy is carried by position or facet there) -----
POLICY_COLOUR = {"P01": "#2a78d6", "P02": "#eb6834", "P03": "#1baf7a"}
POLICY_LABEL = {
    "P01": "P01 traffic steering",
    "P02": "P02 service chaining",
    "P03": "P03 VRF-aware routing",
}
POLICY_ORDER = ("P01", "P02", "P03")

# --- ordinal: evidence strength, plus the two reserved states --------------
EVIDENCE_COLOUR = {
    "CONFIRMED": "#104281",
    "SUPPORTED": "#2a78d6",
    "PARTIAL": "#86b6ef",
    "AMBIGUOUS": "#c3c2b7",
    "INSUFFICIENT_EVIDENCE": "#c3c2b7",
    "CONTRADICTED": "#d03b3b",
    "NOT_APPLICABLE": "#e1e0d9",
}
EVIDENCE_HATCH = {
    "NOT_APPLICABLE": "..",
    "INSUFFICIENT_EVIDENCE": "xx",
    "AMBIGUOUS": "xx",
}
EVIDENCE_ORDER = ("CONFIRMED", "SUPPORTED", "PARTIAL", "AMBIGUOUS",
                  "INSUFFICIENT_EVIDENCE", "CONTRADICTED", "NOT_APPLICABLE")

# --- status ----------------------------------------------------------------
STATUS_GOOD = "#0ca30c"
STATUS_CRITICAL = "#d03b3b"
STATUS_NEUTRAL = "#c3c2b7"

# --- sequential: one hue, light to dark ------------------------------------
SEQUENTIAL_STEPS = ["#cde2fb", "#9ec5f4", "#6da7ec", "#3987e5",
                    "#256abf", "#184f95", "#0d366b"]
SEQUENTIAL = LinearSegmentedColormap.from_list("srv6_seq", SEQUENTIAL_STEPS)

#: Colour for a cell whose value is not defined. Never plotted as zero.
UNDEFINED_FACE = "#f4f3ef"
UNDEFINED_HATCH = "xxx"

# --- geometry --------------------------------------------------------------
#: An A4 thesis text block is about 160 mm wide. Figures are authored at that
#: width so they are placed at 100 % and never rescaled (which would change the
#: type size relative to the body text).
A4_TEXT_WIDTH_IN = 6.30
DPI = 400


def apply() -> None:
    """Install the shared rcParams. Idempotent."""
    plt.rcParams.update({
        "figure.facecolor": SURFACE,
        "savefig.facecolor": SURFACE,
        "axes.facecolor": SURFACE,
        "font.family": "sans-serif",
        "font.sans-serif": ["DejaVu Sans", "Liberation Sans", "Nimbus Sans",
                            "Helvetica", "Arial", "sans-serif"],
        "font.size": 8.0,
        "axes.titlesize": 8.5,
        "axes.labelsize": 8.0,
        "xtick.labelsize": 7.5,
        "ytick.labelsize": 7.5,
        "legend.fontsize": 7.5,
        "axes.titleweight": "bold",
        "axes.titlelocation": "left",
        "axes.titlepad": 6.0,
        "axes.labelcolor": INK,
        "text.color": INK,
        "xtick.color": INK_SECONDARY,
        "ytick.color": INK_SECONDARY,
        "xtick.labelcolor": INK,
        "ytick.labelcolor": INK,
        "axes.edgecolor": AXIS,
        "axes.linewidth": 0.6,
        "xtick.major.width": 0.6,
        "ytick.major.width": 0.6,
        "xtick.major.size": 2.5,
        "ytick.major.size": 2.5,
        "grid.color": GRID,
        "grid.linewidth": 0.6,
        "grid.linestyle": "-",
        "axes.grid": False,
        "axes.spines.top": False,
        "axes.spines.right": False,
        "legend.frameon": False,
        "legend.handlelength": 1.8,
        "legend.columnspacing": 1.2,
        "legend.borderaxespad": 0.2,
        "lines.linewidth": 1.6,
        "lines.markersize": 4.5,
        "patch.linewidth": 0.0,
        "hatch.linewidth": 0.6,
        "savefig.bbox": "tight",
        "savefig.pad_inches": 0.02,
        "pdf.fonttype": 42,
        "ps.fonttype": 42,
        "figure.dpi": 110,
    })


def yticks_only_grid(ax) -> None:
    """A recessive horizontal hairline grid, behind the marks."""
    ax.set_axisbelow(True)
    ax.yaxis.grid(True, color=GRID, linewidth=0.6)
    ax.xaxis.grid(False)


def panel_label(ax, text: str, title: str) -> None:
    """`(a) What this panel shows` — the label is part of the title, so the two
    can never drift apart when a panel is reordered."""
    ax.set_title(f"({text})  {title}", color=INK, loc="left")


def caption(fig, text: str) -> None:
    """Provenance under the figure, clear of every axis and its labels.

    The position is measured rather than guessed: the artists are drawn once,
    the lowest tight bounding box of any axes (which includes rotated tick
    labels and the x label) is found, and the caption is placed below it. A
    fixed offset collides with a rotated tick label as soon as the labels get
    longer.
    """
    fig.canvas.draw()
    renderer = fig.canvas.get_renderer()
    artists = list(fig.axes) + list(fig.legends) + list(fig.texts)
    lowest = 1.0
    for artist in artists:
        try:
            box = artist.get_tightbbox(renderer)
        except TypeError:
            box = artist.get_window_extent(renderer)
        if box is None:
            continue
        lowest = min(lowest, box.transformed(fig.transFigure.inverted()).y0)
    fig.text(0.0, lowest - 0.035, text, ha="left", va="top", fontsize=6.4,
             color=INK_SECONDARY, wrap=True)


def fit_to_column(fig, width_in: float = A4_TEXT_WIDTH_IN, passes: int = 6) -> float:
    """Shrink the figure until everything it draws fits the A4 text width.

    ``bbox_inches="tight"`` grows the saved image to hold labels, legends and
    captions, so a figure authored at the column width can still be written
    wider than the page allows and then be scaled down by the word processor —
    which changes the type size relative to the body text. Measuring and
    shrinking here keeps every figure placeable at 100 %.

    Type sizes are in points and do not shrink with the canvas, so one pass
    undershoots; the loop converges in two or three.
    """
    # Measure at the dpi the PNG is written at: text metrics differ enough
    # between the screen dpi and 400 dpi to push a fitted figure back over the
    # column width.
    original_dpi = fig.dpi
    fig.set_dpi(DPI)
    # savefig adds pad_inches on each side after computing the tight box.
    target = width_in - 2 * plt.rcParams["savefig.pad_inches"]
    for _ in range(passes):
        fig.canvas.draw()
        box = fig.get_tightbbox(fig.canvas.get_renderer())
        if box.width <= target + 0.005:
            fig.set_dpi(original_dpi)
            return box.width
        current = fig.get_size_inches()[0]
        fig.set_size_inches(current * (target / box.width), fig.get_size_inches()[1])
    fig.canvas.draw()
    width = fig.get_tightbbox(fig.canvas.get_renderer()).width
    fig.set_dpi(original_dpi)
    return width


def save(fig, directory: Path, name: str) -> list[Path]:
    """Write the figure as high-resolution PNG and as vector PDF."""
    directory.mkdir(parents=True, exist_ok=True)
    fit_to_column(fig)
    written = []
    for suffix, kwargs in ((".png", {"dpi": DPI}), (".pdf", {})):
        path = directory / f"{name}{suffix}"
        fig.savefig(path, **kwargs)
        written.append(path)
    plt.close(fig)
    return written
