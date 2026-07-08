"""reporting/style.py — one figure style for every Phase 3 thesis figure.

Publication conventions (IEEE/ACM-style measurement figures):
  white surface, 300 DPI, hairline solid grid, thin marks, one axis per
  plot (never dual axes), a legend whenever two or more series share a
  plot, selective direct labels, and units in every axis label.

Color rules:
  one journey = one fixed categorical color, assigned in sorted-journey
  order and never re-assigned by any figure (color follows the entity);
  gray is reserved for references — expected values, baselines, classic
  uncompressed SRv6 equivalents, transit hops.

The four categorical slots were validated with the dataviz six-checks
script against the white surface (worst adjacent CVD ΔE 24.2, ≥12
target). Aqua/yellow sit below 3:1 contrast on white, so every figure
ships with its CSV table twin and a legend — identity is never
color-alone.
"""

from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

# categorical slots, fixed order — journeys are sorted then assigned
SERIES = ["#2a78d6", "#1baf7a", "#eda100", "#008300"]
REFERENCE_GRAY = "#9a9994"        # expected / baseline / classic-SRv6 / transit
TEXT = "#0b0b0b"                  # primary ink
MUTED = "#52514e"                 # secondary ink (axis labels, notes)
TICK = "#898781"                  # muted ink (tick labels)
GRID = "#e1e0d9"                  # hairline grid, one step off the surface
SURFACE = "#ffffff"               # thesis figures render on white

FIG_DPI = 300                     # publication resolution
COL_W = 6.3                       # single text-column width (inches)
ROW_H = 3.2                       # default panel height (inches)

plt.rcParams.update({
    "figure.facecolor": SURFACE, "axes.facecolor": SURFACE,
    "savefig.facecolor": SURFACE, "savefig.dpi": FIG_DPI,
    "savefig.bbox": "tight", "figure.dpi": 100,
    "axes.edgecolor": GRID, "axes.linewidth": 0.8,
    "axes.grid": True, "grid.color": GRID, "grid.linewidth": 0.8,
    "axes.spines.top": False, "axes.spines.right": False,
    "axes.axisbelow": True,
    "text.color": TEXT, "axes.labelcolor": MUTED,
    "xtick.color": TICK, "ytick.color": TICK,
    "font.family": "sans-serif", "font.size": 9,
    "axes.titlesize": 10, "axes.titleweight": "bold",
    "axes.labelsize": 9, "xtick.labelsize": 8, "ytick.labelsize": 8,
    "legend.fontsize": 8, "legend.frameon": False,
    "lines.linewidth": 2, "lines.solid_capstyle": "round",
    "lines.solid_joinstyle": "round",
})


def journey_colors(journey_ids) -> dict:
    """Fixed color per journey, stable across every figure of the run."""
    return {jid: SERIES[i % len(SERIES)]
            for i, jid in enumerate(sorted(journey_ids))}


# fixed color per SRv6 behavior type (color follows the entity, exactly
# like journeys); readers recognize the behavior names, so the behavior
# figures color by operation, never by journey
BEHAVIOR_COLORS = {
    "H.Encaps": SERIES[0],
    "uN": SERIES[1],
    "End.DX6": SERIES[2],
    "unknown-rewrite": REFERENCE_GRAY,
}


def behavior_color(op: str) -> str:
    return BEHAVIOR_COLORS.get(op, REFERENCE_GRAY)


def save(fig, path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(path)
    plt.close(fig)
    return path


def bar_value_labels(ax, xs, values, fmt="{:g}", dy=0.01, color=TEXT):
    """Direct value labels on bar caps (bars are few in these figures,
    so labeling each cap is the sparing choice — no y-gridline hunting)."""
    span = ax.get_ylim()[1] - ax.get_ylim()[0]
    for x, v in zip(xs, values):
        if v is None:
            continue
        ax.text(x, v + dy * span, fmt.format(v), ha="center", va="bottom",
                fontsize=8, color=color)


def percentage_bars(journeys: dict, colors: dict, title: str, xlabel: str):
    """Horizontal 0–100 % bar per journey with a full-scale track —
    the shared form for determinism / stability / consistency scores."""
    items = sorted(journeys.items())
    fig, ax = plt.subplots(figsize=(COL_W, 0.6 * len(items) + 1.0))
    ax.grid(False)
    ax.set_axisbelow(True)
    ys = range(len(items))
    for y, (jid, share) in zip(ys, items):
        pct = 100 * (share or 0)
        ax.barh(y, 100, height=0.5, color=GRID, zorder=2)      # track
        ax.barh(y, pct, height=0.5, color=colors[jid], zorder=3)
        ax.text(pct - 1 if pct > 15 else pct + 1, y, f"{pct:.1f} %",
                va="center", ha="right" if pct > 15 else "left",
                fontsize=8, color=SURFACE if pct > 15 else TEXT,
                fontweight="bold", zorder=4)
    ax.set_yticks(list(ys), [jid for jid, _ in items])
    ax.set_xlim(0, 100)
    ax.set_xticks([0, 25, 50, 75, 100])
    ax.set_xlabel(xlabel)
    ax.invert_yaxis()
    ax.set_title(title, loc="left")
    return fig
