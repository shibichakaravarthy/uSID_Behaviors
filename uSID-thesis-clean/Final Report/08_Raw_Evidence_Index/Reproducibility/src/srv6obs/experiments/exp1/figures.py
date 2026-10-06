"""The four Experiment 1 figures.

Each figure is drawn from an already-materialised canonical dataset; none of
them re-reads a capture or recomputes a metric.

Figure 1  one real measured execution event, shown at all five levels
Figure 2  the five-level evidence matrix, behaviour x representation x level
Figure 3  packet-level transformation inside O_P, field x behaviour
Figure 4  how the network program is represented and advanced in the packet

Figure 2 is deliberately a matrix and not a stacked bar: the five levels are
orthogonal evidence dimensions, not parts of one additive quantity, and
stacking them would invite a reader to add coverage across levels.
"""

from __future__ import annotations

import textwrap
from pathlib import Path
from typing import Any

import matplotlib
matplotlib.use("Agg")
import matplotlib.patches as mpatches  # noqa: E402
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.lines import Line2D  # noqa: E402

from srv6obs.experiments.exp1.five_level import FIGURE3_FIELDS, LEVELS
from srv6obs.experiments.exp1.projections import (
    MISSING_STATE, NA_STATE, NOT_COMPARABLE, OBSERVED, PARTIAL,
)

DPI = 300

#: One palette for every figure, colour-blind safe and legible in greyscale.
INK = "#1a1a1a"
MUTED = "#6b6b6b"
RULE = "#c8c8c8"
LEVEL_FILL = {"CP": "#dce6f1", "N": "#d8ead3", "DP": "#fdeada",
              "P": "#e8ddf0", "NW": "#fbe3e6"}
LEVEL_EDGE = {"CP": "#4a7ab5", "N": "#5a9c4a", "DP": "#d98a3a",
              "P": "#8a5fa8", "NW": "#c25563"}
STATE_FILL = {OBSERVED: "#2f6f3e", PARTIAL: "#d3a028", MISSING_STATE: "#b03a34",
              NA_STATE: "#e8e8e8"}
STATE_TEXT = {OBSERVED: "white", PARTIAL: INK, MISSING_STATE: "white", NA_STATE: MUTED}


def _style() -> None:
    plt.rcParams.update({
        "font.family": "DejaVu Sans",
        "font.size": 9,
        "axes.edgecolor": RULE,
        "axes.labelcolor": INK,
        "text.color": INK,
        "xtick.color": MUTED,
        "ytick.color": MUTED,
        "axes.titlesize": 11,
        "axes.titleweight": "bold",
        "figure.facecolor": "white",
        "savefig.facecolor": "white",
    })


def _save(figure: plt.Figure, path: Path) -> list[Path]:
    """Write the figure as raster and as vector; a thesis needs both."""
    path.parent.mkdir(parents=True, exist_ok=True)
    written = []
    for target in (path, path.with_suffix(".pdf")):
        figure.savefig(target, dpi=DPI, bbox_inches="tight")
        written.append(target)
    plt.close(figure)
    return written


# ---------------------------------------------------------------------------
# Figure 1 — one real five-level execution event
# ---------------------------------------------------------------------------

def select_example_event(events: list[dict[str, Any]]) -> dict[str, Any] | None:
    """One real, fully-evidenced measured event; Classic End.X is preferred.

    Nothing here is constructed: the returned row is a measurement, and the
    figure prints its stored values.
    """
    def complete(row: dict[str, Any]) -> bool:
        return all(row[f"q_{level}"] in (1, "NA") for level in LEVELS) and \
            sum(row[f"q_{level}"] == 1 for level in LEVELS) >= 4

    for behaviour, representation in (("End.X", "classic"), ("End", "classic"),
                                      ("End.X", "usid"), ("End", "usid")):
        for row in events:
            if (row["behaviour"] == behaviour and row["representation"] == representation
                    and complete(row) and row["nw_next_node"]):
                return row
    return next((row for row in events if complete(row)), None)


def _pair(label: str, before: Any, after: Any, width: int = 34) -> list[str]:
    """A before/after pair, on one line if it fits and two if it does not."""
    def show(value: Any) -> str:
        return "not observed" if value in ("", None) else str(value)

    one = f"{label}:  {show(before)}  {'=' if before == after else '->'}  {show(after)}"
    if len(one) <= width:
        return [one]
    return [f"{label}:", f"   {show(before)}", f"   {'=' if before == after else '->'} {show(after)}"]


def _panel_lines(row: dict[str, Any]) -> list[tuple[str, str, list[str]]]:
    """``(level, question, lines)`` for the selected event's actual values."""
    def show(value: Any) -> str:
        return "not observed" if value in ("", None) else str(value)

    packet: list[str] = []
    for label, before, after in (
        ("DA", row["before_ipv6_destination"], row["after_ipv6_destination"]),
        ("SL", row["before_segments_left"], row["after_segments_left"]),
        ("HL", row["before_hop_limit"], row["after_hop_limit"]),
        ("length", row["before_packet_length"], row["after_packet_length"]),
        ("carrier", row["before_usid_carrier"], row["after_usid_carrier"]),
        ("active uSID", row["before_active_microsid"], row["after_active_microsid"]),
    ):
        if before in ("", None) and after in ("", None):
            continue
        packet += _pair(label, before, after)
    packet.append(f"STC = {row['STC']}")
    packet.append(f"PTD = {row['PTD']:.3f}" if isinstance(row["PTD"], float)
                  else "PTD undefined (boundary)")

    return [
        ("CP", "What programmed state was externally available at this node?", [
            f"SID = {show(row['cp_local_sid'])}",
            f"action = {show(row['cp_installed_action'])}",
            f"next hop = {show(row['cp_next_hop'])}",
            f"out interface = {show(row['cp_output_interface'])}",
            f"table / VRF = {show(row['cp_table_or_vrf'])}",
        ]),
        ("N", "Where was the packet transformation localized?", [
            f"{show(row['ingress_interface'])} -> {row['node']} -> "
            f"{show(row['egress_interface'])}",
            f"in  frame {show(row['ingress_frame'])}",
            f"    {Path(str(row['ingress_capture'])).name}",
            f"out frame {show(row['egress_frame'])}",
            f"    {Path(str(row['egress_capture'])).name}",
            f"{str(row['ingress_timestamp'])[11:23]} <",
            f"{str(row['egress_timestamp'])[11:23]}",
        ]),
        ("DP", "What forwarding context existed for this transition?", [
            f"action = {show(row['dp_forwarding_action'])}",
            f"next hop = {show(row['dp_next_hop'])}",
            f"egress = {show(row['dp_output_interface'])}",
            "evidence type =",
            f"   {row['dp_evidence_type']}",
            "per-packet counter = false",
        ]),
        ("P", "What externally observable packet state changed?", packet),
        ("NW", "What happened next to the same correlated packet?", [
            f"next node = {show(row['nw_next_node'])}",
            f"  ({show(row['nw_next_behaviour']) or 'transit'})",
            f"next interface = {show(row['nw_next_interface'])}",
            f"class = {row['nw_network_effect_class']}",
            "observed suffix =",
        ] + textwrap.wrap(show(row["nw_observed_path_suffix"]), 30,
                          initial_indent="   ", subsequent_indent="   ")[:3]),
    ]


def figure_one(row: dict[str, Any], output: Path) -> Path:
    """Five complementary operational observations of ONE correlated event."""
    _style()
    panels = _panel_lines(row)
    deepest = max(len(lines) for _, _, lines in panels)

    figure = plt.figure(figsize=(14.4, 3.1 + 0.30 * deepest))
    axis = figure.add_axes((0, 0, 1, 1))
    axis.set_xlim(0, 100)
    axis.set_ylim(0, 100)
    axis.axis("off")

    axis.text(1.6, 95.5, f"One correlated SRv6 execution event — "
                         f"{row['behaviour']} at {row['node']} ({row['representation']})",
              fontsize=13, fontweight="bold", va="top")
    axis.text(1.6, 90.0,
              f"{row['experiment_id']}  ·  {row['policy_id']}  ·  program step "
              f"{row['program_step']}  ·  PacketID {row['packet_id']}",
              fontsize=8.5, color=MUTED, family="monospace", va="top")

    width, gap = 18.4, 1.4
    left = 1.6
    top = 84.0
    # The panel floor follows the deepest panel's content, so a short event does
    # not print half a page of empty box.
    deepest_question = max(len(textwrap.wrap(q, 30)) for _, q, _ in panels)
    bottom = max(26.0, top - 12.0 - deepest_question * 3.4 - deepest * 3.9 + 1.0)
    bottom = min(bottom, 60.0)
    for index, (level, question, lines) in enumerate(panels):
        x = left + index * (width + gap)
        axis.add_patch(mpatches.FancyBboxPatch(
            (x, bottom), width, top - bottom,
            boxstyle="round,pad=0.3,rounding_size=1.0",
            linewidth=1.3, edgecolor=LEVEL_EDGE[level], facecolor=LEVEL_FILL[level]))
        axis.text(x + width / 2, top - 2.0, f"O_{level}", ha="center", va="top",
                  fontsize=12.5, fontweight="bold", color=LEVEL_EDGE[level])
        wrapped = textwrap.wrap(question, 30)
        for line_index, line in enumerate(wrapped):
            axis.text(x + width / 2, top - 9.0 - line_index * 3.4, line, ha="center",
                      va="top", fontsize=7.0, color=MUTED, style="italic")
        body = top - 12.0 - len(wrapped) * 3.4
        for line_index, line in enumerate(lines):
            axis.text(x + 1.0, body - line_index * 3.9, line, ha="left", va="top",
                      fontsize=7.2, family="monospace", color=INK)
        if index < len(panels) - 1:
            axis.annotate("", xy=(x + width + gap - 0.1, (top + bottom) / 2),
                          xytext=(x + width + 0.1, (top + bottom) / 2),
                          arrowprops=dict(arrowstyle="-|>", color=MUTED, lw=1.1))

    axis.add_patch(mpatches.FancyBboxPatch(
        (1.6, 8.0), 96.8, 14.0, boxstyle="round,pad=0.25,rounding_size=0.8",
        linewidth=0.9, edgecolor=RULE, facecolor="#fafafa"))
    axis.text(3.0, 19.8,
              "These five levels are COMPLEMENTARY OBSERVATIONS of one event, not a "
              "causal pipeline. The arrows order the reading, not the mechanism.",
              fontsize=8.4, fontweight="bold", va="top")
    axis.text(3.0, 15.6,
              "O_CP and O_DP are externally captured state: they describe the forwarding "
              "decision a packet of this shape would match here, never that this packet "
              "matched it.",
              fontsize=7.7, color=MUTED, va="top")
    axis.text(3.0, 12.0,
              "O_N localizes the transformation, O_P measures it, and O_NW is an "
              "independent later observation of the same PacketID.",
              fontsize=7.7, color=MUTED, va="top")
    axis.text(1.6, 4.0,
              "Figure 1. Five complementary operational observations associated with one "
              "correlated SRv6 execution event.",
              fontsize=8.4, style="italic", va="top")
    return _save(figure, output)


# ---------------------------------------------------------------------------
# Figure 2 — five-level behaviour matrix
# ---------------------------------------------------------------------------

def figure_two(coverage: list[dict[str, Any]], output: Path) -> Path:
    """Evidence coverage per behaviour x representation, across the five levels."""
    _style()
    rows = list(coverage)
    height = max(4.2, 0.52 * len(rows) + 2.6)
    figure, axis = plt.subplots(figsize=(9.6, height))
    axis.set_xlim(0, len(LEVELS))
    axis.set_ylim(0, len(rows))
    axis.invert_yaxis()

    for y, record in enumerate(rows):
        for x, level in enumerate(LEVELS):
            state = record[f"O_{level}_state"]
            axis.add_patch(mpatches.Rectangle(
                (x + 0.04, y + 0.06), 0.92, 0.88,
                facecolor=STATE_FILL[state], edgecolor="white", linewidth=1.4))
            if state == NA_STATE:
                # An empty group is not the same claim as a level that is
                # scientifically inapplicable; say which one this is.
                label = "no runs" if record["N_events"] == 0 else "N/A"
            else:
                label = f"{record[f'O_{level}_satisfied']}/{record[f'O_{level}_applicable']}"
            axis.text(x + 0.5, y + 0.42, label, ha="center", va="center",
                      fontsize=8.2, fontweight="bold", color=STATE_TEXT[state])
            ratio = record[f"O_{level}_coverage"]
            if ratio is not None:
                axis.text(x + 0.5, y + 0.72, f"{ratio * 100:.0f}%", ha="center",
                          va="center", fontsize=7.0, color=STATE_TEXT[state])

    axis.set_xticks([x + 0.5 for x in range(len(LEVELS))])
    axis.set_xticklabels([f"O_{level}" for level in LEVELS], fontsize=10,
                         fontweight="bold", color=INK)
    axis.xaxis.set_ticks_position("top")
    axis.set_yticks([y + 0.5 for y in range(len(rows))])
    axis.set_yticklabels(
        [f"{r['behaviour']}  ·  {r['representation']}" for r in rows], fontsize=9)
    for spine in axis.spines.values():
        spine.set_visible(False)
    axis.tick_params(length=0)

    axis.set_title("Five-level evidence coverage per behaviour and representation",
                   pad=26)
    legend = [mpatches.Patch(facecolor=STATE_FILL[s], label=s)
              for s in (OBSERVED, PARTIAL, MISSING_STATE, NA_STATE)]
    axis.legend(handles=legend, loc="upper center", bbox_to_anchor=(0.5, -0.02),
                ncol=4, frameon=False, fontsize=8.5)
    figure.text(0.02, 0.005,
                "Figure 2. Evidence coverage as N satisfied / N eligible per observation "
                "level. The five levels are orthogonal evidence dimensions and are never "
                "summed;\nN/A marks a level that is scientifically not applicable, which "
                "is not the same as evidence that is missing.",
                fontsize=7.6, style="italic", va="top")
    figure.subplots_adjust(bottom=0.16)
    return _save(figure, output)


# ---------------------------------------------------------------------------
# Figure 3 — packet transformation inside O_P
# ---------------------------------------------------------------------------

def figure_three(transformation: list[dict[str, Any]], output: Path) -> Path:
    """Behaviour-to-field transformation heatmap, inside O_P only."""
    _style()
    columns = list(dict.fromkeys(
        (r["behaviour"], r["representation"]) for r in transformation))
    fields = [label for _, label in FIGURE3_FIELDS]
    index = {(r["field"], r["behaviour"], r["representation"]): r for r in transformation}

    figure, axis = plt.subplots(figsize=(1.05 * len(columns) + 4.4,
                                         0.46 * len(fields) + 3.0))
    axis.set_xlim(0, len(columns))
    axis.set_ylim(0, len(fields))
    axis.invert_yaxis()
    colours = plt.get_cmap("YlGnBu")

    for y, field in enumerate(fields):
        for x, (behaviour, representation) in enumerate(columns):
            record = index.get((field, behaviour, representation))
            state = record["state"] if record else NA_STATE
            rate = record["change_rate"] if record else None
            if state == "COMPARABLE" and rate is not None:
                fill = colours(0.08 + 0.82 * rate)
                text = f"{rate * 100:.0f}%"
                colour = "white" if rate > 0.55 else INK
            elif state == NOT_COMPARABLE:
                fill, text, colour = "#efe4d4", "n.c.", "#8a6a3a"
            elif state == NA_STATE:
                fill, text, colour = "#f4f4f4", "—", MUTED
            else:
                fill, text, colour = "#e6e6ec", "n.o.", MUTED
            axis.add_patch(mpatches.Rectangle(
                (x + 0.03, y + 0.06), 0.94, 0.88,
                facecolor=fill, edgecolor="white", linewidth=1.1))
            axis.text(x + 0.5, y + 0.5, text, ha="center", va="center",
                      fontsize=7.6, fontweight="bold", color=colour)

    axis.set_xticks([x + 0.5 for x in range(len(columns))])
    axis.set_xticklabels([f"{b}\n{r}" for b, r in columns], fontsize=8)
    axis.xaxis.set_ticks_position("top")
    axis.set_yticks([y + 0.5 for y in range(len(fields))])
    axis.set_yticklabels(fields, fontsize=8.5)
    for spine in axis.spines.values():
        spine.set_visible(False)
    axis.tick_params(length=0)
    axis.set_title("O_P — externally visible packet-state transformation", pad=34)

    legend = [
        mpatches.Patch(facecolor=colours(0.85), label="% of comparable executions changed"),
        mpatches.Patch(facecolor="#efe4d4", label="n.c.  NOT COMPARABLE (header boundary)"),
        mpatches.Patch(facecolor="#e6e6ec", label="n.o.  NOT OBSERVABLE (field absent both sides)"),
        mpatches.Patch(facecolor="#f4f4f4", label="—  no event of this kind in the corpus"),
    ]
    axis.legend(handles=legend, loc="upper center", bbox_to_anchor=(0.5, -0.03),
                ncol=2, frameon=False, fontsize=7.8)
    figure.text(0.02, 0.005,
                "Figure 3. Changed comparable executions / comparable executions, per "
                "packet field. A 0% cell is a field that was comparable and did not change;\n"
                "it is distinct from a field that could not be compared across a header "
                "boundary, and from one that neither side carried.",
                fontsize=7.6, style="italic", va="top")
    figure.subplots_adjust(bottom=0.20)
    return _save(figure, output)


# ---------------------------------------------------------------------------
# Figure 4 — program evolution
# ---------------------------------------------------------------------------

def figure_four(trace: list[dict[str, Any]], policy_id: str, output: Path) -> Path:
    """How the network program is represented and advanced, Classic vs uSID."""
    _style()
    panels = [(representation, [r for r in trace if r["representation"] == representation])
              for representation in ("classic", "usid")]
    widest = max((len(rows) for _, rows in panels), default=1)
    figure, axes = plt.subplots(2, 1, figsize=(2.55 * max(widest, 3) + 1.6, 8.2))

    for axis, (representation, rows) in zip(axes, panels):
        axis.set_xlim(0, max(len(rows), 1))
        axis.set_ylim(0, 10)
        axis.axis("off")
        axis.set_title(f"{policy_id} — {representation}", loc="left", pad=8)
        if not rows:
            axis.text(0.5, 5, "no observed program for this representation in the "
                              "admitted corpus", fontsize=9, color=MUTED,
                      style="italic", va="center")
            continue
        for x, step in enumerate(rows):
            fill = LEVEL_FILL["P"] if representation == "usid" else LEVEL_FILL["CP"]
            edge = LEVEL_EDGE["P"] if representation == "usid" else LEVEL_EDGE["CP"]
            axis.add_patch(mpatches.FancyBboxPatch(
                (x + 0.06, 1.4), 0.88, 7.4,
                boxstyle="round,pad=0.06,rounding_size=0.06",
                linewidth=1.2, edgecolor=edge, facecolor=fill))
            axis.text(x + 0.5, 8.3, f"step {step['program_step']}", ha="center",
                      fontsize=7.4, color=MUTED)
            axis.text(x + 0.5, 7.5, step["node"], ha="center", fontsize=11,
                      fontweight="bold")
            axis.text(x + 0.5, 6.7, step["behaviour"], ha="center", fontsize=9,
                      color=edge, fontweight="bold")

            if representation == "classic":
                lines = [
                    ("DA", step["DA_before"], step["DA_after"]),
                    ("SL", step["segments_left_before"], step["segments_left_after"]),
                ]
            else:
                lines = [
                    ("DA/carrier", step["usid_carrier_before"] or step["DA_before"],
                     step["usid_carrier_after"] or step["DA_after"]),
                    ("active uSID", step["active_microsid_before"],
                     step["active_microsid_after"]),
                    ("position", step["microsid_position_before"],
                     step["microsid_position_after"]),
                    ("remaining", step["remaining_microsids_before"],
                     step["remaining_microsids_after"]),
                    ("SL", step["segments_left_before"], step["segments_left_after"]),
                ]
            y = 5.7
            for label, before, after in lines:
                if before in ("", None) and after in ("", None):
                    # Written only where the field exists in this encoding; an
                    # absent field is never drawn as a zero.
                    axis.text(x + 0.12, y, f"{label}: not present", fontsize=6.6,
                              color=MUTED, family="monospace", style="italic")
                    y -= 0.86
                    continue
                axis.text(x + 0.12, y, f"{label}", fontsize=6.8, color=MUTED,
                          family="monospace")
                axis.text(x + 0.12, y - 0.42, f"  {_short(before)}", fontsize=6.6,
                          family="monospace")
                axis.text(x + 0.12, y - 0.84, f"→ {_short(after)}", fontsize=6.6,
                          family="monospace", fontweight="bold")
                y -= 1.42
            if x < len(rows) - 1:
                axis.annotate("", xy=(x + 1.04, 5.0), xytext=(x + 0.96, 5.0),
                              arrowprops=dict(arrowstyle="-|>", color=MUTED, lw=1.1))

    figure.suptitle("How the network program is represented and advanced in the packet",
                    fontsize=12, fontweight="bold", y=0.985)
    figure.text(0.01, 0.005,
                "Figure 4. Observed program order for one policy under both encodings, "
                "from the measured per-node packet state. Fields an encoding does not "
                "carry are\nmarked 'not present' rather than shown as zero.",
                fontsize=7.6, style="italic", va="top")
    figure.tight_layout(rect=(0, 0.04, 1, 0.965))
    return _save(figure, output)


def _short(value: Any, width: int = 26) -> str:
    if value in ("", None):
        return "not observed"
    text = str(value)
    return text if len(text) <= width else text[:width - 1] + "…"
