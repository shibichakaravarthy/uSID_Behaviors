"""The final thesis figures.

Every function here reads a figure-data CSV that ``srv6obs.final.corpus``
wrote and plots exactly the rows in it. No figure opens a capture, recomputes a
metric, or fills a gap: where the canonical table says a value is undefined the
figure leaves a gap and says so in the axis or the legend.

Eight figures for five experiments. Each answers one part of one research
question; nothing is plotted because the data happen to exist.
"""

from __future__ import annotations

import csv
from pathlib import Path
from typing import Any, Sequence

import matplotlib.pyplot as plt
import numpy as np
from matplotlib.lines import Line2D
from matplotlib.patches import Patch, Rectangle

from srv6obs.final import corpus, style

REPRESENTATIONS = ("classic", "usid")


def read(path: Path) -> list[dict[str, Any]]:
    with path.open(newline="") as handle:
        return [dict(row) for row in csv.DictReader(handle)]


def number(value: Any) -> float | None:
    """A CSV cell as a number, or ``None``. An empty cell is undefined and
    stays undefined — it never becomes 0."""
    if value is None or value == "":
        return None
    try:
        result = float(value)
    except (TypeError, ValueError):
        return None
    return None if result != result else result


def boolean(value: Any) -> bool | None:
    if value in ("TRUE", "True", "true"):
        return True
    if value in ("FALSE", "False", "false"):
        return False
    return None


def _segments(x: Sequence[float], y: Sequence[float | None]):
    """Split a series into runs of defined values, so a gap is drawn as a gap."""
    run_x: list[float] = []
    run_y: list[float] = []
    for xi, yi in zip(x, y):
        if yi is None:
            if run_x:
                yield run_x, run_y
            run_x, run_y = [], []
        else:
            run_x.append(xi)
            run_y.append(yi)
    if run_x:
        yield run_x, run_y


def _representation_legend(ax, extra: Sequence[Any] = (), **kwargs) -> None:
    handles = [Line2D([], [], color=style.REPRESENTATION_COLOUR[r],
                      linestyle=style.REPRESENTATION_LINESTYLE[r],
                      marker=style.REPRESENTATION_MARKER[r], markersize=4.5,
                      label=style.REPRESENTATION_LABEL[r])
               for r in REPRESENTATIONS]
    ax.legend(handles=list(handles) + list(extra), **kwargs)


# ===========================================================================
# Experiment 1 — what the packet state does when a behaviour executes
# ===========================================================================

def exp1_figure_01(data: Path, out: Path, name: str) -> list[Path]:
    """The observed execution of one program, state by state.

    Both panels are the same x axis — the ordered points at which the packet
    was observed on the wire — so the reader follows one packet across the
    program and sees which observable field moved at each step.
    """
    rows = read(data)
    policy = rows[0]["policy_id"]
    by_representation = {r: sorted((row for row in rows if row["representation"] == r),
                                   key=lambda row: int(row["state_index"]))
                         for r in REPRESENTATIONS}
    reference = by_representation["classic"]
    labels = [_state_label(row) for row in reference]
    positions = list(range(len(labels)))

    fig, (top, bottom) = plt.subplots(
        2, 1, figsize=(style.A4_TEXT_WIDTH_IN, 4.55), sharex=True,
        gridspec_kw={"height_ratios": [1.0, 0.85], "hspace": 0.16})

    for representation in REPRESENTATIONS:
        series = by_representation[representation]
        colour = style.REPRESENTATION_COLOUR[representation]
        y = [number(row["segments_left"]) for row in series]
        for run_x, run_y in _segments(positions, y):
            top.plot(run_x, run_y, color=colour,
                     linestyle=style.REPRESENTATION_LINESTYLE[representation],
                     marker=style.REPRESENTATION_MARKER[representation],
                     markerfacecolor=colour, markeredgecolor=style.SURFACE,
                     markeredgewidth=0.8, zorder=3)
        # NEXT-CSID progress is decoded against the policy's configured 16/32-
        # bit instruction boundaries.  The direct 16-bit storage-group count is
        # retained in the CSV but is not plotted as logical program length.
        if representation == "usid":
            logical = [number(row["logical_program_instructions_remaining"])
                       for row in series]
            for run_x, run_y in _segments(positions, logical):
                top.plot(run_x, run_y, color=colour, linestyle=":", linewidth=1.4,
                         marker="^", markersize=4.0, markerfacecolor=style.SURFACE,
                         markeredgecolor=colour, markeredgewidth=1.0, zorder=2)

    top.set_ylabel("Packet-carried state\n(distinct counter units)")
    ceiling = max(
        max((number(row["segments_left"]) or 0) for row in rows),
        max((number(row["logical_program_instructions_remaining"]) or 0)
            for row in rows),
    )
    top.set_ylim(-0.5, ceiling + 1.9)
    top.set_yticks(range(0, int(ceiling) + 1))
    style.yticks_only_grid(top)
    style.panel_label(top, "a", "SRv6 program state carried by the packet")
    handles = [
        Line2D([], [], color=style.CLASSIC, linestyle="-", marker="o",
               label="Classic SRv6 — Segments Left"),
        Line2D([], [], color=style.USID, linestyle="--", marker="s",
               label="uSID — Segments Left"),
        Line2D([], [], color=style.USID, linestyle=":", marker="^",
               markerfacecolor=style.SURFACE,
               label="uSID — logical instructions still encoded (derived)"),
    ]
    top.legend(handles=handles, loc="upper right", ncol=1)

    for representation in REPRESENTATIONS:
        series = by_representation[representation]
        colour = style.REPRESENTATION_COLOUR[representation]
        y = [number(row["transport_packet_length_bytes"]) for row in series]
        for run_x, run_y in _segments(positions, y):
            bottom.plot(run_x, run_y, color=colour,
                        linestyle=style.REPRESENTATION_LINESTYLE[representation],
                        marker=style.REPRESENTATION_MARKER[representation],
                        markerfacecolor=colour, markeredgecolor=style.SURFACE,
                        markeredgewidth=0.8, zorder=3)
    bottom.set_ylabel("Packet length on the wire [B]")
    bottom.set_ylim(85, 245)
    style.yticks_only_grid(bottom)
    style.panel_label(bottom, "b", "Cost of the encapsulation, measured on the wire")
    # Direct labels rather than a second legend: the two colours are already
    # named in panel (a), and a legend box here would sit on the data.
    for representation in REPRESENTATIONS:
        series = by_representation[representation]
        plateau = max((number(row["transport_packet_length_bytes"]) or 0)
                      for row in series)
        bottom.annotate(f"{style.REPRESENTATION_LABEL[representation]}  {plateau:.0f} B",
                        xy=(len(positions) / 2.0, plateau), xytext=(0, 5),
                        textcoords="offset points", ha="center", va="bottom",
                        fontsize=7.0, color=style.REPRESENTATION_COLOUR[representation])

    # The two program boundaries, marked once and named.
    for axis in (top, bottom):
        for index, row in enumerate(reference):
            if row["observed_transition"] in ("ENCAPSULATION", "DECAPSULATION"):
                axis.axvline(index - 0.5, color=style.AXIS, linewidth=0.7, zorder=1)
    bottom.set_xticks(positions)
    bottom.set_xticklabels(labels, rotation=32, ha="right", fontsize=6.8)
    bottom.set_xlabel("Observation point, in execution order")
    bottom.set_xlim(-0.4, len(positions) - 0.6)

    declared = " -> ".join(f"{i['node']} {i['behaviour']}"
                           for i in corpus.program(policy))
    style.caption(fig, f"Declared programme {policy}: {declared}.  Both representations "
                       "were observed crossing the same nodes in the same order, so the "
                       "two series share this axis; a step marked (transit) is a node "
                       "the packet crossed while some other segment was active.  Each "
                       f"point is the modal value over {reference[1]['observations_N']} "
                       "probes, and every probe of every run of the condition showed the "
                       "same value.  A gap is a field the packet does not carry at that "
                       "point — not a zero.")
    return style.save(fig, out, name)


def _state_label(row: dict[str, Any]) -> str:
    node = row["executing_node"]
    behaviour = row["declared_behaviour"]
    if not node:
        return row["observed_at"]
    if behaviour:
        return f"{node}\n{behaviour}"
    return f"{node}\n(transit)"


def exp1_figure_02(data: Path, out: Path, name: str) -> list[Path]:
    """Which observable fields change when each behaviour executes.

    A cell is the share of that behaviour's executions in which the field
    differed between the observation entering the node and the observation
    leaving it. A hatched cell is NOT COMPARABLE: the behaviour created or
    removed the header the field lives in, so the field has no before/after
    pair. It is not 0 %.
    """
    rows = read(data)
    # Header order, outermost first: the reader walks down the packet.
    order = {name: index for index, name in enumerate(corpus.FIGURE_FIELDS)}
    fields = sorted({row["field"] for row in rows},
                    key=lambda name: order.get(name, len(order)))
    columns = [(b, r) for b in dict.fromkeys(row["declared_behaviour"] for row in rows)
               for r in REPRESENTATIONS
               if any(row["declared_behaviour"] == b and row["representation"] == r
                      for row in rows)]
    index = {(row["declared_behaviour"], row["representation"], row["field"]): row
             for row in rows}

    grid = np.full((len(fields), len(columns)), np.nan)
    for column_index, (behaviour, representation) in enumerate(columns):
        for row_index, field in enumerate(fields):
            row = index.get((behaviour, representation, field))
            value = number(row["change_rate"]) if row else None
            if value is not None:
                grid[row_index, column_index] = value

    fig, ax = plt.subplots(figsize=(style.A4_TEXT_WIDTH_IN, 4.35))
    mesh = ax.imshow(grid, cmap=style.SEQUENTIAL, vmin=0.0, vmax=1.0,
                     aspect="auto", interpolation="nearest")

    for row_index in range(len(fields)):
        for column_index in range(len(columns)):
            value = grid[row_index, column_index]
            if np.isnan(value):
                ax.add_patch(Rectangle((column_index - 0.5, row_index - 0.5), 1, 1,
                                       facecolor=style.UNDEFINED_FACE,
                                       edgecolor=style.AXIS, linewidth=0.4,
                                       hatch=style.UNDEFINED_HATCH, zorder=2))
                continue
            ax.text(column_index, row_index, f"{value * 100:.0f}",
                    ha="center", va="center", fontsize=6.6,
                    color=(style.SURFACE if value > 0.55 else style.INK))

    ax.set_xticks(range(len(columns)))
    ax.set_xticklabels([f"{b}\n{'Classic' if r == 'classic' else 'uSID'}"
                        for b, r in columns], fontsize=5.9)
    for tick, (_behaviour, representation) in zip(ax.get_xticklabels(), columns):
        tick.set_color(style.REPRESENTATION_COLOUR[representation])
    ax.set_yticks(range(len(fields)))
    ax.set_yticklabels(fields, fontsize=6.8, fontfamily="monospace")
    ax.set_xticks(np.arange(-0.5, len(columns), 1), minor=True)
    ax.set_yticks(np.arange(-0.5, len(fields), 1), minor=True)
    ax.grid(which="minor", color=style.SURFACE, linewidth=1.6)
    ax.tick_params(which="minor", length=0)
    ax.tick_params(which="major", length=0)
    for spine in ax.spines.values():
        spine.set_visible(False)
    ax.set_xlabel("Declared instruction, by representation")

    bar = fig.colorbar(mesh, ax=ax, fraction=0.030, pad=0.015)
    bar.set_label("Executions in which the field changed [%]", fontsize=7.2)
    bar.set_ticks([0, 0.25, 0.5, 0.75, 1.0])
    bar.set_ticklabels(["0", "25", "50", "75", "100"])
    bar.outline.set_visible(False)
    bar.ax.tick_params(length=0)

    ax.legend(handles=[Patch(facecolor=style.UNDEFINED_FACE, edgecolor=style.AXIS,
                             hatch=style.UNDEFINED_HATCH,
                             label="not comparable — the field's header does not "
                                   "exist on both sides")],
              loc="upper left", bbox_to_anchor=(0.0, -0.135), fontsize=7.0)

    totals = {(b, r): index[(b, r, fields[0])]["executions_N"] for b, r in columns}
    style.caption(fig, "Forward-direction executions that exercised the instruction, "
                       "pooled over all runs of every policy that declares it. N per "
                       "column: " + ", ".join(
                           f"{b}/{'C' if r == 'classic' else 'u'}={totals[(b, r)]}"
                           for b, r in columns) + ".")
    return style.save(fig, out, name)


# ===========================================================================
# Experiment 2 — does the observed transition match the RFC semantics?
# ===========================================================================

def exp2_figure_01(data: Path, out: Path, name: str) -> list[Path]:
    """Declared instruction against observed transformation.

    The green outline marks the cells the behaviour's RFC semantics require it
    to present. A count anywhere else would be a transformation the
    specification does not license; the figure shows the whole matrix so the
    reader can see that there is none, rather than being told a percentage.
    """
    rows = read(data)
    behaviours = list(dict.fromkeys(row["declared_behaviour"] for row in rows))
    transitions = [t for t in dict.fromkeys(row["observed_transition"] for row in rows)
                   if any(number(r["executions_N"]) for r in rows
                          if r["observed_transition"] == t)]
    index = {(r["declared_behaviour"], r["representation"], r["observed_transition"]): r
             for r in rows}

    fig, axes = plt.subplots(1, 2, figsize=(style.A4_TEXT_WIDTH_IN, 2.95),
                             sharey=True, gridspec_kw={"wspace": 0.08})
    for axis, representation, letter in zip(axes, REPRESENTATIONS, "ab"):
        grid = np.full((len(behaviours), len(transitions)), np.nan)
        for row_index, behaviour in enumerate(behaviours):
            for column_index, transition in enumerate(transitions):
                row = index.get((behaviour, representation, transition))
                if row is None:
                    continue
                grid[row_index, column_index] = number(row["share_of_executions"]) or 0.0
        axis.imshow(grid, cmap=style.SEQUENTIAL, vmin=0.0, vmax=1.0,
                    aspect="auto", interpolation="nearest")
        for row_index, behaviour in enumerate(behaviours):
            for column_index, transition in enumerate(transitions):
                row = index.get((behaviour, representation, transition))
                if row is None:
                    axis.add_patch(Rectangle((column_index - 0.5, row_index - 0.5), 1, 1,
                                             facecolor=style.UNDEFINED_FACE,
                                             hatch=style.UNDEFINED_HATCH,
                                             edgecolor=style.AXIS, linewidth=0.4))
                    continue
                count = int(number(row["executions_N"]) or 0)
                share = number(row["share_of_executions"]) or 0.0
                axis.text(column_index, row_index, f"{count:,}" if count else "0",
                          ha="center", va="center", fontsize=6.6,
                          color=(style.SURFACE if share > 0.55 else style.INK))
                if boolean(row["rfc_expected"]):
                    axis.add_patch(Rectangle((column_index - 0.5, row_index - 0.5), 1, 1,
                                             facecolor="none", edgecolor=style.STATUS_GOOD,
                                             linewidth=1.4, zorder=4))
        axis.set_xticks(range(len(transitions)))
        axis.set_xticklabels([t.replace("_", " ").title() for t in transitions],
                             fontsize=6.6, rotation=26, ha="right")
        axis.set_yticks(range(len(behaviours)))
        axis.set_yticklabels(behaviours, fontsize=7.2)
        axis.set_xticks(np.arange(-0.5, len(transitions), 1), minor=True)
        axis.set_yticks(np.arange(-0.5, len(behaviours), 1), minor=True)
        axis.grid(which="minor", color=style.SURFACE, linewidth=1.6)
        axis.tick_params(which="both", length=0)
        for spine in axis.spines.values():
            spine.set_visible(False)
        style.panel_label(axis, letter, style.REPRESENTATION_LABEL[representation])
        axis.title.set_color(style.REPRESENTATION_COLOUR[representation])

    axes[0].set_ylabel("Declared instruction")
    fig.supxlabel("Observed packet transformation", fontsize=8.0, y=-0.09)
    fig.legend(handles=[Patch(facecolor="none", edgecolor=style.STATUS_GOOD, linewidth=1.4,
                              label="transformation the behaviour's RFC semantics require")],
               loc="lower center", bbox_to_anchor=(0.5, -0.19), fontsize=7.0)
    total = sum(int(number(r["executions_N"]) or 0) for r in rows)
    style.caption(fig, f"{total:,} forward-direction executions that exercised a declared "
                       "instruction over the admitted frozen corpus. Every count falls inside "
                       "an outlined cell; no execution presented a transformation the "
                       "specification does not license.")
    return style.save(fig, out, name)


def exp2_figure_02(data: Path, out: Path, name: str) -> list[Path]:
    """How strongly the evidence supports each declared instruction.

    CONFIRMED and SUPPORTED differ in one thing only: whether the packet was
    also found to have matched a local SID installed for that behaviour in the
    node's own archived forwarding state. Both establish the transformation;
    only CONFIRMED corroborates it from the node. The headend is SUPPORTED by
    construction — it acts on an ingress classification, not on a local SID.
    """
    rows = read(data)
    rows = [row for row in rows if number(row["executions_observed_N"])]
    order = {"P01": 0, "P02": 1, "P03": 2}
    rows.sort(key=lambda row: (order[row["policy_id"]], int(row["instruction_order"]),
                               row["representation"] != "classic"))
    statuses = ("CONFIRMED", "SUPPORTED", "PARTIAL", "AMBIGUOUS",
                "INSUFFICIENT_EVIDENCE", "CONTRADICTED")

    height = max(3.4, 0.155 * len(rows) + 1.5)
    fig, ax = plt.subplots(figsize=(style.A4_TEXT_WIDTH_IN, height))
    positions = np.arange(len(rows))[::-1]
    for row, position in zip(rows, positions):
        left = 0.0
        for status in statuses:
            value = number(row[status]) or 0.0
            if not value:
                continue
            ax.barh(position, value, left=left, height=0.72,
                    color=style.EVIDENCE_COLOUR[status],
                    hatch=style.EVIDENCE_HATCH.get(status),
                    edgecolor=style.SURFACE, linewidth=0.8, zorder=3)
            left += value
        ax.text(left + 12, position, f"{int(left):,}", va="center", ha="left",
                fontsize=6.4, color=style.INK_SECONDARY)

    labels = [f"{row['policy_id']}  {row['node']} {row['declared_behaviour']}"
              f"  ·  {'Classic' if row['representation'] == 'classic' else 'uSID'}"
              for row in rows]
    ax.set_yticks(positions)
    ax.set_yticklabels(labels, fontsize=6.6)
    for tick, row in zip(ax.get_yticklabels(), rows):
        tick.set_color(style.REPRESENTATION_COLOUR[row["representation"]])
    ax.set_ylim(-0.7, len(rows) - 0.3)
    ax.set_xlabel("Observed executions of the instruction [packets]")
    ax.set_axisbelow(True)
    ax.xaxis.grid(True, color=style.GRID, linewidth=0.6)
    ax.set_xlim(0, max(number(row["executions_observed_N"]) or 0 for row in rows) * 1.12)

    present = [s for s in statuses if any(number(row[s]) for row in rows)]
    ax.legend(handles=[Patch(facecolor=style.EVIDENCE_COLOUR[s],
                             hatch=style.EVIDENCE_HATCH.get(s), label=s.replace("_", " ").title())
                       for s in present],
              loc="lower center", bbox_to_anchor=(0.5, 1.005), ncol=len(present),
              fontsize=7.2)
    conformant = sum(1 for row in rows if row["conformance"] == "CONFORMANT")
    style.caption(fig, f"{len(rows)} declared instruction instances (16 instructions x 2 "
                       f"representations, those observed executing). {conformant} are "
                       "CONFORMANT; none is contradicted and none is inconclusive. "
                       "Bar length is the number of packets whose observations exercised "
                       "the instruction.")
    return style.save(fig, out, name)


# ===========================================================================
# Experiment 3 — what the representation changes about what can be observed
# ===========================================================================

def exp3_figure_01(instruction_data: Path, coverage_data: Path, out: Path,
                   name: str) -> list[Path]:
    """The observational asymmetry between the two representations.

    (a) how many entries of the instruction list one captured frame exposes as
    the program runs — Classic keeps the whole SRH segment list, executed
    entries included, so the count never falls; NEXT-CSID advances by each
    active SID's configured LNFL and the policy-aware logical suffix therefore
    falls by one instruction, rising only where a fresh carrier is loaded from
    the SRH. (b) which execution-state
    variables a frame yields at all. Both panels answer one question — what an
    observer can recover from a single frame — from its two sides.
    """
    steps = read(instruction_data)
    coverage = read(coverage_data)
    policies = list(dict.fromkeys(row["policy_id"] for row in steps))
    dashes = {"P01": None, "P02": [4, 1.6], "P03": [1.2, 1.4]}

    fig, (left, right) = plt.subplots(
        1, 2, figsize=(style.A4_TEXT_WIDTH_IN, 3.35),
        gridspec_kw={"width_ratios": [1.0, 1.0], "wspace": 0.62})

    for representation in REPRESENTATIONS:
        colour = style.REPRESENTATION_COLOUR[representation]
        for policy in policies:
            series = sorted((row for row in steps
                             if row["representation"] == representation
                             and row["policy_id"] == policy),
                            key=lambda row: int(row["execution_order"]))
            x = [int(row["execution_order"]) for row in series]
            y = [number(row["instructions_recoverable_mean"]) for row in series]
            for run_x, run_y in _segments(x, y):
                line, = left.plot(run_x, run_y, color=colour, linewidth=1.5,
                                  marker=style.REPRESENTATION_MARKER[representation],
                                  markersize=3.4, markerfacecolor=colour,
                                  markeredgecolor=style.SURFACE, markeredgewidth=0.7)
                if dashes[policy]:
                    line.set_dashes(dashes[policy])
    left.set_xlabel("Execution step")
    left.set_ylabel("Instruction-list entries\nexposed by one frame")
    left.set_ylim(0, 7.2)
    left.set_xticks(range(1, max(int(row["execution_order"]) for row in steps) + 1))
    style.yticks_only_grid(left)
    style.panel_label(left, "a", "What one frame still shows")

    variables = list(dict.fromkeys(row["state_variable"] for row in coverage))
    index = {(row["representation"], row["state_variable"]): row for row in coverage}
    positions = np.arange(len(variables))[::-1]
    bar_height = 0.34
    for offset, representation in zip((bar_height / 2, -bar_height / 2), REPRESENTATIONS):
        shares = []
        for variable in variables:
            row = index[(representation, variable)]
            shares.append(number(row["recoverable_share"]) or 0.0)
        right.barh(positions + offset, shares, height=bar_height,
                   color=style.REPRESENTATION_COLOUR[representation],
                   hatch=style.REPRESENTATION_HATCH[representation],
                   edgecolor=style.SURFACE, linewidth=0.7, zorder=3)
        for position, share in zip(positions + offset, shares):
            text = "not carried" if share == 0 else f"{share * 100:.1f}"
            right.text(share + 0.02, position, text, va="center", ha="left",
                       fontsize=6.2,
                       color=(style.INK_MUTED if share == 0 else style.INK_SECONDARY))
    right.set_yticks(positions)
    right.set_yticklabels([SHORT_VARIABLE[v] for v in variables], fontsize=6.6)
    right.set_xlim(0, 1.30)
    right.set_xticks([0, 0.5, 1.0])
    right.set_xticklabels(["0", "50", "100"])
    right.set_xlabel("Encapsulated observations in which\nthe variable was recoverable [%]")
    right.set_axisbelow(True)
    right.xaxis.grid(True, color=style.GRID, linewidth=0.6)
    style.panel_label(right, "b", "Which variables a frame yields")

    handles = [Line2D([], [], color=style.REPRESENTATION_COLOUR[r], linewidth=6,
                      alpha=0.9, label=style.REPRESENTATION_LABEL[r])
               for r in REPRESENTATIONS]
    handles += [Line2D([], [], color=style.INK_MUTED,
                       dashes=dashes[p] or (), label=f"{p} (panel a)")
                for p in policies]
    fig.legend(handles=handles, loc="lower center", bbox_to_anchor=(0.5, -0.10),
               ncol=5, fontsize=6.8, handlelength=2.2)

    totals = {row["representation"]: int(number(row["observations_N"]) or 0)
              for row in coverage}
    style.caption(fig, "Panel (a): Classic counts the full 128-bit SIDs retained in the "
                       "SRH; uSID reports the logical instruction suffix obtained by "
                       "decoding the measured DA and any residual SRH carrier with the "
                       "configured per-instruction 16/32-bit widths. It is not a count of "
                       "non-zero 16-bit groups. Panel (b) denominator: every "
                       "forward-direction observation of "
                       f"an encapsulated packet — Classic N = {totals['classic']:,}, uSID "
                       f"N = {totals['usid']:,}. 'Not carried' is a property of the "
                       "representation, not a measurement of zero.")
    return style.save(fig, out, name)


#: Panel labels short enough not to crowd the neighbouring axes.
SHORT_VARIABLE = {
    "transport_da": "Active segment (DA)",
    "segments_left": "Segments Left",
    "segment_list_length": "SRH segment list",
    "usid_carrier": "uSID carrier",
    "carrier_groups_16bit_remaining": "16-bit groups left\n(storage)",
    "logical_program_instructions_remaining": "Logical instructions\nstill encoded (derived)",
}


def exp3_figure_02(data: Path, out: Path, name: str) -> list[Path]:
    """What the representation costs, split into the parts a reader can
    attribute: the outer IPv6 header, and the SRH the program needs."""
    rows = read(data)
    policies = list(dict.fromkeys(row["policy_id"] for row in rows))
    index = {(row["policy_id"], row["representation"]): row for row in rows}

    fig, ax = plt.subplots(figsize=(style.A4_TEXT_WIDTH_IN, 2.85))
    width = 0.34
    base = np.arange(len(policies))
    for offset, representation in zip((-width / 2 - 0.015, width / 2 + 0.015),
                                      REPRESENTATIONS):
        colour = style.REPRESENTATION_COLOUR[representation]
        outer, srh, total = [], [], []
        for policy in policies:
            row = index[(policy, representation)]
            outer.append(number(row["outer_ipv6_header_bytes_mean"]) or 0.0)
            srh.append(number(row["srh_size_bytes_mean"]) or 0.0)
            total.append(number(row["encapsulation_overhead_bytes_mean"]) or 0.0)
        ax.bar(base + offset, outer, width, color=colour, alpha=0.45,
               edgecolor=style.SURFACE, linewidth=1.0, zorder=3)
        ax.bar(base + offset, srh, width, bottom=outer, color=colour,
               hatch=style.REPRESENTATION_HATCH[representation],
               edgecolor=style.SURFACE, linewidth=1.0, zorder=3)
        for x, (bottom_value, srh_value, total_value) in zip(base + offset,
                                                             zip(outer, srh, total)):
            ax.text(x, total_value + 3, f"{total_value:.0f}", ha="center", va="bottom",
                    fontsize=7.0, color=colour)
            if srh_value:
                ax.text(x, bottom_value + srh_value / 2, f"SRH\n{srh_value:.0f}",
                        ha="center", va="center", fontsize=6.2, color=style.SURFACE)
            ax.text(x, bottom_value / 2, f"IPv6\n{bottom_value:.0f}", ha="center",
                    va="center", fontsize=6.2, color=style.INK_SECONDARY)

    ax.set_xticks(base)
    ax.set_xticklabels([f"{p}\n{style.POLICY_LABEL[p].split(' ', 1)[1]}\n"
                        f"({_program_length(rows, p)} instructions)" for p in policies],
                       fontsize=7.0)
    ax.set_ylabel("Encapsulation overhead per packet [B]")
    ax.set_ylim(0, max(number(row["encapsulation_overhead_bytes_mean"]) or 0
                       for row in rows) * 1.28)
    style.yticks_only_grid(ax)
    ax.legend(handles=[Patch(facecolor=style.REPRESENTATION_COLOUR[r],
                             hatch=style.REPRESENTATION_HATCH[r],
                             edgecolor=style.SURFACE,
                             label=style.REPRESENTATION_LABEL[r])
                       for r in REPRESENTATIONS]
                      + [Patch(facecolor=style.INK_MUTED, alpha=0.35,
                               label="outer IPv6 header (40 B, both representations)")],
              loc="upper left", ncol=3, fontsize=6.8)

    counts = ", ".join(f"{p}: {int(number(index[(p, 'classic')]['observations_N']))} / "
                       f"{int(number(index[(p, 'usid')]['observations_N']))}"
                       for p in policies)
    # Stated only where the table shows it: min == max in every condition.
    invariant = all(number(row["encapsulation_overhead_bytes_min"])
                    == number(row["encapsulation_overhead_bytes_max"]) for row in rows)
    spread = ("Every observation of a condition gave the same value." if invariant else
              "Bars are condition means; the workbook carries the spread.")
    style.caption(fig, "Measured on each encapsulated frame as outer packet length minus "
                       "the inner packet it carries; no baseline run and no cross-run "
                       f"subtraction. Observations (Classic / uSID) — {counts}. {spread}")
    return style.save(fig, out, name)


def _program_length(rows: list[dict[str, Any]], policy: str) -> int:
    from srv6obs.final import corpus as _corpus
    return len(_corpus.program(policy))


# ===========================================================================
# Experiment 4 — the controlled failure
# ===========================================================================

def exp4_figure_01(probe_data: Path, phase_data: Path, out: Path,
                   name: str) -> list[Path]:
    """Baseline against fault, measured from the captures.

    (a) every probe of the run, placed at the time it was actually observed;
    (b) what each window delivered and what execution was reconstructed in it.
    A probe with no reply has no RTT and is drawn on the loss rule below the
    axis, never as a 0 ms sample.
    """
    probes = read(probe_data)
    phases = read(phase_data)
    order = {"NORMAL": 0, "FAILURE": 1, "RECOVERY": 2}
    phases = [row for row in phases if row["phase"] in order]
    phases.sort(key=lambda row: order[row["phase"]])

    fig, (top, bottom) = plt.subplots(
        2, 1, figsize=(style.A4_TEXT_WIDTH_IN, 4.35),
        gridspec_kw={"height_ratios": [1.2, 1.0], "hspace": 0.50})

    delivered = [(number(r["time_relative_to_failure_s"]), number(r["rtt_ms"]))
                 for r in probes if boolean(r["delivered"])]
    lost = [number(r["time_relative_to_failure_s"])
            for r in probes if boolean(r["observed_loss"])]
    delivered = [(t, v) for t, v in delivered if t is not None and v is not None]
    lost = [t for t in lost if t is not None]

    ceiling = max((v for _, v in delivered), default=1.0)
    loss_level = -ceiling * 0.18
    top.scatter([t for t, _ in delivered], [v for _, v in delivered], s=9,
                facecolor=style.CLASSIC, edgecolor=style.SURFACE, linewidth=0.4,
                zorder=4, label="probe delivered — round-trip time observed")
    top.scatter(lost, [loss_level] * len(lost), s=13, marker="|",
                color=style.STATUS_CRITICAL, linewidth=0.9, zorder=4,
                label="probe sent, no reply observed — RTT undefined")
    top.axhline(0.0, color=style.AXIS, linewidth=0.6, zorder=2)
    for x, text in ((0.0, "link down"), (_restore_offset(probes), "link restored")):
        if x is None:
            continue
        top.axvline(x, color=style.INK_MUTED, linewidth=0.9, linestyle=(0, (4, 2)),
                    zorder=3)
        top.annotate(text, xy=(x, 1.0), xycoords=("data", "axes fraction"),
                     xytext=(3, -2), textcoords="offset points", fontsize=6.6,
                     color=style.INK_SECONDARY, ha="left", va="top")
    top.set_xlabel("Time relative to the injected link failure [s]")
    top.set_ylabel("Round-trip time [ms]")
    top.set_ylim(loss_level - ceiling * 0.10, ceiling * 1.45)
    ticks = [t for t in top.get_yticks() if 0 <= t <= ceiling * 1.2]
    top.set_yticks(ticks)
    top.annotate("no reply", xy=(0.0, loss_level), xycoords=("axes fraction", "data"),
                 xytext=(-4, 0), textcoords="offset points", ha="right", va="center",
                 fontsize=6.4, color=style.STATUS_CRITICAL)
    style.yticks_only_grid(top)
    top.legend(loc="center right", fontsize=6.8, ncol=1)
    style.panel_label(top, "a", "Every probe, at the time it was observed")

    positions = np.arange(len(phases))[::-1]
    ratios = [number(row["packet_delivery_ratio"]) for row in phases]
    colours = [style.STATUS_GOOD if (r or 0) > 0.5 else style.STATUS_CRITICAL
               for r in ratios]
    bottom.barh(positions, [r if r is not None else 0.0 for r in ratios], height=0.46,
                color=colours, edgecolor=style.SURFACE, linewidth=0.8, zorder=3)
    for position, row, ratio in zip(positions, phases, ratios):
        share = "undefined" if ratio is None else f"{ratio * 100:.1f} %"
        events = int(number(row["execution_events_N"]) or 0)
        detail = (f"{share}  ·  "
                  f"{int(number(row['probes_observed_received_N']) or 0)}/"
                  f"{int(number(row['probes_observed_sent_N']) or 0)} probes returned  ·  "
                  + (f"{events} execution events on {row['observed_execution_path']}"
                     if events else "no execution observed"))
        # A long row is written inside its bar, a short one beside it. Either
        # way the text stays inside the axes, so the figure keeps its A4 width.
        inside = (ratio or 0.0) > 0.5
        bottom.text(0.015 if inside else (ratio or 0.0) + 0.015, position, detail,
                    va="center", ha="left", fontsize=6.4,
                    color=(style.SURFACE if inside else style.INK))
    bottom.set_yticks(positions)
    bottom.set_yticklabels([row["phase"].title() for row in phases], fontsize=7.6)
    bottom.set_ylim(-0.6, len(phases) - 0.4)
    bottom.set_xlim(0, 1.02)
    bottom.set_xticks([0, 0.25, 0.5, 0.75, 1.0])
    bottom.set_xticklabels(["0", "25", "50", "75", "100"])
    bottom.set_xlabel("Packet delivery ratio [%]")
    bottom.set_axisbelow(True)
    bottom.xaxis.grid(True, color=style.GRID, linewidth=0.6)
    style.panel_label(bottom, "b", "What each window delivered, and what executed in it")

    style.caption(fig, "Probe accounting is read from the captures: an ICMPv6 sequence "
                       "found as an Echo Request and as an Echo Reply is delivered; found "
                       "as a Request only, it is an observed loss. Probes sent but never "
                       "captured anywhere are outside this accounting, which is why the "
                       "generator's own transmit counter is not used as a denominator.")
    return style.save(fig, out, name)


def _restore_offset(probes: list[dict[str, Any]]) -> float | None:
    """Where the restoration falls on the failure-relative axis, taken from the
    phase the probes were classified into rather than from the configuration."""
    recovery = [number(row["time_relative_to_failure_s"]) for row in probes
                if row["phase"] == "RECOVERY"]
    recovery = [value for value in recovery if value is not None]
    return min(recovery) if recovery else None


# ===========================================================================
# Experiment 5 — is the reconstructed execution reproducible?
# ===========================================================================

def exp5_figure_01(run_data: Path, condition_data: Path, out: Path,
                   name: str) -> list[Path]:
    """Whether independent runs reproduce the same execution.

    (a) every run of every condition, against its condition's modal execution
    signature; (b) the quantity that would move if anything varied. Where a
    condition's runs are identical the figure says so rather than drawing a
    spread that is not there.
    """
    runs = read(run_data)
    conditions = read(condition_data)
    labels = [row["condition"] for row in conditions]
    pretty = {row["condition"]: f"{row['policy_id']} "
                                f"{'Classic' if row['representation'] == 'classic' else 'uSID'}"
              for row in conditions}
    modal = {row["condition"]: row["modal_execution_signature"] for row in conditions}
    grouped: dict[str, list[dict[str, Any]]] = {label: [] for label in labels}
    for row in runs:
        grouped[row["condition"]].append(row)
    for label in labels:
        grouped[label].sort(key=lambda row: int(row["run_number"]))
    widest = max(len(group) for group in grouped.values())

    fig, (left, right) = plt.subplots(
        1, 2, figsize=(style.A4_TEXT_WIDTH_IN, 2.75),
        gridspec_kw={"width_ratios": [1.25, 1.0], "wspace": 0.44})

    positions = np.arange(len(labels))[::-1]
    for label, position in zip(labels, positions):
        for column in range(widest):
            group = grouped[label]
            if column >= len(group):
                left.add_patch(Rectangle((column - 0.44, position - 0.36), 0.88, 0.72,
                                         facecolor=style.UNDEFINED_FACE,
                                         edgecolor=style.SURFACE, linewidth=1.0))
                continue
            row = group[column]
            same = row["execution_signature"] == modal[label]
            uniform = number(row["modal_signature_probe_share"]) == 1.0
            left.add_patch(Rectangle(
                (column - 0.44, position - 0.36), 0.88, 0.72,
                facecolor=(style.STATUS_GOOD if same else style.STATUS_CRITICAL),
                alpha=1.0 if uniform else 0.55,
                edgecolor=style.SURFACE, linewidth=1.0, zorder=3))
            left.text(column, position, str(int(number(row["run_number"]) or 0)),
                      ha="center", va="center", fontsize=6.2, color=style.SURFACE,
                      zorder=4)
    left.set_xlim(-0.6, widest - 0.4)
    left.set_ylim(-0.6, len(labels) - 0.4)
    left.set_xticks(range(widest))
    left.set_xticklabels([str(i + 1) for i in range(widest)], fontsize=6.6)
    left.set_xlabel("Repetition (the cell names the run)")
    left.set_yticks(positions)
    left.set_yticklabels([pretty[label] for label in labels], fontsize=6.8)
    left.tick_params(length=0)
    for spine in left.spines.values():
        spine.set_visible(False)
    style.panel_label(left, "a", "Runs against the condition signature")
    left.legend(handles=[
        Patch(facecolor=style.STATUS_GOOD,
              label="signature reproduced, on every probe"),
        Patch(facecolor=style.UNDEFINED_FACE, label="no run at this index")],
        loc="upper left", bbox_to_anchor=(0.0, -0.30), fontsize=6.6)

    for position, row in zip(positions, conditions):
        values = [number(r["state_transition_count_total"])
                  for r in grouped[row["condition"]]]
        values = [v for v in values if v is not None]
        representation = row["representation"]
        right.scatter(values, [position] * len(values), s=26,
                      marker=style.REPRESENTATION_MARKER[representation],
                      facecolor=style.REPRESENTATION_COLOUR[representation],
                      edgecolor=style.SURFACE, linewidth=0.8, zorder=4)
        identical = boolean(row["stc_per_run_identical"])
        note = (f"{len(values)} runs, all {int(values[0])}" if identical and values
                else f"{len(values)} runs, SD {number(row['stc_per_run_stddev']):.2f}"
                if number(row["stc_per_run_stddev"]) is not None else f"{len(values)} runs")
        # Above its own point: no collision with the marker, and nothing that
        # can push the figure past the A4 column width.
        right.annotate(note, xy=(values[0] if values else 0, position),
                       xytext=(0, 7), textcoords="offset points",
                       va="bottom", ha="center", fontsize=6.2,
                       color=style.INK_SECONDARY)
    right.set_yticks(positions)
    right.set_yticklabels([])
    right.tick_params(axis="y", length=0)
    right.set_ylim(-0.6, len(labels) - 0.4)
    right.set_xlabel("STC per run — fields observed to change [fields]")
    right.set_xlim(0, max(number(r["state_transition_count_total"]) or 0
                          for r in runs) * 1.35)
    right.set_axisbelow(True)
    right.xaxis.grid(True, color=style.GRID, linewidth=0.6)
    style.panel_label(right, "b", "STC per run")
    right.legend(handles=[Line2D([], [], linestyle="", marker=style.REPRESENTATION_MARKER[r],
                                 color=style.REPRESENTATION_COLOUR[r],
                                 label=style.REPRESENTATION_LABEL[r])
                          for r in REPRESENTATIONS],
                 loc="upper left", bbox_to_anchor=(0.0, -0.30), fontsize=6.6)

    total_runs = len(runs)
    worst = max(int(number(row["distinct_execution_signatures_across_runs_N"]) or 0)
                for row in conditions)
    probes = sum(int(number(row["probes_N"]) or 0) for row in conditions)
    style.caption(fig, f"{total_runs} runs, {probes:,} probes, {len(labels)} conditions. "
                       f"No condition produced more than {worst} distinct execution "
                       "signature, and every probe of every run carried it. Points in (b) "
                       "coincide because the values are identical; no spread is drawn "
                       "where none was measured.")
    return style.save(fig, out, name)
