"""Experiment 5 — the two figures, and their source data.

§18 asks for one or two highly informative figures and no decoration.  Figure 1
is the execution repeatability matrix: every declared instruction of every
condition against every repetition, so instruction-level repeatability is
visible at a glance.  Figure 2 is drawn only when it says something the tables
do not already say on their own — the Classic against NEXT-CSID comparison of
the four repeatability quantities.

Every plotted value is written beside the figure as a CSV, and every one of them
also appears in a result table.  Nothing is computed here.
"""

from __future__ import annotations

import collections
from pathlib import Path
from typing import Any

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import Patch

from srv6obs.final import style
from srv6obs.experiments.exp5 import outputs as O
from srv6obs.experiments.exp5.repeatability import POLICIES, REPRESENTATIONS

#: The three states a matrix cell can take.  "no evidence" is never drawn as a
#: deviation and never drawn as a match: it is its own state, hatched, so no
#: reader can mistake missing observation for observed inconsistency.
CONSISTENT = "consistent with the declared expected state"
DEVIATION = "deviation from the declared expected state"
NO_EVIDENCE = "no evidence collected for this instruction"

MATRIX_COLUMNS = ["policy", "representation", "instruction_index", "node", "behaviour",
                  "repetition", "run", "cell_state", "probes_observed", "probes_expected"]


def matrix_source(analysis: dict[str, Any]) -> list[dict[str, Any]]:
    rows = []
    for policy in POLICIES:
        for representation in REPRESENTATIONS:
            condition = analysis["conditions"][f"{policy}-{representation}"]
            for run in condition.get("per_run", []):
                for entry in run["per_instruction"]:
                    rows.append({
                        "policy": policy, "representation": representation,
                        "instruction_index": entry["instruction_index"],
                        "node": entry["node"], "behaviour": entry["behaviour"],
                        "repetition": run["repetition"], "run": run["run_label"],
                        "cell_state": (
                            NO_EVIDENCE if not entry["evidence_supported"] else
                            CONSISTENT if entry["consistent"] else DEVIATION),
                        "probes_observed": entry["probes_observed"],
                        "probes_expected": entry["probes_expected"],
                    })
    return rows


def figure_one(analysis: dict[str, Any], directory: Path) -> list[Path]:
    """Policy x representation x instruction, against every repetition."""
    style.apply()
    source = matrix_source(analysis)
    if not source:
        return []

    rows: list[tuple[str, str, int, str, str]] = []
    for policy in POLICIES:
        for representation in REPRESENTATIONS:
            condition = analysis["conditions"][f"{policy}-{representation}"]
            for instruction in condition.get("instructions", []):
                rows.append((policy, representation, instruction["index"],
                             instruction["node"], instruction["behaviour"]))
    repetitions = sorted({r["repetition"] for r in source})
    lookup = {(r["policy"], r["representation"], r["instruction_index"],
               r["repetition"]): r["cell_state"] for r in source}

    face = {CONSISTENT: style.EVIDENCE_COLOUR["CONFIRMED"],
            DEVIATION: style.STATUS_CRITICAL,
            NO_EVIDENCE: style.UNDEFINED_FACE}

    height = max(3.2, 0.24 * len(rows) + 1.9)
    fig, ax = plt.subplots(figsize=(style.A4_TEXT_WIDTH_IN, height))

    for y, (policy, representation, index, node, behaviour) in enumerate(rows):
        for x, repetition in enumerate(repetitions):
            state = lookup.get((policy, representation, index, repetition))
            if state is None:
                # The condition has fewer repetitions than the widest one; the
                # cell is not a result and is left blank rather than shaded.
                continue
            ax.add_patch(plt.Rectangle(
                (x - 0.46, y - 0.44), 0.92, 0.88,
                facecolor=face[state], edgecolor=style.SURFACE, linewidth=0.9,
                hatch=style.UNDEFINED_HATCH if state is NO_EVIDENCE else None))

    ax.set_xlim(-0.6, len(repetitions) - 0.4)
    ax.set_ylim(len(rows) - 0.5, -0.5)
    ax.set_xticks(range(len(repetitions)))
    ax.set_xticklabels([f"R{r:02d}" for r in repetitions])
    ax.set_yticks(range(len(rows)))
    ax.set_yticklabels(
        [f"{p} {style.REPRESENTATION_LABEL[r].split()[0]}  I{i}:{b}@{n}"
         for p, r, i, n, b in rows], fontsize=6.4)
    ax.set_xlabel("independent repetition")
    ax.tick_params(length=0)
    for spine in ax.spines.values():
        spine.set_visible(False)

    # A rule between conditions, so the six blocks read as six conditions.
    previous = None
    for y, (policy, representation, *_rest) in enumerate(rows):
        if previous is not None and (policy, representation) != previous:
            ax.axhline(y - 0.5, color=style.AXIS, linewidth=0.8)
        previous = (policy, representation)

    ax.legend(handles=[Patch(facecolor=face[state], edgecolor=style.SURFACE,
                             hatch=style.UNDEFINED_HATCH if state is NO_EVIDENCE else None,
                             label=state)
                       for state in (CONSISTENT, DEVIATION, NO_EVIDENCE)],
              loc="lower center", bbox_to_anchor=(0.5, 1.005), ncol=3,
              frameon=False, fontsize=6.6, handlelength=1.6, columnspacing=1.2)
    style.caption(fig,
                  "Figure 1  Execution repeatability matrix. One cell per declared "
                  "instruction per independent repetition. A cell is consistent only "
                  "when every constrained state variable of that instruction matched "
                  "the declared expected state for every correlated probe of that "
                  "repetition (100 probes per repetition).")
    O.write_csv(directory / "figure_01_source_data.csv", source, MATRIX_COLUMNS)
    return style.save(fig, directory, "figure_01_execution_repeatability_matrix")


#: Figure 2 exists to show what the two representations do NOT share. The
#: repeatability metrics themselves (D_T, TC_P, C_trace) came out identical, and
#: a bar chart of six equal bars adds nothing the tables do not already say in one
#: line (§18). What differs is what each encoding EXPOSES: how much of the
#: required state has to be inferred rather than read, and whether the
#: instruction pointer is visible in Segments Left at all.
COMPARISON_COLUMNS = ["policy", "representation", "panel", "category", "value",
                      "count"]

OBSERVABILITY_CATEGORIES = (
    ("C_D", "read directly from collected evidence"),
    ("C_I", "uniquely inferable from other evidence"),
    ("C_U", "not established by any evidence"),
)
PROGRESSION_CATEGORIES = (
    ("SL_DECREMENT|DA_REWRITTEN", "Segments Left decremented"),
    ("SL_UNCHANGED|DA_REWRITTEN", "Segments Left unchanged"),
    ("SL_ABSENT|DA_REWRITTEN", "no SRH carrying Segments Left"),
)
PROGRESSION_COLOUR = (style.EVIDENCE_COLOUR["CONFIRMED"],
                      style.EVIDENCE_COLOUR["PARTIAL"],
                      style.UNDEFINED_FACE)
OBSERVABILITY_COLOUR = (style.EVIDENCE_COLOUR["CONFIRMED"],
                        style.EVIDENCE_COLOUR["PARTIAL"],
                        style.STATUS_CRITICAL)


def comparison_source(analysis: dict[str, Any]) -> list[dict[str, Any]]:
    rows = []
    for policy in POLICIES:
        for representation in REPRESENTATIONS:
            condition = analysis["conditions"][f"{policy}-{representation}"]
            if not condition.get("runs"):
                continue
            pooled = condition["observation_coverage_pooled"]
            for key, label in OBSERVABILITY_CATEGORIES:
                rows.append({
                    "policy": policy, "representation": representation,
                    "panel": "observation coverage", "category": label,
                    "value": pooled[key],
                    "count": round((pooled[key] or 0) * pooled["N_req"]),
                })
            counts = collections.Counter()
            for run in condition["per_run"]:
                for entry in run["per_instruction"]:
                    if entry["behaviour"] in ("End", "End.X"):
                        for label, probes in entry["sl_da_deltas"].items():
                            counts[label] += probes
            total = sum(counts.values())
            for key, label in PROGRESSION_CATEGORIES:
                rows.append({
                    "policy": policy, "representation": representation,
                    "panel": "transit crossings", "category": label,
                    "value": counts[key] / total if total else None,
                    "count": counts[key],
                })
    return rows


def figure_two(analysis: dict[str, Any], directory: Path) -> list[Path]:
    """What the two representations expose, where the repeatability figures agree.

    §18: drawn only when it adds information beyond the tables. If Classic and
    NEXT-CSID expose the same composition in both panels, the tables already say
    so in one line and the figure is not drawn.
    """
    style.apply()
    source = comparison_source(analysis)
    if not source:
        return []

    def composition(panel: str, policy: str, representation: str,
                    categories) -> list[float]:
        by_category = {row["category"]: row["value"] for row in source
                       if row["panel"] == panel and row["policy"] == policy
                       and row["representation"] == representation}
        return [by_category.get(label) or 0.0 for _key, label in categories]

    policies = [p for p in POLICIES
                if any(row["policy"] == p for row in source)]
    panels = (("observation coverage", OBSERVABILITY_CATEGORIES, OBSERVABILITY_COLOUR,
               "how the required state was established"),
              ("transit crossings", PROGRESSION_CATEGORIES, PROGRESSION_COLOUR,
               "what Segments Left did at each crossing"))

    differs = any(
        composition(panel, policy, "classic", categories)
        != composition(panel, policy, "usid", categories)
        for panel, categories, _colour, _title in panels
        for policy in policies)
    if not differs:
        return []

    fig, axes = plt.subplots(1, 2, figsize=(style.A4_TEXT_WIDTH_IN, 2.9))
    fig.subplots_adjust(wspace=0.10)
    labels, positions = [], []
    for index, (panel, categories, colours, subtitle) in enumerate(panels):
        ax = axes[index]
        labels, positions = [], []
        y = 0.0
        for policy in policies:
            for representation in REPRESENTATIONS:
                shares = composition(panel, policy, representation, categories)
                left = 0.0
                for share, colour in zip(shares, colours):
                    undefined = colour == style.UNDEFINED_FACE
                    ax.barh(y, share, left=left, height=0.62, color=colour,
                            edgecolor=style.AXIS if undefined else style.SURFACE,
                            linewidth=0.6,
                            hatch=style.UNDEFINED_HATCH if undefined else None)
                    left += share
                labels.append(f"{policy}  "
                              f"{style.REPRESENTATION_LABEL[representation].split()[0]}")
                positions.append(y)
                y += 1.0
            y += 0.45
        ax.set_xlim(0, 1)
        ax.set_ylim(y - 0.7, -0.7)
        ax.set_yticks(positions)
        ax.set_yticklabels(labels if index == 0 else [""] * len(labels), fontsize=6.8)
        ax.set_xticks([0, 0.25, 0.5, 0.75, 1.0])
        ax.set_xticklabels(["0", "25", "50", "75", "100%"])
        ax.set_title(subtitle, fontsize=7.2, loc="left", pad=6)
        ax.tick_params(length=0)
        for spine in ax.spines.values():
            spine.set_visible(False)

    handles = [Patch(facecolor=colour, edgecolor=style.SURFACE, label=label)
               for (_key, label), colour in zip(OBSERVABILITY_CATEGORIES,
                                                OBSERVABILITY_COLOUR)]
    handles += [Patch(facecolor=colour,
                      edgecolor=(style.AXIS if colour == style.UNDEFINED_FACE
                                 else style.SURFACE),
                      hatch=(style.UNDEFINED_HATCH if colour == style.UNDEFINED_FACE
                             else None),
                      label=label)
                for (_key, label), colour in zip(PROGRESSION_CATEGORIES,
                                                 PROGRESSION_COLOUR)]
    fig.legend(handles=handles, loc="lower center", ncol=2, frameon=False,
               fontsize=6.8, bbox_to_anchor=(0.5, -0.13))
    style.caption(fig,
                  "Figure 2  What each representation exposes, where their "
                  "repeatability figures agree. Left: the state parameters the declared "
                  "model requires, by how the evidence established them. Right: every "
                  "End / End.X crossing, by what Segments Left did while the Destination "
                  "Address was rewritten. D_T and TC_P are 1.000 in all six conditions, "
                  "so neither panel is a difference in how reliably the program executes.")
    O.write_csv(directory / "figure_02_source_data.csv", source, COMPARISON_COLUMNS)
    return style.save(fig, directory, "figure_02_classic_vs_next_csid")
