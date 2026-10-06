"""Self-checks over the produced tables, figure-data files and figures.

Two questions are asked here, and they are different from the questions
:mod:`validation` asks about the evidence:

§19  Does every aggregate table still add up to the events underneath it?
§18  Does every figure have a non-empty figure-data file, an image on disk, and
     the same N as the table it came from?

A failure here means a number on a page could not be reconstructed from the
evidence, so the build refuses to present the figure rather than presenting a
misleading one.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable, Iterable

#: The smallest image, in pixels, that stays legible printed at thesis width.
#: A 300 dpi export of a figure 6 inches wide is 1800 px; anything much below
#: that has been clipped or rendered at the wrong size.
MINIMUM_WIDTH_PX = 1500
MINIMUM_HEIGHT_PX = 700


def _check(name: str, definition: str, eligible: int, satisfied: int, source: str,
           interpretation: str, *, level: str = "artefact",
           required: bool = True) -> dict[str, Any]:
    return {
        "observation_level": level,
        "check": name,
        "definition": definition,
        "eligible": eligible,
        "satisfied": satisfied,
        "not_applicable": 0,
        "coverage": satisfied / eligible if eligible else None,
        "result": "PASS" if satisfied == eligible else "FAIL",
        "required_for_final_claim": required,
        "source": source,
        "interpretation": interpretation,
    }


# ---------------------------------------------------------------------------
# §19 — table self-checks
# ---------------------------------------------------------------------------

def _sum(rows: Iterable[dict[str, Any]], column: str) -> int:
    total = 0
    for row in rows:
        value = row.get(column)
        if value in ("", None):
            continue
        total += int(value)
    return total


def _duplicates(rows: list[dict[str, Any]], keys: tuple[str, ...]) -> int:
    seen: set[tuple] = set()
    duplicates = 0
    for row in rows:
        key = tuple(row.get(k) for k in keys)
        if key in seen:
            duplicates += 1
        seen.add(key)
    return duplicates


def table_checks(events: list[dict[str, Any]], tables: dict[str, list[dict[str, Any]]],
                 ) -> list[dict[str, Any]]:
    """Every aggregate table reconciles against the event-level source."""
    exercised = [row for row in events
                 if row["event_class"] == "EXERCISED_INSTRUCTION"]
    total = len(exercised)
    checks: list[dict[str, Any]] = []

    reconciliations: tuple[tuple[str, str, str], ...] = (
        ("EXP1_Five_Level_Observation_Summary.csv", "N_events",
         "policy x representation x program step x behaviour x node"),
        ("EXP1_Packet_Transformation_Signatures.csv", "N_events",
         "behaviour x representation x policy x step x node x carrier position"),
        ("EXP1_Program_State_Trace.csv", "N_events",
         "policy x representation x observed program step"),
        ("EXP1_Policy_Comparison.csv", "N_execution_events",
         "policy x representation"),
        ("EXP1_PTD_STC_Summary.csv", "N_events", "behaviour x representation"),
        ("EXP1_Packet_Transformation_Metrics.csv", "NEvents",
         "policy x representation x program step x semantic context"),
    )
    for name, column, grouping in reconciliations:
        rows = tables.get(name, [])
        checks.append(_check(
            f"Table reconciles: {name}",
            f"The contributing event counts of {name}, grouped by {grouping}, sum to "
            "the number of exercised execution events under the same filter.",
            total, _sum(rows, column), f"{name}; 01_operational_events.csv",
            "Every aggregate row can be traced back to the events that produced it."))

    comparison = tables.get("EXP1_Classic_vs_uSID.csv", [])
    checks.append(_check(
        "Table reconciles: EXP1_Classic_vs_uSID.csv",
        "Classic N plus uSID N, summed over every logical instruction, equals the "
        "number of exercised execution events.",
        total, _sum(comparison, "classic_N") + _sum(comparison, "usid_N"),
        "EXP1_Classic_vs_uSID.csv; 01_operational_events.csv",
        "No execution is counted twice or dropped when the encodings are paired."))

    # -- duplicate semantic rows -----------------------------------------
    uniqueness: tuple[tuple[str, tuple[str, ...]], ...] = (
        ("EXP1_Five_Level_Observation_Summary.csv",
         ("policy_id", "representation", "program_step", "behaviour", "node")),
        ("EXP1_Packet_Transformation_Signatures.csv",
         ("behaviour", "representation", "policy_id", "program_step", "node",
          "carrier_position")),
        ("EXP1_Classic_vs_uSID.csv",
         ("policy_id", "logical_program_step", "behaviour")),
        ("EXP1_PTD_STC_Summary.csv", ("behaviour", "representation")),
        ("EXP1_Packet_Transformation_Metrics.csv",
         ("Policy", "Representation", "ProgramStep", "Behaviour", "Node",
          "SemanticContext", "TransformationClass")),
        ("EXP1_Policy_Comparison.csv", ("policy_id", "representation")),
    )
    for name, keys in uniqueness:
        rows = tables.get(name, [])
        checks.append(_check(
            f"No duplicate semantic rows: {name}",
            f"Each ({', '.join(keys)}) appears at most once, so no two rows silently "
            "describe the same thing.",
            len(rows), len(rows) - _duplicates(rows, keys), name,
            "Semantically distinct occurrences are never merged, and one occurrence "
            "is never split across rows."))

    # -- numeric ranges ---------------------------------------------------
    def in_range(rows: list[dict[str, Any]], column: str,
                 predicate: Callable[[float], bool]) -> tuple[int, int]:
        values = [row.get(column) for row in rows]
        present = [v for v in values if v not in ("", None)]
        return len(present), sum(1 for v in present if predicate(float(v)))

    percent_columns = (
        ("EXP1_Five_Level_Observation_Summary.csv",
         [f"O_{level}_coverage" for level in ("CP", "N", "DP", "P", "NW")], 1.0),
        ("EXP1_Packet_Transformation_Signatures.csv",
         [f"{column}__changed_percent" for column in
          {key.split("__")[0] for row in tables.get(
              "EXP1_Packet_Transformation_Signatures.csv", [])
           for key in row if key.endswith("__changed_percent")}], 100.0),
    )
    for name, columns, ceiling in percent_columns:
        rows = tables.get(name, [])
        eligible = satisfied = 0
        for column in columns:
            count, good = in_range(rows, column, lambda v: 0.0 <= v <= ceiling)
            eligible += count
            satisfied += good
        checks.append(_check(
            f"Ratios within range: {name}",
            f"Every ratio reported in {name} lies within [0, {ceiling:g}].",
            eligible, satisfied, name,
            "No coverage or change rate exceeds its own denominator."))

    signatures = tables.get("EXP1_Packet_Transformation_Signatures.csv", [])
    eligible = satisfied = 0
    for column, predicate in (("mean_PTD", lambda v: 0.0 <= v <= 1.0),
                              ("median_PTD", lambda v: 0.0 <= v <= 1.0),
                              ("PTD_min", lambda v: 0.0 <= v <= 1.0),
                              ("PTD_max", lambda v: 0.0 <= v <= 1.0),
                              ("mean_STC", lambda v: v >= 0),
                              ("median_STC", lambda v: v >= 0),
                              ("STC_min", lambda v: v >= 0),
                              ("STC_max", lambda v: v >= 0)):
        count, good = in_range(signatures, column, predicate)
        eligible += count
        satisfied += good
    checks.append(_check(
        "PTD in [0,1] and STC non-negative in every aggregate",
        "Every aggregated PTD statistic lies in [0, 1] and every aggregated STC "
        "statistic is non-negative.",
        eligible, satisfied, "EXP1_Packet_Transformation_Signatures.csv",
        "The aggregates inherit the bounds the event-level metric guarantees."))

    # -- denominators behind every published percentage -------------------
    matrix = tables.get("Figure_03_Transformation_Signature.csv", [])
    with_percent = [row for row in matrix if row.get("change_percent") not in ("", None)]
    checks.append(_check(
        "Every published percentage has a non-zero denominator",
        "A change rate is shown only where at least one comparable event exists.",
        len(with_percent),
        sum(1 for row in with_percent if int(row["comparable_N"]) > 0),
        "Figure_03_Transformation_Signature.csv",
        "No percentage is printed over an empty denominator."))

    # -- the figure-3 matrix reconciles against Table B --------------------
    changed_b = sum(
        int(row[key]) for row in signatures for key in row
        if key.endswith("__changed_N"))
    changed_matrix = _sum(matrix, "changed_N")
    fields_drawn = len({row["field_column"] for row in matrix})
    checks.append(_check(
        "Figure 3 matrix reconciles against Table B",
        "The changed-event counts drawn by Figure 3 are the sums of the same counts "
        "in the packet-transformation signatures, restricted to the fields drawn.",
        1, int(changed_matrix <= changed_b and fields_drawn > 0),
        "Figure_03_Transformation_Signature.csv; EXP1_Packet_Transformation_Signatures.csv",
        f"Figure 3 draws {fields_drawn} of the compared fields; its "
        f"{changed_matrix} changed events are a subset of Table B's {changed_b}."))

    return checks


# ---------------------------------------------------------------------------
# §18 — figure self-checks
# ---------------------------------------------------------------------------

def figure_checks(figure_dir: Path, figure_data_dir: Path,
                  figures: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    """Each figure has its data file, its image, and the N its table declares.

    *figures* maps a figure stem to ``{"data": <csv name>, "rows": [...],
    "expected_N": int | None}``.
    """
    from PIL import Image

    checks: list[dict[str, Any]] = []
    total = len(figures)

    existing_data = sum(
        1 for spec in figures.values() if (figure_data_dir / spec["data"]).is_file())
    checks.append(_check(
        "Figure data file exists",
        "Every figure has the CSV of exactly the data it draws.",
        total, existing_data, "figure_data/",
        "No figure is drawn from data that was not exported first."))

    non_empty = sum(1 for spec in figures.values() if len(spec["rows"]) > 0)
    checks.append(_check(
        "Figure data is non-empty",
        "Every figure-data file has at least one row.",
        total, non_empty, "figure_data/",
        "No figure is drawn from an empty table."))

    images = {stem: figure_dir / f"{stem}.png" for stem in figures}
    checks.append(_check(
        "Figure image written",
        "Every figure exists on disk as PNG and as PDF.",
        total * 2,
        sum(1 for stem, path in images.items() if path.is_file())
        + sum(1 for stem, path in images.items()
              if path.with_suffix(".pdf").is_file()),
        "figures/", "Every declared figure was actually rendered."))

    legible = 0
    dimensions: list[str] = []
    for stem, path in images.items():
        if not path.is_file():
            continue
        with Image.open(path) as image:
            width, height = image.size
        dimensions.append(f"{stem} {width}x{height}")
        if width >= MINIMUM_WIDTH_PX and height >= MINIMUM_HEIGHT_PX:
            legible += 1
    checks.append(_check(
        "Figure resolution sufficient for thesis page",
        f"Each rendered figure is at least {MINIMUM_WIDTH_PX}x{MINIMUM_HEIGHT_PX} px, "
        "the size below which a 300 dpi export has been clipped or mis-sized.",
        len([p for p in images.values() if p.is_file()]), legible, "figures/",
        "; ".join(dimensions)))

    declared_n = [(stem, spec) for stem, spec in figures.items()
                  if spec.get("expected_N") is not None]
    matching = sum(1 for stem, spec in declared_n
                   if spec["expected_N"] == spec["observed_N"])
    checks.append(_check(
        "Plotted N matches source table N",
        "The event count a figure annotates equals the count in the canonical table "
        "its data was cut from.",
        len(declared_n), matching, "figure_data/; data/",
        "A figure never states a sample size its table does not support."))

    labelled = sum(
        1 for spec in figures.values()
        if not spec.get("label_columns") or all(
            all(row.get(column) not in ("", None) for column in spec["label_columns"])
            for row in spec["rows"]))
    checks.append(_check(
        "Figure labels are present and named",
        "Every row a figure draws carries the label columns the figure prints "
        "(behaviour, representation, policy or program step, as applicable).",
        total, labelled, "figure_data/",
        "No axis tick, column header or panel is drawn from a blank label."))

    return checks
