"""The Experiment 1 workbook — one .xlsx carrying every published number.

The workbook is a VIEW. Every value in it was computed once, by the canonical
analysis, and written to a CSV before it reached a cell. No sheet carries a
formula that recomputes a scientific metric: a spreadsheet that recalculates is
a second analysis engine, and two engines that disagree cannot both be the
result. The only formulas here would be none.

Blank means undefined. A scientific quantity that has no value is left empty or
given its explicit state (NOT COMPARABLE, NOT OBSERVABLE, N/A); it is never
filled with a zero or a placeholder, because a 0 in a numeric column is a
measurement and reads as one.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Sequence

from openpyxl import Workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter

#: The representation hues of the figures, used only where a cell is ABOUT a
#: representation. Colour never carries a value the text does not also carry.
CLASSIC_FILL = PatternFill("solid", fgColor="E6EDF7")
USID_FILL = PatternFill("solid", fgColor="FAEBE3")
HEADER_FILL = PatternFill("solid", fgColor="F1F3F4")
TITLE_FONT = Font(bold=True, size=13, color="202124")
HEADER_FONT = Font(bold=True, size=10, color="202124")
LABEL_FONT = Font(bold=True, size=10, color="202124")
BODY_FONT = Font(size=10, color="202124")
MUTED_FONT = Font(size=9, color="5F6368", italic=True)
THIN = Side(style="thin", color="D9D9D9")
HEADER_BORDER = Border(bottom=Side(style="medium", color="C4C7CA"))

#: Columns whose values are ratios in [0, 1] and read better as such.
RATIO_HINTS = ("PTD", "FLC", "coverage", "rate", "ratio")
#: Columns that are counts.
COUNT_HINTS = ("_N", "N_", "count", "Count", "events", "N (events)", "frame")

MAX_WIDTH = 60


def _looks_like(name: str, hints: Sequence[str]) -> bool:
    lowered = str(name).lower()
    return any(hint.lower() in lowered for hint in hints)


def _cell_value(value: Any) -> Any:
    """What actually goes in the cell.

    ``None`` and ``""`` both become an empty cell: an undefined scientific
    value stays visibly undefined. Lists and dicts are serialised rather than
    stringified so a reader can parse them back.
    """
    if value is None or value == "":
        return None
    if isinstance(value, (list, dict)):
        return json.dumps(value, sort_keys=True)
    if isinstance(value, bool):
        return "TRUE" if value else "FALSE"
    return value


def write_sheet(book: Workbook, name: str, rows: Sequence[dict[str, Any]], *,
                note: str = "", colour_by: str | None = None) -> int:
    """One dataset, one sheet. Returns the number of data rows written."""
    sheet = book.create_sheet(name[:31])
    if not rows:
        sheet["A1"] = "(no rows)"
        sheet["A1"].font = MUTED_FONT
        return 0

    columns = list(dict.fromkeys(key for row in rows for key in row))
    first_data_row = 1
    if note:
        sheet.cell(row=1, column=1, value=note).font = MUTED_FONT
        sheet.row_dimensions[1].height = 26
        sheet.cell(row=1, column=1).alignment = Alignment(wrap_text=True,
                                                          vertical="center")
        first_data_row = 2

    header_row = first_data_row
    for index, column in enumerate(columns, start=1):
        cell = sheet.cell(row=header_row, column=index, value=column)
        cell.font = HEADER_FONT
        cell.fill = HEADER_FILL
        cell.border = HEADER_BORDER
        cell.alignment = Alignment(wrap_text=True, vertical="bottom")

    for offset, row in enumerate(rows, start=header_row + 1):
        tint = None
        if colour_by:
            marker = str(row.get(colour_by, "")).lower()
            if "classic" in marker:
                tint = CLASSIC_FILL
            elif "usid" in marker or "csid" in marker:
                tint = USID_FILL
        for index, column in enumerate(columns, start=1):
            cell = sheet.cell(row=offset, column=index,
                              value=_cell_value(row.get(column)))
            cell.font = BODY_FONT
            if tint is not None:
                cell.fill = tint
            if isinstance(cell.value, float):
                cell.number_format = ("0.000" if _looks_like(column, RATIO_HINTS)
                                      else "0.00")
            elif isinstance(cell.value, int) and _looks_like(column, COUNT_HINTS):
                cell.number_format = "#,##0"

    sheet.freeze_panes = sheet.cell(row=header_row + 1, column=1).coordinate
    sheet.auto_filter.ref = (
        f"A{header_row}:{get_column_letter(len(columns))}{header_row + len(rows)}")

    for index, column in enumerate(columns, start=1):
        widest = max([len(str(column))]
                     + [len(str(row.get(column, ""))) for row in rows[:400]])
        sheet.column_dimensions[get_column_letter(index)].width = \
            min(MAX_WIDTH, max(10, widest + 2))
    return len(rows)


def write_prose_sheet(book: Workbook, name: str, title: str,
                      pairs: Sequence[tuple[str, Any]], *,
                      subtitle: str = "") -> int:
    """A label/value sheet: the dashboard and the limitations."""
    sheet = book.create_sheet(name[:31])
    sheet["A1"] = title
    sheet["A1"].font = TITLE_FONT
    row = 2
    if subtitle:
        sheet.cell(row=2, column=1, value=subtitle).font = MUTED_FONT
        sheet.cell(row=2, column=1).alignment = Alignment(wrap_text=True,
                                                          vertical="top")
        sheet.row_dimensions[2].height = 30
        row = 3
    row += 1
    for label, value in pairs:
        if label == "":                      # a blank spacer row
            row += 1
            continue
        if value is None:                    # a section heading
            cell = sheet.cell(row=row, column=1, value=label)
            cell.font = Font(bold=True, size=11, color="202124")
            row += 1
            continue
        sheet.cell(row=row, column=1, value=label).font = LABEL_FONT
        cell = sheet.cell(row=row, column=2, value=_cell_value(value))
        cell.font = BODY_FONT
        cell.alignment = Alignment(wrap_text=True, vertical="top")
        row += 1
    sheet.column_dimensions["A"].width = 44
    sheet.column_dimensions["B"].width = 108
    sheet.sheet_view.showGridLines = False
    return row - 1


# ---------------------------------------------------------------------------
# The limitations, stated in full
# ---------------------------------------------------------------------------

LIMITATIONS: tuple[tuple[str, str], ...] = (
    ("End versus End.X is not uniquely determined by packet state",
     "The measured Classic packet fields transform identically under End and "
     "End.X: O_P(End) ~ O_P(End.X). Attributing an observed transformation to one "
     "rather than the other requires the O_CP/O_DP forwarding context — which "
     "local SID was installed and which adjacency the packet departed on. "
     "Packet-state observation alone localises the execution; it does not name "
     "the behaviour."),
    ("O_NW is evidence about the successor, not about this behaviour",
     "O_NW is derived from the NEXT correlated observation of the same packet. It "
     "describes what happened after the instruction, so it is a property of the "
     "successor observation and not an intrinsic signature of the current "
     "behaviour. Successor classes are reported as full distributions, and a tie "
     "is marked TIE rather than collapsed to one modal label."),
    ("uSID semantic variables are derived from the IPv6 Destination Address",
     "The micro-SID carrier, active micro-SID, micro-SID position and remaining "
     "micro-SIDs are decoded from the single IPv6 Destination Address. They are "
     "not four independent protocol header fields and they co-vary by "
     "construction; counting them as four independent observations would "
     "overstate the observed state change fourfold."),
    ("Classic and uSID differ in encapsulation mode as well as SID encoding",
     "The two laboratories are configured differently beyond the SID encoding "
     "(encap versus encap.red). Representation is therefore not an isolated "
     "independent variable, and every Classic/uSID comparison in this package is "
     "stated as a comparison of the same logical program role under two "
     "CONFIGURED representations, not as an effect of SID encoding alone."),
    ("Pooled PTD and STC dispersion is not only execution noise",
     "Where a PTD or STC distribution pools more than one policy, its spread "
     "includes between-policy differences in comparable-state structure. Such "
     "dispersion must not be read solely as packet-to-packet execution "
     "variability."),
    ("PTD denominators differ by encoding",
     "PTD is a proportion of the fields comparable UNDER THIS ENCODING, and uSID "
     "carries four observable semantic variables Classic cannot carry. PTD is "
     "interpretable within a representation and not across them; the meaningful "
     "cross-encoding comparison is which fields changed, not the ratio."),
    ("Execution events are not independent observations",
     "One probe is observed at every SR-capable node it crosses, so the events of "
     "a single packet are correlated, as are the events of the 100 probes of one "
     "run and the ten repetitions of one condition. Event counts are sample sizes "
     "for coverage, not independent replicates for inference."),
    ("Acquisition was sequential P01 -> P02 -> P03",
     "Policies were acquired in sequence rather than interleaved, so run order is "
     "confounded with policy. Any drift in the laboratory over the acquisition "
     "window would appear as a between-policy difference."),
    ("campaign_id was declared after acquisition began",
     "The pipeline carries no campaign field, so campaign membership rests on each "
     "run's frozen start time, corroborated by the generation_start of its own "
     "immutable pre-transmission traffic manifest. This is weaker than the "
     "pre-transmission declaration used for experiment identity."),
    ("The run.yaml repetition field does not identify a design slot",
     "That field counts repetitions within one invocation of the acquisition "
     "script and restarts at 1 on the next, so it repeats across a condition "
     "assembled from more than one invocation. Slot identity is assigned from "
     "frozen start order within the condition instead."),
    ("Internal node processing is not observed",
     "Only the externally visible result of a node's processing is measured. Which "
     "internal mechanism produced a transformation is not established, and two "
     "implementations with the same external signature are indistinguishable here "
     "by construction."),
    ("O_CP and O_DP are context, not per-packet proof",
     "Installed state describes the decision a packet of that shape would match. "
     "This laboratory exposes no per-packet forwarding counter and none is "
     "fabricated: dp_packet_specific_counter_available is false on every row."),
    ("Emulated laboratory",
     "Timing, queueing and load are those of containers on a single host. Nothing "
     "in this package is offered as a performance result, and generalisation to "
     "hardware forwarding planes is not established."),
    ("Missing evidence stays missing",
     "No absent field, level or successor is filled with a zero or a default. "
     "NOT_OBSERVABLE, NOT_APPLICABLE and NOT_COMPARABLE are distinct states "
     "throughout, and none of them is a 0% change rate."),
)


TERMINOLOGY: tuple[tuple[str, str], ...] = (
    ("End.DX6", "RFC 8986 §4.4 — Endpoint with decapsulation and IPv6 cross-connect"),
    ("End.DT6", "RFC 8986 §4.6 — Endpoint with decapsulation and IPv6 table lookup"),
    ("End.DX6 (uSID policy)",
     "the RFC 8986 End.DX6 behaviour, reached at the end of a NEXT-CSID-encoded "
     "policy. NEXT-CSID governs the execution of a compressed intermediate segment "
     "sequence, not the terminal behaviour itself"),
    ("uDX6 / uDT6 — NOT USED, not normative",
     "These are not normative behaviour names; a terminal behaviour "
     "reached inside a uSID policy is End.DX6 or End.DT6 with its policy context "
     "named"),
    ("O = (O_CP, O_N, O_DP, O_P, O_NW)",
     "the five complementary evidence levels: control plane, node, data plane, "
     "packet, and subsequent network effect"),
    ("PTD_i", "N_changed,i / N_comparable,i — the density of observable packet-state "
              "transformation for one execution event. A property of O_P only"),
    ("STC_i", "N_changed,i — the count of changed comparable fields for one "
              "execution event. Not a measure of instruction complexity"),
    ("FLC", "the fraction of APPLICABLE evidence levels that were established. A "
            "completeness measure; not correctness and not confidence"),
    ("Exercised execution",
     "a crossing at which the node's declared instruction executed"),
    ("Transit crossing",
     "a crossing of a declared instruction node that did not exercise its "
     "instruction. Reported separately, never averaged into a signature"),
)
