"""Excel writing for the final results.

These functions REPORT the canonical datasets. None of them computes a
scientific quantity: every number written here was produced by
``srv6obs.final.corpus`` and is read back from the CSV it wrote, so the
workbook and the figure cannot disagree.
"""

from __future__ import annotations

import csv
import datetime as _datetime
from pathlib import Path
from typing import Any, Iterable, Sequence

from openpyxl import Workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.worksheet import Worksheet

HEADER_FILL = PatternFill("solid", fgColor="FFEDEFF3")
TITLE_FONT = Font(bold=True, size=12, color="FF0B0B0B")
HEADER_FONT = Font(bold=True, size=10, color="FF0B0B0B")
LABEL_FONT = Font(bold=True, size=10, color="FF0B0B0B")
NOTE_FONT = Font(italic=True, size=9, color="FF52514E")
THIN = Side(style="thin", color="FFD9D9D9")
HEADER_BORDER = Border(bottom=Side(style="medium", color="FFB0B4BA"))

#: Column-name suffix -> Excel number format. Explicit, so nothing is rendered
#: in scientific notation and every column is read at a sensible precision.
NUMBER_FORMATS = (
    ("_share", "0.0000"),
    ("_ratio", "0.0000"),
    ("_rate", "0.0000"),
    ("_agreement", "0.0000"),
    ("_cv", "0.000000"),
    ("_ms", "0.000"),
    ("_ms_mean", "0.000"),
    ("_seconds", "0.000"),
    ("_s", "0.000"),
    ("_bytes", "0.0"),
    ("_bytes_mean", "0.0"),
    ("_stddev", "0.0000"),
    ("_mean", "0.0000"),
    ("_density", "0.0000"),
    ("_N", "0"),
    ("_count", "0"),
    ("_total", "0"),
)

#: Column-name token -> the unit shown in the header, so a reader never has to
#: guess what a number is in.
UNITS = {
    "bytes": "B",
    "ms": "ms",
    "seconds": "s",
    "hops": "hops",
    "segments": "segments",
}

#: Trailing statistic qualifiers, kept out of the stem so the header reads
#: `Encapsulation overhead, mean [B]` rather than `Encapsulation overhead bytes mean`.
QUALIFIERS = {
    "mean": "mean", "median": "median", "stddev": "SD", "min": "min",
    "max": "max", "cv": "CV", "total": "total", "share": "share",
    "n": "N", "sum": "sum", "range": "range",
}

#: Columns whose value is a ratio in [0, 1] regardless of their name ending.
RATIO_TOKENS = ("share", "ratio", "rate", "agreement", "density")


def _number_format(column: str) -> str | None:
    for suffix, fmt in NUMBER_FORMATS:
        if column.endswith(suffix):
            return fmt
    return None


#: Names whose plain reading beats the general rule.
OVERRIDES = {
    "segments_left": "Segments Left [segments]",
    "before_segments_left": "Segments Left before [segments]",
    "after_segments_left": "Segments Left after [segments]",
    "delta_segments_left": "Delta Segments Left [segments]",
    "segment_list_length": "SRH segment list length [segments]",
    "before_segment_list_length": "SRH segment list length before [segments]",
    "after_segment_list_length": "SRH segment list length after [segments]",
    "remaining_microsids": "Non-zero 16-bit carrier groups remaining [groups]",
    "before_remaining_microsids": "Non-zero 16-bit carrier groups before [groups]",
    "after_remaining_microsids": "Non-zero 16-bit carrier groups after [groups]",
    "carrier_groups_16bit_remaining": "Non-zero 16-bit carrier groups remaining [groups]",
    "before_carrier_groups_16bit_remaining": "Non-zero 16-bit carrier groups before [groups]",
    "after_carrier_groups_16bit_remaining": "Non-zero 16-bit carrier groups after [groups]",
    "logical_instructions_remaining_in_active_da": "Logical instructions in active DA carrier [instructions, derived]",
    "before_logical_instructions_remaining_in_active_da": "Logical instructions in active DA carrier before [instructions, derived]",
    "after_logical_instructions_remaining_in_active_da": "Logical instructions in active DA carrier after [instructions, derived]",
    "logical_program_instructions_remaining": "Logical program instructions still encoded [instructions, derived]",
    "before_logical_program_instructions_remaining": "Logical program instructions still encoded before [instructions, derived]",
    "after_logical_program_instructions_remaining": "Logical program instructions still encoded after [instructions, derived]",
    "active_da_carrier_bits_used": "Active DA carrier bits occupied [bit]",
    "active_da_carrier_bits_remaining": "Active DA carrier capacity remaining [bit]",
    "instructions_recoverable_from_this_frame":
        "Instructions recoverable from this frame [instructions]",
    "packet_transformation_density": "PTD (packet transformation density) [0-1]",
    "state_transition_count": "STC (state transition count) [fields]",
    "state_transition_count_total": "STC total [fields]",
    "state_transition_count_per_probe": "STC per probe [fields]",
    "stc_per_run_mean": "STC per run, mean [fields]",
    "stc_per_run_stddev": "STC per run, SD [fields]",
    "stc_per_run_min": "STC per run, min [fields]",
    "stc_per_run_max": "STC per run, max [fields]",
    "stc_total": "STC total [fields]",
    "stc_mean_per_execution": "STC per execution, mean [fields]",
}


def _header(column: str) -> str:
    """`encapsulation_overhead_bytes_mean` -> `Encapsulation overhead, mean [B]`."""
    if column in OVERRIDES:
        return OVERRIDES[column]
    if column.endswith("_s") and not column.endswith("_ms"):
        return _header(column[:-2] + "_seconds")
    words = column.split("_")
    qualifiers: list[str] = []
    while len(words) > 1 and words[-1].lower() in QUALIFIERS:
        qualifiers.insert(0, QUALIFIERS[words.pop().lower()])
    unit = None
    for index in range(len(words) - 1, -1, -1):
        if words[index].lower() in UNITS and len(words) > 1:
            unit = UNITS[words.pop(index).lower()]
            break
    if unit is None and any(token in column for token in RATIO_TOKENS):
        unit = "0-1"
    stem = _prettify("_".join(words))
    if qualifiers:
        stem = f"{stem}, {' '.join(qualifiers)}"
    return f"{stem} [{unit}]" if unit else stem


def _prettify(column: str) -> str:
    text = column.replace("_", " ").strip()
    if not text:
        return column
    # Keep the vocabulary of the methodology intact.
    for token, replacement in (
        ("ptd", "PTD"), ("stc", "STC"), ("cv", "CV"), ("rtt", "RTT"),
        ("srh", "SRH"), ("sid", "SID"), ("usid", "uSID"), ("rfc", "RFC"),
        ("ipv6", "IPv6"), ("icmpv6", "ICMPv6"), ("da", "destination address"),
        ("id", "ID"), ("n", "N"), ("pdr", "PDR"), ("plr", "PLR"),
    ):
        text = " ".join(replacement if word.lower() == token else word
                        for word in text.split())
    return text[0].upper() + text[1:]


def read_csv(path: Path) -> tuple[list[str], list[dict[str, Any]]]:
    """Read back a canonical CSV. The workbook reports what the figure plots."""
    with path.open(newline="") as handle:
        reader = csv.DictReader(handle)
        columns = list(reader.fieldnames or [])
        return columns, [dict(row) for row in reader]


def _typed(value: str) -> Any:
    """Empty stays empty (an undefined value must not become 0 or 'nan')."""
    if value == "":
        return None
    if value in ("TRUE", "FALSE"):
        return value == "TRUE"
    try:
        number = float(value)
    except ValueError:
        return value
    if number != number:
        return None
    return int(number) if number.is_integer() and "." not in value and "e" not in value.lower() else number


def title(sheet: Worksheet, text: str, subtitle: str | None = None) -> int:
    sheet["A1"] = text
    sheet["A1"].font = TITLE_FONT
    row = 2
    if subtitle:
        sheet[f"A{row}"] = subtitle
        sheet[f"A{row}"].font = NOTE_FONT
        sheet[f"A{row}"].alignment = Alignment(wrap_text=False)
        row += 1
    return row + 1


def key_values(sheet: Worksheet, pairs: Sequence[tuple[str, Any]],
               start_row: int, width: int = 46) -> int:
    row = start_row
    for label, value in pairs:
        if label is None:
            row += 1
            continue
        cell = sheet.cell(row=row, column=1, value=label)
        cell.font = LABEL_FONT
        cell.alignment = Alignment(vertical="top")
        target = sheet.cell(row=row, column=2,
                            value="" if value is None else value)
        target.alignment = Alignment(vertical="top", wrap_text=True)
        row += 1
    sheet.column_dimensions["A"].width = width
    sheet.column_dimensions["B"].width = 96
    return row + 1


def table(sheet: Worksheet, columns: Sequence[str], rows: Iterable[dict[str, Any]],
          start_row: int = 1, autofilter: bool = True, freeze: bool = True,
          typed: bool = False) -> int:
    """Write a table with a frozen, filtered header row.

    ``None`` is written as an EMPTY cell. Excel shows nothing there, which is
    what 'not observed' looks like; it never shows 0.
    """
    for index, column in enumerate(columns, 1):
        cell = sheet.cell(row=start_row, column=index, value=_header(column))
        cell.font = HEADER_FONT
        cell.fill = HEADER_FILL
        cell.border = HEADER_BORDER
        cell.alignment = Alignment(vertical="bottom", wrap_text=True)

    widths = [len(_header(column)) + 2 for column in columns]
    row_index = start_row
    for row_index, record in enumerate(rows, start_row + 1):
        for index, column in enumerate(columns, 1):
            value = record.get(column)
            if typed and isinstance(value, str):
                value = _typed(value)
            if isinstance(value, float) and value != value:
                value = None
            cell = sheet.cell(row=row_index, column=index,
                              value="" if value is None else value)
            fmt = _number_format(column)
            if fmt and isinstance(value, (int, float)) and not isinstance(value, bool):
                cell.number_format = fmt
            length = len(str(value)) if value is not None else 0
            widths[index - 1] = max(widths[index - 1], min(length + 2, 60))

    for index, width in enumerate(widths, 1):
        sheet.column_dimensions[get_column_letter(index)].width = max(9, min(width, 60))
    if autofilter and row_index > start_row:
        sheet.auto_filter.ref = (f"A{start_row}:"
                                 f"{get_column_letter(len(columns))}{row_index}")
    if freeze:
        sheet.freeze_panes = sheet.cell(row=start_row + 1, column=1)
    return row_index + 2


def section(sheet: Worksheet, text: str, row: int, note: str | None = None) -> int:
    cell = sheet.cell(row=row, column=1, value=text)
    cell.font = TITLE_FONT
    row += 1
    if note:
        cell = sheet.cell(row=row, column=1, value=note)
        cell.font = NOTE_FONT
        row += 1
    return row + 1


def new_workbook() -> Workbook:
    book = Workbook()
    book.remove(book.active)
    return book


def save(book: Workbook, path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    book.save(path)
    return path


def now() -> str:
    return _datetime.datetime.now(_datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
