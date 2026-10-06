"""Stage 8 - Excel output.

The workbook is the result. Every sheet is a flat table with a header row, so
that a reader can select a range and insert a chart without preparing the data
first. Where a percentage is reported, its numerator and denominator are kept in
neighbouring columns and the percentage itself is written as a live Excel
formula, so a reader can see how the number was formed and audit it in place.

No figure is written. No image is written.
"""

from __future__ import annotations

from pathlib import Path

import pandas as pd
from openpyxl import Workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter

HEADER_FILL = PatternFill("solid", fgColor="1F3864")
HEADER_FONT = Font(color="FFFFFF", bold=True, size=10)
TITLE_FONT = Font(bold=True, size=12, color="1F3864")
CAPTION_FONT = Font(italic=True, size=9, color="595959")
BLOCK_FILL = PatternFill("solid", fgColor="D9E2F3")
THIN = Side(style="thin", color="BFBFBF")
BORDER = Border(left=THIN, right=THIN, top=THIN, bottom=THIN)

MAX_CELL = 32000


def _clean(value):
    if value is None:
        return ""
    if isinstance(value, float) and pd.isna(value):
        return ""
    if isinstance(value, (int, float)):
        return value
    text = str(value)
    if text in ("nan", "NaT", "None"):
        return ""
    return text[:MAX_CELL]


def write_table(worksheet, frame: pd.DataFrame, start_row: int = 1,
                title: str | None = None, caption: str | None = None,
                freeze: bool = False) -> int:
    """Write one table and return the next free row."""
    row = start_row
    if title:
        cell = worksheet.cell(row=row, column=1, value=title)
        cell.font = TITLE_FONT
        cell.fill = BLOCK_FILL
        row += 1
    if caption:
        cell = worksheet.cell(row=row, column=1, value=caption)
        cell.font = CAPTION_FONT
        cell.alignment = Alignment(wrap_text=False)
        row += 1

    header_row = row
    for column_index, name in enumerate(frame.columns, start=1):
        cell = worksheet.cell(row=row, column=column_index, value=str(name))
        cell.font = HEADER_FONT
        cell.fill = HEADER_FILL
        cell.border = BORDER
        cell.alignment = Alignment(vertical="center")
    row += 1

    for record in frame.itertuples(index=False):
        for column_index, value in enumerate(record, start=1):
            cell = worksheet.cell(row=row, column=column_index, value=_clean(value))
            cell.border = BORDER
        row += 1

    if freeze:
        worksheet.freeze_panes = worksheet.cell(row=header_row + 1, column=1)
    _autosize(worksheet, frame, header_row)
    return row + 2


def _autosize(worksheet, frame: pd.DataFrame, header_row: int) -> None:
    for column_index, name in enumerate(frame.columns, start=1):
        letter = get_column_letter(column_index)
        sample = frame[name].head(200).map(lambda v: len(str(v)))
        width = max([len(str(name))] + list(sample)) + 2
        current = worksheet.column_dimensions[letter].width or 0
        worksheet.column_dimensions[letter].width = min(max(current, width), 60)


def write_table_with_formula(worksheet, frame: pd.DataFrame, formula_column: str,
                             numerator: str | list[str], denominator: str,
                             scale: int = 100, start_row: int = 1,
                             title: str | None = None,
                             caption: str | None = None) -> int:
    """Write a table whose percentage column is a live Excel formula.

    ``numerator`` may name several columns, in which case the formula sums them,
    so that a definition like C_obs = (N_D + N_I) / N_required is written into
    the cell exactly as the thesis states it. The numerator and denominator
    columns stay in the sheet beside it, so the reported value is auditable in
    place rather than asserted.
    """
    columns = list(frame.columns)
    numerators = [numerator] if isinstance(numerator, str) else list(numerator)
    if formula_column not in columns or denominator not in columns:
        return write_table(worksheet, frame, start_row, title, caption, freeze=True)
    if any(name not in columns for name in numerators):
        return write_table(worksheet, frame, start_row, title, caption, freeze=True)

    formula_index = columns.index(formula_column) + 1
    numerator_letters = [get_column_letter(columns.index(n) + 1) for n in numerators]
    denominator_letter = get_column_letter(columns.index(denominator) + 1)

    next_row = write_table(worksheet, frame, start_row, title, caption, freeze=True)
    header_offset = (1 if title else 0) + (1 if caption else 0)
    first_data_row = start_row + header_offset + 1
    for offset in range(len(frame)):
        excel_row = first_data_row + offset
        total = "+".join(f"{letter}{excel_row}" for letter in numerator_letters)
        if len(numerator_letters) > 1:
            total = f"({total})"
        worksheet.cell(row=excel_row, column=formula_index).value = (
            f"=IF({denominator_letter}{excel_row}=0,\"\","
            f"{scale}*{total}/{denominator_letter}{excel_row})"
        )
        worksheet.cell(row=excel_row, column=formula_index).number_format = "0.00"
    return next_row


def write_blocks(worksheet, blocks, intro: str) -> None:
    """Lay figure blocks out one under another, each with its own caption."""
    worksheet.cell(row=1, column=1, value=intro).font = CAPTION_FONT
    row = 3
    for block in blocks:
        title = f"{block.figure_id} - {block.title}"
        caption_parts = [f"X: {block.x_axis}", f"Y: {block.y_axis}", f"Unit: {block.unit}"]
        if block.note:
            caption_parts.append(block.note)
        row = write_table(
            worksheet, block.table, start_row=row, title=title,
            caption="  |  ".join(p for p in caption_parts if p.strip(" XY:Unit")),
        )


README_TEXT = [
    ("SRv6 / NEXT-CSID observability analysis", "title"),
    ("", ""),
    ("What this workbook is", "heading"),
    ("Every analytical result of the study, as data. It answers one question: how much of "
     "an SRv6 network program can be understood from multi-point observable evidence, and "
     "which parts are directly visible, indirectly reconstructable, or not uniquely "
     "establishable at all.", ""),
    ("", ""),
    ("No figures are generated by the analysis tool. Every sheet is laid out so that a "
     "range can be selected and turned into a chart with Insert > Chart. Sheet 17 "
     "(FIGURE_DATA) holds ready-made blocks for the proposed figures.", ""),
    ("", ""),
    ("The three observability classes", "heading"),
    ("DIRECT - the proposition is itself represented in one observation. "
     "Example: Segments Left was 3 at this point, and a captured frame says so.", ""),
    ("INDIRECT - the proposition follows uniquely from correlating two or more independent "
     "observations. Example: R2 executed End on SID2. No field on the wire names the "
     "instruction that ran; the claim needs the SID installed at R2, the forwarding entry "
     "a packet of that form matches, the packet entering, the packet leaving, and a node "
     "attribution that admits no other candidate.", ""),
    ("NOT_ESTABLISHABLE - more than one execution history is consistent with the evidence, "
     "or a required observation is absent. Never resolved to the likeliest candidate.", ""),
    ("", ""),
    ("What is deliberately kept apart", "heading"),
    ("Parameter visibility (sheet 11) and execution attribution (sheet 12) are never "
     "combined. A parameter changing is not the same as the instruction that changed it "
     "being observable, and averaging the two would conceal the study's main result.", ""),
    ("", ""),
    ("PASS / WARNING / ERROR appear only in sheets 19 and 20, and only about data quality. "
     "They are never verdicts about whether a network program executed.", ""),
    ("", ""),
    ("NOT_APPLICABLE is a value, not a gap", "heading"),
    ("Classic SRv6 has no uSID carrier. Its carrier change rate is not 0 %; it is "
     "undefined, and the parameter is excluded from every Classic denominator. The same "
     "holds in reverse for parameters a compressed representation does not carry. "
     "Crossing an applicability boundary - an SRH appearing at encapsulation, or ceasing "
     "to exist at decapsulation - is recorded as NOT_COMPARABLE and never counted as a "
     "change of that parameter's value.", ""),
    ("", ""),
    ("Traceability", "heading"),
    ("Every transition and every claim carries the capture file and frame number it rests "
     "on. Any number here resolves back through its sheet to a source file and record.", ""),
]


def write_readme(worksheet, sheets: list[tuple[str, str]], generated: str,
                 evidence_dir: str) -> None:
    row = 1
    for text, kind in README_TEXT:
        cell = worksheet.cell(row=row, column=1, value=text)
        if kind == "title":
            cell.font = Font(bold=True, size=14, color="1F3864")
        elif kind == "heading":
            cell.font = TITLE_FONT
        row += 1
    row += 1
    worksheet.cell(row=row, column=1, value="Generated").font = TITLE_FONT
    worksheet.cell(row=row, column=2, value=generated)
    row += 1
    worksheet.cell(row=row, column=1, value="Evidence source").font = TITLE_FONT
    worksheet.cell(row=row, column=2, value=evidence_dir)
    row += 2
    worksheet.cell(row=row, column=1, value="Sheet index").font = TITLE_FONT
    row += 1
    index = pd.DataFrame(sheets, columns=["Sheet", "Contents"])
    write_table(worksheet, index, start_row=row)
    worksheet.column_dimensions["A"].width = 34
    worksheet.column_dimensions["B"].width = 110


def new_workbook() -> Workbook:
    workbook = Workbook()
    workbook.remove(workbook.active)
    return workbook


def save(workbook: Workbook, path: Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    workbook.save(path)
    return path
