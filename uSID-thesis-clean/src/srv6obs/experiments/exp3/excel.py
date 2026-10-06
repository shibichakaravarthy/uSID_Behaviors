"""``results/EXP3/EXP3_Master_Analysis.xlsx``.

Nine sheets, each reporting a CSV that was written under ``derived/``,
``tables/`` or ``figure_data/`` first. The workbook reads those files; it does
not recompute anything, so a cell that disagreed with the corresponding CSV
would be a bug rather than a difference of opinion.

Formatting follows the house rules of the thesis package: frozen and filtered
header rows, units in the headings, empty cells for undefined values (never
zero), sensible decimal precision — and NO conditional colouring. The experiment
characterises execution and observability; it does not grade it, so there is
nothing for a red or a green cell to mean.
"""

from __future__ import annotations

import datetime as _datetime
from pathlib import Path
from typing import Any, Sequence

from srv6obs.final.workbook import (LABEL_FONT, NOTE_FONT, key_values,
                                    new_workbook, read_csv, save, section, table,
                                    title)

GENERATOR = "srv6obs.experiments.exp3.build"


def _sheet(book, name: str, heading: str, note: str):
    sheet = book.create_sheet(name)
    row = title(sheet, heading, note)
    return sheet, row


#: A worksheet holds ONE autofilter and ONE freeze pane, so on a sheet with
#: several tables both belong to the first — the one the sheet is named for.
#: Later tables are written plain, and their heading says what they are.
def _csv_sheet(book, name: str, heading: str, note: str, path: Path,
               columns: Sequence[str] | None = None) -> None:
    sheet, row = _sheet(book, name, heading, note)
    found, rows = read_csv(path)
    table(sheet, list(columns or found), rows, start_row=row, typed=True)


def build(out: Path, context: dict[str, Any], paths: dict[str, Path]) -> Path:
    book = new_workbook()
    _dashboard(book, context, paths)
    _csv_sheet(book, "01_Condition_Summary",
               "The six experimental conditions",
               "Three logical programs, each represented twice. Every length is "
               "a mean over the observations counted on the row; where the "
               "standard deviation is 0 B, every observation of that condition "
               "gave the same value.",
               paths["structure"])
    _overhead(book, paths)
    _csv_sheet(book, "03_Execution_Signatures",
               "What the same logical instruction is SEEN to do",
               "One row per (policy, logical step), with both arms side by side. "
               "Different fields carrying the same logical progression is a "
               "representation difference, not a fault in either arm.",
               paths["signatures"])
    _rfc(book, paths, context)
    _observability(book, paths, context)
    _packet_level(book, paths, context)
    _provenance(book, paths, context)
    _method(book, context)
    return save(book, out)


# ---------------------------------------------------------------------------

def _dashboard(book, context: dict[str, Any], paths: dict[str, Path]) -> None:
    sheet, row = _sheet(book, "00_Dashboard",
                        "Experiment 3 — Classic SRv6 against NEXT-CSID / uSID",
                        "Structural overhead, execution signature, RFC semantics "
                        "and observability for the same three logical programs.")
    row = key_values(sheet, [
        ("Generated", _datetime.datetime.now(_datetime.timezone.utc)
         .strftime("%Y-%m-%d %H:%M:%SZ")),
        ("Generator", GENERATOR),
        ("Corpus", context["corpus"]["description"]),
        ("Runs analysed", context["corpus"]["runs_N"]),
        ("Probes per run", context["corpus"]["probes_per_run"]),
        ("Instruction executions compared", context["census"]
         ["exercised_instruction_executions_N"]),
        ("Evidence transmitted for EXP3", "none — EXP3 is an analysis of the "
                                          "Experiment 1 corpus"),
    ], row)

    row = section(sheet, "Gate 1 — is the comparison valid?", row,
                  "Decode(R_C(P)) = Decode(R_U(P)) = P, checked from the policy "
                  "files and again from the representation each run froze before "
                  "transmitting.")
    row = key_values(sheet, [
        ("Policies whose two encodings decode to the same program",
         f"{context['equivalence']['policies_equivalent_N']} of "
         f"{context['equivalence']['policies_N']}"),
        ("Runs whose frozen encoding decodes to its own declared program",
         f"{context['equivalence']['runs_decoding_N']} of "
         f"{context['equivalence']['runs_N']}"),
        ("Representation-specific differences documented",
         context["equivalence"]["differences_N"]),
    ], row)

    row = section(sheet, "Gate 2 — is the packet evidence sound?", row,
                  "Audited before any EXP3 quantity was computed.")
    row = key_values(sheet, [
        ("Frames parsed by two independent readers",
         context["integrity"]["frames_parsed_N"]),
        ("Frames where the two readers disagreed",
         context["integrity"]["frames_readers_disagree_N"]),
        ("ICMPv6 frames carrying a quoted copy of another packet",
         context["integrity"]["quoting_icmpv6_frames_N"]),
        ("Of those, admitted as a primary observation",
         context["integrity"]["quoting_frames_admitted_N"]),
        ("A naive parser would have read an SRH from one",
         "yes — see 07_Evidence_Provenance"
         if context["integrity"]["naive_parser_finds_an_srh"] else "no"),
    ], row)

    row = section(sheet, "Findings", row,
                  "Each is a measured quantity; the sheet named beside it carries "
                  "the denominator and the evidence.")
    for heading, value, where in context["findings"]:
        cell = sheet.cell(row=row, column=1, value=heading)
        cell.font = LABEL_FONT
        sheet.cell(row=row, column=2, value=value).alignment = _wrap()
        note = sheet.cell(row=row, column=6, value=where)
        note.font = NOTE_FONT
        row += 1
    row += 1

    row = section(sheet, "Research questions", row, None)
    for question, answer in context["research_questions"]:
        cell = sheet.cell(row=row, column=1, value=question)
        cell.font = LABEL_FONT
        sheet.cell(row=row, column=2, value=answer).alignment = _wrap()
        row += 1

    sheet.column_dimensions["A"].width = 46
    for letter in ("B", "C", "D", "E"):
        sheet.column_dimensions[letter].width = 24
    sheet.column_dimensions["F"].width = 34


def _wrap():
    from openpyxl.styles import Alignment  # noqa: PLC0415
    return Alignment(vertical="top", wrap_text=True)


def _overhead(book, paths: dict[str, Path]) -> None:
    sheet, row = _sheet(book, "02_Overhead_Comparison",
                        "What each representation costs on the wire",
                        "Four different quantities, kept apart. Frame length, "
                        "outer IPv6 packet length, SRH length and SR-program "
                        "bytes answer different questions and are never summed.")
    row = section(sheet, "Paired comparison, per policy", row,
                  "Reduction percentages state their denominator in the column "
                  "heading. The last three columns split the measured difference "
                  "into the part that follows from the headend encapsulation mode "
                  "and the part the NEXT-CSID encoding itself saved; that split is "
                  "arithmetic on RFC 8754 §4.1, not a second measurement.")
    columns, rows = read_csv(paths["overhead"])
    row = table(sheet, columns, rows, start_row=row, typed=True)

    row = section(sheet, "Measured SRH length against RFC 8754 §4.1", row,
                  "A consistency check only. The theoretical column never "
                  "replaces a measurement and is never plotted; where the "
                  "representation legitimately carries no SRH, n is undefined and "
                  "the row says so instead of reporting 8 + 16x0.")
    columns, rows = read_csv(paths["theoretical"])
    table(sheet, columns, rows, start_row=row, typed=True, freeze=False,
          autofilter=False)


def _rfc(book, paths: dict[str, Path], context: dict[str, Any]) -> None:
    sheet, row = _sheet(book, "04_RFC_Comparison",
                        "Does each arm stay within its own standard?",
                        "Re-aggregated from the published Experiment 2 dataset "
                        "over the same 60 runs; EXP3 does not re-derive the RFC "
                        "model. Behaviour semantics, representation mechanics and "
                        "observable signature are three different things and are "
                        "reported as three different columns.")
    row = key_values(sheet, [
        ("Source", context["rfc"]["source"]),
        ("Property comparisons read", context["rfc"]["comparisons_read_N"]),
        ("Comparisons skipped (run not in the EXP3 corpus)",
         context["rfc"]["comparisons_skipped_not_in_exp3_corpus_N"]),
        ("Classic correspondence to RFC 8986 / 8754",
         f"{context['rfc']['classic_percent']:.2f} % of "
         f"{context['rfc']['classic_N']:,} comparisons"),
        ("uSID correspondence to RFC 9800 / 8986",
         f"{context['rfc']['usid_percent']:.2f} % of "
         f"{context['rfc']['usid_N']:,} comparisons"),
    ], row)

    row = section(sheet, "The two arms, property by property", row,
                  "`rfc_expectation_identical` FALSE means the two standards "
                  "specify different mechanics for the same logical progression. "
                  "That is not a deviation; the deviation table below is.")
    columns, rows = read_csv(paths["rfc_pairs"])
    row = table(sheet, columns, rows, start_row=row, typed=True)

    row = section(sheet, "Every property that did not correspond to its own RFC", row,
                  "Reported in full with its denominator. A deviation present in "
                  "both arms belongs to the implementation, not to either "
                  "representation.")
    columns, rows = read_csv(paths["rfc_deviations"])
    table(sheet, columns, rows, start_row=row, typed=True, freeze=False,
          autofilter=False)


def _observability(book, paths: dict[str, Path], context: dict[str, Any]) -> None:
    sheet, row = _sheet(book, "05_Observability",
                        "How much of the executed program is externally "
                        "reconstructable?",
                        "V = 1 only where a field value on the wire establishes "
                        "the state. The policy definition, the deployment scripts "
                        "and the installed node state are never used as execution "
                        "evidence.")
    row = key_values(sheet, [
        ("Assumption A1", "the observer holds catalogue/sid_allocation.yaml and "
                          "can read a SID or micro-SID as a (node, behaviour) "
                          "pair — applied identically to both arms"),
        ("Assumption A2", "the observer does NOT hold the policy; what the "
                          "program contains and how far through it the packet is "
                          "are what the measurement is for"),
        ("Denominator", "instruction x question pairs the question APPLIES to; a "
                        "question that cannot apply leaves the denominator rather "
                        "than scoring 0 or 1"),
        ("Questions per instruction", context["observability"]["questions_N"]),
    ], row)

    row = section(sheet, "Coverage", row,
                  "C(r, s) per policy, and pooled over all three.")
    columns, rows = read_csv(paths["coverage"])
    row = table(sheet, columns, rows, start_row=row, typed=True)

    row = section(sheet, "Where the two arms actually differ", row,
                  "One row per state question. Questions marked STRUCTURAL are "
                  "settled by what one frame can be, not by a search, and are "
                  "identical in both arms — they shift no comparison.")
    columns, rows = read_csv(paths["by_question"])
    row = table(sheet, columns, rows, start_row=row, typed=True, freeze=False,
                autofilter=False)

    row = section(sheet, "Can the frame say how far through the program it is?", row,
                  "Question 6 asks for a COUNT that no field is obliged to carry, "
                  "so it is settled by search: each candidate estimator is read "
                  "from the frame and counts only if it reproduces the true "
                  "number of executed instructions at EVERY execution of EVERY "
                  "policy under that representation. One that works for a single "
                  "program is a coincidence, not an estimator.")
    columns, rows = read_csv(paths["estimators"])
    row = table(sheet, columns, rows, start_row=row, typed=True, freeze=False,
                autofilter=False)

    row = section(sheet, "The full V matrix", row,
                  "One row per (policy, instruction, question, evidence scope), "
                  "each naming the evidence that decided it.")
    columns, rows = read_csv(paths["matrix"])
    table(sheet, columns, rows, start_row=row, typed=True, freeze=False,
          autofilter=False)


def _packet_level(book, paths: dict[str, Path], context: dict[str, Any]) -> None:
    sheet, row = _sheet(book, "06_Packet_Level_Data",
                        "Individual instruction executions, with their frames",
                        context["packet_level"]["note"])
    columns, rows = read_csv(paths["packet_sample"])
    row = table(sheet, columns, rows, start_row=row, typed=True)

    row = section(sheet, "Is each quantity really the same at every repetition?", row,
                  "Every (condition, step, quantity) over all ten runs and all "
                  "1 000 executions. `deterministic` TRUE means one value was "
                  "observed and the mean elsewhere in this workbook is that exact "
                  "value, not a central tendency of a spread.")
    columns, rows = read_csv(paths["consistency"])
    table(sheet, columns, rows, start_row=row, typed=True, freeze=False,
          autofilter=False)


def _provenance(book, paths: dict[str, Path], context: dict[str, Any]) -> None:
    sheet, row = _sheet(book, "07_Evidence_Provenance",
                        "Where every number came from",
                        "Raw PCAP -> correlated probe -> observation point -> "
                        "packet state -> execution event -> EXP1 transformation -> "
                        "EXP2 RFC characterisation -> this comparison.")
    row = key_values(sheet, context["provenance_chain"], row)

    row = section(sheet, "Parser and capture integrity", row,
                  "Audited before any quantity was computed.")
    row = key_values(sheet, context["integrity_detail"], row)

    row = section(sheet, "The quoted-packet trap, demonstrated on a real frame", row,
                  "RFC 4443 errors and RFC 4861 Redirects carry a copy of the "
                  "packet that triggered them. Scapy's getlayer() descends into "
                  "message FIELDS as well as the payload, so it returns that "
                  "quoted SRH as though it had been on the wire. The pipeline "
                  "walks the payload chain instead. This is the check, run on a "
                  "frame from the corpus.")
    row = key_values(sheet, context["trap_demonstration"], row)

    row = section(sheet, "Runs admitted, and what was excluded from them", row, None)
    row = key_values(sheet, context["census_pairs"], row)

    row = section(sheet, "Logical equivalence, per policy", row,
                  "The gate the whole comparison rests on.")
    columns, rows = read_csv(paths["equivalence"])
    row = table(sheet, columns, rows, start_row=row, typed=True, freeze=False,
                autofilter=False)

    row = section(sheet, "Legitimate representation-specific differences", row,
                  "Real, expected, and differences of representation MECHANICS "
                  "rather than of logical behaviour. Declared properties of the "
                  "encodings, not measurements.")
    columns, rows = read_csv(paths["differences"])
    row = table(sheet, columns, rows, start_row=row, typed=True, freeze=False,
                autofilter=False)

    row = section(sheet, "Every run in the corpus", row,
                  "Each row decodes its own frozen representation back to its own "
                  "frozen policy.")
    columns, rows = read_csv(paths["runs"])
    row = table(sheet, columns, rows, start_row=row, typed=True, freeze=False,
                autofilter=False)

    row = section(sheet, "Files this workbook reports", row,
                  "Every sheet above is a CSV written before the workbook was "
                  "opened, so the workbook and the figures report one object.")
    columns, rows = read_csv(paths["lineage"])
    table(sheet, columns, rows, start_row=row, typed=True, freeze=False,
          autofilter=False)


def _method(book, context: dict[str, Any]) -> None:
    sheet, row = _sheet(book, "08_Method_and_Definitions",
                        "How each quantity is defined",
                        "Every definition a reader needs to reproduce a number in "
                        "this workbook without reading the code.")
    for heading, note, pairs in context["definitions"]:
        row = section(sheet, heading, row, note)
        row = key_values(sheet, pairs, row)
    sheet.column_dimensions["A"].width = 44
    for letter in ("B", "C", "D", "E", "F"):
        sheet.column_dimensions[letter].width = 26
