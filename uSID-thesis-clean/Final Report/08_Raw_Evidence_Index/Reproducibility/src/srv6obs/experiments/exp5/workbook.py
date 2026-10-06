"""Experiment 5 — ``EXP5_Master_Repeatability_Analysis.xlsx``.

Sixteen sheets, in the order §17 lists them.  Every sheet carries the
underlying run-level values, not only the condition averages, so a reader can
recompute any published aggregate from the workbook alone.  Where a sheet
publishes an aggregate that the workbook also carries the inputs for, the cell
is an Excel formula over those sheets rather than a copied number, so the two
cannot drift apart.

Layout, fonts and number formats come from :mod:`srv6obs.final.workbook`, the
same helpers every other thesis workbook uses.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from openpyxl.utils import get_column_letter

from srv6obs.final import workbook as W
from srv6obs.experiments.exp5 import outputs as O
from srv6obs.experiments.exp5.repeatability import CLASS_DEFINITIONS, POLICIES, REPRESENTATIONS


def _sheet(book, name: str, heading: str, subtitle: str, columns, rows,
           note: str | None = None):
    """Write one sheet and return it with the header row it actually used.

    The header row is not row 1: :func:`srv6obs.final.workbook.title` writes a
    title and a subtitle first. Any formula that references this sheet has to
    read that offset back rather than assume it, which is the defect the
    ``header_row`` attribute exists to prevent — the Final_Summary formulas
    pointed at rows 2..32 while the data sat at rows 5..35, so every one of them
    averaged the wrong cells (or none at all).
    """
    sheet = book.create_sheet(name)
    row = W.title(sheet, heading, subtitle)
    if note:
        sheet.cell(row=row, column=1, value=note).font = W.NOTE_FONT
        row += 2
    W.table(sheet, list(columns), rows, start_row=row)
    sheet.header_row = row
    return sheet


def build(analysis: dict[str, Any], tables: dict[str, Any], path: Path) -> Path:
    book = W.new_workbook()

    # ---------------------------------------------------------------- README
    sheet = book.create_sheet("README")
    row = W.title(
        sheet, "Experiment 5 — Repeatability of SRv6 Network-Program Observation",
        "Independent repeated executions of the Experiment 1 observation, and what "
        "they show about the repeatability of the observation itself")
    corpus = [c for c in analysis["corpus"] if c["admitted"]]
    row = W.key_values(sheet, [
        ("Generated", W.now()),
        ("Experiment identity", "E5, declared before transmission and frozen into "
                                "run.yaml, the traffic manifest and every PacketID"),
        ("Observation methodology", "Experiment 1, unchanged. Every repetition is one "
                                    "call to srv6obs.run.execute_run with the same "
                                    "policies, capture scope, probe generator, "
                                    "fingerprint format, correlator and execution-event "
                                    "reconstruction. Experiment 5 adds repetition and a "
                                    "repeatability layer, and nothing else."),
        ("Admitted repetitions", len(corpus)),
        ("Conditions", ", ".join(sorted({f"{c['policy_id']}-{c['representation']}"
                                         for c in corpus}))),
        ("Probes per repetition", 100),
        (None, None),
        ("Central question", "To what extent does repeated execution of an identical "
                             "SRv6 network program under controlled conditions produce "
                             "consistent execution-state transformations and consistent "
                             "observable evidence?"),
        ("Secondary question", "Does the repeatability of observable execution differ "
                               "between Classic SRv6 and NEXT-CSID compressed SRv6?"),
        (None, None),
        ("D_T", "share of repetitions whose every instruction reproduced the declared "
                "expected state, for every correlated probe of that repetition"),
        ("TC_j / TC_P", "per-transition consistency, and its mean over the program"),
        ("SC_x,j", "per-state-variable consistency at one instruction"),
        ("C_trace", "evidence-supported instructions / declared instructions"),
        ("C_obs, C_D, C_I, C_U", "observation coverage over the state parameters the "
                                 "declared model requires; C_D + C_I + C_U = 1"),
        ("OCS_x", "observation-class stability of one parameter across repetitions"),
        ("C_corr", "correlated probes / generated probes"),
        ("C_cap", "readable capture files / planned capture points"),
        (None, None),
        ("D", CLASS_DEFINITIONS["D"]),
        ("I", CLASS_DEFINITIONS["I"]),
        ("U", CLASS_DEFINITIONS["U"]),
        (None, None),
        ("Not in this workbook", "No PASS/FAIL verdict. The results are measured state, "
                                 "evidence, coverage and consistency. A parameter no "
                                 "evidence establishes is U and stays U; a component the "
                                 "declared model marks not applicable leaves the "
                                 "denominator rather than counting as a failure to "
                                 "observe."),
        ("Expected trace", "expected/expected_execution.json, generated by srv6obs.expect "
                           "from the declared program, the behaviour catalogue and the "
                           "SID allocation BEFORE each run transmitted anything. No "
                           "repetition is used as the expectation for the others."),
    ], row)
    W.section(sheet, "Sheets", row, "Run_Inventory and Raw_Index locate the evidence; "
              "Packet_Correlation through Capture_Completeness carry the run-level "
              "values; Final_Summary and Classic_vs_uSID aggregate them.")

    # ------------------------------------------------------- evidence sheets
    _sheet(book, "Run_Inventory", "Table 1 — condition and run inventory",
           "One row per repetition. The acquisition ID is the digest of the run's own "
           "frozen manifest.sha256, so two runs share one only if their raw evidence is "
           "byte-identical.", O.TABLE1_COLUMNS, tables["table1"])

    _sheet(book, "Raw_Index", "Raw evidence index",
           "Where each repetition's immutable acquisition lives, and its size.",
           O.RAW_INDEX_COLUMNS, tables["raw_index"])

    _sheet(book, "Packet_Correlation", "Packet correlation, per repetition",
           "How the deterministic correlator resolved each repetition's frames: "
           "uniquely correlated, ambiguous, duplicate identity, or carrying no "
           "correlation key at all. Timestamps are never an identity.",
           O.CORRELATION_COLUMNS, tables["correlation"])

    _sheet(book, "Execution_Events", "Reconstructed execution events per instruction",
           "One row per repetition per declared instruction: how many of the "
           "repetition's correlated probes were bracketed at that node, and what the "
           "bracket rested on.", O.EXECUTION_EVENT_COLUMNS, tables["execution_events"])

    _sheet(book, "Five_Level_Observation", "Table 4 — five-level observation repeatability",
           "Built by Experiment 1's own five-level projection over these E5 runs. "
           "O_CP control plane, O_N node, O_DP data plane, O_P packet, O_NW network "
           "effect. A level marked N/A was not applicable, which is never read as 0.",
           O.TABLE4_COLUMNS, tables["table4"])

    _sheet(book, "State_Consistency", "SC_x,j — state-variable consistency",
           "Per instruction, per state variable: in how many repetitions did the "
           "variable match the declared expected state for every correlated probe. "
           "A variable the declared model does not constrain at an instruction is "
           "marked not applicable and carries no ratio.",
           O.STATE_CONSISTENCY_COLUMNS, tables["state_consistency"])

    transitions_sheet = _sheet(book, "Transition_Consistency", "TC_j — per-transition consistency",
           "A transition is consistent in a repetition when every constrained state "
           "variable matched for every correlated probe of that repetition.",
           O.TRANSITION_COLUMNS, tables["transitions"])

    _sheet(book, "Trace_Coverage", "C_trace — complete-trace reconstruction",
           "How much of the declared execution trace each repetition's evidence "
           "supported, and whether the whole trace matched.",
           O.TRACE_COVERAGE_COLUMNS, tables["trace_coverage"])

    _sheet(book, "Observation_Coverage", "C_obs, C_D, C_I, C_U",
           "Over the state parameters the declared expected model requires at each "
           "instruction. partition_check is C_D + C_I + C_U and must be 1.",
           O.OBSERVATION_COVERAGE_COLUMNS, tables["observation_coverage"])

    _sheet(book, "Observation_Class_Stability", "OCS_x — observation-class stability",
           "Whether a parameter stayed in the same observability class across "
           "repetitions. A parameter whose class changes between runs is listed with "
           "the classes it took.", O.CLASS_STABILITY_COLUMNS, tables["class_stability"])

    _sheet(book, "Capture_Completeness", "C_cap — capture completeness",
           "Planned capture points against readable capture files, and the finer "
           "reading: node brackets delivered against node brackets the declared trace "
           "requires (§11.8).", O.CAPTURE_COLUMNS, tables["capture"])

    _sheet(book, "Correlation_Completeness", "C_corr — packet-correlation completeness",
           "Correlated probes over generated probes, per repetition. Correlation is an "
           "instrument measure: a probe that was not correlated is missing evidence, "
           "never evidence of execution variation (§11.7).",
           ["policy", "representation", "run", "packets_generated",
            "correlated_forward", "C_corr"], tables["correlation"])

    _sheet(book, "Instruction_Progression", "Segments Left against the Destination "
           "Address, per instruction",
           "The §5 evidence. Under NEXT-CSID a compressed instruction can advance while "
           "Segments Left does not change, so Segments Left alone is never read as "
           "instruction progression.", O.PROGRESSION_COLUMNS, tables["progression"])

    _sheet(book, "Numerical_Stability", "Table 5 — numerical stability",
           "Mean, sample standard deviation and coefficient of variation, for "
           "numerical quantities only. No SID, node, behaviour, interface or D/I/U "
           "category appears here; those are reported as consistency ratios (§11.11). "
           "A single observation has no sample SD and the cell is left empty.",
           tables["table5_columns"], tables["table5"])

    _sheet(book, "Classic_vs_uSID", "Table 7 — Classic against NEXT-CSID",
           "A difference is a difference in repeatability or observability. It is not "
           "read as one representation performing better than the other (§11.12).",
           O.TABLE7_COLUMNS, tables["table7"])

    # ------------------------------------------------------- run repeatability
    runs_sheet = _sheet(book, "Run_Repeatability", "Table 2 — run-level repeatability",
           "One row per repetition, carrying every run-level metric the condition "
           "aggregates are computed from.", O.TABLE2_COLUMNS, tables["table2"])

    _sheet(book, "Instruction_Repeatability", "Table 3 — instruction-level repeatability",
           "The principal Experiment 5 table: per instruction, the consistency of each "
           "observable state variable and the transition consistency TC_j.",
           O.TABLE3_COLUMNS, tables["table3"])

    # -------------------------------------------------------- Final_Summary
    sheet = book.create_sheet("Final_Summary")
    row = W.title(sheet, "Table 6 — final policy-level repeatability summary",
                  "D_T and TC_P are recomputed here as formulas over Run_Repeatability "
                  "and Transition_Consistency, so this sheet cannot disagree with the "
                  "run-level evidence it summarises.")
    columns = O.TABLE6_COLUMNS
    header_row = row
    W.table(sheet, list(columns), tables["table6"], start_row=header_row)

    # Replace the headline aggregates with formulas over the run-level sheets.
    # The ranges are derived from where each of those sheets actually put its
    # header, never assumed: both carry a title and a subtitle above it.
    run_first = runs_sheet.header_row + 1
    run_last = run_first + len(tables["table2"]) - 1
    transition_first = transitions_sheet.header_row + 1
    transition_last = transition_first + len(tables["transitions"]) - 1
    column_of = {name: get_column_letter(i + 1) for i, name in enumerate(columns)}

    def run_range(letter: str) -> str:
        return f"Run_Repeatability!${letter}${run_first}:${letter}${run_last}"

    def transition_range(letter: str) -> str:
        return (f"Transition_Consistency!${letter}${transition_first}:"
                f"${letter}${transition_last}")

    run_column = {name: get_column_letter(i + 1)
                  for i, name in enumerate(O.TABLE2_COLUMNS)}
    transition_column = {name: get_column_letter(i + 1)
                         for i, name in enumerate(O.TRANSITION_COLUMNS)}
    for offset, record in enumerate(tables["table6"], start=1):
        if not record.get("runs"):
            continue
        excel_row = header_row + offset
        policy = record["policy"]
        representation = record["representation"]
        selector = (f'{run_range(run_column["policy"])},"{policy}",'
                    f'{run_range(run_column["representation"])},"{representation}"')
        sheet[f"{column_of['D_T']}{excel_row}"] = (
            f'=COUNTIFS({selector},'
            f'{run_range(run_column["trace_match"])},TRUE)'
            f'/COUNTIFS({selector})')
        sheet[f"{column_of['TC_P']}{excel_row}"] = (
            f'=AVERAGEIFS({transition_range(transition_column["TC_j"])},'
            f'{transition_range(transition_column["policy"])},"{policy}",'
            f'{transition_range(transition_column["representation"])},'
            f'"{representation}")')
        for target, source_column in (("mean_C_trace", "C_trace"),
                                      ("mean_C_obs", "C_obs"),
                                      ("mean_C_corr", "C_corr"),
                                      ("mean_C_cap", "C_cap")):
            sheet[f"{column_of[target]}{excel_row}"] = (
                f'=AVERAGEIFS({run_range(run_column[source_column])},{selector})')
        for name in ("D_T", "TC_P", "mean_C_trace", "mean_C_obs", "mean_C_corr",
                     "mean_C_cap"):
            sheet[f"{column_of[name]}{excel_row}"].number_format = "0.000"

    return W.save(book, path)
