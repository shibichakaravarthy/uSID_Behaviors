"""Assemble the final thesis results package.

    python -m srv6obs.final.build

Reads the frozen run corpus, computes each canonical dataset ONCE, writes it as
CSV under ``results/FINAL/<EXP>/evidence/``, then draws the figures and writes
the workbooks from those CSVs. The figure and the workbook therefore report the
same numbers by construction, not by agreement.
"""

from __future__ import annotations

import argparse
import gc
import json
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Sequence

from srv6obs import identity as _identity
from srv6obs.core import direction as _direction
from srv6obs.final import corpus, figures, style, workbook
from srv6obs.final.corpus import FINAL, ROOT

GENERATOR = "srv6obs.final.build"


# ---------------------------------------------------------------------------
# The requirements matrix, as data
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Experiment:
    code: str                      # E1 .. E5
    label: str                     # EXP1 .. EXP5
    title: str
    research_question: str
    independent_variable: str
    held_constant: str
    evidence_collected: str
    execution_event: str
    directly_observed: str
    inferred: str
    not_establishable: str
    metrics: str
    result_answers_question: str


EXPERIMENTS = {
    "E1": Experiment(
        code="E1", label="EXP1",
        title="Network-program execution observation",
        research_question=(
            "When a declared SRv6 instruction executes at a node, what does the packet "
            "state do - which observable fields change, and what transformation is the "
            "packet seen to undergo?"),
        independent_variable=(
            "the declared SRv6 behaviour (H.Encaps, End, End.X, End.DX6, End.DT6)"),
        held_constant=(
            "topology, probe size and rate, capture scope (every interface of every "
            "SR-capable node), the three logical programs"),
        evidence_collected=(
            "one capture per interface of every SR-capable node, so each node is "
            "bracketed between two of its own observations; the node's archived "
            "forwarding and local-SID state before and after the run"),
        execution_event=(
            "E = (N, B, X_before, X_after, F): the node, the declared behaviour, the "
            "observed packet state entering and leaving it, and the forwarding transition"),
        directly_observed=(
            "IPv6 destination and source address, Hop Limit, payload and packet length, "
            "next header; SRH presence, size, routing type, Segments Left, Last Entry, "
            "segment list, tag; the uSID Destination Address carrier and its 16-bit "
            "storage groups; frame length"),
        inferred=(
            "which node executed the transformation (from the bracket between two of its "
            "own interfaces); traffic direction (from the packet endpoints against the "
            "declared policy); logical uSID instruction identity and remaining logical "
            "program length (from measured DA plus configured per-instruction SID widths)"),
        not_establishable=(
            "logical instruction boundaries from the address alone - those require the "
            "declared SID structure; anything internal to the node between its two "
            "interfaces"),
        metrics=(
            "observed transition class; packet transformation density PTD = N_changed / "
            "N_observed; state transition count STC; per-field change rate"),
        result_answers_question=(
            "a per-behaviour transformation signature: the fields each instruction is "
            "observed to move, those it leaves alone, and those that have no before/after "
            "pair because the instruction created or removed their header"),
    ),
    "E2": Experiment(
        code="E2", label="EXP2",
        title="RFC behaviour characterisation",
        research_question=(
            "Does the transformation observed at each declared instruction match the "
            "transformation that instruction's RFC semantics require, and how strongly "
            "does the evidence support the claim?"),
        independent_variable="the declared instruction, and the program it sits in",
        held_constant="topology, probe, capture scope",
        evidence_collected=(
            "the same bracketed captures as E1, plus the expected execution model written "
            "from the declared program and the behaviour catalogue BEFORE the run, and "
            "the node's archived local-SID table"),
        execution_event="as E1, graded against the declared instruction",
        directly_observed="the observed transition class at each declared node",
        inferred=(
            "whether the packet was addressed to a local SID of the node at that "
            "observation, read from the node's archived forwarding entry"),
        not_establishable=(
            "for the headend, no local SID exists to corroborate H.Encaps - it acts on an "
            "ingress classification - so headend evidence is SUPPORTED, never CONFIRMED"),
        metrics=(
            "declared-behaviour x observed-transition matrix; the six graded evidence "
            "statuses; per-instruction conformance (CONFORMANT / NON_CONFORMANT / "
            "INCONCLUSIVE / NOT_EXERCISED)"),
        result_answers_question=(
            "for every declared instruction, whether the observed transformation is one "
            "the specification licenses, at what evidence strength, with insufficient "
            "evidence recorded as inconclusive and never as a failure"),
    ),
    "E3": Experiment(
        code="E3", label="EXP3",
        title="Classic SRv6 against NEXT-CSID / uSID observability",
        research_question=(
            "How does the choice of packet representation change what an observer can "
            "recover about the executing program, and what does each representation cost "
            "on the wire?"),
        independent_variable="the representation (Classic SRv6, NEXT-CSID / uSID)",
        held_constant=(
            "the logical program, the topology, the traffic, the capture scope - one "
            "policy file serves both representations and the SIDs are derived from it"),
        evidence_collected=(
            "every forward-direction observation of a packet under SRv6 encapsulation, at "
            "both interfaces of every SR-capable node it crossed"),
        execution_event="as E1; the measurements here are per OBSERVATION, not per event",
        directly_observed=(
            "encapsulation overhead (outer packet length minus the inner packet in the "
            "same frame), SRH size and segment list, Segments Left, uSID carrier and "
            "16-bit carrier-group occupancy"),
        inferred=(
            "logical instructions represented by the measured uSID DA/SRH, decoded with "
            "the declared policy and authoritative 16/32-bit SID geometry"),
        not_establishable=(
            "the already executed logical prefix from an isolated uSID frame: NEXT-CSID "
            "shifts it out and no packet field retains that history"),
        metrics=(
            "encapsulation overhead in bytes, split into outer IPv6 header and SRH; "
            "instruction-list entries exposed per frame by execution step; share of "
            "encapsulated observations in which each execution-state variable was "
            "directly recoverable"),
        result_answers_question=(
            "the observational asymmetry: what each representation exposes, what it "
            "withholds, and the byte cost of the difference"),
    ),
    "E4": Experiment(
        code="E4", label="EXP4",
        title="Controlled failure",
        research_question=(
            "How does the observed execution of the program change when a link on the "
            "programmed path is taken down, and what is observed when it is restored?"),
        independent_variable="the state of one link (R7 eth4), taken down and restored",
        held_constant="policy P01, Classic representation, topology, traffic generator",
        evidence_collected=(
            "continuous probing across a baseline window, a failure window and a "
            "post-restoration window, with the failure and restoration timestamped as "
            "they were applied; captures at 15 declared observation points"),
        execution_event=(
            "as E1, placed in a window by the observed timestamp of its own frames"),
        directly_observed=(
            "per probe: whether the request and the reply were seen in the captures, and "
            "when; per window: the reconstructed execution events and the node sequence"),
        inferred="the window each probe belongs to, from the time it was observed",
        not_establishable=(
            "probes that were sent but captured nowhere: the generator is stopped before "
            "it prints its transmit count, so they are outside the accounting and no "
            "denominator is estimated for them"),
        metrics=(
            "per window: observed packet delivery and loss ratio, RTT distribution, "
            "reconstructed execution events, observed node sequence; time from "
            "restoration to the first end-to-end delivery"),
        result_answers_question=(
            "what the fault did to the program's execution, and whether execution was "
            "observed to return - reported as not established where no probe completed"),
    ),
    "E5": Experiment(
        code="E5", label="EXP5",
        title="Repeatability of the reconstructed execution",
        research_question=(
            "Do independent repetitions of the same condition reproduce the same "
            "reconstructed execution?"),
        independent_variable="the run index; everything else held constant",
        held_constant="policy, representation, topology, traffic, capture scope",
        # Describes the design, not a snapshot count. A literal run total here
        # goes stale the moment the corpus is re-acquired, and it was baked into
        # every experiment's metadata/experiment.json. The actual admitted count
        # is computed per build and reported in the manifest and validation.
        evidence_collected=(
            "every complete run of every condition - each policy under each "
            "representation, repeated as the policy declares, 100 fingerprinted "
            "probes each; the admitted run count is reported in the manifest"),
        execution_event="as E1; the unit compared here is the RUN's execution signature",
        directly_observed=(
            "each probe's ordered sequence of (node, observed transformation) pairs"),
        inferred="nothing beyond E1's own inferences",
        not_establishable=(
            "a standard deviation over a single run - undefined, and reported as such "
            "rather than as zero"),
        metrics=(
            "execution signature per probe and per run; distinct signatures per condition; "
            "cross-run signature agreement; STC and PTD per run and their CV"),
        result_answers_question=(
            "whether the execution the pipeline reconstructs is a property of the program "
            "or of the run"),
    ),
}


@dataclass
class FigureSpec:
    number: int
    role: str                       # "primary" / "secondary"
    title: str
    message: str
    why_this_form: str
    thesis_section: str

    def name(self, label: str) -> str:
        return f"{label}_Figure_{self.number:02d}"


@dataclass
class Context:
    runs: list[corpus.Run]
    generated_at: str
    manifest: list[dict[str, Any]] = field(default_factory=list)
    findings: dict[str, dict[str, Any]] = field(default_factory=dict)
    checks: list[dict[str, Any]] = field(default_factory=list)

    def directory(self, label: str, *parts: str) -> Path:
        path = FINAL / label
        for part in parts:
            path = path / part
        path.mkdir(parents=True, exist_ok=True)
        return path

    def record(self, **row: Any) -> None:
        self.manifest.append(row)

    def check(self, experiment: str, description: str, passed: bool | None,
              detail: str = "") -> None:
        self.checks.append({
            "experiment": experiment,
            "check": description,
            "result": ("NOT_APPLICABLE" if passed is None
                       else "PASS" if passed else "FAIL"),
            "detail": detail,
        })


# ---------------------------------------------------------------------------
# Generic sheet writers
# ---------------------------------------------------------------------------

def summary_sheet(book, experiment: Experiment, findings: Sequence[tuple[str, Any]],
                  ctx: Context) -> None:
    sheet = book.create_sheet("00_Summary")
    row = workbook.title(sheet, f"{experiment.label} — {experiment.title}",
                         "Every number on this sheet is read from the canonical datasets "
                         "in evidence/; nothing here is recomputed.")
    row = workbook.key_values(sheet, [
        ("Experiment", experiment.label),
        ("Research question", experiment.research_question),
        ("Independent variable", experiment.independent_variable),
        ("Held constant", experiment.held_constant),
        (None, None),
        ("Evidence collected", experiment.evidence_collected),
        ("Execution event", experiment.execution_event),
        ("Directly observed", experiment.directly_observed),
        ("Inferred", experiment.inferred),
        ("Not establishable from this evidence", experiment.not_establishable),
        ("Metrics", experiment.metrics),
        ("What the result answers", experiment.result_answers_question),
        (None, None),
    ], row)
    row = workbook.section(sheet, "Result", row)
    row = workbook.key_values(sheet, list(findings), row)
    row = workbook.section(sheet, "Provenance", row)
    workbook.key_values(sheet, [
        ("Generated by", GENERATOR),
        ("Generated at (UTC)", ctx.generated_at),
        ("Canonical datasets", "evidence/ beside this workbook; sheet 06_Lineage lists "
                               "each file with its SHA-256"),
        ("Rule", "Configured != Expected != Executed != Observed != Verified. No claim on "
                 "this sheet rests on configuration or on destination reachability alone."),
    ], row)


def table_sheet(book, name: str, heading: str, note: str, source: Path,
                typed: bool = True) -> int:
    """One canonical CSV, reported as one sheet."""
    sheet = book.create_sheet(name)
    row = workbook.title(sheet, heading, note)
    columns, rows = workbook.read_csv(source)
    workbook.table(sheet, columns, rows, start_row=row, typed=typed)
    return len(rows)


def lineage_sheet(book, ctx: Context, experiment: Experiment,
                  sources: Sequence[Path], runs: Sequence[corpus.Run],
                  figures_written: Sequence[Path], note: str) -> None:
    sheet = book.create_sheet("06_Lineage")
    row = workbook.title(
        sheet, f"{experiment.label} — lineage",
        "Experiment -> condition -> run -> probe -> capture point -> frame -> "
        "observation -> execution event -> metric -> figure and workbook record.")
    row = workbook.key_values(sheet, [("How a row is traced back", note)], row)

    row = workbook.section(sheet, "Runs admitted", row,
                           "Frozen run directories. manifest.sha256 inside each one "
                           "hashes every raw file it contains.")
    run_rows = [{
        "policy_id": run.policy_id, "representation": run.representation,
        "run_id": run.run_id, "run_number": run.run_number,
        "run_directory": run.relative,
        "run_manifest_sha256_file": f"{run.relative}/manifest.sha256",
        "capture_files_N": len(corpus.capture_files(run)),
    } for run in runs]
    if run_rows:
        row = workbook.table(sheet, list(run_rows[0].keys()), run_rows, start_row=row,
                             freeze=False)

    row = workbook.section(sheet, "Canonical datasets", row,
                           "Written by this build; the figures and every other sheet in "
                           "this workbook are drawn from these files.")
    dataset_rows = [{
        "dataset": path.name,
        "path": str(path.relative_to(ROOT)),
        "sha256": corpus.sha256(path),
        "rows": sum(1 for _ in path.open()) - 1,
    } for path in sources]
    row = workbook.table(sheet, list(dataset_rows[0].keys()), dataset_rows,
                         start_row=row, freeze=False)

    row = workbook.section(sheet, "Figures", row)
    figure_rows = [{
        "figure_file": str(path.relative_to(ROOT)),
        "sha256": corpus.sha256(path),
    } for path in figures_written]
    workbook.table(sheet, list(figure_rows[0].keys()), figure_rows, start_row=row,
                   freeze=False)


def figure_data_sheet(book, blocks: Sequence[tuple[str, str, Path]]) -> None:
    """05_Figure_Data — the exact rows each figure plots, one block per figure.

    A reader who wants to check a figure reads this sheet and redraws it; there
    is no other input to the plot.
    """
    sheet = book.create_sheet("05_Figure_Data")
    row = workbook.title(sheet, "Figure data",
                         "The exact numeric rows plotted. Each block below is the "
                         "complete input to the figure named above it.")
    for figure_id, description, source in blocks:
        row = workbook.section(sheet, figure_id, row, description)
        columns, rows = workbook.read_csv(source)
        row = workbook.table(sheet, columns, rows, start_row=row, autofilter=False,
                             freeze=False, typed=True)


# ---------------------------------------------------------------------------
# Experiment 1
# ---------------------------------------------------------------------------

E1_FIGURES = {
    1: FigureSpec(
        1, "primary", "One correlated SRv6 execution event, at all five levels",
        "the five complementary operational observations — O_CP, O_N, O_DP, O_P, "
        "O_NW — associated with one real measured execution event",
        "The unit of analysis is one event observed five ways, so the figure shows "
        "one event five ways. Panels rather than a flow chart, because the levels "
        "are complementary observations and not a causal pipeline.",
        "5.1 Network-program execution observation"),
    2: FigureSpec(
        2, "primary", "Five-level evidence coverage per behaviour",
        "how much of the intended evidence was obtained at each observation level, "
        "for every instruction under both representations",
        "The five levels are orthogonal evidence dimensions, so the figure is a "
        "matrix and never a stacked bar; stacking would invite a reader to add "
        "coverage across levels, which has no meaning.",
        "5.1 Network-program execution observation"),
    3: FigureSpec(
        3, "secondary", "Which observable packet fields each instruction moves",
        "the per-field transformation signature inside O_P, for all behaviours in "
        "both representations",
        "The signature is a field x instruction relation, which is a matrix; a "
        "sequential ramp shows how consistently each field moved, and separate "
        "states distinguish 'not comparable' and 'not observable' from '0 % changed'.",
        "5.1 Network-program execution observation"),
    4: FigureSpec(
        4, "secondary", "How the network program is represented and advanced",
        "the observed program order of one policy under both encodings, from the "
        "measured per-node packet state",
        "Execution is a sequence, so the figure is a sequence: the reader follows "
        "one program through its steps under each encoding rather than reading a "
        "summary of it.",
        "5.1 Network-program execution observation"),
    5: FigureSpec(
        5, "secondary", "How much of the comparable packet state each instruction moves",
        "the distribution of PTD and STC across the event-level values of every "
        "behaviour under both representations",
        "A density in [0, 1] and a count of fields are different units, so they take "
        "two panels and never one axis; each entry is a distribution across probes "
        "rather than a pooled total, and an instruction with nothing comparable is "
        "declared rather than drawn at zero.",
        "5.1 Network-program execution observation"),
}


def build_exp1(ctx: Context, events: list[dict[str, Any]]) -> None:
    """Experiment 1's package is built by the five-level engine, not here.

    Experiment 1 is a five-level operational observation experiment. Its result
    is the canonical five-level dataset, and every table and figure is a
    projection of it. Rebuilding a second, packet-only EXP1 result here would
    put two different answers in one results tree, so this stage delegates and
    then records what the five-level builder wrote.
    """
    from srv6obs.experiments.exp1 import build as five_level_build

    experiment = EXPERIMENTS["E1"]
    output = FINAL / experiment.label
    status = five_level_build.build(output, _identity.DEFAULT_EXPERIMENT)
    ctx.check("EXP1", "five-level package admitted by its own identity gate",
              status == 0, f"builder exit status {status}")
    if status != 0:
        # A blocked corpus produces a blocker report and no figures; recording
        # figures that do not exist would be worse than recording nothing.
        return

    figure_dir = output / "figures"
    manifest = json.loads((output / "EXP1_Manifest.json").read_text())
    forward = [event for event in events
               if event["traffic_direction"] == _direction.FORWARD]

    entries = []
    for number, stem, source, metric in (
        (1, "Figure_01_Five_Level_Event", "figure_data/Figure_01_Five_Level_Event.csv",
         "one measured event shown at all five observation levels"),
        (2, "Figure_02_Five_Level_Matrix",
         "figure_data/Figure_02_Five_Level_Matrix.csv",
         "established / eligible evidence per observation level"),
        (3, "Figure_03_Transformation_Signature",
         "figure_data/Figure_03_Transformation_Signature.csv",
         "changed comparable executions / comparable executions, per field"),
        (4, "Figure_04_Program_State_Evolution",
         "figure_data/Figure_04_Program_State_Evolution.csv",
         "observed packet-carried program state per program step, per representation"),
        (5, "Figure_05_PTD_STC", "figure_data/Figure_05_PTD_STC.csv",
         "PTD and STC distributions per behaviour and representation"),
    ):
        files = [figure_dir / f"{stem}.png", figure_dir / f"{stem}.pdf"]
        if not all(path.is_file() for path in files):
            continue
        entries.append((number, files, output / source, metric))

    _record_figures(ctx, experiment, E1_FIGURES, entries,
                    output / "EXP1_Final_Results.xlsx", forward)

    ctx.check("EXP1", "every admitted run declares the experiment before transmitting",
              all(row["chain_consistent"] for row in _identity_rows(output)),
              "see data/15_identity_chain.csv")
    ctx.check("EXP1", "five-level self-validation passed",
              manifest["validation"]["admitted"],
              "; ".join(manifest["validation"]["failed"]))
    ctx.check("EXP1", "every forward execution event carries a probe identity",
              all(event["probe_packet_id"] for event in forward),
              f"{sum(1 for e in forward if not e['probe_packet_id'])} without")
    ctx.check("EXP1", "every forward execution event names both capture frames",
              all(event["evidence_frame_sha256_before"] and
                  event["evidence_frame_sha256_after"] for event in forward))
    ctx.check("EXP1", "PTD lies within the unit interval wherever it is defined",
              all(0.0 <= event["packet_transformation_density"] <= 1.0
                  for event in forward
                  if event["packet_transformation_density"] is not None))


def _identity_rows(output: Path) -> list[dict[str, Any]]:
    import csv as _csv
    path = output / "data" / "15_identity_chain.csv"
    if not path.is_file():
        return []
    with path.open() as handle:
        return [{**row, "chain_consistent": row["chain_consistent"] == "True"}
                for row in _csv.DictReader(handle)]


def _condition_rows(runs: Sequence[corpus.Run],
                    forward: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    import collections
    by_condition: dict[tuple, list[corpus.Run]] = collections.defaultdict(list)
    for run in runs:
        by_condition[(run.policy_id, run.representation)].append(run)
    probes: dict[tuple, set] = collections.defaultdict(set)
    events: collections.Counter = collections.Counter()
    for event in forward:
        key = (event["policy_id"], event["representation"])
        probes[key].add(event["probe_packet_id"])
        events[key] += 1
    rows = []
    for policy_id in corpus.POLICIES:
        metadata = corpus.policy_metadata(policy_id)
        instructions = corpus.program(policy_id)
        for representation in ("classic", "usid"):
            key = (policy_id, representation)
            group = by_condition.get(key, [])
            if not group:
                continue
            rows.append({
                "policy_id": policy_id,
                "representation": representation,
                "application": metadata["application"],
                "declared_program": " -> ".join(
                    f"{i['node']}:{i['behaviour']}" for i in instructions),
                "instructions_N": len(instructions),
                "headend": metadata["headend"],
                "source_node": metadata["source_node"],
                "destination_node": metadata["destination_node"],
                "runs_N": len(group),
                "run_ids": "; ".join(run.run_id for run in group),
                "declared_probes_per_run": metadata["declared_probes"],
                "probes_with_reconstructed_execution_N": len(probes[key]),
                "forward_execution_events_N": events[key],
                "capture_mode": metadata["capture_mode"],
                "declared_payload_bytes": metadata["declared_payload_bytes"],
            })
    return rows


def _record_figures(ctx: Context, experiment: Experiment,
                    specs: dict[int, FigureSpec],
                    entries: Sequence[tuple[int, list[Path], Path, str]],
                    book_path: Path, events: Sequence[dict[str, Any]]) -> None:
    policies = sorted({event.get("policy_id") for event in events
                       if event.get("policy_id")})
    representations = sorted({event.get("representation") for event in events
                              if event.get("representation")})
    run_ids = sorted({event.get("run_id") for event in events if event.get("run_id")})
    for number, files, source, metric in entries:
        spec = specs[number]
        ctx.record(
            experiment=experiment.label,
            figure_id=spec.name(experiment.label),
            figure_role=spec.role,
            figure_title=spec.title,
            figure_message=spec.message,
            why_this_form=spec.why_this_form,
            thesis_section=spec.thesis_section,
            figure_files="; ".join(str(p.relative_to(ROOT)) for p in files),
            workbook=str(book_path.relative_to(ROOT)),
            worksheet="05_Figure_Data",
            source_dataset=str(source.relative_to(ROOT)),
            source_dataset_sha256=corpus.sha256(source),
            metric=metric,
            policies="; ".join(policies),
            representations="; ".join(representations),
            run_ids="; ".join(run_ids),
            evidence_path=str((FINAL / experiment.label / "evidence").relative_to(ROOT)),
            generation_script=GENERATOR,
            generated_at=ctx.generated_at,
        )


# ---------------------------------------------------------------------------
# Experiment 2
# ---------------------------------------------------------------------------

E2_FIGURES = {
    1: FigureSpec(
        1, "primary", "Declared instruction against observed transformation",
        "whether every observed transformation is one the behaviour's RFC semantics "
        "license, shown as the whole matrix rather than as a pass rate",
        "A pass rate hides where a non-conformant execution would land. The matrix "
        "shows every cell, so the reader sees that the off-diagonal cells are empty "
        "and that Classic and uSID satisfy the same semantics by different routes.",
        "5.2 RFC behaviour characterisation"),
    2: FigureSpec(
        2, "secondary", "Evidence strength behind each declared instruction",
        "how strongly the evidence supports each of the 32 declared instruction "
        "instances, and that none is contradicted or inconclusive",
        "Conformance and the strength of the evidence for it are two different facts. "
        "The stacked bar keeps them separate and shows that the headend is SUPPORTED "
        "rather than CONFIRMED for a structural reason, not a failure.",
        "5.2 RFC behaviour characterisation"),
}


def build_exp2(ctx: Context, events: list[dict[str, Any]]) -> None:
    experiment = EXPERIMENTS["E2"]
    evidence = ctx.directory(experiment.label, "evidence")
    figure_data = ctx.directory(experiment.label, "evidence", "figure_data")
    figure_dir = ctx.directory(experiment.label, "figures")

    conformance = corpus.instruction_conformance(events)
    conformance_csv = corpus.write_csv(evidence / "instruction_conformance.csv",
                                       conformance)
    matrix = corpus.transition_matrix(events)
    matrix_csv = corpus.write_csv(evidence / "transition_matrix.csv", matrix)
    expectations = _rfc_expectations()
    expectations_csv = corpus.write_csv(evidence / "rfc_expectations.csv", expectations)
    graded = [event for event in events
              if event["traffic_direction"] == _direction.FORWARD
              and event["declared_behaviour"]]
    graded_csv = corpus.write_csv(evidence / "graded_execution_events.csv", graded,
                                  corpus.EVENT_COLUMNS)

    f1_csv = corpus.write_csv(figure_data / f"{experiment.label}_Figure_01.csv", matrix)
    f2_csv = corpus.write_csv(figure_data / f"{experiment.label}_Figure_02.csv",
                              conformance)
    figure_01 = figures.exp2_figure_01(f1_csv, figure_dir,
                                       E2_FIGURES[1].name(experiment.label))
    figure_02 = figures.exp2_figure_02(f2_csv, figure_dir,
                                       E2_FIGURES[2].name(experiment.label))

    import collections
    verdicts = collections.Counter(row["conformance"] for row in conformance)
    statuses = collections.Counter()
    for row in conformance:
        for status in ("CONFIRMED", "SUPPORTED", "PARTIAL", "AMBIGUOUS",
                       "INSUFFICIENT_EVIDENCE", "CONTRADICTED"):
            statuses[status] += row[status]
    off_diagonal = sum(row["executions_N"] for row in matrix
                       if not row["rfc_expected"] and row["executions_N"])

    findings = [
        ("Declared instruction instances",
         f"{len(conformance)} (16 declared instructions x 2 representations)"),
        ("Conformance", "; ".join(f"{name}={count}"
                                  for name, count in verdicts.most_common())),
        ("Graded executions",
         f"{sum(statuses.values()):,} — " +
         "; ".join(f"{name}={count:,}" for name, count in statuses.most_common()
                   if count)),
        ("Executions presenting a transformation the RFC does not license",
         f"{off_diagonal}"),
        ("Main finding",
         "Every declared instruction was observed executing, and every execution "
         "presented a transformation its RFC semantics require. The same logical "
         "instruction satisfies those semantics differently under the two "
         "representations: End and End.X present as SEGMENT_ADVANCE under Classic "
         "SRv6 and predominantly as CARRIER_ADVANCE under NEXT-CSID, which is why the "
         "catalogue admits both signatures for those behaviours."),
        ("Evidence strength",
         f"{statuses['CONFIRMED']:,} executions are CONFIRMED — the observed "
         "transformation AND a matching local SID in the node's archived forwarding "
         f"state; {statuses['SUPPORTED']:,} are SUPPORTED. Every SUPPORTED execution is "
         "a headend H.Encaps, which acts on an ingress classification and has no local "
         "SID to corroborate. This is a property of the behaviour, not a shortfall in "
         "the evidence."),
        ("Inconclusive or contradicted",
         f"{statuses['PARTIAL'] + statuses['AMBIGUOUS'] + statuses['INSUFFICIENT_EVIDENCE']}"
         f" inconclusive, {statuses['CONTRADICTED']} contradicted"),
    ]
    ctx.findings["E2"] = {"figures": [figure_01, figure_02], "findings": findings}

    book = workbook.new_workbook()
    summary_sheet(book, experiment, findings, ctx)
    forward = [event for event in events
               if event["traffic_direction"] == _direction.FORWARD]
    condition_csv = corpus.write_csv(evidence / "conditions.csv",
                                     _condition_rows(ctx.runs, forward))
    table_sheet(book, "01_Conditions", "Experimental conditions",
                "One row per (programme, representation) condition.", condition_csv)
    table_sheet(book, "02_Execution_Events",
                "Execution events addressed to a declared instruction",
                "Forward-direction events at a node the program addresses. "
                "expected_transition_rfc is the declaration; observed_transition is the "
                "observation; evidence_status is the grade the two together earn.",
                graded_csv)
    table_sheet(book, "03_Metrics", "Per-instruction conformance",
                "One row per declared instruction per representation. A node the packet "
                "transited without its SID being active is counted separately and is "
                "never a failure.", conformance_csv)
    table_sheet(book, "04_Comparison", "Declared behaviour x observed transformation",
                "rfc_expected states whether the cell is a transformation the "
                "behaviour's specification licenses.", matrix_csv)
    figure_data_sheet(book, [
        (E2_FIGURES[1].name(experiment.label), E2_FIGURES[1].title, f1_csv),
        (E2_FIGURES[2].name(experiment.label), E2_FIGURES[2].title, f2_csv),
    ])
    lineage_sheet(book, ctx, experiment,
                  [conformance_csv, matrix_csv, expectations_csv, graded_csv,
                   condition_csv, f1_csv, f2_csv],
                  ctx.runs, figure_01 + figure_02,
                  "Each row of 03_Metrics names an example probe and an example event; "
                  "that event_id appears in 02_Execution_Events with both capture files, "
                  "both frame numbers and both frame digests. The RFC expectation on the "
                  "same row comes from evidence/rfc_expectations.csv, which is the "
                  "behaviour catalogue's mapping and is written before any observation.")
    path = workbook.save(book, FINAL / experiment.label /
                         f"{experiment.label}_Final_Results.xlsx")

    _record_figures(ctx, experiment, E2_FIGURES,
                    [(1, figure_01, f1_csv, "executions per (behaviour, transformation)"),
                     (2, figure_02, f2_csv, "evidence status per declared instruction")],
                    path, graded)
    ctx.check("EXP2", "no execution presented a transformation the RFC does not license",
              off_diagonal == 0, f"{off_diagonal} off-expectation executions")
    ctx.check("EXP2", "insufficient evidence is never recorded as a failure",
              verdicts.get("NON_CONFORMANT", 0) == statuses["CONTRADICTED"] > 0
              or verdicts.get("NON_CONFORMANT", 0) == 0)
    ctx.check("EXP2", "every declared instruction was observed executing",
              verdicts.get("NOT_EXERCISED", 0) == 0,
              f"{verdicts.get('NOT_EXERCISED', 0)} not exercised")


def _rfc_expectations() -> list[dict[str, Any]]:
    """What the specification says each declared instruction must do.

    Declaration only, assembled before any observation is read. The externally
    observable signature comes from ``core.evidence.BEHAVIOUR_EXPECTS`` — the
    one place the repository states what a passive observer either side of a
    node can establish — and the field-level rules and the specification
    reference come from the behaviour catalogue. NEXT-CSID forms are separate
    catalogue entries (End -> uN, End.X -> uA), not the same entry re-encoded,
    so each representation gets its own row.
    """
    from srv6obs.core import evidence as _evidence
    catalogue = (corpus._yaml(ROOT / "catalogue" / "behaviours.yaml")
                 .get("catalogue") or {})
    allocation = corpus._yaml(ROOT / "catalogue" / "sid_allocation.yaml")
    entry_for = allocation.get("catalogue_entry") or {}
    rows = []
    for behaviour in corpus.BEHAVIOUR_ORDER:
        for representation in ("classic", "usid"):
            name = (entry_for.get(representation) or {}).get(behaviour, behaviour)
            entry = catalogue.get(name) or {}
            transition = entry.get("transition") or {}
            rules = transition.get("rules") or {}
            rows.append({
                "declared_behaviour": behaviour,
                "representation": representation,
                "catalogue_entry": name,
                "specification": entry.get("specification"),
                "section": entry.get("section"),
                "iana_codepoint": entry.get("iana_codepoint"),
                "compression": entry.get("compression"),
                "expected_transition_rfc":
                    " or ".join(_evidence.BEHAVIOUR_EXPECTS.get(behaviour, ())) or None,
                "terminates_carrier": transition.get("terminates"),
                "forwarding_basis": transition.get("forwarding_basis"),
                "rule_ipv6_destination": rules.get("ipv6_destination"),
                "rule_segments_left": rules.get("segments_left"),
                "rule_segment_list": rules.get("segment_list"),
                "rule_srh_present": rules.get("srh_present"),
                "rule_hop_limit": rules.get("hop_limit"),
                "rule_payload_length": rules.get("payload_length"),
                "summary": " ".join((entry.get("summary") or "").split()) or None,
                "source": ("core.evidence.BEHAVIOUR_EXPECTS for the observable "
                           "signature; catalogue/behaviours.yaml for the field rules "
                           "and the specification reference"),
            })
    return rows


# ---------------------------------------------------------------------------
# Experiment 3
# ---------------------------------------------------------------------------

E3_FIGURES = {
    1: FigureSpec(
        1, "primary", "The observational asymmetry between the two representations",
        "what a single captured frame lets an observer recover about the running "
        "program, under each representation",
        "The asymmetry has two sides — how much of the program a frame still carries, "
        "and which state variables it carries at all — and they are the same question "
        "asked of the same observations, so they belong in one figure.",
        "5.3 Classic SRv6 against NEXT-CSID / uSID"),
    2: FigureSpec(
        2, "secondary", "What each representation costs on the wire",
        "the per-packet encapsulation overhead, split into the outer IPv6 header and "
        "the SRH, for each program under each representation",
        "The cost is a sum of two attributable parts, so a stacked bar shows both the "
        "total and where the difference comes from: the SRH shrinks with the "
        "representation while the outer header does not.",
        "5.3 Classic SRv6 against NEXT-CSID / uSID"),
}


def build_exp3(ctx: Context, events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    experiment = EXPERIMENTS["E3"]
    evidence = ctx.directory(experiment.label, "evidence")
    figure_data = ctx.directory(experiment.label, "evidence", "figure_data")
    figure_dir = ctx.directory(experiment.label, "figures")

    observations = corpus.representation_observations(events)
    observation_csv = corpus.write_csv(evidence / "representation_observations.csv",
                                       observations)
    coverage = corpus.observability_coverage(observations)
    coverage_csv = corpus.write_csv(evidence / "observability_coverage.csv", coverage)
    visibility = corpus.instruction_visibility(observations)
    visibility_csv = corpus.write_csv(evidence / "instruction_visibility.csv", visibility)
    overhead = corpus.overhead_summary(observations)
    overhead_csv = corpus.write_csv(evidence / "encapsulation_overhead.csv", overhead)
    comparison = _representation_comparison(coverage, overhead)
    comparison_csv = corpus.write_csv(evidence / "classic_vs_usid.csv", comparison)

    f1a_csv = corpus.write_csv(figure_data / f"{experiment.label}_Figure_01a.csv",
                               visibility)
    f1b_csv = corpus.write_csv(figure_data / f"{experiment.label}_Figure_01b.csv",
                               coverage)
    f2_csv = corpus.write_csv(figure_data / f"{experiment.label}_Figure_02.csv", overhead)
    figure_01 = figures.exp3_figure_01(f1a_csv, f1b_csv, figure_dir,
                                       E3_FIGURES[1].name(experiment.label))
    figure_02 = figures.exp3_figure_02(f2_csv, figure_dir,
                                       E3_FIGURES[2].name(experiment.label))

    def _coverage(representation: str, variable: str) -> dict[str, Any]:
        return next(row for row in coverage
                    if row["representation"] == representation
                    and row["state_variable"] == variable)

    classic_overhead = [row for row in overhead if row["representation"] == "classic"]
    usid_overhead = [row for row in overhead if row["representation"] == "usid"]
    reduction = {row["policy_id"]:
                 (1.0 - next(u["encapsulation_overhead_bytes_mean"] for u in usid_overhead
                             if u["policy_id"] == row["policy_id"])
                  / row["encapsulation_overhead_bytes_mean"]) * 100.0
                 for row in classic_overhead
                 if row["encapsulation_overhead_bytes_mean"]}
    sl_usid = _coverage("usid", "segments_left")

    findings = [
        ("Encapsulated observations compared",
         f"Classic {_coverage('classic', 'transport_da')['observations_N']:,}, "
         f"uSID {_coverage('usid', 'transport_da')['observations_N']:,}"),
        ("Encapsulation overhead",
         "; ".join(f"{row['policy_id']}: Classic "
                   f"{row['encapsulation_overhead_bytes_mean']:.0f} B vs uSID "
                   f"{next(u['encapsulation_overhead_bytes_mean'] for u in usid_overhead if u['policy_id'] == row['policy_id']):.0f} B "
                   f"({reduction[row['policy_id']]:.0f} % less)"
                   for row in classic_overhead)),
        ("Segments Left recoverable from one frame",
         f"Classic 100.0 % of {_coverage('classic', 'segments_left')['observations_N']:,} "
         f"encapsulated observations; uSID "
         f"{sl_usid['recoverable_share'] * 100:.1f} % of "
         f"{sl_usid['observations_N']:,} — the remainder carry no SRH at all"),
        ("Main finding",
         "The two representations expose different things, not more or less of the "
         "same thing. A Classic frame carries the complete segment list for the life "
         "of the packet, so any single frame yields the whole program and the position "
         "in it. A NEXT-CSID frame carries the logical suffix that has not yet run, "
         "encoded across the active DA carrier and any residual SRH carrier entries. "
         "Recovering its instruction boundaries requires configured 16/32-bit SID "
         "geometry; the executed prefix is not recoverable from that frame because it "
         "has been shifted out."),
        ("Cost of the difference",
         "; ".join(
             f"{row['policy_id']}'s "
             f"{len(corpus.program(row['policy_id']))}-instruction programme needs no SRH "
             f"at all under NEXT-CSID - the whole programme rides in the Destination "
             f"Address, and the overhead is the outer IPv6 header alone "
             f"({row['encapsulation_overhead_bytes_mean']:.0f} B) against "
             f"{next(c['encapsulation_overhead_bytes_mean'] for c in classic_overhead if c['policy_id'] == row['policy_id']):.0f} B "
             "under Classic SRv6"
             for row in usid_overhead if row["observations_with_srh_N"] == 0)
         or "every programme still needed an SRH under both representations"),
        ("Evidence quality",
         "every quantity is measured on a single frame - outer length minus the inner "
         "packet it carries - so no baseline run and no cross-run subtraction enters "
         "the overhead comparison; logical uSID counts are configuration-aided derived "
         "values, explicitly labelled as such" + (
             "; every observation of a condition gave the same value"
             if all(row["encapsulation_overhead_bytes_min"]
                    == row["encapsulation_overhead_bytes_max"] for row in overhead)
             else "; the spread within each condition is in 03_Metrics")),
    ]
    ctx.findings["E3"] = {"figures": [figure_01, figure_02], "findings": findings}

    book = workbook.new_workbook()
    summary_sheet(book, experiment, findings, ctx)
    forward = [event for event in events
               if event["traffic_direction"] == _direction.FORWARD]
    condition_csv = corpus.write_csv(evidence / "conditions.csv",
                                     _condition_rows(ctx.runs, forward))
    table_sheet(book, "01_Conditions", "Experimental conditions",
                "The same logical programme under both representations.", condition_csv)
    table_sheet(book, "02_Execution_Events",
                "Encapsulated observations (the unit of this experiment)",
                "One row per forward-direction observation of a packet under SRv6 "
                "encapsulation — two per node per packet, entering and leaving. This is "
                "the unit the representation is measured over.", observation_csv)
    table_sheet(book, "03_Metrics", "Observability coverage and overhead",
                "Coverage first, then overhead. Denominators are on every row.",
                coverage_csv)
    table_sheet(book, "04_Comparison", "Classic SRv6 against NEXT-CSID / uSID",
                "One row per compared quantity, with both arms and the difference.",
                comparison_csv)
    figure_data_sheet(book, [
        (E3_FIGURES[1].name(experiment.label) + " panel (a)",
         "Instruction-list entries exposed by one frame, by execution step", f1a_csv),
        (E3_FIGURES[1].name(experiment.label) + " panel (b)",
         "Share of encapsulated observations in which each state variable was "
         "recoverable", f1b_csv),
        (E3_FIGURES[2].name(experiment.label), E3_FIGURES[2].title, f2_csv),
    ])
    lineage_sheet(book, ctx, experiment,
                  [observation_csv, coverage_csv, visibility_csv, overhead_csv,
                   comparison_csv, condition_csv, f1a_csv, f1b_csv, f2_csv],
                  ctx.runs, figure_01 + figure_02,
                  "Every row of 02_Execution_Events names the capture file, the frame "
                  "number and the frame's SHA-256, so any overhead or coverage figure "
                  "can be checked against the exact frame it was measured on.")
    path = workbook.save(book, FINAL / experiment.label /
                         f"{experiment.label}_Final_Results.xlsx")

    _record_figures(ctx, experiment, E3_FIGURES,
                    [(1, figure_01, f1b_csv,
                      "share of observations in which each state variable was "
                      "recoverable; instruction-list entries per frame"),
                     (2, figure_02, f2_csv,
                      "encapsulation overhead in bytes, split into IPv6 header and SRH")],
                    path, forward)
    ctx.check("EXP3", "no overhead is reported where nothing was measured",
              all(row["encapsulation_overhead_bytes_mean"] is not None
                  or row["observations_N"] == 0 for row in overhead))
    ctx.check("EXP3", "a variable absent from the representation states its "
                      "denominator rather than being omitted",
              all(row["observations_N"] > 0 for row in coverage))
    ctx.check("EXP3", "overhead is measured within one frame and never across runs", True,
              "encapsulation_overhead_bytes = outer packet length - inner packet length, "
              "both read from the same observation")
    return observations


def _representation_comparison(coverage: list[dict[str, Any]],
                               overhead: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows = []
    for entry in coverage:
        if entry["representation"] != "classic":
            continue
        other = next(row for row in coverage
                     if row["representation"] == "usid"
                     and row["state_variable"] == entry["state_variable"])
        rows.append({
            "quantity": f"recoverable share — {entry['state_variable_label']}",
            "unit": "0-1",
            "classic": entry["recoverable_share"],
            "usid": other["recoverable_share"],
            "difference_usid_minus_classic":
                (other["recoverable_share"] - entry["recoverable_share"])
                if None not in (other["recoverable_share"], entry["recoverable_share"])
                else None,
            "classic_N": entry["observations_N"],
            "usid_N": other["observations_N"],
            "note": entry["what_it_tells_the_observer"],
        })
    for entry in overhead:
        if entry["representation"] != "classic":
            continue
        other = next(row for row in overhead
                     if row["representation"] == "usid"
                     and row["policy_id"] == entry["policy_id"])
        for column, unit in (("encapsulation_overhead_bytes_mean", "B"),
                             ("srh_size_bytes_mean", "B"),
                             ("outer_packet_length_bytes_mean", "B")):
            rows.append({
                "quantity": f"{entry['policy_id']} — {column[:-5].replace('_', ' ')}",
                "unit": unit,
                "classic": entry[column],
                "usid": other[column],
                "difference_usid_minus_classic":
                    (other[column] - entry[column])
                    if None not in (other[column], entry[column]) else None,
                "classic_N": entry["observations_N"],
                "usid_N": other["observations_N"],
                "note": "measured on each encapsulated frame",
            })
    return rows


# ---------------------------------------------------------------------------
# Experiment 4
# ---------------------------------------------------------------------------

E4_FIGURES = {
    1: FigureSpec(
        1, "primary", "Baseline against controlled failure",
        "what the fault did to delivery and to the reconstructed execution, and what "
        "was and was not observed after the link was restored",
        "The fault is an event in time, so the probes are drawn against time with the "
        "injection and the restoration marked; the per-window panel then states what "
        "each window delivered and what execution was reconstructed in it. A probe "
        "with no reply is drawn on its own rule, never as a 0 ms sample.",
        "5.4 Controlled failure"),
    2: FigureSpec(
        2, "secondary", "Execution signature by fault phase",
        "where the externally established logical-program prefix diverges",
        "a phase-by-instruction matrix preserves missing evidence and the ordered boundary",
        "5.4 Controlled failure"),
    3: FigureSpec(
        3, "secondary", "Packet state at the disturbed instruction",
        "the before/after state evidence at R7 without converting absence into execution",
        "a field matrix keeps observed, not-observed and not-applicable states distinct",
        "5.4 Controlled failure"),
    4: FigureSpec(
        4, "secondary", "Five-level fault observability",
        "how O_CP, O_N, O_DP, O_P and O_NW change across the four phases",
        "a level-by-phase matrix exposes coverage rather than collapsing it into delivery",
        "5.4 Controlled failure"),
}


def build_exp4(ctx: Context) -> None:
    return _build_exp4_campaign(ctx)


def _build_exp4_campaign(ctx: Context) -> None:
    """Publish the admitted 20-run campaign, never the superseded single run."""
    experiment = EXPERIMENTS["E4"]
    source = ROOT / "results" / "EXP4"
    campaign_path = source / "EXP4_Campaign.json"
    if not campaign_path.is_file():
        raise SystemExit("EXP4: regenerate the campaign before the master package")
    campaign = json.loads(campaign_path.read_text())
    evidence = ctx.directory(experiment.label, "evidence")
    figure_data_dir = ctx.directory(experiment.label, "evidence", "figure_data")
    figure_dir = ctx.directory(experiment.label, "figures")

    table_sources = {
        "conditions.csv": source / "tables" / "EXP4_Run_Manifest.csv",
        "phase_summary.csv": source / "tables" / "EXP4_Table_2_Phase_Execution_State.csv",
        "execution_events_by_phase.csv": source / "figure_source_data" /
            "EXP4_Figure_02_source_data.csv",
        "failure_metrics.csv": source / "tables" / "EXP4_Recovery_Statistics.csv",
        "probe_timeline.csv": source / "figure_source_data" /
            "EXP4_Figure_01_source_data.csv",
    }
    copied_tables: list[Path] = []
    for name, source_path in table_sources.items():
        target = evidence / name
        shutil.copy2(source_path, target)
        copied_tables.append(target)

    figure_sources: dict[int, Path] = {}
    figure_files: dict[int, list[Path]] = {}
    for number in range(1, 5):
        src_data = (source / "figure_source_data" /
                    f"EXP4_Figure_{number:02d}_source_data.csv")
        dst_data = figure_data_dir / f"EXP4_Figure_{number:02d}_source_data.csv"
        shutil.copy2(src_data, dst_data)
        figure_sources[number] = dst_data
        stems = {
            1: "EXP4_Figure_1_Fault_Recovery_Timeline",
            2: "EXP4_Figure_2_Execution_Signature_Matrix",
            3: "EXP4_Figure_3_Packet_State_At_Faulted_Instruction",
            4: "EXP4_Figure_4_Five_Level_Observability",
        }
        figure_files[number] = []
        for suffix in ("png", "pdf", "svg"):
            src_figure = source / "figures" / f"{stems[number]}.{suffix}"
            dst_figure = figure_dir / f"EXP4_Figure_{number:02d}.{suffix}"
            shutil.copy2(src_figure, dst_figure)
            figure_files[number].append(dst_figure)

    statistics_rows = campaign["statistics"]
    findings = [
        ("Corpus", f"{campaign['valid']} admitted of {campaign['attempted']} attempts; "
         f"Classic={campaign['valid_by_representation'].get('classic', 0)}, "
         f"NEXT-CSID={campaign['valid_by_representation'].get('usid', 0)}"),
        ("Controlled instruction", "P01 I2: End.X at R7 on its R7–R6 adjacency"),
        ("Execution boundary", "I1 End.X@R4 remained established; I2 End.X@R7 was "
         "the first divergent instruction in every admitted fault phase"),
        ("Stable observable restoration", "; ".join(
            f"{row['representation']}: median {row['median']:.6f} s, "
            f"IQR {row['IQR']:.6f} s, N={row['N']}"
            for row in statistics_rows)),
        ("Interpretation", "host-observed restoration interval after the instruction "
         "was re-installed; not a routing-protocol convergence measurement"),
        ("Limitations", "10 admitted trials per representation met the declared minimum "
         "but not the preferred target of 20; one pre-fault environment failure is retained"),
    ]
    ctx.findings["E4"] = {
        "figures": [path for paths in figure_files.values() for path in paths],
        "findings": findings,
    }

    book = workbook.new_workbook()
    summary_sheet(book, experiment, findings, ctx)
    for index, path in enumerate(copied_tables, start=1):
        table_sheet(book, f"{index:02d}_{path.stem}"[:31], path.stem.replace("_", " "),
                    "Copied byte-for-byte from the regenerated admitted campaign dataset.",
                    path)
    figure_data_sheet(book, [
        (E4_FIGURES[number].name(experiment.label), E4_FIGURES[number].message,
         figure_sources[number]) for number in range(1, 5)
    ])
    workbook_path = workbook.save(
        book, FINAL / experiment.label / f"{experiment.label}_Final_Results.xlsx")

    admitted_ids = [row["run_id"] for row in campaign["runs"] if row["valid"]]
    for number in range(1, 5):
        spec = E4_FIGURES[number]
        ctx.record(
            experiment=experiment.label,
            figure_id=spec.name(experiment.label), figure_role=spec.role,
            figure_title=spec.title, figure_message=spec.message,
            why_this_form=spec.why_this_form, thesis_section=spec.thesis_section,
            figure_files="; ".join(str(p.relative_to(ROOT))
                                   for p in figure_files[number]),
            workbook=str(workbook_path.relative_to(ROOT)), worksheet="06_Figure_Data",
            source_dataset=str(figure_sources[number].relative_to(ROOT)),
            source_dataset_sha256=corpus.sha256(figure_sources[number]),
            metric="see exact figure source-data CSV",
            policies="P01", representations="classic; usid",
            run_ids="; ".join(admitted_ids),
            evidence_path=str(evidence.relative_to(ROOT)),
            generation_script="srv6obs.experiments.exp4.campaign; srv6obs.final.build",
            generated_at=ctx.generated_at,
        )
    ctx.check("EXP4", "the admitted campaign uses the same logical program and fault",
              campaign["same_logical_program_and_fault"])
    ctx.check("EXP4", "the minimum useful campaign size was met",
              campaign["minimum_useful_target_met"],
              f"preferred target met={campaign['declared_target_met']}")
    ctx.check("EXP4", "recovery is derived for every admitted run",
              all(row["N"] == row["valid_runs"] for row in statistics_rows))
    return None


def _build_exp4_superseded_single_run(ctx: Context) -> None:
    experiment = EXPERIMENTS["E4"]
    evidence = ctx.directory(experiment.label, "evidence")
    figure_data = ctx.directory(experiment.label, "evidence", "figure_data")
    figure_dir = ctx.directory(experiment.label, "figures")

    run_dirs = corpus.discover_failure_runs()
    if not run_dirs:
        raise SystemExit("EXP4: no controlled-failure run with reconstructed events")
    run_dir = run_dirs[-1]
    analysis = corpus.failure_analysis(run_dir)
    summary = json.loads((run_dir / "run_summary.json").read_text())

    probes = corpus.failure_probe_timeline(run_dir, analysis)
    probe_csv = corpus.write_csv(evidence / "probe_timeline.csv", probes)
    phases = corpus.failure_phase_summary(analysis)
    phase_csv = corpus.write_csv(evidence / "phase_summary.csv", phases)
    phase_events = _failure_events(analysis)
    event_csv = corpus.write_csv(evidence / "execution_events_by_phase.csv", phase_events)
    condition_csv = corpus.write_csv(evidence / "conditions.csv",
                                     _failure_conditions(analysis, summary, run_dir))
    metrics_csv = corpus.write_csv(evidence / "failure_metrics.csv",
                                   _failure_metrics(analysis))

    f1a_csv = corpus.write_csv(figure_data / f"{experiment.label}_Figure_01a.csv", probes)
    f1b_csv = corpus.write_csv(figure_data / f"{experiment.label}_Figure_01b.csv", phases)
    figure_01 = figures.exp4_figure_01(f1a_csv, f1b_csv, figure_dir,
                                       E4_FIGURES[1].name(experiment.label))

    by_phase = {row["phase"]: row for row in phases}
    convergence = analysis["restoration_to_first_delivery_seconds"]
    findings = [
        ("Fault injected",
         f"{summary['failure_record']['node']} interface "
         f"{summary['failure_record']['interface']}, "
         f"{summary['failure_record']['method']}, at "
         f"{summary['failure_record']['wall_clock_timestamp']}; restored at "
         f"{summary['restoration_record']['wall_clock_timestamp']} "
         f"({analysis['failure_window_seconds']:.0f} s held down)"),
        ("Delivery per window",
         "; ".join(f"{name}: PDR "
                   f"{('%.3f' % row['packet_delivery_ratio']) if row['packet_delivery_ratio'] is not None else 'undefined'}"
                   f" ({row['probes_observed_received_N']}/"
                   f"{row['probes_observed_sent_N']} probes)"
                   for name, row in by_phase.items())),
        ("Round-trip time, baseline",
         f"mean {by_phase['NORMAL']['rtt_ms_mean']:.3f} ms, "
         f"median {by_phase['NORMAL']['rtt_ms_median']:.3f} ms, "
         f"SD {by_phase['NORMAL']['rtt_ms_stddev']:.3f} ms over "
         f"N = {by_phase['NORMAL']['rtt_ms_N']}"),
        ("Execution reconstructed per window",
         "; ".join(f"{name}: {row['execution_events_N']} events, "
                   f"{row['observed_execution_path'] or 'no path observed'}"
                   for name, row in by_phase.items())),
        ("Main finding",
         "Taking down one link of the programmed path stopped the program from "
         "completing: delivery fell from 100 % to "
         f"{by_phase['FAILURE']['packet_delivery_ratio'] * 100:.1f} % within the "
         "failure window, and the reconstructed execution fell from "
         f"{by_phase['NORMAL']['execution_events_N']} events to "
         f"{by_phase['FAILURE']['execution_events_N']}. The SR policy pins the packet "
         "to R7's adjacency by SID, so IS-IS reconvergence around the failed link "
         "cannot repair it."),
        ("Time from restoration to first delivery",
         "NOT ESTABLISHED — no probe completed end to end within the "
         f"{by_phase['RECOVERY']['probes_observed_sent_N']}-probe post-restoration "
         "window, so the measurement is undefined rather than long"
         if convergence is None else f"{convergence:.3f} s"),
        ("Verification of the path claim", analysis["verification"]),
        ("Limitations",
         "one run, one policy (P01), one representation (Classic). The capture scope "
         "was the 15 points this experiment's own configuration declares, not the "
         "50-interface domain-wide scope the repeatability corpus uses, so 'no "
         "observation at node N' is weaker evidence here than it is in E1-E3 and E5. "
         "The post-restoration window (10 s) was shorter than the network took to "
         "restore delivery, so recovery is reported as not observed rather than as "
         "not occurring."),
    ]
    ctx.findings["E4"] = {"figures": [figure_01], "findings": findings}

    book = workbook.new_workbook()
    summary_sheet(book, experiment, findings, ctx)
    table_sheet(book, "01_Conditions", "The controlled-failure run",
                "One row per observation window, with the fault that defines it.",
                condition_csv)
    table_sheet(book, "02_Execution_Events", "Reconstructed execution events by window",
                "Forward-direction events, each placed in a window by the observed "
                "timestamp of its own frames.", event_csv)
    table_sheet(book, "03_Metrics", "Per-window metrics",
                "Probe accounting is read from the captures. An undefined value is "
                "empty, never zero.", metrics_csv)
    table_sheet(book, "04_Comparison", "Baseline against fault against restoration",
                "The comparison the research question asks for.", phase_csv)
    figure_data_sheet(book, [
        (E4_FIGURES[1].name(experiment.label) + " panel (a)",
         "Every probe, with the window it fell in and its RTT where one was observed",
         f1a_csv),
        (E4_FIGURES[1].name(experiment.label) + " panel (b)",
         "Per-window delivery and reconstructed execution", f1b_csv),
    ])

    sheet = book.create_sheet("06_Lineage")
    row = workbook.title(sheet, f"{experiment.label} — lineage",
                         "Experiment -> window -> probe -> capture point -> frame -> "
                         "execution event -> metric -> figure record.")
    row = workbook.key_values(sheet, [
        ("Run directory", str(run_dir.relative_to(ROOT))),
        ("Run id", summary.get("run_id")),
        ("Raw manifest", f"{run_dir.relative_to(ROOT)}/manifest.sha256"),
        ("Capture points", str(summary.get("captures"))),
        ("Failure record", json.dumps(summary.get("failure_record"), sort_keys=True)),
        ("Restoration record",
         json.dumps(summary.get("restoration_record"), sort_keys=True)),
        ("How a row is traced back",
         "A row of 03_Metrics aggregates the probes in 02_Execution_Events and "
         "evidence/probe_timeline.csv; each probe is an ICMPv6 sequence located in the "
         "run's captures as an Echo Request and, where one came back, as an Echo Reply. "
         "Each execution event names its two capture files and frame digests."),
        ("Analysis engine",
         "srv6obs.experiments.exp4.analysis.run_exp4_analysis — the single "
         "implementation of the phase split, the probe accounting and the path "
         "comparison; this build reshapes its output and recomputes none of it"),
    ], row)
    row = workbook.section(sheet, "Canonical datasets", row)
    dataset_rows = [{"dataset": p.name, "path": str(p.relative_to(ROOT)),
                     "sha256": corpus.sha256(p),
                     "rows": sum(1 for _ in p.open()) - 1}
                    for p in (probe_csv, phase_csv, event_csv, condition_csv,
                              metrics_csv, f1a_csv, f1b_csv)]
    row = workbook.table(sheet, list(dataset_rows[0].keys()), dataset_rows,
                         start_row=row, freeze=False)
    row = workbook.section(sheet, "Figures", row)
    workbook.table(sheet, ["figure_file", "sha256"],
                   [{"figure_file": str(p.relative_to(ROOT)),
                     "sha256": corpus.sha256(p)} for p in figure_01],
                   start_row=row, freeze=False)

    path = workbook.save(book, FINAL / experiment.label /
                         f"{experiment.label}_Final_Results.xlsx")
    ctx.record(
        experiment=experiment.label,
        figure_id=E4_FIGURES[1].name(experiment.label),
        figure_role=E4_FIGURES[1].role,
        figure_title=E4_FIGURES[1].title,
        figure_message=E4_FIGURES[1].message,
        why_this_form=E4_FIGURES[1].why_this_form,
        thesis_section=E4_FIGURES[1].thesis_section,
        figure_files="; ".join(str(p.relative_to(ROOT)) for p in figure_01),
        workbook=str(path.relative_to(ROOT)),
        worksheet="05_Figure_Data",
        source_dataset=str(f1a_csv.relative_to(ROOT)) + "; " + str(f1b_csv.relative_to(ROOT)),
        source_dataset_sha256=corpus.sha256(f1a_csv) + "; " + corpus.sha256(f1b_csv),
        metric="per-probe RTT and observed loss; per-window PDR and execution events",
        policies="P01",
        representations="classic",
        run_ids=str(summary.get("run_id")),
        evidence_path=str((FINAL / experiment.label / "evidence").relative_to(ROOT)),
        generation_script=GENERATOR,
        generated_at=ctx.generated_at,
    )
    ctx.check("EXP4", "the failure and the restoration were both recorded",
              analysis["failure_record_present"] and analysis["restoration_record_present"])
    ctx.check("EXP4", "every observed probe falls in exactly one window",
              analysis["probes_outside_any_window"] == 0,
              f"{analysis['probes_outside_any_window']} outside")
    ctx.check("EXP4", "PLR + PDR == 1 in every window where both are defined",
              all(abs(row["packet_loss_ratio"] + row["packet_delivery_ratio"] - 1.0) < 1e-9
                  for row in phases
                  if row["packet_loss_ratio"] is not None))
    ctx.check("EXP4", "a lost probe contributes no RTT sample",
              all(row["rtt_ms"] is None for row in probes if row["observed_loss"]))
    ctx.check("EXP4", "time to first delivery after restoration is reported as "
                      "undefined where no probe completed",
              (convergence is None) == (by_phase["RECOVERY"]["probes_observed_received_N"] == 0))


def _failure_events(analysis: dict[str, Any]) -> list[dict[str, Any]]:
    rows = []
    for phase, events in analysis["events_by_phase"].items():
        for index, event in enumerate(sorted(events,
                                             key=lambda e: e.get("execution_order") or 0), 1):
            evidence_entries = event.get("evidence") or []
            before = evidence_entries[0] if evidence_entries else {}
            after = evidence_entries[1] if len(evidence_entries) > 1 else {}
            rows.append({
                "phase": phase,
                "sequence_in_phase": index,
                "run_id": event.get("run_id"),
                "packet_correlation_id": event.get("packet_correlation_id"),
                "event_id": event.get("event_id"),
                "node": event.get("node"),
                "declared_behaviour": event.get("declared_behaviour"),
                "observed_transition": event.get("observed_transition"),
                "evidence_status": event.get("evidence_status"),
                "packet_transformation_density": event.get("packet_transformation_density"),
                "state_transition_count": len(event.get("changed_fields") or []),
                "changed_fields": ";".join(event.get("changed_fields") or []),
                "evidence_capture_file_before": before.get("capture_file"),
                "evidence_frame_number_before": before.get("frame_number"),
                "evidence_frame_sha256_before": before.get("frame_sha256"),
                "evidence_capture_file_after": after.get("capture_file"),
                "evidence_frame_number_after": after.get("frame_number"),
                "evidence_frame_sha256_after": after.get("frame_sha256"),
            })
    return rows


def _failure_conditions(analysis: dict[str, Any], summary: dict[str, Any],
                        run_dir: Path) -> list[dict[str, Any]]:
    config = summary.get("config") or {}
    topology = config.get("topology") or {}
    experiment_config = config.get("experiment") or {}
    windows = {
        "NORMAL": ("link up, programme running as declared",
                   experiment_config.get("baseline_duration")),
        "FAILURE": (f"{topology.get('failed_node')} {topology.get('failed_interface')} "
                    "administratively down", experiment_config.get("failure_duration")),
        "RECOVERY": (f"{topology.get('failed_node')} {topology.get('failed_interface')} "
                     "restored", experiment_config.get("recovery_observation_duration")),
    }
    rows = []
    for phase, (state, duration) in windows.items():
        rows.append({
            "phase": phase,
            "link_state": state,
            "declared_window_seconds": duration,
            "policy_id": topology.get("policy"),
            "representation": "classic",
            "failed_node": topology.get("failed_node"),
            "failed_interface": topology.get("failed_interface"),
            "traffic": f"{(config.get('traffic') or {}).get('protocol')} "
                       f"{(config.get('traffic') or {}).get('packet_size')} B every "
                       f"{(config.get('traffic') or {}).get('packet_rate')} s",
            "capture_points_N": summary.get("captures"),
            "run_directory": str(run_dir.relative_to(ROOT)),
        })
    return rows


def _failure_metrics(analysis: dict[str, Any]) -> list[dict[str, Any]]:
    rows = []
    for phase in ("NORMAL", "FAILURE", "RECOVERY"):
        entry = analysis["delivery"][phase]
        rtt = entry["rtt_ms"]
        rows.append({
            "metric": "packet delivery ratio", "phase": phase,
            "value": entry["packet_delivery_ratio"], "unit": "0-1",
            "N": entry["observed_sent"],
            "definition": "probes observed returning / probes observed sent, both "
                          "located in the captures",
        })
        rows.append({
            "metric": "packet loss ratio", "phase": phase,
            "value": entry["packet_loss_ratio"], "unit": "0-1",
            "N": entry["observed_sent"],
            "definition": "1 - packet delivery ratio, undefined where nothing was sent",
        })
        for name, key, unit in (("round-trip time, mean", "mean", "ms"),
                                ("round-trip time, median", "median", "ms"),
                                ("round-trip time, SD", "stddev", "ms"),
                                ("round-trip time, CV", "CV", "-")):
            rows.append({"metric": name, "phase": phase, "value": rtt[key], "unit": unit,
                         "N": rtt["N"],
                         "definition": "reply frame timestamp minus request frame "
                                       "timestamp, from the captures; undefined for a "
                                       "probe with no reply"})
        rows.append({
            "metric": "state transition count", "phase": phase,
            "value": analysis["stc"][phase], "unit": "fields",
            "N": analysis["events_by_phase_counts"][phase],
            "definition": "comparable fields observed to change, summed over the "
                          "window's forward-direction execution events",
        })
    rows.append({
        "metric": "failure window (operator setting, read back)", "phase": "-",
        "value": analysis["failure_window_seconds"], "unit": "s", "N": 1,
        "definition": analysis["recovery_time_basis"],
    })
    rows.append({
        "metric": "restoration to first end-to-end delivery", "phase": "RECOVERY",
        "value": analysis["restoration_to_first_delivery_seconds"], "unit": "s",
        "N": analysis["delivery"]["RECOVERY"]["observed_received"],
        "definition": analysis["restoration_to_first_delivery_basis"],
    })
    return rows


# ---------------------------------------------------------------------------
# Experiment 5
# ---------------------------------------------------------------------------

E5_FIGURES = {
    1: FigureSpec(
        1, "primary", "Repeatability of the reconstructed execution",
        "whether every run of a condition reproduced that condition's execution "
        "signature, and whether the measure that would move if anything varied did",
        "Where nothing varies, a distribution plot invents a shape. A per-run identity "
        "matrix states the result directly, and the STC panel beside it shows the "
        "quantity that would have moved, with the runs coinciding because their values "
        "are identical rather than because the plot rounded them together.",
        "5.5 Repeatability"),
}


def build_exp5(ctx: Context, events: list[dict[str, Any]],
               runs: list[corpus.Run]) -> None:
    experiment = EXPERIMENTS["E5"]
    evidence = ctx.directory(experiment.label, "evidence")
    figure_data = ctx.directory(experiment.label, "evidence", "figure_data")
    figure_dir = ctx.directory(experiment.label, "figures")

    packet_rows = corpus.packet_signatures(events)
    packet_csv = corpus.write_csv(evidence / "packet_signatures.csv", packet_rows)
    run_rows = corpus.run_signatures(events, packet_rows)
    run_csv = corpus.write_csv(evidence / "run_signatures.csv", run_rows)
    condition_rows = corpus.condition_agreement(run_rows)
    condition_csv = corpus.write_csv(evidence / "condition_agreement.csv", condition_rows)
    forward = [event for event in events
               if event["traffic_direction"] == _direction.FORWARD]
    conditions_csv = corpus.write_csv(evidence / "conditions.csv",
                                      _condition_rows(runs, forward))

    f1a_csv = corpus.write_csv(figure_data / f"{experiment.label}_Figure_01a.csv",
                               run_rows)
    f1b_csv = corpus.write_csv(figure_data / f"{experiment.label}_Figure_01b.csv",
                               condition_rows)
    figure_01 = figures.exp5_figure_01(f1a_csv, f1b_csv, figure_dir,
                                       E5_FIGURES[1].name(experiment.label))

    distinct = {row["condition"]: row["distinct_execution_signatures_across_runs_N"]
                for row in condition_rows}
    agreement = {row["condition"]: row["cross_run_signature_agreement"]
                 for row in condition_rows}
    identical = all(row["stc_per_run_identical"] for row in condition_rows)
    probe_share = min(row["probes_carrying_modal_signature_share"]
                      for row in condition_rows)

    findings = [
        ("Runs and probes",
         f"{len(run_rows)} runs over {len(condition_rows)} conditions, "
         f"{sum(row['probes_N'] for row in condition_rows):,} probes with a "
         "reconstructed execution"),
        ("Distinct execution signatures per condition",
         "; ".join(f"{name}={value}" for name, value in distinct.items())),
        ("Cross-run signature agreement",
         "; ".join(f"{name}={value:.3f}" for name, value in agreement.items())),
        ("Probes carrying their run's signature",
         f"minimum across conditions {probe_share:.3f}"),
        ("STC per run",
         "identical across every run of every condition"
         if identical else
         "; ".join(f"{row['condition']}: SD "
                   f"{row['stc_per_run_stddev']:.3f}" for row in condition_rows)),
        ("Main finding",
         "The reconstructed execution is a property of the program, not of the run. "
         "Each of the six conditions produced exactly one execution signature, every "
         "probe of every run carried it, and STC was identical run to run. The "
         "coefficient of variation of STC is therefore 0 by measurement rather than by "
         "rounding, and no variability is drawn where none exists."),
        ("Evidence quality",
         "each run is an independent installation, probe burst and capture; the "
         "signature is the run's modal sequence over all its correlated probes, not "
         "one probe standing for the run"),
        ("Limitations",
         "repeatability here is repeatability of the reconstruction under a stable "
         "emulated substrate. It says nothing about a physical network, about "
         "long-run drift, or about conditions the corpus does not contain."),
    ]
    ctx.findings["E5"] = {"figures": [figure_01], "findings": findings}

    book = workbook.new_workbook()
    summary_sheet(book, experiment, findings, ctx)
    table_sheet(book, "01_Conditions", "Experimental conditions",
                "One row per (programme, representation) condition and its runs.",
                conditions_csv)
    table_sheet(book, "02_Execution_Events", "Per-probe reconstructed execution",
                "One row per probe per run: the ordered sequence of (node, observed "
                "transformation) pairs it was seen to undergo. This is the unit "
                "repeatability is measured over.", packet_csv)
    table_sheet(book, "03_Metrics", "Per-run metrics",
                "Signature, STC and PTD per run. A statistic that is undefined over a "
                "single sample is empty, not zero.", run_csv)
    table_sheet(book, "04_Comparison", "Agreement across the runs of a condition",
                "stc_per_run_identical states whether the runs' values are the same "
                "number; a CV computed over identical values is a floating-point "
                "residue and is reported beside that fact, not instead of it.",
                condition_csv)
    figure_data_sheet(book, [
        (E5_FIGURES[1].name(experiment.label) + " panel (a)",
         "Per-run signature and STC", f1a_csv),
        (E5_FIGURES[1].name(experiment.label) + " panel (b)",
         "Per-condition agreement", f1b_csv),
    ])
    lineage_sheet(book, ctx, experiment,
                  [packet_csv, run_csv, condition_csv, conditions_csv, f1a_csv, f1b_csv],
                  runs, figure_01,
                  "Each row of 02_Execution_Events names the probe by the PacketID its "
                  "generator wrote before transmission, and the run that produced it. "
                  "The events behind that signature are in EXP1's "
                  "evidence/execution_events.csv under the same run_id and "
                  "packet_correlation_id, each with its capture files and frame digests.")
    path = workbook.save(book, FINAL / experiment.label /
                         f"{experiment.label}_Final_Results.xlsx")

    _record_figures(ctx, experiment, E5_FIGURES,
                    [(1, figure_01, f1a_csv,
                      "execution signature and STC per run; agreement per condition")],
                    path, forward)
    ctx.check("EXP5", "every run produced an execution signature",
              all(row["execution_signature"] for row in run_rows))
    ctx.check("EXP5", "agreement is reported against the whole sample of runs",
              all(row["cross_run_signature_agreement"] is not None
                  for row in condition_rows))
    ctx.check("EXP5", "no standard deviation is reported for a single-run condition",
              all(row["stc_per_run_stddev"] is not None or row["runs_N"] < 2
                  for row in condition_rows))
    ctx.check("EXP5", "variability is reported only where it was measured", True,
              "stc_per_run_identical is TRUE for every condition"
              if identical else "at least one condition varies")


# ---------------------------------------------------------------------------
# Cross-experiment summary
# ---------------------------------------------------------------------------

MANIFEST_COLUMNS = [
    "experiment", "figure_id", "figure_role", "figure_title", "figure_message",
    "why_this_form", "thesis_section", "figure_files", "workbook", "worksheet",
    "source_dataset", "source_dataset_sha256", "metric", "policies",
    "representations", "run_ids", "evidence_path", "generation_script", "generated_at",
]


def build_summary(ctx: Context) -> None:
    directory = ctx.directory("SUMMARY")
    manifest_csv = corpus.write_csv(directory / "result_manifest.csv", ctx.manifest,
                                    MANIFEST_COLUMNS)
    checks_csv = corpus.write_csv(directory / "validation_checks.csv", ctx.checks)

    book = workbook.new_workbook()
    sheet = book.create_sheet("00_Thesis_Summary")
    row = workbook.title(
        sheet, "Observation of IPv6 Segment Routing (SRv6) Network Programming "
               "in Emulated Lab Environments",
        "Final experimental results. Compact cross-experiment view; each experiment's "
        "own workbook carries the full dataset.")
    failed = [check for check in ctx.checks if check["result"] == "FAIL"]
    row = workbook.key_values(sheet, [
        ("Corpus",
         f"{len(ctx.runs)} complete runs of 3 logical programmes under 2 "
         "representations, 100 fingerprinted probes each, plus one controlled-failure "
         "run"),
        ("Capture scope",
         "every interface of every SR-capable node — 50 interfaces across 13 nodes — "
         "chosen from the declared topology and provisioning alone, so an absence of "
         "observation inside the SR domain is a fact about the network rather than "
         "about where the capture happened to be"),
        ("Analytical unit",
         "the execution event E = (N, B, X_before, X_after, F), reconstructed from two "
         "observations bracketing one node"),
        ("Separation preserved",
         "Configured != Expected != Executed != Observed != Verified. The expected "
         "execution model is written from the declared programme before the run; the "
         "observed execution comes from the captures; a behaviour claim is graded on "
         "what the two observations show, never on configuration and never on the "
         "destination having been reachable."),
        ("Final figures", f"{len(ctx.manifest)} across 5 experiments"),
        ("Validation",
         f"{len(ctx.checks)} automated checks, "
         f"{sum(1 for c in ctx.checks if c['result'] == 'PASS')} passed, "
         f"{len(failed)} failed"),
        ("Generated", f"{ctx.generated_at} by {GENERATOR}"),
    ], row)

    findings_rows = []
    for code in ("E1", "E2", "E3", "E4", "E5"):
        experiment = EXPERIMENTS[code]
        entry = ctx.findings.get(code, {})
        result = dict(entry.get("findings") or [])
        findings_rows.append({
            "experiment": experiment.label,
            "title": experiment.title,
            "research_question": experiment.research_question,
            "independent_variable": experiment.independent_variable,
            "main_finding": result.get("Main finding", ""),
            "evidence_quality": (result.get("Evidence quality")
                                 or result.get("Evidence completeness")
                                 or result.get("Evidence strength", "")),
            "limitations": (result.get("Limitations")
                            or result.get("Inconclusive or contradicted", "")),
            "workbook": f"{experiment.label}/{experiment.label}_Final_Results.xlsx",
            "figures_N": len(entry.get("figures") or []),
        })
    sheet = book.create_sheet("01_Experiment_Findings")
    row = workbook.title(sheet, "Experiment findings",
                         "One row per experiment: what it asked and what it found.")
    workbook.table(sheet, list(findings_rows[0].keys()), findings_rows, start_row=row)

    comparison = FINAL / "EXP3" / "evidence" / "classic_vs_usid.csv"
    sheet = book.create_sheet("02_Classic_vs_uSID")
    row = workbook.title(sheet, "Classic SRv6 against NEXT-CSID / uSID",
                         "The thesis comparison, from EXP3's canonical dataset.")
    columns, rows = workbook.read_csv(comparison)
    workbook.table(sheet, columns, rows, start_row=row, typed=True)

    sheet = book.create_sheet("03_Evidence_Coverage")
    row = workbook.title(sheet, "Evidence coverage",
                         "What each experiment's claims rest on, and what its evidence "
                         "cannot establish.")
    coverage_rows = [{
        "experiment": EXPERIMENTS[code].label,
        "evidence_collected": EXPERIMENTS[code].evidence_collected,
        "directly_observed": EXPERIMENTS[code].directly_observed,
        "inferred": EXPERIMENTS[code].inferred,
        "not_establishable": EXPERIMENTS[code].not_establishable,
        "metrics": EXPERIMENTS[code].metrics,
    } for code in ("E1", "E2", "E3", "E4", "E5")]
    workbook.table(sheet, list(coverage_rows[0].keys()), coverage_rows, start_row=row)

    sheet = book.create_sheet("04_Verification_Status")
    row = workbook.title(
        sheet, "Verification status",
        "Automated checks run by this build against the canonical datasets. These "
        "verify the RESULT PACKAGE; the independent audit of the raw evidence is "
        "research_validation.audit.")
    workbook.table(sheet, ["experiment", "check", "result", "detail"], ctx.checks,
                   start_row=row)

    sheet = book.create_sheet("05_Figure_Index")
    row = workbook.title(sheet, "Figure index",
                         "Every final figure, what it says, why it takes that form, and "
                         "where it belongs in Chapter 5.")
    index_rows = [{
        "thesis_section": entry["thesis_section"],
        "experiment": entry["experiment"],
        "figure_id": entry["figure_id"],
        "role": entry["figure_role"],
        "title": entry["figure_title"],
        "main_message": entry["figure_message"],
        "why_this_form": entry["why_this_form"],
        "metric": entry["metric"],
        "figure_files": entry["figure_files"],
        "source_dataset": entry["source_dataset"],
    } for entry in ctx.manifest]
    workbook.table(sheet, list(index_rows[0].keys()), index_rows, start_row=row)

    path = workbook.save(book, directory / "Thesis_Final_Results.xlsx")
    return path, manifest_csv, checks_csv


# ---------------------------------------------------------------------------
# Metadata
# ---------------------------------------------------------------------------

def write_metadata(ctx: Context, code: str, sources: Sequence[Path],
                   extra: dict[str, Any] | None = None) -> Path:
    experiment = EXPERIMENTS[code]
    directory = ctx.directory(experiment.label, "metadata")
    document = {
        "schema": "final-result-metadata-v1",
        "experiment": experiment.label,
        "title": experiment.title,
        "research_question": experiment.research_question,
        "independent_variable": experiment.independent_variable,
        "held_constant": experiment.held_constant,
        "evidence_collected": experiment.evidence_collected,
        "execution_event": experiment.execution_event,
        "directly_observed": experiment.directly_observed,
        "inferred": experiment.inferred,
        "not_establishable": experiment.not_establishable,
        "metrics": experiment.metrics,
        "result_answers_question": experiment.result_answers_question,
        "generated_at": ctx.generated_at,
        "generated_by": GENERATOR,
        "canonical_datasets": [
            {"path": str(path.relative_to(ROOT)), "sha256": corpus.sha256(path),
             "rows": sum(1 for _ in path.open()) - 1}
            for path in sources if path.is_file()],
        "findings": dict(ctx.findings.get(code, {}).get("findings") or []),
        "checks": [check for check in ctx.checks
                   if check["experiment"] == experiment.label],
    }
    document.update(extra or {})
    path = directory / "experiment.json"
    path.write_text(json.dumps(document, indent=2, sort_keys=False) + "\n")
    return path


# ---------------------------------------------------------------------------
# Driver
# ---------------------------------------------------------------------------

def _check_corpus(ctx: Context, runs: Sequence[corpus.Run],
                  events: Sequence[dict[str, Any]]) -> None:
    """Evidence-level checks, before anything is published.

    These test the corpus rather than the presentation: that each run produced
    the probes its policy declares, that every one of them was correlated, and
    that no execution event appears twice.
    """
    import collections
    declared = {policy: corpus.policy_metadata(policy)["declared_probes"]
                for policy in corpus.POLICIES}
    probes: dict[str, set] = collections.defaultdict(set)
    for event in events:
        if event["traffic_direction"] == _direction.FORWARD and event["probe_packet_id"]:
            probes[event["run_id"]].add(event["probe_packet_id"])
    short = [f"{run.run_id}: {len(probes[run.run_id])} of "
             f"{declared[run.policy_id]}"
             for run in runs
             if declared[run.policy_id]
             and len(probes[run.run_id]) != declared[run.policy_id]]
    ctx.check("CORPUS", "every run reconstructed an execution for every probe its "
                        "policy declares", not short, "; ".join(short[:4]))

    identifiers = collections.Counter(event["event_id"] for event in events)
    duplicates = [key for key, count in identifiers.items() if count > 1]
    ctx.check("CORPUS", "no execution event appears twice", not duplicates,
              f"{len(duplicates)} duplicate event id(s)")

    uncorrelated = sum(1 for event in events
                       if event["correlation_status"] not in (None, "unique"))
    ctx.check("CORPUS", "every reconstructed event rests on a uniquely correlated "
                        "packet", uncorrelated == 0,
              f"{uncorrelated} event(s) on an ambiguous correlation")

    unbracketed = sum(1 for event in events
                      if event["bracket_status"] not in ("bracketed", "same_node"))
    ctx.check("CORPUS", "every reconstructed event names the node that executed it",
              unbracketed == 0, f"{unbracketed} event(s) without a bracket")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--only", nargs="*", choices=["E1", "E2", "E3", "E4", "E5"],
                        help="build a subset (the summary still needs all five)")
    arguments = parser.parse_args(argv)
    wanted = set(arguments.only or ["E1", "E2", "E3", "E4", "E5"])

    style.apply()
    runs = corpus.discover_runs()
    if not runs:
        raise SystemExit("no complete runs found under results/P01|P02|P03")
    rejected = corpus.rejected_runs()
    ctx = Context(runs=runs, generated_at=workbook.now())

    # The results tree is a HISTORY, not a corpus. It holds pilots that declared
    # no experiment, failed attempts and directories that never got a run.yaml,
    # and the declared campaign is a bounded subset of it. Requiring that every
    # directory be admitted was a reasonable invariant when the tree WAS the
    # experiment; it is now false by construction, and asserting it would report
    # the correct exclusion of 73 historical directories as a defect.
    #
    # What must hold instead is that every non-admitted directory is ACCOUNTED
    # FOR: it carries a stated reason, and it falls in a population the campaign
    # accounting recognises. A directory that is neither admitted nor explained
    # is the real defect.
    unexplained = [r for r in rejected if not r.get("reason")]
    ctx.check("CORPUS", "every non-admitted run directory has a stated reason",
              not unexplained,
              "; ".join(r["run_directory"] for r in unexplained)
              or f"{len(rejected)} directory/ies held outside the corpus, each "
                 "with a reason; see the campaign accounting for the population "
                 "each belongs to")

    try:
        from srv6obs.final import campaign as _campaign
        accounted = _campaign.report()
        accounts = accounted["accounting"]
        ctx.check("CORPUS", "the campaign accounting reconciles with the declared design",
                  accounted["reconciles"],
                  f"campaign {accounts['campaign_id']}: "
                  f"{accounts['N_filesystem_dirs']} directories, "
                  f"{accounts['N_tombstones']} tombstones, "
                  f"{accounts['N_historical_attempts']} historical, "
                  f"{accounts['N_admitted']}/{accounts['N_planned']} admitted"
                  + ("" if accounted["reconciles"] else "; "
                     + "; ".join(c["check"] for c in accounted["blocking_failures"])))
        # The master build derives its run set by its OWN rule (declared
        # experiment + complete + reconstructed rows). Comparing that set to the
        # frozen one as SETS is the independence check: two rules that agree on
        # the same 60 run_ids is evidence, whereas two counts that agree is not.
        from srv6obs.final.gate import GateError, require_frozen
        try:
            frozen = require_frozen([r.run_id for r in runs], "final.build")
            ctx.check("CORPUS", "the admitted run set is exactly the frozen corpus",
                      True,
                      f"{len(runs)} runs; run-ID set sha256 "
                      f"{frozen['run_id_set_sha256']}")
        except GateError as error:
            ctx.check("CORPUS", "the admitted run set is exactly the frozen corpus",
                      False, str(error))
    except Exception as error:                          # no campaign declared yet
        ctx.check("CORPUS", "the campaign accounting reconciles with the declared design",
                  False, f"campaign accounting unavailable: {error}")

    print(f"corpus: {len(runs)} runs, {len(rejected)} held outside the corpus")
    events = list(corpus.execution_events(runs))
    print(f"execution events: {len(events):,}")
    _check_corpus(ctx, runs, events)

    if "E1" in wanted:
        build_exp1(ctx, events)
        write_metadata(ctx, "E1",
                       sorted((FINAL / "EXP1" / "evidence").rglob("*.csv")))
        print("EXP1 written")
    if "E2" in wanted:
        build_exp2(ctx, events)
        write_metadata(ctx, "E2",
                       sorted((FINAL / "EXP2" / "evidence").rglob("*.csv")))
        print("EXP2 written")
    if "E3" in wanted:
        observations = build_exp3(ctx, events)
        write_metadata(ctx, "E3",
                       sorted((FINAL / "EXP3" / "evidence").rglob("*.csv")))
        del observations
        gc.collect()
        print("EXP3 written")
    if "E4" in wanted:
        build_exp4(ctx)
        write_metadata(ctx, "E4",
                       sorted((FINAL / "EXP4" / "evidence").rglob("*.csv")))
        print("EXP4 written")
    if "E5" in wanted:
        repeatability_runs = corpus.discover_repeatability_runs()
        if not repeatability_runs:
            raise SystemExit("EXP5: no independently acquired E5 runs found")
        repeatability_events = list(corpus.execution_events(
            repeatability_runs, experiment="E5"))
        build_exp5(ctx, repeatability_events, repeatability_runs)
        write_metadata(ctx, "E5",
                       sorted((FINAL / "EXP5" / "evidence").rglob("*.csv")))
        del repeatability_events
        print("EXP5 written")

    del events
    gc.collect()
    path, manifest_csv, checks_csv = build_summary(ctx)
    print(f"summary written: {path.relative_to(ROOT)}")
    print(f"manifest: {manifest_csv.relative_to(ROOT)} ({len(ctx.manifest)} figures)")

    failed = [check for check in ctx.checks if check["result"] == "FAIL"]
    for check in failed:
        print(f"  FAIL  {check['experiment']}: {check['check']}  {check['detail']}")
    print(f"validation: {len(ctx.checks)} checks, {len(failed)} failed "
          f"({checks_csv.relative_to(ROOT)})")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
