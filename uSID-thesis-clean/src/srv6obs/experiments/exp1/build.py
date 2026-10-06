"""Build the complete Experiment 1 five-level result package.

    PYTHONPATH=src python -m srv6obs.experiments.exp1.build

Order of operations, and the reason for it:

1. Discover completed runs and read the experiment each one DECLARED.
2. Admission gate: refuse the build unless the identity chain holds for every
   admitted run.  A derived dataset is never relabelled into an experiment its
   packets were not transmitted under.
3. Build the master five-level dataset, one row per declared execution event.
4. Aggregate it into canonical tables.  Nothing after step 3 re-reads a capture.
5. Cut each figure's data out of a canonical table and write it to disk.
6. Draw each figure FROM THE FILE ON DISK, so a figure can never diverge from
   its published data.
7. Self-validate the evidence, the tables and the figures; then write the
   workbook and the reports.

If the admission gate fails, the build stops and writes a blocker report
instead of results.  It never produces a figure from an inadmissible corpus.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from srv6obs import identity
from srv6obs.experiments.exp1 import (
    artifact_checks, canonical, figure_data, final_figures, final_report,
    final_tables, final_workbook, projections, provenance, tables, validation,
)
from srv6obs.experiments.exp1.five_level import (
    FiveLevelError, LEVELS, build_events,
)

ROOT = Path(__file__).resolve().parents[4]
RESULTS = ROOT / "results"
POLICIES = ("P01", "P02", "P03")
DEFAULT_OUTPUT = RESULTS / "FINAL" / "EXP1"


# ---------------------------------------------------------------------------
# Discovery and admission
# ---------------------------------------------------------------------------

def discover(experiment: str) -> tuple[list[Path], list[dict[str, Any]]]:
    """The declared campaign's completed runs, and every run excluded, with why.

    Membership is the CAMPAIGN's, not the filesystem's. The results tree holds
    every run the laboratory ever produced; which of them constitute this
    experiment is a declared fact recorded in ``runtime/campaign.json``, and
    :mod:`srv6obs.final.campaign` must reconcile that declaration against the
    tree before a single run is admitted here. Two further conditions are
    applied on top, because a run can belong to the campaign and still not be
    readable evidence: it must carry reconstructed execution events, and the
    experiment it declared before transmitting must be the one being built.
    """
    from srv6obs.final import campaign as _campaign

    accounted = _campaign.require_reconciled()
    population = {row["run_directory"]: row for row in accounted["runs"]}

    admitted: list[Path] = []
    excluded: list[dict[str, Any]] = []
    for policy in POLICIES:
        for directory in sorted((RESULTS / policy).glob("run_*")):
            relative = str(directory.relative_to(ROOT))
            record = population.get(relative, {})
            document = (yaml.safe_load((directory / "run.yaml").read_text()) or {}) \
                if (directory / "run.yaml").is_file() else {}
            declared = identity.of_run(directory)
            reason = None
            if record.get("population") != "CAMPAIGN":
                reason = (f"not a run of campaign "
                          f"{accounted['declaration']['campaign_id']}: "
                          f"{record.get('population_reason', 'unknown directory')}")
            elif not (directory / "derived" / "execution_events.jsonl").is_file():
                reason = "no reconstructed execution events"
            elif not identity.equivalent(declared, experiment):
                reason = (f"declares experiment {declared!r}, not {experiment!r}; a "
                          "derived dataset never relabels the experiment its packets "
                          "were transmitted under")
            if reason:
                excluded.append({"run_directory": relative,
                                 "declared_experiment": declared,
                                 "representation": document.get("representation", ""),
                                 "population": record.get("population", "UNKNOWN"),
                                 "reason": reason})
            else:
                admitted.append(directory)
    return admitted, excluded


def run_ids_of(directories: list[Path]) -> list[str]:
    """The declared run_id of each admitted directory, for the frozen-set check."""
    ids = []
    for directory in directories:
        document = yaml.safe_load((directory / "run.yaml").read_text()) or {}
        ids.append(document.get("run_id") or directory.name)
    return ids


def assert_frozen_corpus(directories: list[Path], stage: str) -> dict[str, Any] | None:
    """Prove this stage operated on exactly the frozen corpus.

    Compares run-ID SETS, not counts: two corpora of the same size are not the
    same corpus, and "same count, different corpus" is precisely how a stale
    audit came to certify a package it had never examined. Absent a frozen
    manifest the build refuses rather than proceeding unverified, because an
    unverified corpus is the condition the gate exists to make impossible.
    """
    from srv6obs.final.gate import require_frozen
    return require_frozen(run_ids_of(directories), stage)


# ---------------------------------------------------------------------------
# Reading and writing
# ---------------------------------------------------------------------------

def write_csv(path: Path, rows: list[dict[str, Any]]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    columns = list(dict.fromkeys(key for row in rows for key in row))
    with path.open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns or ["(empty)"],
                                extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow({
                key: ("" if value is None else
                      json.dumps(value) if isinstance(value, (list, dict)) else value)
                for key, value in row.items()})
    return path


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def refresh_final_package_indexes(output: Path) -> None:
    """Refresh cross-experiment indexes after the specialised EXP1 build.

    No result value is calculated here. Only hashes, row counts and workbook
    sheet names for files that already exist are refreshed, so the global
    package validator cannot mistake a newly rebuilt EXP1 package for drift.
    """
    output = output.resolve()
    generated_at = datetime.now(timezone.utc).isoformat()

    metadata_path = output / "metadata" / "experiment.json"
    if metadata_path.is_file():
        document = json.loads(metadata_path.read_text())
        entries = {entry["path"]: entry
                   for entry in document.get("canonical_datasets", [])}
        for relative in (
                "data/EXP1_Operational_Events.csv",
                "data/EXP1_Packet_Transformation_Metrics.csv",
                "data/Table_09_Quantitative_Treatment.csv",
                "data/EXP1_Metric_Verification_Samples.csv",
                "data/EXP1_PTD_STC_Change_Audit.csv"):
            package_path = output / relative
            root_relative = str(package_path.relative_to(ROOT))
            entries.setdefault(root_relative, {"path": root_relative})
        current = []
        for entry in entries.values():
            path = ROOT / entry["path"]
            if not path.is_file():
                current.append(entry)
                continue
            entry["sha256"] = _sha256(path)
            if path.suffix == ".csv":
                with path.open(newline="") as handle:
                    entry["rows"] = sum(1 for _ in csv.DictReader(handle))
            current.append(entry)
        document["canonical_datasets"] = current
        document["generated_at"] = generated_at
        document["generated_by"] = "srv6obs.experiments.exp1.build"
        document["metrics"] = (
            "O_P=(T_F,T_S); field STC_F and PTD_rep; common-schema PTD_common; "
            "structural STC_S and STD; signed encapsulation-depth, wire-length "
            "and SRH transitions; boundary field metrics remain undefined")
        metadata_path.write_text(json.dumps(document, indent=2) + "\n")

    manifest_path = output.parent / "SUMMARY" / "result_manifest.csv"
    if manifest_path.is_file():
        with manifest_path.open(newline="") as handle:
            rows = list(csv.DictReader(handle))
        for row in rows:
            if row.get("experiment") != "EXP1":
                continue
            names = row.get("source_dataset", "").split("; ")
            paths = [ROOT / name for name in names]
            if names and all(path.is_file() for path in paths):
                row["source_dataset_sha256"] = "; ".join(
                    _sha256(path) for path in paths)
            suffix = row.get("figure_id", "")[-2:]
            if suffix.isdigit():
                row["worksheet"] = f"11_Figure_Data_F{suffix}"
            row["generation_script"] = "srv6obs.experiments.exp1.build"
            row["generated_at"] = generated_at
            if row.get("figure_id") == "EXP1_Figure_05":
                row["figure_title"] = (
                    "Field-level packet-transformation density and count")
                row["figure_message"] = (
                    "PTD_rep, PTD_common and STC_F for same-layer End and End.X "
                    "events; structural boundaries are excluded rather than zeroed")
                row["metric"] = "PTD_rep, PTD_common and STC_F by policy step"
        write_csv(manifest_path, rows)


def clear_generated(*directories: Path) -> list[Path]:
    """Empty the output directories this build owns, before it writes them.

    Only files are removed, and only from directories this builder itself
    creates and fills. Raw evidence lives under ``results/P0N/run_*`` and is
    never reached from here.
    """
    removed: list[Path] = []
    for directory in directories:
        if not directory.is_dir():
            continue
        for item in sorted(directory.iterdir()):
            if item.is_file():
                item.unlink()
                removed.append(item)
    return removed


def read_csv(path: Path) -> list[dict[str, Any]]:
    """Read a figure-data file back, so a figure draws the published values."""
    with path.open(newline="") as handle:
        return list(csv.DictReader(handle))


# ---------------------------------------------------------------------------
# Data lineage (§20)
# ---------------------------------------------------------------------------

def _run_keys(rows: list[dict[str, Any]]) -> str:
    """Only the run keys that actually contributed to these rows.

    Aggregate rows carry a ``run_keys`` list; event-level and figure-data rows
    carry a single ``run_key``.  Both are read, so a figure drawn from one event
    names that one run rather than inheriting the whole corpus.
    """
    keys: set[str] = set()
    for row in rows:
        for column in ("run_keys", "run_key"):
            value = row.get(column)
            if value:
                keys.update(key for key in str(value).split(";") if key)
    return ";".join(sorted(keys))


def lineage(*, events: list[dict[str, Any]], per_run: list[dict[str, Any]],
            datasets: dict[str, list[dict[str, Any]]],
            figure_events: dict[str, int],
            raw_roots: str) -> list[dict[str, Any]]:
    """One row per produced output, naming only its own contributing runs."""
    all_keys = ";".join(sorted({row["run_key"] for row in events}))
    exercised = projections.exercised(events)

    # The per-run records the master build emitted describe how one run's raw
    # evidence became events. They are restated in this table's own schema so
    # every row of the lineage answers the same questions.
    rows: list[dict[str, Any]] = [{
        "Output": record["output"],
        "OutputType": "master dataset (one run's contribution)",
        "Metric": "one correlated execution event per declared instruction crossing",
        "SourceDataset": record["source_dataset"],
        "SourceColumns": record["joined_with"],
        "Filter": record["filter"],
        "Grouping": record["grouping"],
        "Aggregation": "none — reconstruction only",
        "ContributingEvents": record["source_event_count"],
        "ContributingRunKeys": record["run_key"],
        "RawEvidenceRoots": record["raw_evidence_root"],
    } for record in per_run]
    specification: tuple[tuple[str, str, str, str, str, str, str, str], ...] = (
        ("data/EXP1_Operational_Events.csv", "master dataset",
         "one correlated execution event E_{i,k} with all five levels",
         "per-run derived/execution_events.jsonl, observations.jsonl, frames.jsonl, "
         "raw/node_state/**",
         "all columns", "forward direction; declared instruction nodes",
         "none — one row per event", "none"),
        ("data/EXP1_Five_Level_Observation_Summary.csv", "canonical table (A)",
         "evidence coverage per level = established / eligible",
         "data/EXP1_Operational_Events.csv", "q_CP, q_N, q_DP, q_P, q_NW, FLC",
         "event_class = EXERCISED_INSTRUCTION",
         "policy x representation x program_step x behaviour x node",
         "count of applicable and established levels; mean FLC"),
        ("data/EXP1_Packet_Transformation_Signatures.csv", "canonical table (B)",
         "per-field comparable/changed/unchanged counts; PTD and STC distributions",
         "data/EXP1_Operational_Events.csv",
         "<field>_class, PTD, STC, p_changed_field_set, observed_transition",
         "event_class = EXERCISED_INSTRUCTION",
         "behaviour x representation x policy x program_step x node x carrier position",
         "count by comparability class; mean/median/sd/min/max/quartiles"),
        ("data/EXP1_Classic_vs_uSID.csv", "canonical table (C)",
         "paired Classic/uSID signatures, PTD, STC and network effect",
         "data/EXP1_Operational_Events.csv",
         "representation, PTD, STC, p_changed_field_set, nw_network_effect_class",
         "event_class = EXERCISED_INSTRUCTION",
         "policy x logical program step x behaviour, split by representation",
         "modal signature; mean and median PTD/STC per side"),
        ("data/EXP1_Policy_Comparison.csv", "canonical cross-policy table",
         "P01/P02/P03 logical-program structure and measured execution signatures",
         "data/EXP1_Operational_Events.csv; policies/P01.yaml..P03.yaml",
         "policy, representation, program step, behaviour, node, packet-state fields",
         "event_class = EXERCISED_INSTRUCTION",
         "policy x representation",
         "counts of runs/packets/events and observed progression classes"),
        ("data/EXP1_Program_State_Trace.csv", "canonical table",
         "observed before/after program state at each executed instruction",
         "data/EXP1_Operational_Events.csv",
         "before_/after_ segments_left, usid_carrier, 16-bit storage-group state, "
         "policy-derived logical instruction state, ipv6_destination",
         "event_class = EXERCISED_INSTRUCTION",
         "policy x representation x observed program step x node x behaviour",
         "modal observed value per step"),
        ("data/EXP1_PTD_STC_Summary.csv", "canonical table",
         "PTD and STC distributions per behaviour and representation",
         "data/EXP1_Operational_Events.csv", "PTD, STC, p_metric_comparable_fields",
         "event_class = EXERCISED_INSTRUCTION", "behaviour x representation",
         "mean/median/sd/min/max/quartiles over event-level values"),
        ("data/EXP1_Packet_Transformation_Metrics.csv", "canonical master metric table",
         "separate field/common/structural/inner O_P metrics by configured condition",
         "data/EXP1_Operational_Events.csv",
         "field_n_*, ptd_rep, ptd_common, structural_n_*, structural_density, "
         "delta_encap_depth, delta_packet_length, inner_ptd",
         "event_class = EXERCISED_INSTRUCTION",
         "policy x representation x program step x behaviour x node x carrier context",
         "median within a configured condition; no incompatible contexts pooled"),
        ("data/EXP1_PTD_STC_Change_Audit.csv", "metric correction audit",
         "superseded and repaired scalar metrics recomputed from the same events",
         "data/EXP1_Operational_Events.csv",
         "legacy_ptd, legacy_stc, ptd_rep, ptd_common, stc_field",
         "event_class = EXERCISED_INSTRUCTION", "behaviour x representation",
         "median of event-level values; boundary N/A retained"),
        ("data/EXP1_Metric_Verification_Samples.csv", "manual verification table",
         "representative arithmetic and exact frame/capture references",
         "data/EXP1_Operational_Events.csv", "metric numerators, denominators, frame hashes",
         "deterministic required contexts", "one real event per context", "none"),
        ("data/Table_09_Quantitative_Treatment.csv", "thesis classification table",
         "metric-family applicability by observed behaviour",
         "data/EXP1_Packet_Transformation_Metrics.csv", "metric status and class",
         "observed behaviours", "behaviour", "classification of measured rows"),
        ("data/EXP1_Evidence_Integrity.csv", "canonical table (D)",
         "eligible / established / missing per validation criterion",
         "data/EXP1_Operational_Events.csv; run directories; produced artefacts",
         "all columns; identity chain; artefact files",
         "all admitted runs and all events", "per validation criterion",
         "count of eligible and established"),
    )
    for (output, kind, metric, source, columns, filter_, grouping,
         aggregation) in specification:
        name = output.split("/")[-1]
        contributing = datasets.get(name, [])
        keys = _run_keys(contributing) or all_keys
        count = (len(events) if name == "EXP1_Operational_Events.csv"
                 else len(exercised))
        rows.append({
            "Output": output, "OutputType": kind, "Metric": metric,
            "SourceDataset": source, "SourceColumns": columns, "Filter": filter_,
            "Grouping": grouping, "Aggregation": aggregation,
            "ContributingEvents": count, "ContributingRunKeys": keys,
            "RawEvidenceRoots": raw_roots,
        })

    figures: tuple[tuple[str, str, str, str], ...] = (
        ("figure_data/Figure_01_Five_Level_Event.csv", "figures/Figure_01_Five_Level_Event.png",
         "data/EXP1_Operational_Events.csv",
         "one selected fully-evidenced event, reshaped to one row per printed item"),
        ("figure_data/Figure_02_Five_Level_Matrix.csv",
         "figures/Figure_02_Five_Level_Matrix.png",
         "data/EXP1_Five_Level_Observation_Summary.csv",
         "eligible and established counts summed to behaviour x representation x level"),
        ("figure_data/Figure_03_Transformation_Signature.csv",
         "figures/Figure_03_Transformation_Signature.png",
         "data/EXP1_Packet_Transformation_Signatures.csv",
         "per-field counts summed to field x behaviour x representation"),
        ("figure_data/Figure_04_Program_State_Evolution.csv",
         "figures/Figure_04_Program_State_Evolution.png",
         "data/EXP1_Program_State_Trace.csv",
         "the selected policy's rows, both representations"),
        ("figure_data/Figure_05_PTD_STC.csv", "figures/Figure_05_PTD_STC.png",
         "data/EXP1_Packet_Transformation_Metrics.csv",
         "defined same-layer field-metric conditions only"),
        ("figure_data/Figure_06_Policy_Comparison.csv",
         "figures/Figure_06_Policy_Comparison.png",
         "data/EXP1_Program_State_Trace.csv",
         "all observed program-step rows for P01/P02/P03 under both representations"),
        ("figure_data/Figure_07_Structural_Transformation.csv",
         "figures/Figure_07_Structural_Transformation.png",
         "data/EXP1_Packet_Transformation_Metrics.csv",
         "measured structural encapsulation/decapsulation conditions only"),
    )
    for data_file, image, source, aggregation in figures:
        contributing = datasets.get(data_file.split("/")[-1], [])
        keys = _run_keys(contributing) or all_keys
        for output, kind in ((data_file, "figure data"), (image, "figure")):
            rows.append({
                "Output": output, "OutputType": kind,
                "Metric": "as published in the figure-data file",
                "SourceDataset": data_file if kind == "figure" else source,
                "SourceColumns": "as written in the figure-data file",
                "Filter": "event_class = EXERCISED_INSTRUCTION",
                "Grouping": "as in the source table", "Aggregation": aggregation,
                # The distinct execution events behind the figure. A figure-data
                # file may repeat a group once per level or per field, so its
                # rows are never summed blindly.
                "ContributingEvents": figure_events.get(data_file.split("/")[-1], ""),
                "ContributingRunKeys": keys, "RawEvidenceRoots": raw_roots,
            })

    for output, source in (
            ("data/Table_01_Five_Level_Observation.csv",
             "data/EXP1_Operational_Events.csv"),
            ("data/Table_02_Classic_vs_uSID.csv",
             "data/EXP1_Classic_vs_uSID.csv; data/EXP1_PTD_STC_Summary.csv"),
            ("data/Table_03_Self_Validation.csv",
             "data/EXP1_Evidence_Integrity.csv")):
        name = output.split("/")[-1]
        contributing = datasets.get(name, [])
        rows.append({
            "Output": output, "OutputType": "thesis table",
            "Metric": "presentation of the canonical result",
            "SourceDataset": source, "SourceColumns": "as in the source table",
            "Filter": "event_class = EXERCISED_INSTRUCTION",
            "Grouping": "as in the source table",
            "Aggregation": "presentation only; no new computation",
            "ContributingEvents": len(exercised),
            "ContributingRunKeys": _run_keys(contributing) or all_keys,
            "RawEvidenceRoots": raw_roots,
        })
    return rows


# ---------------------------------------------------------------------------
# The workbook (§12)
# ---------------------------------------------------------------------------

#: Sheet name -> the dataset it carries, the note printed above it, and the
#: column (if any) whose representation tints the row. The workbook is a VIEW:
#: every sheet is one of the datasets this build already computed and wrote to
#: CSV, so a sheet cannot hold a number that no CSV holds.
SHEET_SPEC: tuple[tuple[str, str, str, str | None], ...] = (
    ("01_Corpus", "EXP1_Campaign_Runs.csv",
     "Every run directory in the results tree, with the population it belongs to. "
     "Only rows marked CAMPAIGN are the experiment; historical runs and tombstones "
     "are listed so the corpus can be audited, not so it can be enlarged.",
     "representation"),
    ("02_Run_Balance", "Table_02_Condition_Balance.csv",
     "Admitted runs and distinct probes per policy and representation. Packets are "
     "distinct (run, PacketID) pairs: a probe observed at nine nodes counts once.",
     None),
    ("03_Events", "EXP1_Operational_Events.csv",
     "The canonical event dataset: one row per correlated execution event. Every "
     "other sheet in this workbook is a projection or an aggregate of this one.",
     "representation"),
    ("04_Five_Level_Evidence", "Table_03_Five_Level_Evidence.csv",
     "Evidence completeness per level. A cell reads established/eligible; a level "
     "that is not applicable says N/A and is never shown as 0%.",
     "Representation"),
    ("05_Packet_Transformations", "05_packet_O_P.csv",
     "The O_P projection: the before and after packet state of every event, with "
     "each field's observation class.",
     "representation"),
    ("06_Behaviour_Signatures", "Table_04_Behaviour_Transformation_Signature.csv",
     "The field census per behaviour and representation. The six observation states "
     "are kept apart; none of them is a zero change rate.",
     "Representation"),
    ("06_Policy_Comparison", "Table_06_Policy_Comparison.csv",
     "Direct comparison of P01, P02 and P03: intent, ordered logical program, "
     "terminal semantics, evidence volume and representation-specific observed "
     "transformations. This is structural evidence, not a performance ranking.",
     None),
    ("07_Classic_vs_uSID", "Table_05_Classic_vs_uSID_Program.csv",
     "The same logical program role under the two configured representations. The "
     "configurations differ in encapsulation mode as well as SID encoding.",
     None),
    ("08_ONW_Distributions", "Table_07_ONW_Successor_Distribution.csv",
     "The full successor distribution after each behaviour. O_NW is evidence about "
     "the subsequent observation, not a property of this behaviour; ties are marked "
     "TIE and never broken silently.",
     "Representation"),
    ("09_PTD_STC", "EXP1_PTD_STC_Summary.csv",
     "PTD and STC distributions per behaviour and representation. Where no field is "
     "comparable, PTD is undefined and left blank rather than written as 0.",
     "representation"),
    ("09b_Master_Transformation", "EXP1_Packet_Transformation_Metrics.csv",
     "Primary O_P quantitative table. Field/common and structural metric families "
     "remain separate and are grouped by configured program-step context.",
     "Representation"),
    ("09c_Quantitative_Treatment", "Table_09_Quantitative_Treatment.csv",
     "Which metric family is scientifically applicable to each observed behaviour.",
     None),
    ("09d_Metric_Verification", "EXP1_Metric_Verification_Samples.csv",
     "Deterministic real-event examples with PacketID, frames, hashes, numerators, "
     "denominators and raw capture references.", "Representation"),
    ("09e_Metric_Change_Audit", "EXP1_PTD_STC_Change_Audit.csv",
     "The superseded scalar recomputed event by event beside the corrected field and "
     "common-schema results; boundary zero counts are explicitly retired.",
     "Representation"),
    ("10_Program_State", "EXP1_Program_State_Trace.csv",
     "Observed program-state progression: Segments Left for Classic, active-carrier "
     "state for NEXT-CSID/uSID. The two are representation-specific quantities and "
     "are not numerically comparable.",
     "representation"),
    ("11_Figure_Data_F01", "Figure_01_Five_Level_Event.csv",
     "The exact rows Figure 1 was drawn from.", None),
    ("11_Figure_Data_F02", "Figure_02_Five_Level_Matrix.csv",
     "The exact rows Figure 2 was drawn from.", None),
    ("11_Figure_Data_F03", "Figure_03_Transformation_Signature.csv",
     "The exact rows Figure 3 was drawn from.", None),
    ("11_Figure_Data_F04", "Figure_04_Program_State_Evolution.csv",
     "The exact rows Figure 4 was drawn from.", None),
    ("11_Figure_Data_F05", "Figure_05_PTD_STC.csv",
     "The exact rows Figure 5 was drawn from.", None),
    ("11_Figure_Data_F06", "Figure_06_Policy_Comparison.csv",
     "The exact rows Figure 6 was drawn from: all three policies under both "
     "representations.", None),
    ("11_Figure_Data_F07", "Figure_07_Structural_Transformation.csv",
     "The exact measured structural-boundary rows Figure 7 was drawn from.", None),
    ("12_Validation", "Table_08_Validation_Reconciliation.csv",
     "Each published total recomputed from a second direction, with whether the two "
     "derivations agree. A mismatch is reported, never reconciled by adjustment.",
     None),
    ("12b_Self_Validation", "EXP1_Evidence_Integrity.csv",
     "Every validation criterion with its own eligible and established counts.", None),
    ("12c_Campaign_Reconcile", "EXP1_Campaign_Reconciliation.csv",
     "How the campaign corpus was proved to be the declared design: slot integrity, "
     "identity, population separation and the epoch boundary.", None),
    ("13_Provenance_Samples", "EXP1_Provenance_Samples.csv",
     "Deterministically sampled events walked back to the bytes on the wire: "
     "event -> run -> PacketID -> PCAP -> frame -> raw packet.", "representation"),
    ("13b_Provenance_Checks", "EXP1_Provenance_Checks.csv",
     "Every individual provenance check behind the sample summary.", None),
    ("15_Corpus_Design_Matrix", "EXP1_Campaign_Design_Matrix.csv",
     "The declared design: 3 policies x 2 representations x 10 repetitions. Each "
     "admitted run occupies exactly one slot.", "representation"),
    ("16_Identity_Chain", "15_identity_chain.csv",
     "The experiment identity each run declared before transmitting, checked link "
     "by link.", None),
    ("17_Excluded_Runs", "16_excluded_runs.csv",
     "Every run not admitted, with the stated reason. Nothing here was relabelled.",
     None),
    ("18_Transit_Crossings", "17_transit_at_declared_nodes.csv",
     "Crossings of a declared instruction node that did not exercise its "
     "instruction. Reported separately, never averaged into a signature.", None),
    ("19_Data_Lineage", "EXP1_Data_Lineage.csv",
     "One row per produced output, naming the runs that contributed to it.", None),
)


def final_workbook_sheets(datasets: dict[str, list[dict[str, Any]]],
                          figure_rows: dict[str, list[dict[str, Any]]],
                          ) -> list[tuple[str, list[dict[str, Any]], str, str | None]]:
    """Resolve the sheet specification against the datasets actually built."""
    return [(name, datasets.get(dataset, figure_rows.get(dataset, [])), note, colour)
            for name, dataset, note, colour in SHEET_SPEC]


def dashboard_rows(*, accounting: dict[str, Any], events: list[dict[str, Any]],
                   exercised: list[dict[str, Any]], provenance: dict[str, Any],
                   summary_of_checks: dict[str, Any],
                   table_seven: list[dict[str, Any]], frozen: dict[str, Any],
                   experiment: str, trace_policy: str) -> list[tuple[str, Any]]:
    """The dashboard: what was acquired, what was observed, and what it means."""
    behaviours = sorted({row["behaviour"] for row in exercised})
    policies = sorted({row["policy_id"] for row in exercised})
    unreconciled = [row for row in table_seven if row["Reconciles"] != "yes"]
    return [
        ("Experiment", f"{experiment} — observation of SRv6 network-program "
                       "execution in an emulated laboratory"),
        ("Evidence model", "O = (O_CP, O_N, O_DP, O_P, O_NW)"),
        ("Unit of analysis",
         "one correlated execution event E = (N, B, X_before, X_after, F)"),
        ("", ""),
        ("ACQUISITION DESIGN", None),
        ("Campaign", accounting["campaign_id"]),
        ("Declared design", f"{len(policies)} policies x 2 representations x 10 "
                            f"repetitions = {accounting['N_planned']} slots"),
        ("Acquisition order", "sequential P01 -> P02 -> P03 (a limitation: run order "
                              "is confounded with policy)"),
        ("Probes per run", 100),
        ("", ""),
        ("ADMITTED CORPUS", None),
        ("Planned runs", accounting["N_planned"]),
        ("Attempted runs", accounting["N_attempted"]),
        ("Completed runs", accounting["N_completed"]),
        ("Admitted runs", accounting["N_admitted"]),
        ("Excluded runs", accounting["N_excluded"]),
        ("Design slots occupied",
         f"{accounting['N_slots_occupied']}/{accounting['N_slots_declared']}"),
        ("What is NOT the corpus",
         f"{accounting['N_filesystem_dirs']} filesystem directories, of which "
         f"{accounting['N_tombstones']} are tombstones and "
         f"{accounting['N_historical_attempts']} are historical attempts. A "
         "directory count is not an experiment."),
        ("Run-ID set SHA-256", frozen.get("run_id_set_sha256", "")),
        ("Frozen at", frozen.get("frozen_at", "")),
        ("", ""),
        ("WHAT WAS OBSERVED", None),
        ("Distinct packets",
         len({(row["run_key"], row["packet_id"]) for row in events})),
        ("Node crossings observed", len(events)),
        ("Exercised executions", len(exercised)),
        ("Transit crossings", len(events) - len(exercised)),
        ("Classic executions",
         sum(1 for row in exercised if row["representation"] == "classic")),
        ("uSID executions",
         sum(1 for row in exercised if row["representation"] == "usid")),
        ("Behaviours exercised", ", ".join(behaviours)),
        ("Figure 4 policy", trace_policy),
        ("", ""),
        ("MAIN FINDINGS", None),
        ("Execution is externally reconstructible",
         "Each declared instruction was observed as a bracketed ingress/egress pair "
         "at the node that executed it, with the packet-carried program state before "
         "and after. The program P = (I_1 .. I_n) is recovered from the wire as the "
         "transition sequence X_0 -> X_1 -> ... -> X_n, not merely as a packet that "
         "arrived at a destination."),
        ("Program state advances differently under the two encodings",
         "Classic advances through Segments Left in the SRH; NEXT-CSID/uSID advances "
         "through a policy-aware logical suffix derived from the IPv6 Destination "
         "Address and the active SID's 16/32-bit geometry. A carrier boundary is a Segments Left decrement, not "
         "merely a changed carrier."),
        ("Packet state alone does not name the behaviour",
         "O_P(End) ~ O_P(End.X) on the measured Classic packet fields. Attributing "
         "an observed transformation to one rather than the other requires the "
         "O_CP/O_DP forwarding context."),
        ("O_NW is successor evidence",
         "Successor classes are published as full distributions with ties marked, "
         "because O_NW describes the next observation and not this behaviour."),
        ("", ""),
        ("VERIFICATION", None),
        ("Self-validation checks",
         f"{summary_of_checks['passed']}/{summary_of_checks['checks']} passed"),
        ("Provenance sample",
         f"{provenance['events_sampled']} events across "
         f"{len(provenance['strata_required'])} required strata; "
         f"{provenance['checks_passed']}/{provenance['checks']} checks passed "
         f"(seed {provenance['seed']})"),
        ("Reconciliation",
         f"{len(table_seven) - len(unreconciled)}/{len(table_seven)} quantities "
         "reconcile across two independent derivations"),
        ("", ""),
        ("LIMITATIONS", None),
        ("See sheet 14_Limitations",
         "Fourteen stated limitations, including End vs End.X non-uniqueness, O_NW "
         "as successor evidence, uSID semantic variables derived from the IPv6 "
         "Destination Address, the Classic/uSID encapsulation-mode confound, pooled "
         "PTD/STC dispersion, event non-independence, sequential acquisition order, "
         "and the generalisation limits of an emulated laboratory."),
    ]


def build_workbook(output: Path,
                   sheet_sources: list[tuple[str, list[dict[str, Any]], str,
                                             str | None]],
                   *, dashboard: list[tuple[str, Any]]) -> Path:
    """One .xlsx carrying every published number, in the order a reader meets it."""
    from openpyxl import Workbook

    book = Workbook()
    book.remove(book.active)

    final_workbook.write_prose_sheet(
        book, "00_Dashboard",
        "Experiment 1 — Observation of SRv6 Network Programming",
        dashboard,
        subtitle="Every value in this workbook was computed once by the canonical "
                 "analysis and written to a CSV before it reached a cell. No sheet "
                 "recomputes a scientific metric. Blank means undefined, never zero.")

    for name, rows, note, colour_by in sheet_sources:
        final_workbook.write_sheet(book, name, rows, note=note, colour_by=colour_by)

    final_workbook.write_prose_sheet(
        book, "14_Limitations", "Limitations of this result",
        list(final_workbook.LIMITATIONS),
        subtitle="Each of these bounds what the Experiment 1 evidence can be used to "
                 "claim. None of them is repaired by the analysis; they are stated "
                 "so the claim stays inside them.")
    final_workbook.write_prose_sheet(
        book, "20_Terminology", "Terminology and normative sources",
        list(final_workbook.TERMINOLOGY),
        subtitle="RFC 8986 defines End.DX6 (§4.4) and End.DT6 (§4.6). NEXT-CSID "
                 "governs the execution of a compressed intermediate segment "
                 "sequence, not the terminal behaviour reached at the end of one.")

    path = output / "EXP1_Final_Results.xlsx"
    book.save(path)
    # Thesis-facing alias requested by the final audit specification. Both
    # names are written from the same in-memory workbook in one build.
    book.save(output / "EXP1_Final_Master_Analysis.xlsx")
    return path


# ---------------------------------------------------------------------------
# Blocker
# ---------------------------------------------------------------------------

def _blocker(output: Path, experiment: str, excluded: list[dict[str, Any]],
             checks: list[dict[str, Any]], reason: str) -> int:
    output.mkdir(parents=True, exist_ok=True)
    write_csv(output / "EXP1_Admission_Report.csv", checks)
    write_csv(output / "EXP1_Excluded_Runs.csv", excluded)
    message = (
        f"# Experiment 1 — BLOCKED at admission\n\n"
        f"No Experiment 1 result table, figure or interpretation was produced.\n\n"
        f"{reason}\n\n"
        "The five-level methodology is unchanged; what is missing is admissible "
        "evidence. Raw evidence is never edited and a derived label never repairs "
        "provenance: the corrective path is to run the experiment with an immutable "
        f"pre-transmission manifest declaring `experiment: {experiment}` and "
        "`experiment_declared: true`.\n\n"
        "Run:\n\n```\npython run_experiment.py --policy P0N --representation "
        f"classic|usid --experiment {experiment}\n```\n"
    )
    (output / "EXP1_Admission_Blocker.md").write_text(message)
    print(message)
    return 1


# ---------------------------------------------------------------------------
# Build
# ---------------------------------------------------------------------------

def build(output: Path, experiment: str, *, provenance_samples: int = 2,
          provenance_seed: int = provenance.DEFAULT_SEED) -> int:
    from srv6obs.final import campaign as _campaign

    # The campaign is the membership authority: it says which runs are this
    # experiment, and it must reconcile against the results tree before a
    # single number is computed from them.
    campaign_report = _campaign.require_reconciled()
    admitted, excluded = discover(experiment)
    # The corpus this build reads must be the corpus that was frozen after
    # acquisition, proved as a run-ID SET rather than a count. Raises GateError
    # on any divergence; the build must not silently analyse a different corpus.
    frozen = assert_frozen_corpus(admitted, "exp1.build")
    identity_rows, identity_checks = validation.identity_chain(
        admitted, experiment=experiment, events=[])

    if not admitted:
        return _blocker(output, experiment, excluded, identity_checks,
                        f"No completed run declares experiment {experiment}. "
                        f"{len(excluded)} run directory/ies were examined and excluded; "
                        "see EXP1_Excluded_Runs.csv.")
    inconsistent = [row for row in identity_rows if not row["chain_consistent"]]
    if inconsistent:
        return _blocker(output, experiment, excluded, identity_checks,
                        f"{len(inconsistent)} of {len(identity_rows)} admitted run(s) "
                        "have a broken experiment-identity chain: the pre-transmission "
                        "manifest, the run declaration and the PacketIDs do not all "
                        "name the same experiment.")

    try:
        events, journeys, per_run_lineage = build_events(admitted, experiment=experiment)
    except FiveLevelError as error:
        return _blocker(output, experiment, excluded, identity_checks, str(error))
    if not events:
        return _blocker(output, experiment, excluded, identity_checks,
                        "The admitted runs contain no forward declared execution event.")

    exercised = projections.exercised(events)
    transit = projections.transit_summary(events)

    # -- canonical tables -------------------------------------------------
    summary = canonical.five_level_summary(events)
    signatures = canonical.packet_transformation(events)
    matrix = canonical.transformation_matrix(signatures)
    comparison = canonical.classic_vs_usid(events)
    trace = canonical.program_state_trace(events)
    ptd_stc = canonical.ptd_stc_summary(events)
    transformation_metrics = canonical.packet_transformation_metrics(events)
    quantitative_treatment = canonical.quantitative_treatment(transformation_metrics)
    metric_samples = canonical.metric_verification_samples(events)
    metric_change_audit = canonical.metric_change_audit(events)
    policy_documents = {
        policy: (yaml.safe_load((ROOT / "policies" / f"{policy}.yaml").read_text())
                 or {}) for policy in POLICIES}
    policy_comparison = canonical.policy_comparison(
        events, trace, policy_documents)

    # -- self-validation of the evidence ----------------------------------
    identity_rows, identity_checks = validation.identity_chain(
        admitted, experiment=experiment, events=events)
    evidence_checks = identity_checks + validation.level_checks(events)

    # -- figure data, written before anything is drawn --------------------
    output.mkdir(parents=True, exist_ok=True)
    data_dir, figure_data_dir = output / "data", output / "figure_data"
    figure_dir, table_dir, report_dir = (output / "figures", output / "tables",
                                         output / "reports")
    # A rebuild that only WRITES leaves whatever the previous build wrote under
    # a name this one no longer uses, and a superseded file sitting beside a
    # current one is indistinguishable from a current one. The directories this
    # build owns are emptied first, so the package on disk is exactly what this
    # build produced. Nothing outside these directories is touched, and no run
    # directory is ever touched.
    clear_generated(data_dir, figure_data_dir, figure_dir, table_dir, report_dir,
                    output / "evidence")

    example = figure_data.select_event(exercised)
    trace_policy = figure_data.select_policy(trace)
    if trace_policy is None:
        trace_policy = sorted({row["policy_id"] for row in trace})[0]

    figure_rows = {
        "Figure_01_Five_Level_Event.csv": figure_data.figure_one(example),
        "Figure_02_Five_Level_Matrix.csv": figure_data.figure_two(summary),
        "Figure_03_Transformation_Signature.csv": figure_data.figure_three(matrix),
        "Figure_04_Program_State_Evolution.csv": figure_data.figure_four(trace, trace_policy),
        "Figure_05_PTD_STC.csv": figure_data.figure_five(transformation_metrics),
        "Figure_06_Policy_Comparison.csv": figure_data.figure_six(trace),
        "Figure_07_Structural_Transformation.csv": figure_data.figure_seven(
            transformation_metrics),
    }
    for name, rows in figure_rows.items():
        write_csv(figure_data_dir / name, rows)

    # -- draw from the files on disk --------------------------------------
    # Re-read rather than reuse the in-memory rows: a figure must draw the
    # values that were published, not a parallel copy of them.
    published = {name: read_csv(figure_data_dir / name) for name in figure_rows}

    final_figures.figure_one(published["Figure_01_Five_Level_Event.csv"],
                             figure_dir / "Figure_01_Five_Level_Event.png")
    final_figures.figure_two(published["Figure_02_Five_Level_Matrix.csv"],
                             figure_dir / "Figure_02_Five_Level_Matrix.png")
    final_figures.figure_three(published["Figure_03_Transformation_Signature.csv"],
                               figure_dir / "Figure_03_Transformation_Signature.png")
    final_figures.figure_four(published["Figure_04_Program_State_Evolution.csv"], trace_policy,
                              figure_dir / "Figure_04_Program_State_Evolution.png")
    final_figures.figure_five(published["Figure_05_PTD_STC.csv"],
                              figure_dir / "Figure_05_PTD_STC.png")
    final_figures.figure_six(published["Figure_06_Policy_Comparison.csv"],
                             figure_dir / "Figure_06_Policy_Comparison.png")
    final_figures.figure_seven(
        published["Figure_07_Structural_Transformation.csv"],
        figure_dir / "Figure_07_Structural_Transformation.png")

    figure_specification = {
        "Figure_01_Five_Level_Event": {
            "data": "Figure_01_Five_Level_Event.csv", "rows": published["Figure_01_Five_Level_Event.csv"],
            "expected_N": 1, "observed_N": 1,
            "label_columns": ("level", "item", "value")},
        "Figure_02_Five_Level_Matrix": {
            "data": "Figure_02_Five_Level_Matrix.csv",
            "rows": published["Figure_02_Five_Level_Matrix.csv"],
            "expected_N": len(exercised),
            "observed_N": sum(
                int(row["N_events"]) for row in published["Figure_02_Five_Level_Matrix.csv"]
                if row["level"] == "O_CP"),
            "label_columns": ("behaviour", "representation", "row_label", "level")},
        "Figure_03_Transformation_Signature": {
            "data": "Figure_03_Transformation_Signature.csv",
            "rows": published["Figure_03_Transformation_Signature.csv"],
            "expected_N": len(exercised),
            "observed_N": sum(
                int(row["N_events"]) for row in
                published["Figure_03_Transformation_Signature.csv"]
                if row["field_column"] == "ipv6_destination"),
            "label_columns": ("field", "behaviour", "representation", "column_label")},
        "Figure_04_Program_State_Evolution": {
            "data": "Figure_04_Program_State_Evolution.csv",
            "rows": published["Figure_04_Program_State_Evolution.csv"],
            "expected_N": sum(row["N_events"] for row in trace
                              if row["policy_id"] == trace_policy),
            "observed_N": sum(int(row["N_events"])
                              for row in published["Figure_04_Program_State_Evolution.csv"]),
            "label_columns": ("policy_id", "representation", "observed_program_step",
                              "node", "behaviour")},
        "Figure_05_PTD_STC": {
            "data": "Figure_05_PTD_STC.csv", "rows": published["Figure_05_PTD_STC.csv"],
            "expected_N": sum(1 for row in exercised
                              if isinstance(row["stc_field"], (int, float))),
            "observed_N": sum(int(row["NEvents"])
                              for row in published["Figure_05_PTD_STC.csv"]),
            "label_columns": ("Policy", "Representation", "ProgramStep", "Behaviour")},
        "Figure_06_Policy_Comparison": {
            "data": "Figure_06_Policy_Comparison.csv",
            "rows": published["Figure_06_Policy_Comparison.csv"],
            "expected_N": len(exercised),
            "observed_N": sum(int(row["N_events"])
                              for row in published["Figure_06_Policy_Comparison.csv"]),
            "label_columns": ("policy_id", "representation",
                              "observed_program_step", "node", "behaviour")},
        "Figure_07_Structural_Transformation": {
            "data": "Figure_07_Structural_Transformation.csv",
            "rows": published["Figure_07_Structural_Transformation.csv"],
            "expected_N": sum(1 for row in exercised
                              if str(row["transformation_class"]).startswith("STRUCTURAL_")),
            "observed_N": sum(int(row["NEvents"]) for row in
                              published["Figure_07_Structural_Transformation.csv"]),
            "label_columns": ("Policy", "Representation", "ProgramStep", "Behaviour")},
    }

    # -- assemble every dataset, then check it ----------------------------
    integrity_source = evidence_checks
    datasets: dict[str, list[dict[str, Any]]] = {
        "EXP1_Operational_Events.csv": events,
        "EXP1_Five_Level_Observation_Summary.csv": summary,
        "EXP1_Packet_Transformation_Signatures.csv": signatures,
        "EXP1_Classic_vs_uSID.csv": comparison,
        "EXP1_Policy_Comparison.csv": policy_comparison,
        "EXP1_Program_State_Trace.csv": trace,
        "EXP1_PTD_STC_Summary.csv": ptd_stc,
        "EXP1_Packet_Transformation_Metrics.csv": transformation_metrics,
        "Table_09_Quantitative_Treatment.csv": quantitative_treatment,
        "EXP1_Metric_Verification_Samples.csv": metric_samples,
        "EXP1_PTD_STC_Change_Audit.csv": metric_change_audit,
        "02_control_plane_O_CP.csv": projections.control_plane_view(events),
        "03_node_O_N.csv": projections.node_view(events),
        "04_data_plane_O_DP.csv": projections.data_plane_view(events),
        "05_packet_O_P.csv": projections.packet_view(events),
        "06_network_effect_O_NW.csv": projections.network_view(events),
        "07_packet_journeys.csv": journeys,
        "17_transit_at_declared_nodes.csv": transit,
        "15_identity_chain.csv": identity_rows,
        "16_excluded_runs.csv": excluded,
        **figure_rows,
    }

    table_checks = artifact_checks.table_checks(events, datasets)
    image_checks = artifact_checks.figure_checks(figure_dir, figure_data_dir,
                                                 figure_specification)
    all_checks = integrity_source + table_checks + image_checks
    integrity = canonical.evidence_integrity(all_checks)
    summary_of_checks = validation.summarise(all_checks)

    thesis_one = canonical.thesis_table_one(events)
    thesis_two = canonical.thesis_table_two(comparison, ptd_stc)
    thesis_three = canonical.thesis_table_three(integrity)

    datasets.update({
        "EXP1_Evidence_Integrity.csv": integrity,
        "Table_01_Five_Level_Observation.csv": thesis_one,
        "Table_02_Classic_vs_uSID.csv": thesis_two,
        "Table_03_Self_Validation.csv": thesis_three,
        "14_self_validation.csv": all_checks,
        "TABLE_observation_model.csv": tables.table_one(),
    })
    datasets["EXP1_Data_Lineage.csv"] = lineage(
        events=events, per_run=per_run_lineage, datasets=datasets,
        figure_events={specification["data"]: specification["observed_N"]
                       for specification in figure_specification.values()},
        raw_roots=";".join(f"{path.relative_to(ROOT)}/raw" for path in admitted))

    # -- write the canonical datasets -------------------------------------
    # These go to disk first because everything after this point READS them:
    # the provenance checker re-opens the event dataset from the package, so
    # what it verifies is the published file rather than an in-memory copy of it.
    for name in ("EXP1_Operational_Events.csv",
                 "EXP1_Five_Level_Observation_Summary.csv",
                 "EXP1_Packet_Transformation_Signatures.csv",
                 "EXP1_Classic_vs_uSID.csv", "EXP1_Policy_Comparison.csv",
                 "EXP1_Program_State_Trace.csv",
                 "EXP1_PTD_STC_Summary.csv", "EXP1_Packet_Transformation_Metrics.csv",
                 "Table_09_Quantitative_Treatment.csv",
                 "EXP1_Metric_Verification_Samples.csv",
                 "EXP1_PTD_STC_Change_Audit.csv",
                 "EXP1_Evidence_Integrity.csv",
                 "EXP1_Data_Lineage.csv",
                 "02_control_plane_O_CP.csv", "03_node_O_N.csv",
                 "04_data_plane_O_DP.csv", "05_packet_O_P.csv",
                 "06_network_effect_O_NW.csv", "07_packet_journeys.csv",
                 "17_transit_at_declared_nodes.csv", "14_self_validation.csv",
                 "15_identity_chain.csv", "16_excluded_runs.csv",
                 "TABLE_observation_model.csv"):
        write_csv(data_dir / name, datasets[name])

    # -- provenance: the published events, walked back to the wire ---------
    provenance_report = provenance.run(
        data_dir / "EXP1_Operational_Events.csv",
        per_stratum=provenance_samples, seed=provenance_seed)
    datasets["EXP1_Provenance_Samples.csv"] = provenance.flat_rows(provenance_report)
    datasets["EXP1_Provenance_Checks.csv"] = provenance.check_rows(provenance_report)

    # -- campaign evidence: what the corpus is, and how it was bounded -----
    datasets["EXP1_Campaign_Design_Matrix.csv"] = campaign_report["design_matrix"]
    datasets["EXP1_Campaign_Runs.csv"] = campaign_report["runs"]
    datasets["EXP1_Campaign_Reconciliation.csv"] = campaign_report["checks"]

    # -- the eight thesis tables -------------------------------------------
    accounting = dict(campaign_report["accounting"])
    table_one = final_tables.table_one_corpus(
        accounting=accounting, excluded=excluded, events=events, exercised=exercised)
    table_two = final_tables.table_two_balance(
        design_matrix=campaign_report["design_matrix"], events=events)
    table_three = final_tables.table_three_evidence(summary)
    table_four = final_tables.table_four_signature(matrix, ptd_stc)
    table_five = final_tables.table_five_comparison(comparison)
    table_six = final_tables.table_six_policy_comparison(policy_comparison)
    table_seven = final_tables.table_six_successors(events)

    thesis_tables = {
        "Table_01_Corpus_Summary.csv": table_one,
        "Table_02_Condition_Balance.csv": table_two,
        "Table_03_Five_Level_Evidence.csv": table_three,
        "Table_04_Behaviour_Transformation_Signature.csv": table_four,
        "Table_05_Classic_vs_uSID_Program.csv": table_five,
        "Table_06_Policy_Comparison.csv": table_six,
        "Table_07_ONW_Successor_Distribution.csv": table_seven,
    }
    datasets.update(thesis_tables)

    # Every sheet is written from one of these lists, so the workbook's row
    # count for a sheet IS the length of its dataset. Table 8 states that
    # identity rather than trusting it.
    workbook_rows = {name: len(datasets.get(name, [])) for name in figure_rows}

    table_eight = final_tables.table_seven_reconciliation(
        events=events, exercised=exercised, summary=summary, ptd_stc=ptd_stc,
        matrix=matrix, successors=table_seven, balance=table_two,
        accounting=accounting, figure_rows=published, workbook_rows=workbook_rows)
    thesis_tables["Table_08_Validation_Reconciliation.csv"] = table_eight
    datasets["Table_08_Validation_Reconciliation.csv"] = table_eight

    # Resolved only now: every dataset a sheet can carry, Table 7 included,
    # exists at this point. Resolving earlier silently gave the validation
    # sheet an empty list, because the table it names had not been built yet.
    sheet_sources = final_workbook_sheets(datasets, figure_rows)
    missing_sheets = [name for name, rows, _, _ in sheet_sources if not rows]
    if missing_sheets:
        print(f"  note: {len(missing_sheets)} workbook sheet(s) have no rows: "
              + ", ".join(missing_sheets))

    # -- write the tables and the evidence records -------------------------
    for name, rows in thesis_tables.items():
        write_csv(table_dir / name, rows)
    # The three rollup views are canonical projections, not thesis tables, and
    # they live in data/ with the other datasets. Leaving them in tables/ would
    # put two different meanings on "Table 1", "Table 2" and "Table 3" in the
    # one directory a thesis reader is pointed at.
    for name in ("Table_01_Five_Level_Observation.csv",
                 "Table_02_Classic_vs_uSID.csv", "Table_03_Self_Validation.csv"):
        write_csv(data_dir / name, datasets[name])

    evidence_dir = output / "evidence"
    for name in ("EXP1_Campaign_Design_Matrix.csv", "EXP1_Campaign_Runs.csv",
                 "EXP1_Campaign_Reconciliation.csv",
                 "EXP1_Provenance_Samples.csv", "EXP1_Provenance_Checks.csv",
                 "15_identity_chain.csv", "16_excluded_runs.csv"):
        write_csv(evidence_dir / name, datasets[name])
    evidence_dir.mkdir(parents=True, exist_ok=True)
    (evidence_dir / "EXP1_Frozen_Corpus.json").write_text(
        json.dumps(frozen or {}, indent=2) + "\n")
    (evidence_dir / "EXP1_Provenance_Report.json").write_text(
        json.dumps({key: value for key, value in provenance_report.items()
                    if key != "samples"}, indent=2) + "\n")

    book = build_workbook(output, sheet_sources, dashboard=dashboard_rows(
        accounting=accounting, events=events, exercised=exercised,
        provenance=provenance_report, summary_of_checks=summary_of_checks,
        table_seven=table_eight, frozen=frozen or {}, experiment=experiment,
        trace_policy=trace_policy))

    report_dir.mkdir(parents=True, exist_ok=True)
    interpretation_text = final_report.interpretation(
        experiment=experiment, events=events, exercised=exercised,
        transit=[row for row in events
                 if row["event_class"] == "TRANSIT_AT_DECLARED_NODE"],
        runs=[str(path.relative_to(ROOT)) for path in admitted],
        excluded=excluded, summary=summary, signatures=signatures,
        comparison=comparison, policy_comparison=policy_comparison,
        ptd_stc=ptd_stc, transformation_metrics=transformation_metrics,
        quantitative_treatment=quantitative_treatment,
        metric_samples=metric_samples, metric_change_audit=metric_change_audit,
        trace=trace,
        integrity=integrity, example=example)
    (report_dir / "EXP1_Final_Interpretation.md").write_text(interpretation_text)
    (report_dir / "EXP1_Result_Interpretation.md").write_text(interpretation_text)
    (report_dir / "EXP1_Final_Audit.md").write_text(final_report.audit_report(
        experiment=experiment,
        runs=[str(path.relative_to(ROOT)) for path in admitted],
        excluded=excluded, events=events, exercised=exercised,
        policy_comparison=policy_comparison, integrity=integrity,
        figure_names=sorted(figure_specification)))
    (report_dir / "EXP1_Validation_Report.md").write_text(
        final_report.validation_report(
            experiment=experiment, checks=all_checks, identity_rows=identity_rows,
            excluded=excluded,
            runs=[str(path.relative_to(ROOT)) for path in admitted]))
    (report_dir / "EXP1_Figure_Interpretation.md").write_text(
        final_report.figure_interpretation(figure_specification))

    manifest = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "experiment": experiment,
        "runs_admitted": [str(path.relative_to(ROOT)) for path in admitted],
        # The run-ID SET, and the frozen corpus it was proved against. The
        # scientific audit re-derives its own set and compares to the same
        # fingerprint, so "same count, different corpus" cannot recur.
        "run_ids_admitted": sorted(run_ids_of(admitted)),
        "frozen_corpus": {
            "run_id_set_sha256": (frozen or {}).get("run_id_set_sha256"),
            "frozen_at": (frozen or {}).get("frozen_at"),
            "attempted": (frozen or {}).get("attempted"),
            "completed": (frozen or {}).get("completed"),
            "admitted_candidates": (frozen or {}).get("admitted_candidates"),
            "acquisition_order": (frozen or {}).get("acquisition_order"),
        },
        "runs_excluded": excluded,
        "execution_events": len(events),
        "exercised_executions": len(exercised),
        "transit_crossings": len(events) - len(exercised),
        "distinct_packets": len({(row["run_key"], row["packet_id"])
                                 for row in exercised}),
        "policies": sorted({row["policy_id"] for row in exercised}),
        "representations": sorted({row["representation"] for row in exercised}),
        "level_coverage": {
            level: projections._coverage([row[f"q_{level}"] for row in exercised])[1]
            for level in LEVELS},
        "figure_policy": trace_policy,
        "validation": summary_of_checks,
        "workbook": book.name,
        "figures": sorted(figure_specification),
        # The campaign that defines which runs are this experiment, and the
        # accounting that separates the several counts the results tree yields.
        "campaign": {
            "campaign_id": campaign_report["declaration"]["campaign_id"],
            "epoch": campaign_report["declaration"]["epoch"],
            "membership_rule": campaign_report["declaration"]["membership_rule"],
            "accounting": campaign_report["accounting"],
            "reconciles": campaign_report["reconciles"],
        },
        "provenance": {key: value for key, value in provenance_report.items()
                       if key != "samples"},
        "tables": sorted(thesis_tables),
        "workbook_sheets": [name for name, _, _, _ in sheet_sources],
    }
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    # Retained under its old name for readers that predate the rename: the
    # master build and the scientific audit both open it. One file is written
    # twice rather than two manifests being maintained, so they cannot diverge.
    (output / "EXP1_Manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")

    refresh_final_package_indexes(output)

    print(f"Experiment 1 final package written to {output}")
    print(f"  {len(admitted)} run(s) admitted, {len(excluded)} excluded")
    print(f"  {len(events)} execution events "
          f"({len(exercised)} exercised, {len(events) - len(exercised)} transit), "
          f"{manifest['distinct_packets']} distinct packets")
    print(f"  policies {', '.join(manifest['policies'])}; representations "
          f"{', '.join(manifest['representations'])}")
    print(f"  validation: {summary_of_checks['passed']}/{summary_of_checks['checks']} "
          f"checks passed; "
          f"{'ADMITTED' if summary_of_checks['admitted'] else 'BLOCKED'}")
    if summary_of_checks["failed"]:
        print("  failed checks: " + ", ".join(summary_of_checks["failed"]))
    return 0 if summary_of_checks["admitted"] else 1


def redraw_figures(output: Path) -> int:
    """Redraw the six figures from the figure-data already published on disk.

    A drawing correction is not a reanalysis. The figure-data CSVs ARE the
    published values, and every figure function takes nothing else, so redrawing
    from them produces exactly what a full build would produce — without
    re-reading 60 runs to reach the same numbers. The manifest is left alone
    because the data it fingerprints has not changed.

    It refuses if a figure-data file is missing, rather than drawing a figure
    from a corpus it cannot see.
    """
    figure_data_dir, figure_dir = output / "figure_data", output / "figures"
    required = ("Figure_01_Five_Level_Event.csv", "Figure_02_Five_Level_Matrix.csv",
                "Figure_03_Transformation_Signature.csv",
                "Figure_04_Program_State_Evolution.csv", "Figure_05_PTD_STC.csv",
                "Figure_06_Policy_Comparison.csv",
                "Figure_07_Structural_Transformation.csv")
    missing = [name for name in required if not (figure_data_dir / name).is_file()]
    if missing:
        print(f"error: no published figure data for {', '.join(missing)}; "
              "run the full build first", file=sys.stderr)
        return 2

    manifest_path = output / "manifest.json"
    trace_policy = ""
    if manifest_path.is_file():
        trace_policy = json.loads(manifest_path.read_text()).get("figure_policy", "")
    if not trace_policy:
        rows = read_csv(figure_data_dir / "Figure_04_Program_State_Evolution.csv")
        trace_policy = rows[0]["policy_id"] if rows else ""

    published = {name: read_csv(figure_data_dir / name) for name in required}
    final_figures.figure_one(published[required[0]],
                             figure_dir / "Figure_01_Five_Level_Event.png")
    final_figures.figure_two(published[required[1]],
                             figure_dir / "Figure_02_Five_Level_Matrix.png")
    final_figures.figure_three(published[required[2]],
                               figure_dir / "Figure_03_Transformation_Signature.png")
    final_figures.figure_four(published[required[3]], trace_policy,
                              figure_dir / "Figure_04_Program_State_Evolution.png")
    final_figures.figure_five(published[required[4]],
                              figure_dir / "Figure_05_PTD_STC.png")
    final_figures.figure_six(published[required[5]],
                             figure_dir / "Figure_06_Policy_Comparison.png")
    final_figures.figure_seven(published[required[6]],
                               figure_dir / "Figure_07_Structural_Transformation.png")
    print(f"redrew 7 figures in {figure_dir} from published figure data "
          f"(policy {trace_policy})")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--experiment", default=identity.DEFAULT_EXPERIMENT)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--figures-only", action="store_true",
                        help="redraw the figures from the figure data already "
                             "published in the package, without reanalysing the "
                             "corpus. Never invents data: it refuses if the "
                             "figure data is not there")
    arguments = parser.parse_args(argv)
    if arguments.figures_only:
        return redraw_figures(arguments.output)
    return build(arguments.output, arguments.experiment)


if __name__ == "__main__":
    raise SystemExit(main())
