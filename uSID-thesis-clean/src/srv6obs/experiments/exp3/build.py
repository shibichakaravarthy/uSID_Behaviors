"""Assemble the Experiment 3 results package.

    python -m srv6obs.experiments.exp3.build

Order matters and is enforced:

    1. audit the packet extraction, before any quantity is computed
    2. establish Decode(R_C(P)) = Decode(R_U(P)) = P, or refuse to continue
    3. build the master dataset once, from the frozen corpus
    4. derive every table from that one dataset
    5. write the figure data
    6. plot the figures from the figure data on disk
    7. report the figure data in the workbook

Steps 5–7 are what makes "the graph matches the figure-data table" structural:
the plot and the workbook read the same file, so they cannot drift.

Nothing under ``results/P01``, ``results/P02``, ``results/P03`` or
``results/FINAL`` is written or modified. An existing ``results/EXP3`` is moved
into ``archive/`` before the new one is written, so no evidence is overwritten.
"""

from __future__ import annotations

import argparse
import datetime as _datetime
import json
import shutil
import sys
from pathlib import Path
from typing import Any

from srv6obs.experiments.exp3 import (dataset, equivalence, excel, figure_data,
                                      figures, integrity, observability, report,
                                      rfc, tables)
from srv6obs.final import corpus
from srv6obs.final.corpus import ROOT

EXP3 = ROOT / "results" / "EXP3"
GENERATOR = "srv6obs.experiments.exp3.build"

FIGURES = (
    (1, "EXP3_Figure_01_Representation_Overhead",
     "Measured representation and overhead, Classic against uSID",
     "How much packet representation does each encoding require for the same "
     "logical program?"),
    (2, "EXP3_Figure_02_Execution_Progression",
     "Observable execution-state progression",
     "How does the observable execution signature of the same logical program "
     "differ between the two representations?"),
    (3, "EXP3_Figure_03_Program_State_Observability",
     "Externally reconstructable program state",
     "How much of the logical program state can be reconstructed externally, "
     "from packet-local and from distributed evidence?"),
    (4, "EXP3_Figure_04_Size_vs_Observability",
     "Representation size against externally reconstructable state",
     "What relationship is observed between representation compactness and "
     "external execution observability?"),
)


class Failure(RuntimeError):
    """A gate the package must not be written without."""


# ---------------------------------------------------------------------------

def archive_existing(now: str) -> Path | None:
    if not EXP3.exists():
        return None
    destination = ROOT / "archive" / f"exp3_results_superseded_{now}"
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(str(EXP3), str(destination))
    (destination / "WHY_ARCHIVED.md").write_text(
        f"# Superseded EXP3 results\n\n"
        f"Moved here by `{GENERATOR}` at {now} before the package was rebuilt.\n"
        f"Nothing was overwritten: this is the previous `results/EXP3/` in full.\n")
    return destination


def _directory(*parts: str) -> Path:
    path = EXP3.joinpath(*parts)
    path.mkdir(parents=True, exist_ok=True)
    return path


def build(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--keep-existing", action="store_true",
                        help="write beside the existing results/EXP3 instead of "
                             "archiving it first")
    args = parser.parse_args(argv)
    now = _datetime.datetime.now(_datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")

    runs = corpus.discover_runs()
    if not runs:
        raise Failure("no complete runs of experiment E1 were found under results/")
    frozen = json.loads((ROOT / "runtime" / "corpus_frozen.json").read_text())
    frozen_ids = set(frozen["run_ids"])
    found_ids = {run.run_id for run in runs}
    if found_ids != frozen_ids:
        raise Failure(
            "the runs on disk are not the frozen corpus: "
            f"{sorted(found_ids - frozen_ids)} extra, "
            f"{sorted(frozen_ids - found_ids)} missing")
    print(f"corpus: {len(runs)} runs, matching runtime/corpus_frozen.json exactly")

    # -- gate 1: packet evidence -------------------------------------------
    print("auditing packet extraction ...")
    agreement = integrity.extraction_agreement(runs)
    if agreement["frames_readers_disagree_N"]:
        raise Failure(f"the two frame readers disagree on "
                      f"{agreement['frames_readers_disagree_N']} frames "
                      f"({agreement['runs_with_any_disagreement']}); resolve that "
                      f"before comparing representations")
    quoted = integrity.quoted_packet_audit(runs)
    if quoted["quoting_frames_admitted_as_primary_observations_N"]:
        raise Failure(
            f"{quoted['quoting_frames_admitted_as_primary_observations_N']} frames "
            f"carrying a quoted copy of another packet were admitted as primary "
            f"observations")
    trap = integrity.demonstrate_trap(quoted["exemplar"])
    print(f"  {agreement['frames_parsed_N']:,} frames, two readers, "
          f"{agreement['frames_readers_disagree_N']} disagreements; "
          f"{quoted['quoting_icmpv6_frames_N']} quoting frames, "
          f"{quoted['quoting_frames_admitted_as_primary_observations_N']} admitted")

    # -- gate 2: logical equivalence ---------------------------------------
    print("establishing logical equivalence ...")
    eq = equivalence.summary(list(dataset.POLICIES), runs)
    if not eq["all_declared_equivalent"]:
        raise Failure("Decode(R_C(P)) = Decode(R_U(P)) = P does not hold for every "
                      "policy; the comparison would not be valid")
    if not eq["all_installed_decode_to_declared_program"]:
        raise Failure("a run's frozen representation does not decode to its own "
                      "declared program")
    print(f"  {len(eq['declared'])} policies, {eq['runs_checked']} runs: "
          f"Decode(R_C(P)) = Decode(R_U(P)) = P")

    if not args.keep_existing:
        archived = archive_existing(now)
        if archived:
            print(f"archived the previous package to {archived.relative_to(ROOT)}")

    derived = _directory("derived")
    raw = _directory("raw")
    table_dir = _directory("tables")
    figure_dir = _directory("figures")
    figure_data_dir = _directory("figure_data")
    provenance = _directory("provenance")

    # -- the master dataset -------------------------------------------------
    print("building the master dataset ...")
    rows, census = dataset.master_rows(runs)
    elements: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for run in runs:
        key = (run.policy_id, run.representation)
        if key not in elements:
            elements[key] = dataset.representation_elements(run)
    print(f"  {len(rows):,} instruction executions")

    structure = dataset.condition_structure(rows, elements)
    theoretical = dataset.theoretical_check(structure)
    overhead = dataset.overhead_comparison(structure)
    signatures = dataset.execution_signature(rows)
    consistency = dataset.consistency(rows)

    # -- observability ------------------------------------------------------
    print("measuring observability ...")
    estimators = observability.position_estimator_search(rows)
    journeys = observability.journey_evidence(runs, rows)
    chains = observability.observed_step_chains(rows)
    matrix = observability.evaluate(rows, elements, journeys, chains, estimators)
    coverage = observability.coverage(matrix)
    by_question = observability.by_question(matrix)
    # The master dataset is written only now, so that every row can carry the
    # observability counts for its own instruction beside its own frame numbers.
    dataset.attach_observability(rows, matrix)
    master_csv = corpus.write_csv(derived / "EXP3_Master_Dataset.csv", rows,
                                  dataset.MASTER_COLUMNS)
    print(f"  master dataset -> {master_csv.name}")

    # -- RFC ----------------------------------------------------------------
    if not rfc.available():
        raise Failure(f"{rfc.EXP2_COMPARISON} is missing; EXP3 reuses EXP2's RFC "
                      f"characterisation and does not re-derive it")
    print("re-aggregating the EXP2 RFC characterisation ...")
    rfc_rows, rfc_account = rfc.characterisation(found_ids)
    rfc_pairs = rfc.paired(rfc_rows)
    rfc_deviations = rfc.deviations(rfc_rows)
    rfc_summary = rfc.summary(rfc_rows, rfc_pairs, rfc_deviations)

    # -- write every derived table -----------------------------------------
    paths: dict[str, Path] = {"master": master_csv}
    for name, data in (
            ("structure", structure), ("theoretical", theoretical),
            ("overhead", overhead), ("signatures", signatures),
            ("consistency", consistency), ("matrix", matrix),
            ("coverage", coverage), ("by_question", by_question),
            ("estimators", estimators), ("rfc_properties", rfc_rows),
            ("rfc_pairs", rfc_pairs), ("rfc_deviations", rfc_deviations)):
        paths[name] = corpus.write_csv(derived / f"EXP3_{name}.csv", data)

    sample_runs = _first_run_per_condition(runs)
    sample = [row for row in rows if row["run_id"] in sample_runs]
    paths["packet_sample"] = corpus.write_csv(
        derived / "EXP3_Packet_Level_Sample.csv", sample, dataset.MASTER_COLUMNS)

    # -- provenance ---------------------------------------------------------
    paths["equivalence"] = corpus.write_csv(
        provenance / "EXP3_Logical_Equivalence.csv", eq["declared"])
    paths["runs"] = corpus.write_csv(
        provenance / "EXP3_Runs_And_Encodings.csv", eq["installed"])
    paths["differences"] = corpus.write_csv(
        provenance / "EXP3_Representation_Differences.csv",
        eq["representation_specific_differences"])
    paths["transit"] = corpus.write_csv(
        provenance / "EXP3_Transit_Traversals.csv", census["transit_traversals"])
    paths["quoted"] = corpus.write_csv(
        provenance / "EXP3_Quoted_Packet_Exclusions.csv",
        quoted["by_observation_point"])
    corpus.write_csv(raw / "EXP3_Corpus_Runs.csv",
                     [{"run_id": run.run_id, "policy_id": run.policy_id,
                       "representation": run.representation,
                       "run_directory": run.relative,
                       "in_frozen_corpus": run.run_id in frozen_ids}
                      for run in runs])

    # -- figure data, then figures -----------------------------------------
    print("writing figure data and plotting ...")
    f1 = corpus.write_csv(figure_data_dir / f"{FIGURES[0][1]}.csv",
                          figure_data.figure_01(structure, overhead))
    f2 = corpus.write_csv(figure_data_dir / f"{FIGURES[1][1]}.csv",
                          figure_data.figure_02(rows, signatures))
    f3 = corpus.write_csv(figure_data_dir / f"{FIGURES[2][1]}.csv",
                          figure_data.figure_03(coverage))
    f4 = corpus.write_csv(figure_data_dir / f"{FIGURES[3][1]}.csv",
                          figure_data.figure_04(structure, coverage))
    drawn = {
        1: figures.figure_01(f1, figure_dir, FIGURES[0][1]),
        2: figures.figure_02(f2, figure_dir, FIGURES[1][1]),
        3: figures.figure_03(f3, figure_dir, FIGURES[2][1]),
        4: figures.figure_04(f4, figure_dir, FIGURES[3][1]),
    }
    figure_files = {1: f1, 2: f2, 3: f3, 4: f4}

    # -- thesis tables ------------------------------------------------------
    paths["table_01"] = corpus.write_csv(
        table_dir / "Table_01_Structural_Comparison.csv",
        tables.table_01_structural(structure, overhead))
    paths["table_02"] = corpus.write_csv(
        table_dir / "Table_02_Execution_Signature.csv",
        tables.table_02_execution_signature(signatures, rfc_pairs))
    paths["table_03"] = corpus.write_csv(
        table_dir / "Table_03_Observability_Comparison.csv",
        tables.table_03_observability(coverage, matrix))

    # The lineage file is excluded from its own listing: it is written after
    # this list is built, so any digest recorded for it would be the digest of
    # the PREVIOUS build's file, which is worse than no entry at all.
    lineage_path = provenance / "EXP3_File_Lineage.csv"
    lineage = [{"file": str(path.relative_to(EXP3)), "rows": _rows_in(path),
                "sha256": corpus.sha256(path), "written_by": GENERATOR}
               for path in sorted(EXP3.rglob("*.csv")) if path != lineage_path]
    paths["lineage"] = corpus.write_csv(lineage_path, lineage)

    # -- workbook and report ------------------------------------------------
    print("writing the workbook ...")
    context = _context(runs, census, eq, agreement, quoted, trap, structure,
                       overhead, signatures, coverage, by_question, matrix,
                       estimators, rfc_account, rfc_summary, rows, drawn,
                       figure_files, sample_runs, len(sample), consistency)
    book = excel.build(EXP3 / "EXP3_Master_Analysis.xlsx", context, paths)
    print(f"  {book.relative_to(ROOT)}")

    report_path = report.write(EXP3 / "EXP3_Technical_Report.md", context)
    _readme(EXP3 / "README.md", context, drawn, paths)
    manifest = {
        "schema": "exp3-manifest-v1",
        "generated": now,
        "generator": GENERATOR,
        "corpus": context["corpus"],
        "gates": {
            "logical_equivalence": eq["all_declared_equivalent"]
                                   and eq["all_installed_decode_to_declared_program"],
            "reader_disagreements": agreement["frames_readers_disagree_N"],
            "quoted_frames_admitted":
                quoted["quoting_frames_admitted_as_primary_observations_N"],
        },
        "census": {k: v for k, v in census.items() if k != "transit_traversals"},
        "files": lineage,
        "figures": {name: [str(p.relative_to(EXP3)) for p in paths_]
                    for name, paths_ in
                    ((FIGURES[i - 1][1], drawn[i]) for i in sorted(drawn))},
    }
    (EXP3 / "EXP3_Manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")

    print(f"\nEXP3 written to {EXP3.relative_to(ROOT)}")
    print(f"  {report_path.relative_to(ROOT)}")
    return 0


def _first_run_per_condition(runs: list) -> set[str]:
    seen: dict[tuple[str, str], str] = {}
    for run in runs:
        key = (run.policy_id, run.representation)
        if key not in seen:
            seen[key] = run.run_id
    return set(seen.values())


def _rows_in(path: Path) -> int:
    with path.open() as handle:
        return max(0, sum(1 for _ in handle) - 1)


# ---------------------------------------------------------------------------
# Everything the workbook and the report say, computed once
# ---------------------------------------------------------------------------

def _context(runs, census, eq, agreement, quoted, trap, structure, overhead,
             signatures, coverage, by_question, matrix, estimators, rfc_account,
             rfc_summary, rows, drawn, figure_files, sample_runs, sample_rows,
             consistency) -> dict[str, Any]:
    struct = {(row["policy_id"], row["representation"]): row for row in structure}
    covered = {(row["policy_id"], row["representation"]): row for row in coverage}
    pooled_c, pooled_u = covered[("all", "classic")], covered[("all", "usid")]

    identical = sum(1 for row in signatures if row["transformations_identical"])
    est_classic = next((row for row in estimators
                        if row["representation"] == "classic"
                        and row["reproduces_every_execution"]), None)
    usid_candidates = [row for row in estimators if row["representation"] == "usid"]
    usid_best = max(usid_candidates,
                    key=lambda row: row["executions_reproducing_the_count_N"])

    question_differences = []
    for row in by_question:
        if row["representation"] != "classic":
            continue
        other = next(r for r in by_question
                     if r["state_question"] == row["state_question"]
                     and r["representation"] == "usid")
        if (row["packet_local_established_N"] == other["packet_local_established_N"]):
            continue
        question_differences.append({
            "state_question": row["state_question"],
            "classic_established_N": row["packet_local_established_N"],
            "classic_applicable_N": row["packet_local_applicable_N"],
            "usid_established_N": other["packet_local_established_N"],
            "usid_applicable_N": other["packet_local_applicable_N"],
            "why": (other["packet_local_evidence"] or "").split(":", 1)[-1].strip()
                   or other["packet_local_evidence"],
        })

    findings = [
        ("Encapsulation overhead",
         "; ".join(f"{row['policy_id']}: {row['classic_overhead_bytes']:.0f} B "
                   f"Classic vs {row['usid_overhead_bytes']:.0f} B uSID "
                   f"({row['overhead_reduction_percent']:.1f} % less)"
                   for row in overhead),
         "02_Overhead_Comparison"),
        ("SR-program representation",
         "; ".join(f"{row['policy_id']}: {row['classic_sr_program_bytes']:.0f} B "
                   f"vs {row['usid_sr_program_bytes']:.0f} B "
                   f"({row['sr_program_reduction_percent']:.1f} % less)"
                   for row in overhead),
         "02_Overhead_Comparison"),
        ("Execution signature",
         f"{identical} of {len(signatures)} logical steps present an identical "
         f"observed transformation in both arms. Where they differ, Classic "
         f"advances by decrementing Segments Left and uSID by shifting the "
         f"Destination Address by the active SID's configured LNFL",
         "03_Execution_Signatures"),
        ("RFC correspondence",
         f"Classic {rfc_summary['classic']['correspondence_percent']:.2f} % of "
         f"{rfc_summary['classic']['comparisons_with_evidence_N']:,}; uSID "
         f"{rfc_summary['usid']['correspondence_percent']:.2f} % of "
         f"{rfc_summary['usid']['comparisons_with_evidence_N']:,}. All "
         f"{rfc_summary['deviation_signatures_N']} non-corresponding signatures "
         f"appear in BOTH arms, so they belong to the implementation rather than "
         f"to either representation",
         "04_RFC_Comparison"),
        ("Packet-local observability",
         f"Classic {pooled_c['packet_local_coverage_percent']:.1f} % of "
         f"{pooled_c['applicable_pairs_N']} applicable states; uSID "
         f"{pooled_u['packet_local_coverage_percent']:.1f} % of "
         f"{pooled_u['applicable_pairs_N']}",
         "05_Observability"),
        ("Distributed observability",
         f"Classic {pooled_c['distributed_coverage_percent']:.1f} %, uSID "
         f"{pooled_u['distributed_coverage_percent']:.1f} %. Every question is "
         f"answered in both arms once correlated observations from the whole "
         f"capture scope are used",
         "05_Observability"),
        ("Where the difference is",
         "Seven of the nine state questions are answered identically from one "
         "frame in both arms. The two that differ — the previously executed "
         "instruction, and how far through the program the packet is — both "
         "concern the program's EXECUTED PREFIX, which Classic keeps in the SRH "
         "and NEXT-CSID shifts out of the carrier",
         "05_Observability"),
        ("Main finding",
         "Logical equivalence does not imply observational equivalence. The two "
         "arms decode to the same program, visit the same states in the same "
         "order and correspond to their own standards at the same rate, yet a "
         "single frame yields different amounts of the executed program",
         "00_Dashboard"),
    ]

    research_questions = [
        ("RQ1 — representation overhead required",
         "; ".join(f"{row['policy_id']}: {row['classic_overhead_bytes']:.0f} B vs "
                   f"{row['usid_overhead_bytes']:.0f} B "
                   f"(program bytes {row['classic_sr_program_bytes']:.0f} vs "
                   f"{row['usid_sr_program_bytes']:.0f})" for row in overhead)),
        ("RQ2 — how the observable transformation differs",
         "Classic: DA rewritten from the segment list, ΔSL = -1, segment list "
         "untouched. uSID: DA rewritten by shifting the carrier, ΔSL = 0, except "
         "at a carrier boundary where ΔSL = -1 and the signature becomes the "
         "Classic one. H.Encaps and the terminal decapsulation are identical"),
        ("RQ3 — do both remain consistent with their standards",
         f"Yes. Classic "
         f"{rfc_summary['classic']['correspondence_percent']:.2f} %, uSID "
         f"{rfc_summary['usid']['correspondence_percent']:.2f} %; the only "
         f"deviation (H.Encaps inner Hop Limit, RFC 8986 §5.1 S05) appears "
         f"identically in both arms"),
        ("RQ4 — reconstructable from packet-local evidence",
         f"Classic {pooled_c['packet_local_coverage_percent']:.1f} %, uSID "
         f"{pooled_u['packet_local_coverage_percent']:.1f} % of applicable "
         f"instruction x question pairs"),
        ("RQ5 — added by distributed evidence",
         f"+{pooled_c['delta_instrumentation_percent']:.1f} pp under Classic and "
         f"+{pooled_u['delta_instrumentation_percent']:.1f} pp under uSID, both "
         f"reaching {pooled_c['distributed_coverage_percent']:.0f} %"),
        ("RQ6 — compactness against observability",
         "The conditions with the more compact representation are the conditions "
         "with the lower packet-local coverage, and the mechanism is visible in "
         "the packets: each executed SID's LNFL bits are shifted out of the carrier and "
         "no field retains them. Reported as an association with an observed "
         "mechanism; six conditions do not support a fitted relationship and none "
         "is drawn"),
    ]

    definitions = [
        ("The four lengths, which are four different things",
         "Never summed, never plotted on one axis.",
         [("Frame length (bytes)", "the captured frame, link layer included"),
          ("IPv6 packet length (bytes)",
           "the OUTER IPv6 packet: 40 B fixed header + its Payload Length"),
          ("Inner packet length (bytes)",
           "the encapsulated packet the outer one carries — the packet that "
           "would have been on the wire with no SRv6 at all"),
          ("SRH length (bytes)",
           "the Segment Routing Header alone; 0 B where none is present, which is "
           "the packet's actual structure and not a missing measurement")]),
        ("Derived length quantities", None,
         [("Encapsulation overhead O_k (bytes)",
           "outer IPv6 packet length - inner packet length, measured WITHIN one "
           "frame. Baseline and measurement are the same packet, so the payload "
           "is controlled by construction; no baseline run and no cross-run "
           "subtraction enters the comparison"),
          ("SR-program bytes",
           "16 B outer Destination Address + SRH bytes. The address carries the "
           "active segment under Classic and the NEXT-CSID carrier under "
           "NEXT-CSID, so it is program representation in both arms"),
          ("Generic encapsulation bytes",
           "24 B — the rest of the outer IPv6 header (version, traffic class, "
           "flow label, payload length, next header, hop limit, source address). "
           "Identical in both arms; never folded into the program bytes"),
          ("ΔO (bytes)", "O_Classic - O_uSID"),
          ("OR (%)", "(O_Classic - O_uSID) / O_Classic x 100. One denominator, "
                     "named in every column heading that reports it")]),
        ("Theoretical values are checks, never substitutes", None,
         [("RFC 8754 §4.1", "SRH length = 8 + 16n"),
          ("How n is obtained", "from the frame's own Last Entry, not from the "
                                "policy"),
          ("Where it does not apply",
           "a reduced single-carrier uSID program emits no routing header, so "
           "there is no n; the row says so rather than reporting 8 + 16x0"),
          ("Use", "an internal consistency check, reported in a separate column "
                  "and never plotted")]),
        ("The unit of comparison", None,
         [("Exercised instruction execution",
           "one execution of a declared logical instruction that EXP1 accepted as "
           "evidence (CONFIRMED or SUPPORTED)"),
          ("Transit traversal",
           "a crossing of a declared node on the way to some other segment, where "
           "the packet matched a plain route rather than a local SID with an "
           "action. Counted and reported, never mixed into the comparison"),
          ("Why it matters", "a node can be crossed more than once by one "
                             "program; only one crossing executes the instruction")]),
        ("Observability", None,
         [("V(i, r, s)", "1 where a field value on the wire establishes the state "
                         "for instruction i under representation r in evidence "
                         "scope s; 0 otherwise; blank where the question does not "
                         "apply"),
          ("C(r, s) (%)", "Σ V / N x 100, where N counts only applicable "
                          "instruction x question pairs"),
          ("Packet-local scope", "ONE frame at one observation point — the frame "
                                 "entering the executing node"),
          ("Distributed scope", "every correlated observation of the same probe "
                                "across the capture scope"),
          ("ΔC (percentage points)", "C_distributed - C_packet_local: what the "
                                     "additional instrumentation established"),
          ("Assumption A1", "the observer holds catalogue/sid_allocation.yaml; "
                            "applied identically to both arms"),
          ("Assumption A2", "the observer does NOT hold the policy"),
          ("What is never evidence", "the policy definition, the deployment "
                                     "scripts, the installed node state")]),
        ("Statistical treatment", None,
         [("Repetitions", "10 runs x 100 probes per condition; packet-level "
                          "observations are preserved in the master dataset"),
          ("Deterministic quantities",
           "reported as the exact repeated value with N, and verified in "
           "06_Packet_Level_Data rather than hidden inside a mean"),
          ("No test is applied",
           "the length quantities have zero variance within a condition, so a "
           "significance test would have no null to reject; adding one would be "
           "decoration")]),
    ]

    limitations = [
        "The two arms differ in headend encapsulation mode as well as in SID "
        "encoding (`mode encap` against `mode encap.red`, read from the installed "
        "forwarding state of every admitted run). 16 B of every measured overhead "
        "difference follows from the mode by RFC 8754 §4.1 and is separated out in "
        "02_Overhead_Comparison, but the two factors were not varied "
        "independently, so no measurement here isolates the encoding alone.",

        "Observability is measured against nine declared state questions. They "
        "were chosen to cover what an operator asks of a network program, but a "
        "different set would give different percentages. The V matrix names the "
        "evidence for every entry so a reader can re-weight or re-select them.",

        "Assumption A1 gives the observer the SID allocation. Without it neither "
        "representation is interpretable and the comparison is vacuous; with it, "
        "coverage is an upper bound for both arms. It is applied identically to "
        "both, so it cannot favour either.",

        "The distributed scope is this laboratory's capture scope — both ends of "
        "every wire of every SR-capable node. That is more instrumentation than a "
        "production network usually has, so the distributed figures are an upper "
        "bound on what distributed observation can recover, not a typical one.",

        "Three programs of three, four and six instructions on one topology. Two "
        "NEXT-CSID geometries occur, not one: LBL 32/LNFL 16 (six slots) at "
        "End/uN nodes and LBL 32/LNFL 32 (three slots) at End.X/uA nodes, with "
        "P03 mixing both inside a single carrier. The "
        "carrier-boundary behaviour is observed at two of the three programs; a "
        "program long enough to need three carriers was not run.",

        "Policies were acquired sequentially (P01 -> P02 -> P03), so run order is "
        "confounded with policy. This is inherited from the EXP1 campaign and is "
        "recorded in runtime/campaign.json.",

        "The RFC characterisation is EXP2's, reused rather than re-derived. That "
        "is deliberate — a second interpretation of the same evidence would be a "
        "defect, not a check — but it means EXP3 inherits EXP2's RFC model and its "
        "limitations.",
    ]

    return {
        "corpus": {
            "description": "the frozen Experiment 1 corpus (runtime/corpus_frozen.json)",
            "runs_N": len(runs),
            "probes_per_run": 100,
            "policies": list(dataset.POLICIES),
            "representations": list(dataset.REPRESENTATIONS),
        },
        "census": census,
        "census_pairs": [
            ("Runs analysed", len(runs)),
            ("Execution events reconstructed", census["events_reconstructed_N"]),
            ("Forward-direction events", census["forward_direction_events_N"]),
            ("Excluded: return direction", census["excluded_return_direction_N"]),
            ("Excluded: transit traversal", census["excluded_transit_traversal_N"]),
            ("Exercised instruction executions",
             census["exercised_instruction_executions_N"]),
            ("Exclusion rule", census["exclusion_rule"]),
        ],
        "equivalence": {
            "policies_N": len(eq["declared"]),
            "policies_equivalent_N": sum(1 for row in eq["declared"]
                                         if row["equivalent"]),
            "runs_N": eq["runs_checked"],
            "runs_decoding_N": sum(1 for row in eq["installed"]
                                   if row["decodes_to_declared_program"]),
            "differences_N": len(eq["representation_specific_differences"]),
        },
        "integrity": {
            "frames_parsed_N": agreement["frames_parsed_N"],
            "frames_readers_disagree_N": agreement["frames_readers_disagree_N"],
            "quoting_icmpv6_frames_N": quoted["quoting_icmpv6_frames_N"],
            "quoting_frames_by_type": quoted["quoting_frames_by_type"],
            "quoting_frames_admitted_N":
                quoted["quoting_frames_admitted_as_primary_observations_N"],
            "quoting_frames_srh_read_N":
                quoted["quoting_frames_from_which_an_srh_was_read_N"],
            "naive_parser_finds_an_srh": bool(trap.get("naive_getlayer_finds_an_srh")),
            "trap_frame": f"{trap.get('capture_file')}#frame={trap.get('frame_number')}",
            "trap_srh": trap.get("srh_getlayer_would_have_reported"),
            "trap_chain": trap.get("on_wire_payload_chain"),
        },
        "integrity_detail": [
            ("Frames parsed", agreement["frames_parsed_N"]),
            ("Read by two independent readers", agreement["method"]),
            ("Frames where the readers agreed", agreement["frames_both_readers_agree_N"]),
            ("Frames where they disagreed", agreement["frames_readers_disagree_N"]),
            ("Fields cross-checked", agreement["fields_cross_checked"]),
            ("Probe echo frames", quoted["probe_echo_frames_N"]),
            ("Frames quoting another packet", quoted["quoting_icmpv6_frames_N"]),
            ("By type", quoted["quoting_frames_by_type"]),
            ("Admitted as a primary observation",
             quoted["quoting_frames_admitted_as_primary_observations_N"]),
            ("An SRH was read from one of them",
             quoted["quoting_frames_from_which_an_srh_was_read_N"]),
            ("Exclusion rule", quoted["exclusion_rule"]),
        ],
        "trap_demonstration": [
            ("Frame examined", f"{trap.get('capture_file')} frame "
                               f"{trap.get('frame_number')}"),
            ("Frame SHA-256", trap.get("frame_sha256")),
            ("On-wire payload chain", trap.get("on_wire_payload_chain")),
            ("Does the wire chain contain an SRH?",
             "no" if trap.get("wire_chain_contains_srh") is False else "yes"),
            ("Does a naive getlayer() find one?",
             "yes" if trap.get("naive_getlayer_finds_an_srh") else "no"),
            ("What it would have reported",
             trap.get("srh_getlayer_would_have_reported")),
            ("Consequence if used", trap.get("consequence_if_used")),
        ],
        "provenance_chain": [
            ("1. Raw PCAP", "raw/pcaps/<node>_<interface>.pcap in each run, with a "
                            "SHA-256 per capture file"),
            ("2. Correlated probe", "the generator's PacketID, embedded in the "
                                    "ICMPv6 payload before transmission and listed "
                                    "in raw/traffic/traffic_manifest.json"),
            ("3. Observation point", "node, interface, interface role and direction"),
            ("4. Packet state", "IPv6, SRH, encapsulation and uSID carrier fields, "
                                "read by two independent parsers"),
            ("5. Execution event", "E = (N, B, X_before, X_after, F), bracketed "
                                   "between two of the node's own observations"),
            ("6. EXP1 transformation", "the observed transition and the changed "
                                       "field set"),
            ("7. EXP2 RFC characterisation",
             "the expected post-state from the RFC rule, against the observed one"),
            ("8. EXP3 comparison", "this package"),
            ("Retained on every derived row",
             "run_id, PacketID, sequence, logical step, behaviour, node, "
             "observation point, capture file, frame number, frame SHA-256, for "
             "the before and the after observation"),
        ],
        "findings": findings,
        "research_questions": research_questions,
        "definitions": definitions,
        "limitations": limitations,
        "observability": {"questions_N": len(observability.QUESTIONS)},
        "question_differences": question_differences,
        "estimator_result": {
            "classic": est_classic["candidate_estimator"] if est_classic else None,
            "classic_N": est_classic["executions_reproducing_the_count_N"]
                         if est_classic else 0,
            "candidates_N": len(usid_candidates),
            "usid_best_N": usid_best["executions_reproducing_the_count_N"],
            "usid_evaluated_N": usid_best["executions_evaluated_N"],
        },
        "consistency": {
            "checks_N": len(consistency),
            "deterministic_N": sum(1 for row in consistency
                                   if row["state"] == "DETERMINISTIC"),
            "undefined_N": sum(1 for row in consistency
                               if row["state"] == "UNDEFINED_AT_EVERY_EXECUTION"),
            "varies_N": sum(1 for row in consistency if row["state"] == "VARIES"),
        },
        "signature_summary": {
            "steps_N": len(signatures),
            "identical_N": identical,
            "different_N": len(signatures) - identical,
            "executions_N": len(rows),
        },
        "packet_level": {
            "note": f"Every exercised instruction execution of the first run of "
                    f"each condition — {sample_rows:,} rows over "
                    f"{len(sample_runs)} runs ({', '.join(sorted(sample_runs))}). "
                    f"The rule is stated rather than a sample being drawn: the "
                    f"first run of each condition by frozen start order. All "
                    f"{len(rows):,} executions are in "
                    f"derived/EXP3_Master_Dataset.csv, and the consistency table "
                    f"below shows that the other nine runs of each condition gave "
                    f"identical values.",
        },
        "structure": structure,
        "overhead": overhead,
        "coverage": coverage,
        "rfc": {
            "source": rfc_account["source"],
            "comparisons_read_N": rfc_account["comparisons_read_N"],
            "comparisons_skipped_not_in_exp3_corpus_N":
                rfc_account["comparisons_skipped_not_in_exp3_corpus_N"],
            "classic_percent": rfc_summary["classic"]["correspondence_percent"],
            "classic_N": rfc_summary["classic"]["comparisons_with_evidence_N"],
            "usid_percent": rfc_summary["usid"]["correspondence_percent"],
            "usid_N": rfc_summary["usid"]["comparisons_with_evidence_N"],
            "properties_compared_in_both_arms_N":
                rfc_summary["properties_compared_in_both_arms_N"],
            "rfc_expectation_identical_N": rfc_summary["rfc_expectation_identical_N"],
            "observed_signature_identical_N":
                rfc_summary["observed_signature_identical_N"],
            "both_arms_conformant_N": rfc_summary["both_arms_conformant_N"],
            "deviation_signatures_N": rfc_summary["deviation_signatures_N"],
            "deviations_affecting_both_arms_N":
                rfc_summary["deviations_affecting_both_arms_N"],
        },
        "figures": [{"number": number, "name": name, "title": title,
                     "question": question,
                     "data": str(figure_files[number].relative_to(EXP3)),
                     "files": [str(p.relative_to(EXP3)) for p in drawn[number]]}
                    for number, name, title, question in FIGURES],
    }


def _readme(path: Path, context: dict[str, Any], drawn, paths) -> Path:
    lines = [
        "# Experiment 3 — Classic SRv6 against NEXT-CSID / uSID",
        "",
        "Representation, overhead, execution signature, RFC semantics and "
        "observability for the same three logical SRv6 network programs.",
        "",
        "**EXP3 transmitted nothing.** It is an analysis of the frozen Experiment 1 "
        f"corpus ({context['corpus']['runs_N']} runs, "
        f"{context['corpus']['probes_per_run']} probes each) and of the published "
        "Experiment 2 RFC characterisation. Nothing under `results/P01`, "
        "`results/P02`, `results/P03` or `results/FINAL` is written or modified by "
        "the build.",
        "",
        "## Rebuild",
        "",
        "```bash",
        "python -m srv6obs.experiments.exp3.build",
        "```",
        "",
        "The build refuses to write the package unless the runs on disk are exactly "
        "the frozen corpus, the two independent frame readers agree everywhere, no "
        "frame carrying a quoted copy of another packet entered a primary "
        "observation, and `Decode(R_C(P)) = Decode(R_U(P)) = P` holds for every "
        "policy and every run.",
        "",
        "## Layout",
        "",
        "```text",
        "results/EXP3/",
        "├── EXP3_Master_Analysis.xlsx    nine sheets, each reporting a CSV below",
        "├── EXP3_Technical_Report.md     the ten-section report",
        "├── EXP3_Manifest.json           gates, census and a SHA-256 per file",
        "├── raw/                         the corpus this package read",
        "├── derived/                     the master dataset and every table from it",
        "├── tables/                      the three thesis tables",
        "├── figures/                     four figures, PNG + PDF + SVG",
        "├── figure_data/                 the table behind each figure",
        "└── provenance/                  equivalence, integrity and file lineage",
        "```",
        "",
        "## Figures",
        "",
    ]
    for figure in context["figures"]:
        lines += [f"**Figure {figure['number']} — {figure['title']}**",
                  "",
                  f"> {figure['question']}",
                  "",
                  f"`{figure['files'][0]}` · data `{figure['data']}`",
                  ""]
    lines += ["## Findings", ""]
    for heading, value, where in context["findings"]:
        lines.append(f"- **{heading}** — {value} (`{where}`)")
    lines += ["", "## Limitations", ""]
    for item in context["limitations"]:
        lines.append(f"- {item}")
    lines.append("")
    path.write_text("\n".join(lines))
    return path


def main() -> int:
    try:
        return build()
    except Failure as error:
        print(f"EXP3 NOT BUILT: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
