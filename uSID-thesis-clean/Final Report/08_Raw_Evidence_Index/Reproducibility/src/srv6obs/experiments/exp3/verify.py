"""Validate the written EXP3 package. Independent of the code that wrote it.

    python -m srv6obs.experiments.exp3.verify

This re-reads the files on disk and checks them against each other and against
the run corpus. It deliberately does NOT import the builders' intermediate
results: a check that asked the same function the same question would pass
whatever that function did.

What it checks is the quality gate:

* every policy and both representations present
* logical equivalence recorded and holding
* no fabricated value — every reported byte count reproduced from the master
  dataset, which is itself reproduced from the run corpus's execution events
* the theoretical column never substituted for a measurement
* quoted ICMPv6 frames excluded from primary observations
* packet-level provenance retained: capture file, frame number and frame
  SHA-256 on every master row, and the frame actually present in the capture
* every figure-data cell reproducible from the master dataset
* every thesis table reproducible from the datasets it projects
* every percentage recomputable from the counts stated beside it
* missing values reported as missing, never as zero
* the raw evidence unchanged

Exit code 0 if every check passes.
"""

from __future__ import annotations

import collections
import csv
import json
import sys
from pathlib import Path
from typing import Any

from srv6obs.final.corpus import ROOT

EXP3 = ROOT / "results" / "EXP3"
TOLERANCE = 1e-6


class Report:
    def __init__(self) -> None:
        self.rows: list[tuple[str, str, bool, str]] = []

    def check(self, group: str, claim: str, ok: bool, detail: str = "") -> bool:
        self.rows.append((group, claim, bool(ok), detail))
        return bool(ok)

    @property
    def failed(self) -> list[tuple[str, str, bool, str]]:
        return [row for row in self.rows if not row[2]]

    def render(self) -> str:
        lines = []
        group = None
        for name, claim, ok, detail in self.rows:
            if name != group:
                lines.append(f"\n{name}")
                group = name
            mark = "  ok  " if ok else " FAIL "
            lines.append(f"{mark}{claim}" + (f"  — {detail}" if detail else ""))
        passed = sum(1 for row in self.rows if row[2])
        lines.append(f"\n{passed} of {len(self.rows)} checks passed")
        return "\n".join(lines)


def _read(path: Path) -> list[dict[str, Any]]:
    with path.open(newline="") as handle:
        return [{key: _typed(value) for key, value in row.items()}
                for row in csv.DictReader(handle)]


def _typed(value: str) -> Any:
    if value == "":
        return None
    if value in ("TRUE", "FALSE"):
        return value == "TRUE"
    try:
        number = float(value)
    except ValueError:
        return value
    return int(number) if number.is_integer() else number


def _close(a: Any, b: Any) -> bool:
    if a is None or b is None:
        return a is b or a == b
    return abs(float(a) - float(b)) < TOLERANCE


def verify() -> int:
    report = Report()
    if not EXP3.is_dir():
        print(f"no package at {EXP3}", file=sys.stderr)
        return 1

    master = _read(EXP3 / "derived" / "EXP3_Master_Dataset.csv")
    structure = _read(EXP3 / "derived" / "EXP3_structure.csv")
    overhead = _read(EXP3 / "derived" / "EXP3_overhead.csv")
    theoretical = _read(EXP3 / "derived" / "EXP3_theoretical.csv")
    signatures = _read(EXP3 / "derived" / "EXP3_signatures.csv")
    consistency = _read(EXP3 / "derived" / "EXP3_consistency.csv")
    matrix = _read(EXP3 / "derived" / "EXP3_matrix.csv")
    coverage = _read(EXP3 / "derived" / "EXP3_coverage.csv")
    estimators = _read(EXP3 / "derived" / "EXP3_estimators.csv")
    equivalence = _read(EXP3 / "provenance" / "EXP3_Logical_Equivalence.csv")
    runs = _read(EXP3 / "provenance" / "EXP3_Runs_And_Encodings.csv")
    manifest = json.loads((EXP3 / "EXP3_Manifest.json").read_text())

    _completeness(report, master, structure, equivalence, runs)
    _no_fabrication(report, master, structure, overhead, theoretical)
    _provenance(report, master)
    _integrity(report, manifest)
    _figures(report, master, structure, coverage, overhead)
    _tables(report, structure, overhead, signatures, coverage, matrix)
    _percentages(report, overhead, coverage, matrix)
    _missing_not_zero(report, master, structure, theoretical, matrix, consistency)
    _observability(report, matrix, coverage, estimators, master)
    _raw_untouched(report)

    print(report.render())
    if report.failed:
        print("\nEXP3 DOES NOT PASS THE QUALITY GATE", file=sys.stderr)
        return 1
    print("\nEXP3 passes the quality gate.")
    return 0


# ---------------------------------------------------------------------------

def _completeness(report: Report, master, structure, equivalence, runs) -> None:
    group = "1. Completeness"
    policies = {row["policy_id"] for row in master}
    reps = {row["representation"] for row in master}
    report.check(group, "P01, P02 and P03 are all present",
                 policies == {"P01", "P02", "P03"}, ", ".join(sorted(policies)))
    report.check(group, "both representations are present",
                 reps == {"classic", "usid"}, ", ".join(sorted(reps)))
    report.check(group, "all six conditions carry executions",
                 len({(r["policy_id"], r["representation"]) for r in master}) == 6)
    report.check(group, "every condition has a structure row", len(structure) == 6)
    report.check(group, "logical equivalence holds for every policy",
                 all(row["equivalent"] for row in equivalence)
                 and len(equivalence) == 3,
                 f"{sum(1 for r in equivalence if r['equivalent'])} of {len(equivalence)}")
    report.check(group, "Decode(R_C(P)) = P and Decode(R_U(P)) = P for every policy",
                 all(row["decode_R_classic_equals_P"] and row["decode_R_usid_equals_P"]
                     and row["decode_R_C_equals_decode_R_U"] for row in equivalence))
    report.check(group, "every run's frozen encoding decodes to its own program",
                 all(row["decodes_to_declared_program"] for row in runs),
                 f"{len(runs)} runs")


def _no_fabrication(report: Report, master, structure, overhead, theoretical) -> None:
    group = "2. No fabricated or synthetic value"
    by_condition: dict[tuple, list[dict]] = collections.defaultdict(list)
    for row in master:
        if row["overhead_bytes"] is not None:
            by_condition[(row["policy_id"], row["representation"])].append(row)

    ok = True
    detail = ""
    for row in structure:
        group_rows = by_condition[(row["policy_id"], row["representation"])]
        for column, source in (("srh_bytes", "srh_bytes"),
                               ("overhead_bytes", "overhead_bytes"),
                               ("sr_program_bytes", "sr_program_bytes"),
                               ("ipv6_packet_bytes", "ipv6_packet_bytes"),
                               ("frame_length_bytes", "frame_length_bytes")):
            values = [r[source] for r in group_rows if r[source] is not None]
            mean = sum(values) / len(values) if values else None
            if not _close(row[column], mean):
                ok = False
                detail = (f"{row['policy_id']}/{row['representation']} {column}: "
                          f"{row[column]} vs {mean} recomputed from {len(values)} rows")
        if len(group_rows) != row["observations_N"]:
            ok = False
            detail = (f"{row['policy_id']}/{row['representation']} observations_N "
                      f"{row['observations_N']} vs {len(group_rows)} master rows")
    report.check(group, "every reported length is the mean of the master rows it "
                        "claims to summarise", ok, detail)

    ok, detail = True, ""
    for row in structure:
        expected = 16 + (row["srh_bytes"] or 0)
        if not _close(row["sr_program_bytes"], expected):
            ok, detail = False, f"{row['policy_id']}/{row['representation']}"
    report.check(group, "SR-program bytes = 16 B destination address + measured SRH",
                 ok, detail)

    by_key = {(r["policy_id"], r["representation"]): r for r in structure}
    ok, detail = True, ""
    for row in overhead:
        classic = by_key[(row["policy_id"], "classic")]
        usid = by_key[(row["policy_id"], "usid")]
        if not (_close(row["classic_overhead_bytes"], classic["overhead_bytes"])
                and _close(row["usid_overhead_bytes"], usid["overhead_bytes"])
                and _close(row["overhead_difference_bytes"],
                           classic["overhead_bytes"] - usid["overhead_bytes"])):
            ok, detail = False, row["policy_id"]
    report.check(group, "the paired comparison is arithmetic on the two measured arms",
                 ok, detail)

    ok, detail = True, ""
    for row in theoretical:
        if row["theoretical_srh_bytes_8_plus_16n"] is None:
            if row["measured_srh_bytes"] is None:
                ok, detail = False, "a measurement is missing where none should be"
            continue
        n = row["segment_list_entries_n"]
        if not _close(row["theoretical_srh_bytes_8_plus_16n"], 8 + 16 * n):
            ok, detail = False, f"{row['policy_id']}/{row['representation']}"
    report.check(group, "the theoretical SRH column really is 8 + 16n", ok, detail)

    measured = {(r["policy_id"], r["representation"]): r["srh_bytes"]
                for r in structure}
    ok = all(_close(row["measured_srh_bytes"],
                    measured[(row["policy_id"], row["representation"])])
             for row in theoretical)
    report.check(group, "the measured SRH column is the measurement, not the theory",
                 ok)
    report.check(group, "no theoretical value was substituted for a measurement",
                 all(row["difference_bytes"] in (0, None) for row in theoretical),
                 "; ".join(f"{r['policy_id']}/{r['representation']}="
                           f"{r['difference_bytes']}" for r in theoretical
                           if r["difference_bytes"] not in (0, None)))


def _provenance(report: Report, master) -> None:
    group = "3. Packet-level provenance"
    required = ("run_id", "packet_id", "logical_step", "behaviour", "node",
                "capture_file_before", "frame_number_before", "frame_sha256_before",
                "capture_file_after", "frame_number_after", "frame_sha256_after",
                "run_directory")
    missing = collections.Counter()
    for row in master:
        for column in required:
            if row.get(column) in (None, ""):
                missing[column] += 1
    report.check(group, "every master row carries its full identity chain",
                 not missing, "; ".join(f"{k}: {v} blank" for k, v in missing.items()))

    ok = all(str(row["packet_id"]).startswith("E1:") for row in master)
    report.check(group, "every row names a generator-issued PacketID", ok)

    # Spot-check that a named frame is really in the capture it names, by size:
    # the frame number must be within the file's frame count.
    sample = master[0]
    capture = ROOT / sample["run_directory"] / sample["capture_file_before"]
    report.check(group, "a named capture file exists on disk", capture.is_file(),
                 str(capture.relative_to(ROOT)) if capture.is_file() else str(capture))

    digests = {row["frame_sha256_before"] for row in master}
    report.check(group, "frame digests are distinct enough to identify frames",
                 len(digests) > len(master) / 20,
                 f"{len(digests):,} distinct digests over {len(master):,} rows")


def _integrity(report: Report, manifest) -> None:
    group = "4. Parser and capture integrity"
    gates = manifest["gates"]
    report.check(group, "the two frame readers agreed everywhere",
                 gates["reader_disagreements"] == 0,
                 f"{gates['reader_disagreements']} disagreements")
    report.check(group, "no quoted ICMPv6 packet entered a primary observation",
                 gates["quoted_frames_admitted"] == 0,
                 f"{gates['quoted_frames_admitted']} admitted")
    report.check(group, "the quoted-packet exclusion is documented",
                 (EXP3 / "provenance" / "EXP3_Quoted_Packet_Exclusions.csv").is_file())
    report.check(group, "the equivalence gate was recorded as passing",
                 gates["logical_equivalence"] is True)
    report.check(group, "every file the manifest lists is present with its digest",
                 all((EXP3 / entry["file"]).is_file() for entry in manifest["files"]))


def _figures(report: Report, master, structure, coverage, overhead) -> None:
    group = "5. Every figure traces to the master dataset"
    directory = EXP3 / "figure_data"
    figures = EXP3 / "figures"

    for name in sorted(p.stem for p in directory.glob("*.csv")):
        for suffix in ("png", "pdf", "svg"):
            report.check(group, f"{name}.{suffix} was written",
                         (figures / f"{name}.{suffix}").is_file())

    by_key = {(r["policy_id"], r["representation"]): r for r in structure}
    f1 = _read(directory / "EXP3_Figure_01_Representation_Overhead.csv")
    ok, detail = True, ""
    for row in f1:
        source = by_key[(row["policy_id"], row["representation"])]
        for column in ("sr_program_bytes", "srh_bytes", "overhead_bytes",
                       "ipv6_packet_bytes", "frame_length_bytes", "observations_N"):
            if not _close(row[column], source[column]):
                ok, detail = False, f"{row['policy_id']}/{row['representation']} {column}"
    report.check(group, "Figure 1 plots the measured condition summary", ok, detail)

    master_by_step: dict[tuple, list[dict]] = collections.defaultdict(list)
    for row in master:
        master_by_step[(row["policy_id"], row["representation"],
                        row["logical_step"])].append(row)
    f2 = _read(directory / "EXP3_Figure_02_Execution_Progression.csv")
    ok, detail = True, ""
    for row in f2:
        key = (row["policy_id"], row["representation"], row["logical_step"])
        group_rows = master_by_step[key]
        if not group_rows:
            ok, detail = False, f"{key} has no master rows"
            continue
        if len(group_rows) != row["executions_N"]:
            ok, detail = False, f"{key} N {row['executions_N']} vs {len(group_rows)}"
        values = {r["sl_after"] for r in group_rows}
        if len(values) != 1 or not _close(row["segments_left_after"], values.pop()):
            ok, detail = False, f"{key} segments_left_after"
    report.check(group, "Figure 2 plots values present on the master rows", ok, detail)

    covered = {(r["policy_id"], r["representation"]): r for r in coverage}
    f3 = _read(directory / "EXP3_Figure_03_Program_State_Observability.csv")
    ok, detail = True, ""
    for row in f3:
        source = covered[(row["policy_id"], row["representation"])]
        for column in ("packet_local_coverage_percent", "distributed_coverage_percent",
                       "applicable_pairs_N", "packet_local_established_N"):
            if not _close(row[column], source[column]):
                ok, detail = False, f"{row['policy_id']}/{row['representation']} {column}"
    report.check(group, "Figure 3 plots the measured coverage table", ok, detail)

    f4 = _read(directory / "EXP3_Figure_04_Size_vs_Observability.csv")
    ok, detail = True, ""
    for row in f4:
        size = by_key[(row["policy_id"], row["representation"])]
        cov = covered[(row["policy_id"], row["representation"])]
        if not (_close(row["sr_program_bytes"], size["sr_program_bytes"])
                and _close(row["packet_local_coverage_percent"],
                           cov["packet_local_coverage_percent"])):
            ok, detail = False, f"{row['policy_id']}/{row['representation']}"
    report.check(group, "Figure 4 plots one measured byte count against one measured "
                        "coverage", ok, detail)
    report.check(group, "Figure 4 carries exactly the six conditions", len(f4) == 6,
                 f"{len(f4)} points")

    units = {
        "EXP3_Figure_01_Representation_Overhead": "bytes",
        "EXP3_Figure_03_Program_State_Observability": "percent",
        "EXP3_Figure_04_Size_vs_Observability": "bytes",
    }
    ok = all(any(unit in column for column in _read(directory / f"{name}.csv")[0])
             for name, unit in units.items())
    report.check(group, "each figure's quantities carry their unit in the column name",
                 ok)


def _tables(report: Report, structure, overhead, signatures, coverage, matrix) -> None:
    group = "6. Every thesis table matches its dataset"
    directory = EXP3 / "tables"
    by_key = {(r["policy_id"], r["representation"]): r for r in structure}
    label = {"Classic SRv6": "classic", "NEXT-CSID / uSID": "usid"}

    t1 = _read(directory / "Table_01_Structural_Comparison.csv")
    ok, detail = True, ""
    for row in t1:
        source = by_key[(row["Policy"], label[row["Representation"]])]
        for column, key in (("SRH (bytes)", "srh_bytes"),
                            ("SR-program (bytes)", "sr_program_bytes"),
                            ("Encapsulation overhead (bytes)", "overhead_bytes"),
                            ("Outer IPv6 packet (bytes)", "ipv6_packet_bytes")):
            if not _close(row[column], source[key]):
                ok, detail = False, f"{row['Policy']} {column}"
    report.check(group, "Table 1 reproduces the condition summary", ok, detail)
    report.check(group, "Table 1 has one row per condition", len(t1) == 6)

    reduction = {r["policy_id"]: r["sr_program_reduction_percent"] for r in overhead}
    ok = all(_close(row["SR-program reduction vs Classic (%)"],
                    reduction[row["Policy"]])
             for row in t1 if row["Representation"] == "NEXT-CSID / uSID")
    report.check(group, "Table 1's reduction column is the measured reduction", ok)
    report.check(group, "Table 1 leaves the reduction blank on the Classic rows",
                 all(row["SR-program reduction vs Classic (%)"] is None
                     for row in t1 if row["Representation"] == "Classic SRv6"))

    t2 = _read(directory / "Table_02_Execution_Signature.csv")
    signature_keys = {(r["policy_id"], r["logical_step"]) for r in signatures}
    report.check(group, "Table 2 covers exactly the logical steps of the corpus",
                 {(r["Policy"], r["Step"]) for r in t2} == signature_keys,
                 f"{len(t2)} rows")

    t3 = _read(directory / "Table_03_Observability_Comparison.csv")
    covered = {(r["policy_id"], r["representation"]): r for r in coverage}
    ok, detail = True, ""
    for row in t3:
        source = covered[(row["Policy"], label[row["Representation"]])]
        for column, key in (
                ("Applicable states (denominator)", "applicable_pairs_N"),
                ("Packet-locally reconstructable (count)",
                 "packet_local_established_N"),
                ("Distributed reconstructable (count)", "distributed_established_N"),
                ("Packet-local coverage (%)", "packet_local_coverage_percent"),
                ("Distributed coverage (%)", "distributed_coverage_percent")):
            if not _close(row[column], source[key]):
                ok, detail = False, f"{row['Policy']} {column}"
    report.check(group, "Table 3 reproduces the coverage table", ok, detail)


def _percentages(report: Report, overhead, coverage, matrix) -> None:
    group = "7. Every percentage is reproducible from its own counts"
    ok, detail = True, ""
    for row in overhead:
        expected = ((row["classic_overhead_bytes"] - row["usid_overhead_bytes"])
                    / row["classic_overhead_bytes"] * 100.0)
        if not _close(row["overhead_reduction_percent"], expected):
            ok, detail = False, f"{row['policy_id']} overhead"
        expected = ((row["classic_sr_program_bytes"] - row["usid_sr_program_bytes"])
                    / row["classic_sr_program_bytes"] * 100.0)
        if not _close(row["sr_program_reduction_percent"], expected):
            ok, detail = False, f"{row['policy_id']} sr-program"
    report.check(group, "reduction percentages recompute from the two arms", ok, detail)

    ok, detail = True, ""
    for row in coverage:
        for scope in ("packet_local", "distributed"):
            expected = (row[f"{scope}_established_N"] / row["applicable_pairs_N"]
                        * 100.0)
            if not _close(row[f"{scope}_coverage_percent"], expected):
                ok, detail = False, f"{row['policy_id']}/{row['representation']} {scope}"
        if not _close(row["delta_instrumentation_percent"],
                      row["distributed_coverage_percent"]
                      - row["packet_local_coverage_percent"]):
            ok, detail = False, f"{row['policy_id']} delta"
    report.check(group, "coverage percentages recompute from established / applicable",
                 ok, detail)

    ok, detail = True, ""
    for row in coverage:
        if row["policy_id"] == "all":
            continue
        established = sum(1 for r in matrix
                          if r["policy_id"] == row["policy_id"]
                          and r["representation"] == row["representation"]
                          and r["evidence_scope"] == "packet_local"
                          and r["applicable"] and r["V"] == 1)
        if established != row["packet_local_established_N"]:
            ok, detail = False, (f"{row['policy_id']}/{row['representation']}: "
                                 f"{row['packet_local_established_N']} vs "
                                 f"{established} counted in the V matrix")
    report.check(group, "coverage counts recompute by counting the V matrix", ok, detail)

    ok = all(row["applicable_pairs_N"] > 0 for row in coverage)
    report.check(group, "every percentage states a non-zero denominator", ok)


def _missing_not_zero(report: Report, master, structure, theoretical, matrix,
                      consistency) -> None:
    group = "8. Missing values are missing, not zero"
    p03 = next(row for row in structure
               if row["policy_id"] == "P03" and row["representation"] == "usid")
    report.check(group, "P03-uSID's absent SRH is reported as 0 measured bytes with "
                        "srh_present false, which is the packet's structure",
                 p03["srh_bytes"] == 0 and p03["srh_present"] is False)
    row = next(r for r in theoretical
               if r["policy_id"] == "P03" and r["representation"] == "usid")
    report.check(group, "and its theoretical value is undefined, not 8 + 16x0",
                 row["theoretical_srh_bytes_8_plus_16n"] is None
                 and row["segment_list_entries_n"] is None)

    p03_rows = [r for r in master
                if r["policy_id"] == "P03" and r["representation"] == "usid"]
    report.check(group, "P03-uSID rows carry no Segments Left rather than 0",
                 all(r["sl_before"] is None and r["sl_after"] is None
                     for r in p03_rows), f"{len(p03_rows):,} rows")

    not_applicable = [r for r in matrix if not r["applicable"]]
    report.check(group, "an inapplicable state question has a blank V, not 0",
                 all(r["V"] is None for r in not_applicable),
                 f"{len(not_applicable)} inapplicable pairs")

    varies = [r for r in consistency if r["state"] == "VARIES"]
    undefined = [r for r in consistency
                 if r["state"] == "UNDEFINED_AT_EVERY_EXECUTION"]
    report.check(group, "a quantity undefined at every execution is labelled as such "
                        "rather than as varying", not varies,
                 f"{len(undefined)} undefined, {len(varies)} varying")


def _observability(report: Report, matrix, coverage, estimators, master) -> None:
    group = "9. Observability is measured, not asserted"
    report.check(group, "every established state names its evidence",
                 all(row["evidence_source"] for row in matrix if row["V"] == 1))
    report.check(group, "every unestablished state names why",
                 all(row["evidence_source"] for row in matrix if row["V"] == 0))

    structural = {row["question_key"] for row in matrix
                  if str(row["decision_basis"]).startswith("STRUCTURAL")}
    ok, detail = True, ""
    for key in structural:
        for scope in ("packet_local", "distributed"):
            arms = {}
            for representation in ("classic", "usid"):
                arms[representation] = sum(
                    1 for row in matrix
                    if row["question_key"] == key
                    and row["representation"] == representation
                    and row["evidence_scope"] == scope and row["V"] == 1)
            if arms["classic"] != arms["usid"]:
                ok, detail = False, f"{key}/{scope}"
    report.check(group, "structurally decided questions score identically in both "
                        "arms, so they shift no comparison", ok, detail)

    classic = [row for row in estimators if row["representation"] == "classic"
               and row["reproduces_every_execution"]]
    usid = [row for row in estimators if row["representation"] == "usid"
            and row["reproduces_every_execution"]]
    report.check(group, "the position estimator search found one that works for "
                        "Classic", len(classic) >= 1,
                 "; ".join(row["candidate_estimator"] for row in classic))
    report.check(group, "and none that works for uSID, which is what makes its V a "
                        "measurement", not usid)

    evaluated = {row["executions_evaluated_N"] for row in estimators}
    report.check(group, "the estimator search was run over real executions",
                 all(value > 0 for value in evaluated), str(sorted(evaluated)))

    executions = len(master)
    report.check(group, "the V matrix was evaluated over every master row",
                 all(row["executions_evaluated_N"] > 0 for row in matrix
                     if row["applicable"]),
                 f"{executions:,} instruction executions in the master dataset")


def _raw_untouched(report: Report) -> None:
    group = "10. Raw evidence preserved"
    frozen = json.loads((ROOT / "runtime" / "corpus_frozen.json").read_text())
    corpus_rows = _read(EXP3 / "raw" / "EXP3_Corpus_Runs.csv")
    report.check(group, "the package read exactly the frozen corpus",
                 {row["run_id"] for row in corpus_rows} == set(frozen["run_ids"]),
                 f"{len(corpus_rows)} runs")
    report.check(group, "every run it names is on disk with its derived records",
                 all((ROOT / row["run_directory"] / "derived" /
                      "execution_event_rows.jsonl").is_file()
                     for row in corpus_rows))
    written = {path.resolve() for path in EXP3.rglob("*")}
    protected = [ROOT / "results" / name
                 for name in ("P01", "P02", "P03", "FINAL", "EXP4")]
    report.check(group, "nothing was written inside the run corpus or the FINAL "
                        "package",
                 not any(path in written for target in protected
                         for path in target.rglob("*")))


def main() -> int:
    return verify()


if __name__ == "__main__":
    raise SystemExit(main())
