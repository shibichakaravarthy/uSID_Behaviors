"""Phase 11 + 13 + 14: cross-file consistency, workbook and figure validation."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from research_validation.context import Context
from research_validation.registry import REPO_ROOT
from research_validation.result import Finding

PLACEHOLDER = re.compile(r"^(Placeholder|Data for |No valid runs|Message)$|^Data for ")


def _load_workbook(path: Path):
    from openpyxl import load_workbook
    return load_workbook(path, read_only=True, data_only=True)


def audit_workbook(path: Path) -> dict[str, Any]:
    """Sheet-by-sheet: how many data rows, and is the sheet a stub?"""
    result: dict[str, Any] = {"file": str(path.relative_to(REPO_ROOT)),
                              "loaded": False, "sheets": [], "error": None}
    try:
        workbook = _load_workbook(path)
    except Exception as error:                      # a workbook that will not open is a finding
        result["error"] = f"{type(error).__name__}: {error}"
        return result
    result["loaded"] = True
    for sheet in workbook.worksheets:
        rows = list(sheet.iter_rows(values_only=True))
        header = [str(c) for c in (rows[0] if rows else []) if c is not None]
        body = rows[1:]
        non_empty = [r for r in body if any(c not in (None, "") for c in r)]
        placeholder = bool(
            len(non_empty) <= 1
            and any(PLACEHOLDER.match(str(c)) for r in non_empty for c in r if c)
        ) or (len(header) == 1 and header[0] == "Placeholder")
        result["sheets"].append({
            "title": sheet.title,
            "header": header,
            "data_rows": len(non_empty),
            "placeholder": placeholder,
            "empty": len(non_empty) == 0,
        })
    workbook.close()
    return result


def _numbers_in(text: str) -> set[str]:
    return set(re.findall(r"-?\d+(?:\.\d+)?", text))


def run(context: Context) -> tuple[list[Finding], dict[str, Any]]:
    findings: list[Finding] = []
    workbooks = [
        audit_workbook(p)
        for p in sorted(context.results_root.rglob("*.xlsx"))
        if "run_report_" not in p.name          # per-run reports audited separately below
    ]

    unloadable = [w for w in workbooks if not w["loaded"]]
    findings.append(Finding(
        rule_id="W01", area="excel",
        rule="Every delivered workbook opens.",
        expected=f"{len(workbooks)} workbooks readable",
        observed=f"{len(unloadable)} failed to open",
        status="PASS" if not unloadable else "FAIL",
        evidence=[f"{w['file']}: {w['error']}" for w in unloadable],
    ))

    stubbed = []
    for workbook in workbooks:
        stubs = [s["title"] for s in workbook["sheets"] if s["placeholder"]]
        empties = [s["title"] for s in workbook["sheets"]
                   if s["empty"] and not s["placeholder"]]
        if stubs or empties:
            stubbed.append({"file": workbook["file"], "placeholder_sheets": stubs,
                            "empty_sheets": empties,
                            "total_sheets": len(workbook["sheets"])})
    findings.append(Finding(
        rule_id="X18", area="excel",
        rule="No worksheet in a delivered workbook is a placeholder or empty.",
        expected="every sheet carries data",
        observed=f"{len(stubbed)} workbook(s) contain placeholder or empty sheets",
        status="PASS" if not stubbed else "FAIL",
        evidence=[f"{s['file']}: {len(s['placeholder_sheets'])} placeholder + "
                  f"{len(s['empty_sheets'])} empty of {s['total_sheets']} sheets "
                  f"— {(s['placeholder_sheets'] + s['empty_sheets'])[:6]}"
                  for s in stubbed],
        detail={"workbooks": stubbed},
    ))

    # ---- E5: does the workbook agree with the JSON it was generated beside? ----
    e5_json = context.results_root / "E5" / "E5_analysis_summary.json"
    e5_report = context.results_root / "E5" / "E5_Repeatability_Report.md"
    e5_workbook = context.results_root / "E5" / "E5_Repeatability_Master.xlsx"
    e5_detail: dict[str, Any] = {}
    if e5_json.is_file() and e5_report.is_file():
        summary = json.loads(e5_json.read_text())
        report_text = e5_report.read_text()
        # Reported run counts per condition vs runs on disk
        on_disk: dict[str, int] = {}
        for record in context.policy_runs():
            key = f"{record.policy_id}_{record.representation}"
            on_disk[key] = on_disk.get(key, 0) + 1
        mismatches = []
        for condition, block in summary.items():
            reported = (block.get("execution") or {}).get("total_runs")
            actual = on_disk.get(condition)
            if reported is not None and actual is not None and reported != actual:
                mismatches.append(
                    f"{condition}: report/JSON say {reported} run(s), "
                    f"{actual} run directories exist")
        e5_detail = {"on_disk": on_disk,
                     "reported": {k: (v.get("execution") or {}).get("total_runs")
                                  for k, v in summary.items()}}
        findings.append(Finding(
            rule_id="G11", area="cross-file",
            rule="Run counts in a report equal the run directories on disk.",
            expected="reported N == directories on disk for every condition",
            observed=f"{len(mismatches)} condition(s) disagree",
            status="PASS" if not mismatches else "FAIL",
            evidence=mismatches,
            detail=e5_detail,
        ))

        # Prose constants inside the report that its own numbers contradict
        declared_per_condition = re.search(r"Runs per condition\*\*:\s*(\d+)", report_text)
        # Scope the table scan to the Run Validity section so that PTD/STC
        # tables elsewhere in the document cannot be mistaken for run counts.
        validity_section = ""
        match = re.search(r"##\s*\d+\.\s*Run Validity(.*?)(?=\n##\s|\Z)",
                          report_text, re.S)
        if match:
            validity_section = match.group(1)
        table_counts = re.findall(r"^\|\s*P0\d\s+\w+\s*\|\s*(\d+)\s*\|",
                                  validity_section, re.M)
        contradiction = None
        if declared_per_condition and table_counts:
            stated = declared_per_condition.group(1)
            if any(stated != c for c in table_counts):
                contradiction = (f"prose states 'Runs per condition: {stated}' while the "
                                 f"validity table lists {sorted(set(table_counts))}")
        findings.append(Finding(
            rule_id="E5.R2", area="cross-file",
            rule="Statistics reported for a condition state N, and N is the runs used.",
            expected="the stated run count matches the table",
            observed=contradiction or "prose and table agree",
            status="FAIL" if contradiction else "PASS",
            evidence=[str(e5_report.relative_to(REPO_ROOT))],
        ))

        invalid_claim = re.findall(r"^\|\s*P0\d\s+\w+\s*\|\s*\d+\s*\|\s*\d+\s*\|\s*(\d+)\s*\|",
                                   validity_section, re.M)
        failed_on_disk = sum(1 for r in context.policy_runs() if r.status != "complete")
        findings.append(Finding(
            rule_id="E5.R7", area="cross-file",
            rule="Failed runs appear in the validity table as invalid.",
            expected=f"{failed_on_disk} run(s) reported invalid",
            observed=f"the validity table reports {sum(int(c) for c in invalid_claim)} invalid "
                     f"while {failed_on_disk} run directories carry status != complete",
            status="PASS" if sum(int(c) for c in invalid_claim) == failed_on_disk else "FAIL",
            evidence=[str(e5_report.relative_to(REPO_ROOT))],
        ))

    # ---- E5 workbook: does the execution-event sheet hold the events it summarises? ----
    if e5_workbook.is_file():
        audit = next((w for w in workbooks if w["file"].endswith("E5_Repeatability_Master.xlsx")), None)
        if audit and audit["loaded"]:
            events_sheet = next((s for s in audit["sheets"]
                                 if "Execution_Events" in s["title"]), None)
            summary_sheet = next((s for s in audit["sheets"]
                                  if "Master_Summary" in s["title"]), None)
            observed = (
                f"{events_sheet['data_rows']} event rows in "
                f"{events_sheet['title']}, while {summary_sheet['title'] if summary_sheet else 'the summary'} "
                f"reports statistics over those events"
                if events_sheet else "no execution-event sheet found"
            )
            findings.append(Finding(
                rule_id="X01", area="excel",
                rule="Excel row count equals the processed dataset row count.",
                expected="the execution-event sheet holds the events the summary describes",
                observed=observed,
                status="FAIL" if (events_sheet and events_sheet["data_rows"] == 0) else "PASS",
                evidence=[str(e5_workbook.relative_to(REPO_ROOT))],
            ))

    # ---- Figures: is there an analytical dataset behind each image? ----
    figures = sorted(context.results_root.rglob("*.png"))
    lineage_file = context.results_root / "figure_data" / "figure_lineage.csv"
    datasets = sorted((context.results_root / "figure_data").glob("*.csv"))
    lineage_rows = []
    if lineage_file.is_file():
        import csv as _csv
        with lineage_file.open() as handle:
            lineage_rows = list(_csv.DictReader(handle))
    # Every declared dataset must exist and be non-empty; a lineage row for a
    # dataset with no rows is a claim with nothing behind it.
    missing = [row["dataset"] for row in lineage_rows
               if not (context.results_root / "figure_data" / row["dataset"]).is_file()]
    empty = [row["dataset"] for row in lineage_rows if row.get("rows") in ("0", 0)]
    findings.append(Finding(
        rule_id="X14", area="figures",
        rule="Every figure is reproducible from an exported analytical dataset whose "
             "lineage is recorded.",
        expected="a figure_lineage.csv naming source, filter, aggregation and variables "
                 "for each dataset, and every dataset present and populated",
        observed=(f"{len(lineage_rows)} dataset(s) with recorded lineage, "
                  f"{len(datasets) - 1 if datasets else 0} CSV(s) on disk, "
                  f"{len(missing)} missing, {len(empty)} empty"
                  if lineage_rows else "no figure_lineage.csv exists"),
        status="PASS" if lineage_rows and not missing and not empty else "FAIL",
        evidence=([f"missing: {m}" for m in missing] + [f"empty: {e}" for e in empty]
                  or [str(lineage_file.relative_to(REPO_ROOT))]),
        detail={"figures_rendered": len(figures), "datasets": len(lineage_rows)},
    ))

    return findings, {"workbooks": workbooks, "e5": e5_detail}
