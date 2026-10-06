"""Report writers for the validation suite (Phase 18)."""

from __future__ import annotations

import collections
import datetime
import json
from pathlib import Path
from typing import Any

from research_validation.context import Context
from research_validation.registry import REPORTS_DIR, experiment_ids, rules
from research_validation.result import Finding, sort_findings, tally

BADGE = {"PASS": "PASS", "WARNING": "WARN", "FAIL": "FAIL",
         "NOT_TESTED": "NOT TESTED", "NOT_APPLICABLE": "N/A"}


def _header(title: str, subtitle: str = "") -> list[str]:
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [f"# {title}", ""]
    if subtitle:
        lines += [subtitle, ""]
    lines += [f"Generated {stamp} by `python -m research_validation.audit`.", ""]
    return lines


def _table(findings: list[Finding]) -> list[str]:
    lines = ["| Rule | Status | Requirement | Observed |", "|---|---|---|---|"]
    for finding in sort_findings(findings):
        lines.append(
            f"| `{finding.rule_id}` | **{BADGE[finding.status]}** | "
            f"{finding.rule.replace('|', '\\|')} | "
            f"{finding.observed.replace('|', '\\|')} |")
    return lines + [""]


def _evidence_block(findings: list[Finding], limit: int = 8) -> list[str]:
    lines: list[str] = []
    for finding in sort_findings(findings):
        if finding.status in ("PASS", "NOT_APPLICABLE") or not finding.evidence:
            continue
        lines += [f"**`{finding.rule_id}` — {finding.observed}**", ""]
        for item in finding.evidence[:limit]:
            lines.append(f"- {item}")
        if len(finding.evidence) > limit:
            lines.append(f"- … and {len(finding.evidence) - limit} more "
                         f"(see `research_validation/test_results/findings.json`)")
        lines.append("")
    return lines


def _summary_line(findings: list[Finding]) -> str:
    counts = tally(findings)
    return (f"**PASS {counts['PASS']} · WARN {counts['WARNING']} · FAIL {counts['FAIL']} · "
            f"NOT TESTED {counts['NOT_TESTED']} · N/A {counts['NOT_APPLICABLE']}**")


def write_all(findings: list[Finding], data: dict[str, Any], context: Context) -> None:
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    by_area: dict[str, list[Finding]] = collections.defaultdict(list)
    for finding in findings:
        by_area[finding.area].append(finding)

    _master(findings, data, context)
    _tool_status(findings, data)
    _experiment_compliance(findings, data, context)
    _evidence_strength(findings, data)
    _data_integrity(findings, data, context)
    _formula_validation(findings, data)
    _figure_validation(findings, data, context)
    _reproducibility(findings, data, context)
    _bugs(findings, data)


def _master(findings: list[Finding], data: dict[str, Any], context: Context) -> None:
    counts = tally(findings)
    fails = [f for f in findings if f.status == "FAIL"]
    lines = _header("Master Validation Report",
                    "Independent audit of the SRv6 observation pipeline against "
                    "`research_validation/methodology_rules.yaml`.")
    lines += [
        _summary_line(findings), "",
        "## Scope actually audited", "",
        f"- {len(context.runs)} run directories under `results/`",
        f"- {len(context.source_files)} Python files outside `.venv/` and `archive/`",
        f"- {sum(len(m['manifests']) for m in [data['integrity']] )} manifests re-hashed",
        f"- {data['events']['totals'] and sum(data['events']['totals'].values())} execution "
        f"events regraded from source records",
        f"- {len(data['formulas']['cases'])} differential formula cases",
        f"- {len(data['negative']['cases'])} negative-input cases",
        "",
        "## Findings by area", "",
        "| Area | PASS | WARN | FAIL |", "|---|---|---|---|",
    ]
    by_area: dict[str, list[Finding]] = collections.defaultdict(list)
    for finding in findings:
        by_area[finding.area].append(finding)
    for area in sorted(by_area):
        area_counts = tally(by_area[area])
        lines.append(f"| {area} | {area_counts['PASS']} | {area_counts['WARNING']} | "
                     f"{area_counts['FAIL']} |")
    lines += ["", "## All findings", ""] + _table(findings)
    lines += ["## Evidence", ""] + _evidence_block(findings)
    (REPORTS_DIR / "MASTER_VALIDATION_REPORT.md").write_text("\n".join(lines) + "\n")


def _tool_status(findings: list[Finding], data: dict[str, Any]) -> None:
    inventory = data["health"]
    records = data.get("execution", {}).get("records", [])
    lines = _header("Tool Status",
                    "Per-tool health: does it parse, import, run, and is it reachable "
                    "from the active pipeline at all?")
    lines += [
        "## Entry points actually executed", "",
        "| Invocation | Exit | Expected | Duration | Verdict |", "|---|---|---|---|---|",
    ]
    for record in records:
        lines.append(f"| `{record['tool']}` | {record['exit_code']} | "
                     f"{record['expected']} | {record['duration_seconds']}s | "
                     f"**{record['status']}** |")
    lines += ["", "## Static health", ""]
    lines += _table([f for f in findings if f.area in ("python-health", "tool-inventory",
                                                       "tool-execution")])
    orphans = [e for e in inventory if e.get("orphan")]
    lines += [
        "## Modules unreachable from the active pipeline", "",
        "These import cleanly but nothing imports them and they expose no entry point.",
        "Some duplicate logic that IS used, which is why they matter: two definitions of",
        "a research metric can disagree without anything noticing.", "",
        "| File | Lines |", "|---|---|",
    ]
    for entry in sorted(orphans, key=lambda e: -e["lines"]):
        lines.append(f"| `{entry['filename']}` | {entry['lines']} |")
    lines.append("")
    (REPORTS_DIR / "TOOL_STATUS.md").write_text("\n".join(lines) + "\n")


def _experiment_compliance(findings: list[Finding], data: dict[str, Any],
                           context: Context) -> None:
    lines = _header("Experiment Compliance",
                    "Every rule in the Research Rules Registry, evaluated against the "
                    "implementation and the collected data.")
    for experiment_id in experiment_ids():
        spec = next(e for e in rules()["experiments"] if e["id"] == experiment_id)
        relevant = [f for f in findings
                    if f.area == experiment_id or f.rule_id.startswith(f"{experiment_id}.")]
        lines += [f"## {experiment_id} — {spec['name']}", "",
                  f"*{spec['research_question'].strip()}*", "",
                  f"- **Independent variables**: {', '.join(spec['independent_variables'])}",
                  f"- **Controlled variables**: {', '.join(spec['controlled_variables'])}",
                  f"- **Minimum evidence level**: "
                  f"{spec['evidence_requirements']['minimum_level']}",
                  "", _summary_line(relevant), ""]
        lines += _table(relevant)
        detailed = _evidence_block(relevant, limit=6)
        if detailed:
            lines += ["<details><summary>Evidence</summary>", ""] + detailed + ["</details>", ""]
    (REPORTS_DIR / "EXPERIMENT_COMPLIANCE.md").write_text("\n".join(lines) + "\n")


def _evidence_strength(findings: list[Finding], data: dict[str, Any]) -> None:
    matrix = data["claims"]["evidence_matrix"]
    levels = rules()["evidence_levels"]
    lines = _header("Evidence Strength",
                    "What evidence actually exists behind each experiment's central claim.")
    lines += ["## Evidence levels", ""] + \
        [f"- **{k}** — {v}" for k, v in levels.items()] + ["",
        "## Matrix", "",
        "| Experiment | Config | Packet | Node | Performance | Correlation | "
        "Reproducibility | Uncontradicted events | Level | Required |",
        "|---|---|---|---|---|---|---|---|---|---|"]
    tick = {True: "yes", False: "—"}
    for entry in matrix:
        required = next(e["evidence_requirements"]["minimum_level"]
                        for e in rules()["experiments"] if e["id"] == entry["experiment"])
        lines.append(
            f"| {entry['experiment']} | {tick[entry['config']]} | {tick[entry['packet']]} | "
            f"{tick[entry['node']]} | {tick[entry['performance']]} | "
            f"{tick[entry['correlation']]} | {tick[entry['reproducibility']]} | "
            f"{entry['uncontradicted_events']} | **{entry['evidence_level']}** | {required} |")
    lines += ["", "## Execution-event grades", "",
              "Every event in every completed run, regraded from its own stored record "
              "against the behaviour's externally observable signature.", "",
              "| Grade | Events |", "|---|---|"]
    for grade, count in sorted(data["events"]["totals"].items(), key=lambda kv: -kv[1]):
        lines.append(f"| {grade} | {count} |")
    lines += ["", "### By declared behaviour", "",
              "| Declared behaviour | " + " | ".join(sorted(data["events"]["totals"])) + " |",
              "|---|" + "---|" * len(data["events"]["totals"])]
    per_behaviour: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    for entry in data["events"]["per_run"]:
        for behaviour, grades in entry["by_behaviour"].items():
            per_behaviour[behaviour].update(grades)
    for behaviour, grades in sorted(per_behaviour.items()):
        row = " | ".join(str(grades.get(g, 0)) for g in sorted(data["events"]["totals"]))
        lines.append(f"| `{behaviour}` | {row} |")
    lines += [""] + _table([f for f in findings if f.area in
                            ("evidence-strength", "research-integrity", "execution-events")])
    lines += _evidence_block([f for f in findings if f.area == "research-integrity"], limit=25)
    (REPORTS_DIR / "EVIDENCE_STRENGTH.md").write_text("\n".join(lines) + "\n")


def _data_integrity(findings: list[Finding], data: dict[str, Any], context: Context) -> None:
    manifests = data["integrity"]["manifests"]
    lines = _header("Data Integrity",
                    "Raw evidence, provenance and run identity.")
    lines += [
        f"- Manifests re-hashed: **{len(manifests)}**",
        f"- Files verified: **{sum(m['listed'] for m in manifests)}**",
        f"- Raw-file hash mismatches: **{sum(len(m['raw_mismatch']) for m in manifests)}**",
        f"- Runs on disk: **{len(context.runs)}** "
        f"({sum(1 for r in context.runs if r.status == 'complete')} complete)",
        "", "## Findings", "",
    ] + _table([f for f in findings if f.area == "data-integrity"])
    lines += ["## Failed runs retained on disk", "",
              "| Run | run_id | Error |", "|---|---|---|"]
    for record in context.runs:
        if record.status != "complete":
            lines.append(f"| `{record.relative}` | `{record.run_id}` | "
                         f"{(record.error or '—')[:120]} |")
    lines += [""] + _evidence_block([f for f in findings if f.area == "data-integrity"], limit=10)
    (REPORTS_DIR / "DATA_INTEGRITY.md").write_text("\n".join(lines) + "\n")


def _formula_validation(findings: list[Finding], data: dict[str, Any]) -> None:
    cases = data["formulas"]["cases"]
    lines = _header("Formula Validation",
                    "Each registry formula reimplemented independently, then driven "
                    "against the repository's implementation over normal, zero, missing, "
                    "boundary and invalid inputs.")
    lines += _table([f for f in findings if f.area == "formulas"])
    lines += ["## Differential cases", "",
              "| Formula | Case | Input | Reference | Implementation | |",
              "|---|---|---|---|---|---|"]
    for case in cases:
        agree = case["reference"] == case["actual"]
        lines.append(
            f"| `{case['formula_id']}` {case['name']} | {case['case']} | "
            f"`{case['input'][:60]}` | `{case['reference']}` | `{case['actual']}` | "
            f"{'ok' if agree else '**differs**'} |")
    lines.append("")
    (REPORTS_DIR / "FORMULA_VALIDATION.md").write_text("\n".join(lines) + "\n")


def _figure_validation(findings: list[Finding], data: dict[str, Any],
                       context: Context) -> None:
    lines = _header("Figure Validation",
                    "Whether each figure is reproducible from an exported analytical "
                    "dataset, and whether its source is recorded.")
    figures = sorted(context.results_root.rglob("*.png"))
    lines += _table([f for f in findings if f.area == "figures"])
    lines += ["## Figure inventory", "",
              "| Figure | Size | Sibling data export | Lineage recorded |",
              "|---|---|---|---|"]
    for figure in figures:
        siblings = list(figure.parent.glob("*.csv")) + list(figure.parent.glob("*.json"))
        lines.append(f"| `{figure.relative_to(context.repo_root)}` | "
                     f"{figure.stat().st_size // 1024} KB | "
                     f"{'yes' if siblings else '**no**'} | **no** |")
    lines += ["",
              "No figure in the tree carries a lineage record naming its source dataset, "
              "the filter applied, the aggregation performed and the plotted variables, "
              "so none of them satisfies registry rule X14 as written.", ""]
    (REPORTS_DIR / "FIGURE_VALIDATION.md").write_text("\n".join(lines) + "\n")


def _reproducibility(findings: list[Finding], data: dict[str, Any],
                     context: Context) -> None:
    lines = _header("Reproducibility Audit",
                    "Can the published results be regenerated from the code and the data "
                    "that are in the repository now?")
    records = {r["tool"]: r for r in data.get("execution", {}).get("records", [])}
    lines += ["## Can each published artefact be regenerated?", "",
              "| Artefact | Regeneration command | Outcome |", "|---|---|---|"]
    rows = [
        ("results/E5/*", "`python run_experiment5.py --analyse-only`",
         records.get("run_experiment5.py --analyse-only")),
        ("results/EXP3/*", "`python run_experiment3.py analyse`",
         records.get("run_experiment3.py analyse (no runs present)")),
    ]
    for artefact, command, record in rows:
        if record is None:
            outcome = "not tested"
        elif record["status"] == "PASS" and record["exit_code"] == 0:
            outcome = "regenerates"
        else:
            tail = (record["stdout_tail"] + record["stderr_tail"]).strip().splitlines()
            outcome = f"**cannot regenerate** — {tail[-1][:110] if tail else 'no output'}"
        lines.append(f"| `{artefact}` | {command} | {outcome} |")
    lines += ["", "## Repeatability findings", ""]
    lines += _table([f for f in findings if f.area == "E5"])
    lines += _evidence_block([f for f in findings if f.area == "E5"], limit=10)
    drift = data["experiments"]["compliance"]
    lines += ["## Observed execution-signature drift", "",
              "Same policy, same representation, different observed node sets across runs.", ""]
    for finding in findings:
        if finding.rule_id == "E5.R5":
            for item in finding.evidence:
                lines.append(f"- {item}")
    lines.append("")
    (REPORTS_DIR / "REPRODUCIBILITY_AUDIT.md").write_text("\n".join(lines) + "\n")


def _bugs(findings: list[Finding], data: dict[str, Any]) -> None:
    """Bugs are recorded here by the audit; fixes are appended by hand as they land."""
    lines = _header("Bugs and Fixes",
                    "Defects the suite can evidence, each with the rule it breaks and the "
                    "artefact that shows it.")
    fails = [f for f in findings if f.status == "FAIL"]
    lines += [f"**{len(fails)} failing rule(s).**", "",
              "| # | Rule | Area | Defect | Evidence |", "|---|---|---|---|---|"]
    for index, finding in enumerate(sort_findings(fails), start=1):
        evidence = "; ".join(finding.evidence[:2]).replace("|", "\\|")[:150] or "—"
        lines.append(f"| {index} | `{finding.rule_id}` | {finding.area} | "
                     f"{finding.observed.replace('|', '\\|')[:180]} | {evidence} |")
    lines += ["", "## Fixes applied", "",
              "See `research_validation/BUGS_AND_FIXES.md` for the fix log: each entry "
              "records BUG / ROOT CAUSE / CHANGE / VALIDATION / REGRESSION TEST.", ""]
    (REPORTS_DIR / "BUGS_AND_FIXES.md").write_text("\n".join(lines) + "\n")
