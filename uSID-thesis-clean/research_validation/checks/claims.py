"""Phase 15 + 16: evidence strength, and detection of conclusions that are
constants rather than results.

Two things are checked here.

First, whether any generated report contains a FINDING that is a fixed string
— prose asserting an experimental outcome that is written into the template
and printed whatever the data says. The registry forbids this (G08), and it is
the failure mode that most directly produces an untrue thesis statement.

Second, the evidence level actually available behind each experimental claim,
graded on the registry's E0-E4 scale from the artefacts that exist on disk.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Any

from research_validation.context import Context
from research_validation.registry import REPO_ROOT, experiment_ids, rules
from research_validation.result import Finding

#: Phrases that assert an experimental OUTCOME. A template may legitimately
#: contain headings, definitions and method text; it may not contain these.
OUTCOME_PHRASES = [
    r"\bwas successfully\b", r"\bsuccessfully (?:reconstructed|restored|validated)\b",
    r"\bthe (?:forwarding|program) changed\b",
    r"\bdemonstrates?\b", r"\bproves?\b", r"\bconfirmed\b",
    r"\bresulted in lower\b", r"\bevidence supports\b",
    r"\bwere (?:absolutely )?identical\b", r"\bremained constant\b",
    r"\bperfectly matched\b", r"\bEQUIVALENT\b",
    r"\bLOGICAL EQUIVALENCE: PASS\b", r"^READY$",
    r"\bA difference was observed\b", r"\bBoth representations produced\b",
]
OUTCOME_RE = re.compile("|".join(OUTCOME_PHRASES), re.I | re.M)

REPORT_MODULES = [
    "src/srv6obs/experiments/exp1/report.py",
    "src/srv6obs/experiments/exp2/report.py",
    "src/srv6obs/experiments/exp3/report.py",
    "src/srv6obs/experiments/exp4/report.py",
    "src/srv6obs/experiments/exp5/report.py",
    "src/srv6obs/experiments/exp1/runner.py",
    "src/srv6obs/experiments/exp3/runner.py",
    "src/srv6obs/experiments/exp3/equivalence.py",
]


def _literal_outcome_claims(path: Path) -> list[dict[str, Any]]:
    """String constants in *path* that assert an outcome and interpolate nothing.

    An f-string that carries a placeholder is data-dependent and is left alone;
    a fixed segment of an f-string that asserts an outcome is not.
    """
    text = path.read_text(errors="replace")
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return []
    claims: list[dict[str, Any]] = []
    # A module docstring that DESCRIBES a removed assertion is not itself an
    # assertion. Exclude it, or the fix log embedded in a docstring reads as the
    # defect it documents.
    # The RAW first-statement constant, not ast.get_docstring's cleaned form,
    # so the comparison actually matches.
    module_docstring = None
    if (tree.body and isinstance(tree.body[0], ast.Expr)
            and isinstance(tree.body[0].value, ast.Constant)
            and isinstance(tree.body[0].value.value, str)):
        module_docstring = tree.body[0].value.value

    def record(value: str, lineno: int, kind: str) -> None:
        if module_docstring is not None and value is module_docstring:
            return
        for sentence in re.split(r"(?<=[.\n])", value):
            sentence = sentence.strip()
            if len(sentence) < 12:
                continue
            if OUTCOME_RE.search(sentence):
                claims.append({"file": str(path.relative_to(REPO_ROOT)),
                               "line": lineno, "kind": kind,
                               "text": sentence[:220]})

    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            record(node.value, node.lineno, "literal")
        elif isinstance(node, ast.JoinedStr):
            # only the fixed parts of an f-string
            for part in node.values:
                if isinstance(part, ast.Constant) and isinstance(part.value, str):
                    record(part.value, node.lineno, "fstring-fixed-segment")
    return claims


def _generated_report_contradictions(context: Context) -> list[dict[str, Any]]:
    """Generated reports whose prose contradicts their own computed values."""
    contradictions: list[dict[str, Any]] = []
    for report_path in context.results_root.rglob("EXP4_Report.md"):
        text = report_path.read_text()
        changed = re.search(r"\*\*Path Changed\?\*\*:\s*(\w+)", text)
        prose_claims_change = bool(re.search(r"forwarding changed from the expected", text, re.I))
        if changed and changed.group(1).lower() == "false" and prose_claims_change:
            contradictions.append({
                "file": str(report_path.relative_to(REPO_ROOT)),
                "computed": "path_changed = False",
                "prose": "\"The forwarding changed from the expected primary path to the "
                         "backup path during failure and was successfully reconstructed\"",
            })
    for report_path in context.results_root.rglob("EXP3_Report.md"):
        text = report_path.read_text()
        reduction = re.search(r"Overhead Reduction:\*\*\s*(-?[\d.]+)\s*bytes", text)
        claims_lower = "resulted in lower measured packet representation overhead" in text
        if reduction and float(reduction.group(1)) <= 0 and claims_lower:
            contradictions.append({
                "file": str(report_path.relative_to(REPO_ROOT)),
                "computed": f"overhead_reduction = {reduction.group(1)} bytes",
                "prose": "\"the uSID representation resulted in lower measured packet "
                         "representation overhead\"",
            })
    return contradictions


# ---------------------------------------------------------------------------
# Evidence matrix
# ---------------------------------------------------------------------------

def _evidence_for_experiment(context: Context, experiment_id: str,
                             event_grades: dict[str, Any] | None) -> dict[str, Any]:
    """What evidence exists on disk behind each experiment's central claim."""
    runs = context.runs
    tree_for = {"E1": "EXP1", "E3": "EXP3", "E4": "EXP4"}

    if experiment_id in tree_for:
        scoped = [r for r in runs if r.tree == tree_for[experiment_id]]
    elif experiment_id == "E2":
        scoped = [r for r in runs if r.tree == "EXP2"]
    else:                                   # E5 draws on the policy run trees
        scoped = context.policy_runs()

    complete = [r for r in scoped if r.status == "complete"]
    config = bool(scoped)
    packet = any(r.has("raw/pcaps") and any((r.path / "raw" / "pcaps").glob("*.pcap"))
                 for r in complete)
    node = any(r.has("raw/node_state/pre") for r in complete)
    performance = any(r.has("raw/performance/performance.json") for r in complete)
    correlation = any((r.read_json("derived/correlation_summary.json") or {})
                      .get("correlation_counts", {}).get("unique", 0) > 0
                      for r in complete)
    reproducible = len(complete) >= 2

    # Grade. Correlated multi-source evidence needs the correlation to have
    # produced events that are not contradicted by the observation itself.
    supported_events = 0
    if event_grades:
        for entry in event_grades.get("per_run", []):
            if any(r.relative == entry["run"] for r in complete):
                supported_events += (entry["grades"].get("CONFIRMED", 0)
                                     + entry["grades"].get("SUPPORTED", 0))

    if not config:
        level = "E0"
    elif not packet:
        level = "E1"
    elif not (correlation and node and supported_events):
        level = "E2"
    elif not reproducible:
        level = "E3"
    else:
        level = "E4"

    return {
        "experiment": experiment_id,
        "runs_on_disk": len(scoped), "complete_runs": len(complete),
        "config": config, "packet": packet, "node": node,
        "performance": performance, "correlation": correlation,
        "reproducibility": reproducible,
        "uncontradicted_events": supported_events,
        "evidence_level": level,
    }


def run(context: Context, event_grades: dict[str, Any] | None = None
        ) -> tuple[list[Finding], dict[str, Any]]:
    findings: list[Finding] = []

    literal_claims: list[dict[str, Any]] = []
    for relative in REPORT_MODULES:
        path = REPO_ROOT / relative
        if path.is_file():
            literal_claims.extend(_literal_outcome_claims(path))

    findings.append(Finding(
        rule_id="G08", area="research-integrity",
        rule="A generated report states no finding that is independent of its data.",
        expected="0 fixed outcome assertions in report templates",
        observed=f"{len(literal_claims)} fixed outcome assertion(s) across "
                 f"{len({c['file'] for c in literal_claims})} module(s)",
        status="PASS" if not literal_claims else "FAIL",
        evidence=[f"{c['file']}:{c['line']} — {c['text']}" for c in literal_claims],
        detail={"claims": literal_claims},
    ))

    contradictions = _generated_report_contradictions(context)
    findings.append(Finding(
        rule_id="E4.R7", area="research-integrity",
        rule="A report's narrative follows its computed values, never contradicts them.",
        expected="0 reports whose prose contradicts their own tables",
        observed=f"{len(contradictions)} generated report(s) assert an outcome their own "
                 f"computed value denies",
        status="PASS" if not contradictions else "FAIL",
        evidence=[f"{c['file']}: computed {c['computed']} but states {c['prose']}"
                  for c in contradictions],
        detail={"contradictions": contradictions},
    ))

    # RULE 11 specifically: uSID superiority
    superiority = [c for c in literal_claims
                   if re.search(r"lower|efficien|superior|better", c["text"], re.I)]
    findings.append(Finding(
        rule_id="R11", area="research-integrity",
        rule="No claim of uSID superiority without measured evidence in the claimed direction.",
        expected="no unconditional efficiency claim",
        observed=f"{len(superiority)} unconditional efficiency claim(s) in report templates",
        status="PASS" if not superiority else "FAIL",
        evidence=[f"{c['file']}:{c['line']} — {c['text']}" for c in superiority],
    ))

    matrix = [_evidence_for_experiment(context, eid, event_grades)
              for eid in experiment_ids()]
    for entry in matrix:
        required = next(e["evidence_requirements"]["minimum_level"]
                        for e in rules()["experiments"] if e["id"] == entry["experiment"])
        met = int(entry["evidence_level"][1]) >= int(str(required)[1])
        findings.append(Finding(
            rule_id=f"{entry['experiment']}.EV", area="evidence-strength",
            rule=f"{entry['experiment']} requires evidence level {required}.",
            expected=f"level {required}",
            observed=f"level {entry['evidence_level']} "
                     f"({entry['complete_runs']} complete run(s), "
                     f"{entry['uncontradicted_events']} uncontradicted event(s))",
            status="PASS" if met else "FAIL",
            evidence=[f"config={entry['config']}", f"packet={entry['packet']}",
                      f"node={entry['node']}", f"performance={entry['performance']}",
                      f"correlation={entry['correlation']}",
                      f"reproducibility={entry['reproducibility']}"],
            detail=entry,
        ))

    return findings, {"literal_claims": literal_claims,
                      "report_contradictions": contradictions,
                      "evidence_matrix": matrix}
