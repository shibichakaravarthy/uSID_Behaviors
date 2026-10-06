"""Phase 4: execute every tool entry point and record what actually happens.

Each tool is run in a subprocess with a safe, non-lab invocation (dry runs and
analyse-only paths only — nothing here contacts containerlab or changes router
state). stdout, stderr, exit status, wall time and the files produced are all
captured to research_validation/execution_logs/.

The check the registry cares about is G09: a tool that cannot do its job must
exit non-zero. A tool that prints an error and exits 0 is a silent failure.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from research_validation.context import Context
from research_validation.registry import LOGS_DIR, REPO_ROOT
from research_validation.result import Finding

#: (label, argv, expectation). ``expect_nonzero_on_no_result`` marks invocations
#: that are known to have nothing to work on, where exiting 0 would be a
#: silent failure.
INVOCATIONS: list[dict[str, Any]] = [
    {"label": "run_experiment.py --help", "argv": ["run_experiment.py", "--help"],
     "expect": "zero"},
    {"label": "run_experiment.py P01 classic dry-run",
     "argv": ["run_experiment.py", "--policy", "P01", "--representation", "classic", "--dry-run"],
     "expect": "zero"},
    {"label": "run_experiment.py P02 usid dry-run",
     "argv": ["run_experiment.py", "--policy", "P02", "--representation", "usid", "--dry-run"],
     "expect": "zero"},
    {"label": "run_experiment.py P03 usid dry-run",
     "argv": ["run_experiment.py", "--policy", "P03", "--representation", "usid", "--dry-run"],
     "expect": "zero"},
    {"label": "run_experiment.py missing policy",
     "argv": ["run_experiment.py", "--policy", "P99", "--dry-run"],
     "expect": "nonzero"},
    {"label": "run_experiment3.py validate", "argv": ["run_experiment3.py", "validate"],
     "expect": "zero"},
    {"label": "run_experiment3.py analyse (no runs present)",
     "argv": ["run_experiment3.py", "analyse"], "expect": "nonzero"},
    # E5 has 120 run directories to analyse, so this must succeed. It exited 0
    # having analysed nothing before FIX-09; the G09 check below is what
    # catches that case, since it looks for an error message alongside exit 0.
    {"label": "run_experiment5.py --analyse-only",
     "argv": ["run_experiment5.py", "--analyse-only"], "expect": "zero"},
    {"label": "srv6obs.figure_data", "argv": ["-m", "srv6obs.figure_data"],
     "expect": "zero", "module": True},
    {"label": "srv6obs.rederive --help", "argv": ["-m", "srv6obs.rederive", "--help"],
     "expect": "zero", "module": True},
    {"label": "srv6obs.extract --help", "argv": ["-m", "srv6obs.extract", "--help"],
     "expect": "zero", "module": True},
    {"label": "srv6obs.correlate --help", "argv": ["-m", "srv6obs.correlate", "--help"],
     "expect": "zero", "module": True},
    {"label": "srv6obs.events --help", "argv": ["-m", "srv6obs.events", "--help"],
     "expect": "zero", "module": True},
]

ERROR_MARKERS = ("error:", "ERROR:", "Traceback", "No runs found",
                 "No conditions to analyse", "FAILED", "Could not find")


def _environment() -> dict[str, str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT / "src")
    return env


def execute(invocation: dict[str, Any], timeout: int = 300) -> dict[str, Any]:
    argv = [sys.executable] + invocation["argv"]
    started = time.monotonic()
    try:
        completed = subprocess.run(argv, cwd=REPO_ROOT, env=_environment(),
                                   capture_output=True, text=True, timeout=timeout)
        exit_code, stdout, stderr = completed.returncode, completed.stdout, completed.stderr
        timed_out = False
    except subprocess.TimeoutExpired as expired:
        exit_code, timed_out = None, True
        stdout = (expired.stdout or b"").decode(errors="replace") if isinstance(expired.stdout, bytes) else (expired.stdout or "")
        stderr = (expired.stderr or b"").decode(errors="replace") if isinstance(expired.stderr, bytes) else (expired.stderr or "")
    duration = time.monotonic() - started

    reported_error = any(marker in (stdout + stderr) for marker in ERROR_MARKERS)
    if timed_out:
        status = "FAIL"
    elif invocation["expect"] == "zero":
        status = "PASS" if exit_code == 0 and not reported_error else "FAIL"
    else:
        status = "PASS" if exit_code not in (0, None) else "FAIL"

    record = {
        "tool": invocation["label"], "argv": invocation["argv"],
        "status": status, "exit_code": exit_code, "timed_out": timed_out,
        "duration_seconds": round(duration, 3),
        "expected": invocation["expect"],
        "reported_error_text": reported_error,
        "stdout_bytes": len(stdout), "stderr_bytes": len(stderr),
        "stdout_tail": stdout[-1500:], "stderr_tail": stderr[-1500:],
    }
    slug = invocation["label"].replace(" ", "_").replace("/", "_").replace(".", "_")
    (LOGS_DIR / f"{slug}.json").write_text(json.dumps(record, indent=2) + "\n")
    return record


def run(context: Context) -> tuple[list[Finding], dict[str, Any]]:
    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    records = [execute(invocation) for invocation in INVOCATIONS]
    failures = [r for r in records if r["status"] == "FAIL"]

    findings = [Finding(
        rule_id="P04", area="tool-execution",
        rule="Every tool entry point runs and behaves as its contract states.",
        expected=f"{len(records)} invocations behave as expected",
        observed=f"{len(records) - len(failures)} pass, {len(failures)} fail",
        status="PASS" if not failures else "FAIL",
        evidence=[f"{r['tool']}: exit={r['exit_code']} expected={r['expected']}"
                  for r in failures],
        detail={"records": [{k: v for k, v in r.items()
                             if k not in ("stdout_tail", "stderr_tail")} for r in records]},
    )]

    silent = [r for r in records
              if r["exit_code"] == 0 and r["reported_error_text"]]
    findings.append(Finding(
        rule_id="G09", area="tool-execution",
        rule="A tool that cannot do its job exits non-zero.",
        expected="no invocation reports an error and exits 0",
        observed=f"{len(silent)} invocation(s) print an error yet exit 0",
        status="PASS" if not silent else "FAIL",
        evidence=[f"{r['tool']}: exit 0 while printing "
                  f"{next((m for m in ERROR_MARKERS if m in r['stdout_tail'] + r['stderr_tail']), '?')!r}"
                  for r in silent],
        detail={"silent_failures": [r["tool"] for r in silent]},
    ))

    findings.append(Finding(
        rule_id="G07", area="tool-execution",
        rule="A result-producing tool emits a validation report alongside its result.",
        expected="each experiment writes validation_report.json / .md next to its results",
        observed=("no experiment module writes a validation report"
                  if not list(context.results_root.rglob("validation_report.*"))
                  else "validation reports present"),
        status="PASS" if list(context.results_root.rglob("validation_report.*")) else "FAIL",
        evidence=["results/**/validation_report.json (absent)"],
    ))

    return findings, {"records": records}
