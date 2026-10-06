"""Self-validation for result-producing tools.

A tool that writes a result without checking it is not validated. Each
experiment analysis calls :func:`write_validation_report` after producing its
outputs, with the small set of checks that would catch it publishing something
untrue: a metric outside its defined range, a summary that disagrees with the
data it summarises, an undefined value that has become a number.

Deliberately small. This is a self-check beside a result, not a reporting
system; the full independent audit lives in ``research_validation/``.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Callable

PASS, FAIL, NOT_APPLICABLE = "PASS", "FAIL", "NOT_APPLICABLE"


def check(name: str, condition: bool | None, detail: str = "") -> dict[str, Any]:
    """One check. ``None`` means the check did not apply to this result."""
    return {"check": name,
            "status": NOT_APPLICABLE if condition is None else (PASS if condition else FAIL),
            "detail": detail}


def in_unit_interval(name: str, value: Any) -> dict[str, Any]:
    """A ratio must be within [0,1] or explicitly undefined — never silently out of range."""
    if value is None:
        return check(name, None, "undefined (not measured)")
    return check(name, 0.0 <= value <= 1.0, f"value={value}")


def counts_agree(name: str, reported: Any, actual: Any) -> dict[str, Any]:
    if reported is None or actual is None:
        return check(name, None, f"reported={reported} actual={actual}")
    return check(name, reported == actual, f"reported={reported} actual={actual}")


def write_validation_report(path: Path, *, experiment: str, subject: str,
                            checks: list[dict[str, Any]],
                            context: dict[str, Any] | None = None) -> dict[str, Any]:
    """Write ``validation_report.json`` beside a result, and return it.

    The report always states the outcome, including when everything passed:
    silence is not evidence that anything was checked.
    """
    failed = [c for c in checks if c["status"] == FAIL]
    report = {
        "schema": "validation-report-v1",
        "experiment": experiment,
        "subject": subject,
        "checks_run": len(checks),
        "passed": sum(1 for c in checks if c["status"] == PASS),
        "failed": len(failed),
        "not_applicable": sum(1 for c in checks if c["status"] == NOT_APPLICABLE),
        "overall": FAIL if failed else PASS,
        "checks": checks,
        "context": context or {},
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2, default=str) + "\n")
    return report
