"""Loader for the Research Rules Registry (``methodology_rules.yaml``)."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

PACKAGE_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKAGE_DIR.parent
RULES_FILE = PACKAGE_DIR / "methodology_rules.yaml"

REPORTS_DIR = PACKAGE_DIR / "reports"
LOGS_DIR = PACKAGE_DIR / "execution_logs"
TEST_RESULTS_DIR = PACKAGE_DIR / "test_results"
FAILURES_DIR = PACKAGE_DIR / "failure_reports"


@lru_cache(maxsize=1)
def rules() -> dict[str, Any]:
    if not RULES_FILE.is_file():
        raise FileNotFoundError(f"missing rules registry: {RULES_FILE}")
    return yaml.safe_load(RULES_FILE.read_text())


def experiment(experiment_id: str) -> dict[str, Any]:
    for entry in rules()["experiments"]:
        if entry["id"] == experiment_id:
            return entry
    raise KeyError(experiment_id)


def experiment_ids() -> list[str]:
    return [e["id"] for e in rules()["experiments"]]


def formula(formula_id: str) -> dict[str, Any]:
    for entry in rules()["formulas"]:
        if entry["id"] == formula_id:
            return entry
    raise KeyError(formula_id)


def ensure_output_dirs() -> None:
    for directory in (REPORTS_DIR, LOGS_DIR, TEST_RESULTS_DIR, FAILURES_DIR):
        directory.mkdir(parents=True, exist_ok=True)
