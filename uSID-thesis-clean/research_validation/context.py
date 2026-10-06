"""Shared, read-only view of the repository the checks operate on.

Built once per audit so every check sees the same snapshot, and so scanning
1.5 GB of results happens once rather than once per check.
"""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path
from typing import Any

import yaml

from research_validation.registry import REPO_ROOT


@dataclasses.dataclass
class RunRecord:
    """One run directory as it exists on disk. Nothing here is interpreted."""

    path: Path
    tree: str                       # "policy" (results/P0N) or the experiment tree
    run_id: str | None
    policy_id: str | None
    representation: str | None
    status: str | None
    run_yaml: dict[str, Any]
    summary: dict[str, Any]
    error: str | None = None

    @property
    def relative(self) -> str:
        return str(self.path.relative_to(REPO_ROOT))

    def derived(self, name: str) -> Path:
        return self.path / "derived" / name

    def has(self, relative: str) -> bool:
        return (self.path / relative).exists()

    def read_jsonl(self, relative: str) -> list[dict[str, Any]]:
        path = self.path / relative
        if not path.is_file():
            return []
        return [
            json.loads(line)
            for line in path.read_text().splitlines()
            if line.strip()
        ]

    def read_json(self, relative: str) -> dict[str, Any] | None:
        path = self.path / relative
        if not path.is_file():
            return None
        try:
            return json.loads(path.read_text())
        except json.JSONDecodeError:
            return None


def _safe_yaml(path: Path) -> dict[str, Any]:
    try:
        return yaml.safe_load(path.read_text()) or {}
    except Exception:  # a malformed run.yaml is itself a finding, not a crash
        return {}


def _safe_json(path: Path) -> dict[str, Any]:
    try:
        return json.loads(path.read_text())
    except Exception:
        return {}


def discover_runs(results_root: Path) -> list[RunRecord]:
    """Every directory under ``results/`` that carries a ``run.yaml``."""
    records: list[RunRecord] = []
    for run_yaml_path in sorted(results_root.rglob("run.yaml")):
        run_dir = run_yaml_path.parent
        run_yaml = _safe_yaml(run_yaml_path)
        summary = _safe_json(run_dir / "run_summary.json")
        relative_parts = run_dir.relative_to(results_root).parts
        tree = relative_parts[0] if relative_parts else "?"
        records.append(
            RunRecord(
                path=run_dir,
                tree=tree,
                run_id=run_yaml.get("run_id") or summary.get("run_id"),
                policy_id=run_yaml.get("policy_id")
                or (summary.get("events") or {}).get("policy_id"),
                representation=run_yaml.get("representation")
                or (summary.get("events") or {}).get("representation"),
                status=summary.get("status") or run_yaml.get("status"),
                run_yaml=run_yaml,
                summary=summary,
                error=summary.get("error"),
            )
        )
    return records


@dataclasses.dataclass
class Context:
    repo_root: Path
    results_root: Path
    runs: list[RunRecord]
    source_files: list[Path]

    @classmethod
    def build(cls, repo_root: Path = REPO_ROOT) -> "Context":
        results_root = repo_root / "results"
        runs = discover_runs(results_root) if results_root.is_dir() else []
        source_files = sorted(
            p
            for p in repo_root.rglob("*.py")
            if ".venv" not in p.parts
            and "archive" not in p.parts
            and "__pycache__" not in p.parts
            and "research_validation" not in p.parts
        )
        return cls(repo_root, results_root, runs, source_files)

    def runs_in(self, tree: str) -> list[RunRecord]:
        return [r for r in self.runs if r.tree == tree]

    def policy_runs(self) -> list[RunRecord]:
        return [r for r in self.runs if r.tree in {"P01", "P02", "P03"}]
