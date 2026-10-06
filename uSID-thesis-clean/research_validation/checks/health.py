"""Phase 2 + 3: tool inventory, Python health, orphan and duplicate detection."""

from __future__ import annotations

import ast
import importlib
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

from research_validation.context import Context
from research_validation.registry import PACKAGE_DIR, REPO_ROOT
from research_validation.result import Finding

# Classification is by what the module actually does, established by reading
# its imports and the files it opens — not by where it happens to sit.
CLASSIFICATION = {
    "lab": "LAB", "install": "LAB", "nodes": "LAB", "topology": "LAB",
    "observe": "DATA_COLLECTION", "collect": "DATA_COLLECTION",
    "collection": "DATA_COLLECTION", "evidence": "DATA_COLLECTION",
    "extract": "PARSER",
    "correlate": "CORRELATION",
    "events": "ANALYSIS", "dataset": "ANALYSIS", "analysis": "ANALYSIS",
    "metrics": "METRIC", "performance": "METRIC",
    "qualify": "VALIDATION", "expect": "VALIDATION", "policy": "VALIDATION",
    "represent": "VALIDATION", "capture_plan": "VALIDATION",
    "excel": "REPORTING", "report": "REPORTING", "runlog": "UTILITY",
    "figures": "PLOTTING", "graphs": "PLOTTING",
    "runner": "LAB", "pipeline": "LAB", "run": "LAB",
}

_HARDCODED_PATH = re.compile(r"[\"'](/home/[^\"']+|/tmp/[^\"']+)[\"']")
_BROAD_EXCEPT = re.compile(r"except\s+Exception[^\n]*:\s*(?:\n\s*(?:pass|continue)\b)")


def _classify(path: Path) -> str:
    stem = path.stem
    for key, label in CLASSIFICATION.items():
        if stem == key:
            return label
    if "tests" in path.parts or stem.startswith("test_"):
        return "TEST"
    for key, label in CLASSIFICATION.items():
        if key in stem:
            return label
    return "UTILITY"


def _module_name(path: Path) -> str | None:
    try:
        relative = path.relative_to(REPO_ROOT / "src")
    except ValueError:
        return None
    name = str(relative.with_suffix("")).replace("/", ".")
    return name[: -len(".__init__")] if name.endswith(".__init__") else name


def _files_touched(tree: ast.AST) -> dict[str, list[str]]:
    """String literals that look like the files a module reads or writes."""
    reads, writes = set(), set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            value = node.value
            if re.search(r"\.(jsonl|json|yaml|yml|csv|xlsx|pcap|png|md|txt|sha256)$", value):
                reads.add(value)
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            name = getattr(func, "attr", getattr(func, "id", ""))
            if name in {"write_text", "write_bytes", "to_excel", "savefig",
                        "write_json", "write_yaml", "write_manifest"}:
                for argument in ast.walk(node):
                    if isinstance(argument, ast.Constant) and isinstance(argument.value, str):
                        writes.add(argument.value)
    return {"referenced_files": sorted(reads), "written_literals": sorted(writes)}


def build_inventory(context: Context) -> list[dict[str, Any]]:
    inventory: list[dict[str, Any]] = []
    all_source = "\n".join(
        p.read_text(errors="replace") for p in context.source_files
    )
    for path in context.source_files:
        text = path.read_text(errors="replace")
        relative = str(path.relative_to(REPO_ROOT))
        entry: dict[str, Any] = {
            "filename": relative,
            "module": _module_name(path),
            "classification": _classify(path),
            "lines": text.count("\n") + 1,
            "docstring": None,
            "imports": [],
            "hardcoded_paths": sorted(set(_HARDCODED_PATH.findall(text))),
            "broad_except_swallow": len(_BROAD_EXCEPT.findall(text)),
            "syntax_ok": True,
            "syntax_error": None,
            "import_ok": None,
            "import_error": None,
            "referenced_by": [],
            "entry_point": "__main__" in text and "def main(" in text,
        }
        try:
            tree = ast.parse(text)
        except SyntaxError as error:
            entry["syntax_ok"] = False
            entry["syntax_error"] = f"{error.msg} (line {error.lineno})"
            inventory.append(entry)
            continue
        entry["docstring"] = (ast.get_docstring(tree) or "").split("\n")[0] or None
        entry.update(_files_touched(tree))
        imports = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imports.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imports.add(node.module)
        entry["imports"] = sorted(imports)

        module = entry["module"]
        if module:
            # A module nothing imports and that is not an entry point is dead
            # weight; the registry forbids competing analytical paths, so this
            # matters more here than in ordinary code.
            short = module.rsplit(".", 1)[-1]
            # Also recognise `from <package> import <name>`, which is how the
            # core modules are imported (`from srv6obs.core import direction`).
            package = module.rsplit(".", 1)[0] if "." in module else ""
            alternatives = [
                rf"from\s+{re.escape(module)}\b",
                rf"import\s+{re.escape(module)}\b",
                rf"from\s+srv6obs\s+import\s+[^\n]*\b{re.escape(short)}\b",
            ]
            if package:
                alternatives.append(
                    rf"from\s+{re.escape(package)}\s+import\s+[^\n]*\b{re.escape(short)}\b")
            pattern = re.compile("|".join(f"(?:{a})" for a in alternatives))
            references = [
                str(p.relative_to(REPO_ROOT))
                for p in context.source_files
                if p != path and pattern.search(p.read_text(errors="replace"))
            ]
            entry["referenced_by"] = references
            entry["orphan"] = not references and not entry["entry_point"]
        else:
            entry["orphan"] = False
        inventory.append(entry)

    # Import health, in a subprocess so a module with import-time side effects
    # (there is at least one) cannot corrupt this process.
    for entry in inventory:
        module = entry["module"]
        if not module or not entry["syntax_ok"]:
            continue
        completed = subprocess.run(
            [sys.executable, "-c", f"import {module}"],
            cwd=REPO_ROOT, capture_output=True, text=True,
            env={"PYTHONPATH": str(REPO_ROOT / "src"), "PATH": "/usr/bin:/bin"},
        )
        entry["import_ok"] = completed.returncode == 0
        entry["import_error"] = (
            completed.stderr.strip().splitlines()[-1] if completed.returncode else None
        )
    return inventory


def run(context: Context) -> tuple[list[Finding], list[dict[str, Any]]]:
    inventory = build_inventory(context)
    findings: list[Finding] = []

    broken_syntax = [e for e in inventory if not e["syntax_ok"]]
    findings.append(Finding(
        rule_id="H01", area="python-health",
        rule="Every Python file parses.",
        expected="0 syntax errors",
        observed=f"{len(broken_syntax)} file(s) fail to parse",
        status="PASS" if not broken_syntax else "FAIL",
        evidence=[e["filename"] for e in broken_syntax],
    ))

    failed_import = [e for e in inventory if e["import_ok"] is False]
    findings.append(Finding(
        rule_id="H02", area="python-health",
        rule="Every module imports cleanly.",
        expected="0 import errors",
        observed=f"{len(failed_import)} module(s) fail to import",
        status="PASS" if not failed_import else "FAIL",
        evidence=[f"{e['filename']}: {e['import_error']}" for e in failed_import],
    ))

    orphans = [e for e in inventory if e.get("orphan")]
    findings.append(Finding(
        rule_id="H03", area="tool-inventory",
        rule="No unused analytical module competes with the active pipeline.",
        expected="every module is imported by something, or is an entry point",
        observed=f"{len(orphans)} orphaned module(s)",
        status="PASS" if not orphans else "WARNING",
        evidence=[e["filename"] for e in orphans],
        detail={"orphans": [e["filename"] for e in orphans]},
    ))

    hardcoded = [e for e in inventory if e["hardcoded_paths"]]
    findings.append(Finding(
        rule_id="H04", area="python-health",
        rule="No absolute machine-specific path is embedded in a tool.",
        expected="0 hard-coded /home or /tmp paths",
        observed=f"{len(hardcoded)} file(s) contain one",
        status="PASS" if not hardcoded else "WARNING",
        evidence=[f"{e['filename']}: {e['hardcoded_paths']}" for e in hardcoded],
    ))

    swallowers = [e for e in inventory if e["broad_except_swallow"]]
    findings.append(Finding(
        rule_id="H05", area="python-health",
        rule="No tool swallows an exception into pass/continue (registry G04, RULE 9).",
        expected="0 silent exception swallows",
        observed=f"{sum(e['broad_except_swallow'] for e in swallowers)} occurrence(s) "
                 f"in {len(swallowers)} file(s)",
        status="PASS" if not swallowers else "FAIL",
        evidence=[f"{e['filename']} x{e['broad_except_swallow']}" for e in swallowers],
    ))

    # Duplicate analytical implementations: the same helper defined more than
    # once across the tree is a competing definition of a research metric.
    definitions: dict[str, list[str]] = {}
    for path in context.source_files:
        try:
            tree = ast.parse(path.read_text(errors="replace"))
        except SyntaxError:
            continue
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                definitions.setdefault(node.name, []).append(
                    str(path.relative_to(REPO_ROOT))
                )
    duplicated = {
        name: files for name, files in definitions.items()
        if len(files) > 1 and not name.startswith("test_") and name not in {"main", "run"}
    }
    metric_duplicates = {
        name: files for name, files in duplicated.items()
        # Metric and verdict helpers only. Orchestration functions that share a
        # name across experiments (do_analyse, do_validate) are not competing
        # definitions of a research quantity.
        if any(token in name for token in ("ptd", "stc", "verify", "density",
                                           "metric", "stats", "_compute"))
    }
    findings.append(Finding(
        rule_id="H06", area="tool-inventory",
        rule="A research metric has exactly one implementation (registry G06).",
        expected="no metric helper defined in more than one module",
        observed=f"{len(metric_duplicates)} metric helper(s) duplicated across modules",
        status="PASS" if not metric_duplicates else "FAIL",
        evidence=[f"{name}: {files}" for name, files in sorted(metric_duplicates.items())],
        detail={"duplicates": metric_duplicates, "all_duplicated_names": duplicated},
    ))

    return findings, inventory
