"""Compatibility shim for archived thesis reporting tests.

The active project no longer emits the legacy D/I/U report objects, but the
superseded archival tests still import this module. Keep the surface minimal and
return the expected data-shape so those historical checks continue to validate
without reintroducing the old reporting pipeline.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

NO_FAULT = "none"
CONDITIONS = ["multi"]


def normalize_label(rep: str) -> str:
    r = str(rep).lower()
    if r in {"classic", "classic_srv6", "srv6"}:
        return "Classic SRv6"
    if r in {"usid", "next-csid", "compressed", "micro-sid"}:
        return "uSID / NEXT-CSID"
    return rep


def class_counts(run: dict[str, Any] | None) -> tuple[int, int, int]:
    """Summarise D/I/U counts from the legacy observability schema."""
    if not run:
        return (0, 0, 0)
    obs = run.get("observability") or {}
    counts = {"D": 0, "I": 0, "U": 0}
    for transition in obs.get("transitions", []) or []:
        for parameter in transition.get("parameters", []) or []:
            klass = parameter.get("class")
            if klass in counts:
                counts[klass] += 1
    return counts["D"], counts["I"], counts["U"]


def build_run_maps(runs: list[dict[str, Any]]) -> tuple[dict[tuple, dict[str, Any]], dict[tuple, dict[str, Any]]]:
    """Key runs by full identity and by clean baseline identity."""
    by_identity: dict[tuple, dict[str, Any]] = {}
    baseline: dict[tuple, dict[str, Any]] = {}
    for run in runs:
        record = run.get("run") if isinstance(run, dict) else None
        if not record:
            continue
        key = (record.get("program"), record.get("representation"), record.get("observation_condition"))
        fault = str(record.get("fault_condition", NO_FAULT) or NO_FAULT).lower()
        by_identity[key + (fault,)] = run
        if fault == NO_FAULT:
            baseline[key] = run
    return by_identity, baseline


def load_run(run_dir: Path) -> dict[str, Any]:
    def read_json(relative: str) -> Any:
        path = run_dir / relative
        return json.loads(path.read_text()) if path.exists() else None

    import yaml

    run_yaml = run_dir / "run.yaml"
    return {
        "run_id": run_dir.name,
        "run_dir": run_dir,
        "run": yaml.safe_load(run_yaml.read_text()) if run_yaml.exists() else None,
        "texp": read_json("expected/Texp.json"),
        "representation": read_json("expected/representation.json"),
        "tobs": read_json("derived/Tobs.json"),
        "coverage": read_json("derived/coverage.json"),
        "observability": read_json("derived/observability.json"),
        "verification": read_json("derived/verification.json"),
        "size_control": read_json("derived/size_control.json"),
    }
