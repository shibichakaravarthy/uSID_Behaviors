"""Run-directory layout, provenance, hashing and manifest helpers.

Nothing here interprets a value. It creates the fixed on-disk layout
(``inputs/``, ``expected/``, ``installed/``, ``raw/``), copies and hashes
whatever another stage gives it, and writes the manifest. No function in this
module opens a capture, issues a lab command or classifies a result.
"""

from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path
from typing import Any

RUN_SUBDIRS = (
    "inputs",
    "expected",
    "installed",
    "raw/captures",
    "raw/node_state/pre",
    "raw/node_state/post",
    "raw/traffic",
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def new_run_dir(runs_root: Path, run_id: str) -> Path:
    """Create the fixed directory layout for one run. Fails if it exists."""
    run_dir = runs_root / run_id
    if run_dir.exists():
        raise FileExistsError(f"run directory already exists: {run_dir}")
    for subdir in RUN_SUBDIRS:
        (run_dir / subdir).mkdir(parents=True, exist_ok=False)
    return run_dir


def write_json(path: Path, obj: Any) -> str:
    """Write *obj* as indented JSON at *path* and return its sha256."""
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(obj, indent=2, sort_keys=False) + "\n"
    path.write_text(text)
    return sha256_bytes(text.encode())


def write_text(path: Path, text: str) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    if not text.endswith("\n"):
        text += "\n"
    path.write_text(text)
    return sha256_bytes(text.encode())


def write_yaml(path: Path, obj: Any) -> str:
    import yaml

    path.parent.mkdir(parents=True, exist_ok=True)
    text = yaml.safe_dump(obj, sort_keys=False)
    path.write_text(text)
    return sha256_bytes(text.encode())


def freeze_file(source: Path, inputs_dir: Path, relative_to: Path) -> dict[str, str]:
    """Copy *source* into ``inputs/`` preserving its path relative to *relative_to*.

    Returns the frozen path (relative to the run directory) and its hash, so
    stage 1 can record exactly what was declared without the working tree.
    """
    rel = source.resolve().relative_to(relative_to.resolve())
    dest = inputs_dir / rel
    dest.parent.mkdir(parents=True, exist_ok=True)
    if source.is_dir():
        shutil.copytree(source, dest, dirs_exist_ok=True)
        digest = None
    else:
        shutil.copy2(source, dest)
        digest = sha256_file(dest)
    return {"path": str(Path("inputs") / rel), "sha256": digest}


def write_manifest(run_dir: Path) -> Path:
    """Hash every file under *run_dir* (except the manifest itself)."""
    manifest_path = run_dir / "manifest.sha256"
    entries = []
    for path in sorted(run_dir.rglob("*")):
        if path.is_dir() or path == manifest_path:
            continue
        rel = path.relative_to(run_dir)
        entries.append(f"{sha256_file(path)}  {rel}")
    manifest_path.write_text("\n".join(entries) + ("\n" if entries else ""))
    return manifest_path
