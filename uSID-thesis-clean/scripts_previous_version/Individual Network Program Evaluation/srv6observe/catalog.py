"""Behavior catalogue discovery."""

from pathlib import Path

from .lab import ROOT, load_yaml


def behavior_dirs(root: Path | None = None) -> list[Path]:
    base = Path(root) if root else ROOT / "behaviors"
    return sorted(p for p in base.iterdir()
                  if p.is_dir() and (p / "behavior.yaml").exists())


def behavior_files(root: Path | None = None) -> list[Path]:
    return [p / "behavior.yaml" for p in behavior_dirs(root)]


def load_behavior(path_or_dir) -> dict:
    path = Path(path_or_dir)
    if path.is_dir():
        path = path / "behavior.yaml"
    behavior = load_yaml(path)
    behavior["_path"] = str(path)
    behavior["_dir"] = str(path.parent)
    return behavior
