#!/usr/bin/env python3
"""Stage 4 - input/output and defensive readers.

Stage 4 reads one document it did not write, so every accessor here assumes the
document may be wrong: a key may be absent, a mapping may be a list, a list may
be a bare string. A structural fault that makes characterization impossible is
raised; a local fault that only costs detail is logged and skipped.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import yaml

LOGGER = logging.getLogger(__name__)


class Stage4Error(Exception):
    """Base class for every error Stage 4 raises on purpose."""


class ReportLoadError(Stage4Error):
    """The verification report could not be read or parsed."""


class ReportSchemaError(Stage4Error):
    """The verification report parsed, but is not a verification report."""


class OutputError(Stage4Error):
    """An output document could not be written."""


def configure_logging(verbose: bool = False) -> None:
    """Install the stage's log format on the root logger."""
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(levelname)s %(name)s: %(message)s",
    )


def load_yaml_document(path: Path) -> dict[str, Any]:
    """Read `path` and return its root mapping.

    Raises:
        ReportLoadError: the file is missing, unreadable, or not valid YAML.
        ReportSchemaError: the file parsed but its root is not a mapping.
    """
    LOGGER.debug("reading %s", path)
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError as error:
        raise ReportLoadError(f"verification report not found: {path}") from error
    except OSError as error:
        raise ReportLoadError(f"verification report unreadable: {path} ({error})") from error
    try:
        document = yaml.safe_load(text)
    except yaml.YAMLError as error:
        raise ReportLoadError(f"verification report is not valid YAML: {path} ({error})") from error
    if document is None:
        raise ReportSchemaError(f"verification report is empty: {path}")
    if not isinstance(document, dict):
        found = type(document).__name__
        raise ReportSchemaError(f"verification report root must be a mapping, found {found}: {path}")
    return document


def write_yaml_document(path: Path, document: dict[str, Any]) -> None:
    """Serialise `document` to `path`, preserving key order.

    Raises:
        OutputError: the file could not be written.
    """
    text = yaml.safe_dump(document, sort_keys=False, default_flow_style=False, width=100)
    write_text(path, text)


def write_text(path: Path, text: str) -> None:
    """Write `text` to `path`, creating the parent directory if needed.

    Raises:
        OutputError: the file could not be written.
    """
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    except OSError as error:
        raise OutputError(f"could not write {path}: {error}") from error
    LOGGER.info("wrote %s", path)


def as_mapping(value: Any, context: str) -> dict[str, Any]:
    """Return `value` as a mapping, or an empty one if it is not."""
    if value is None:
        return {}
    if isinstance(value, dict):
        return value
    LOGGER.warning("%s: expected a mapping, found %s - ignored", context, type(value).__name__)
    return {}


def as_sequence(value: Any, context: str) -> list[Any]:
    """Return `value` as a list, or an empty one if it is not a list."""
    if value is None:
        return []
    if isinstance(value, list):
        return value
    LOGGER.warning("%s: expected a list, found %s - ignored", context, type(value).__name__)
    return []


def as_text(value: Any, context: str, default: str = "") -> str:
    """Return `value` as trimmed text, or `default` when it carries nothing."""
    if value is None:
        return default
    if isinstance(value, str):
        return value.strip() or default
    LOGGER.debug("%s: expected text, found %s - coerced", context, type(value).__name__)
    return str(value)


def text_list(value: Any, context: str) -> tuple[str, ...]:
    """Return the textual entries of `value`, skipping entries that are not text."""
    entries = []
    for index, entry in enumerate(as_sequence(value, context)):
        text = as_text(entry, f"{context}[{index}]")
        if text:
            entries.append(text)
    return tuple(entries)


def mapping_list(value: Any, context: str) -> list[dict[str, Any]]:
    """Return the mapping entries of `value`, skipping entries that are not mappings."""
    entries = []
    for index, entry in enumerate(as_sequence(value, context)):
        mapping = as_mapping(entry, f"{context}[{index}]")
        if mapping:
            entries.append(mapping)
    return entries


def relative_to(path: Path, base: Path) -> str:
    """Render `path` relative to `base` when possible, absolute otherwise."""
    try:
        return str(path.resolve().relative_to(base.resolve()))
    except (ValueError, OSError):
        return str(path)
