"""Stage 4 reader for the Stage 1 Observation Plan.

This module maps declared programs to Stage 3 results; it never compares them.
"""

from dataclasses import dataclass
from pathlib import Path
from typing import Any
import yaml

from report_loader import ReportLoadError, ReportSchemaError


@dataclass(frozen=True)
class PlannedProgram:
    identifier: str
    policy: str
    intent: str
    headend: str
    behaviours: tuple
    segment_list: tuple


def load_plan(path):
    try:
        document = yaml.safe_load(path.read_text(encoding="utf-8"))
    except FileNotFoundError as error:
        raise ReportLoadError("observation plan not found: " + str(path)) from error
    except (OSError, yaml.YAMLError) as error:
        raise ReportLoadError("observation plan cannot be read: " + str(path) + " (" + str(error) + ")") from error
    if not isinstance(document, dict):
        raise ReportSchemaError("observation plan root must be a mapping: " + str(path))
    return document


def _clean_text_tuple(values):
    """Turn a list of values into a tuple of non-empty strings."""
    # Keep only the values that are "truthy" (not empty / not None), as text.
    result = []
    for value in values:
        if value:
            result.append(str(value))
    return tuple(result)


def extract_programs(document):
    raw = document.get("experiments")
    if not isinstance(raw, list):
        raise ReportSchemaError("observation plan declares no experiments")
    programs = {}
    index = 0
    for entry in raw:
        if not isinstance(entry, dict):
            index = index + 1
            continue
        # Use the declared id, or build a fallback name from the position.
        entry_id = entry.get("id")
        if entry_id:
            identifier = str(entry_id)
        else:
            identifier = "experiment-" + str(index + 1)

        # The policy block is optional; treat anything that is not a mapping as empty.
        policy_value = entry.get("policy")
        if isinstance(policy_value, dict):
            policy = policy_value
        else:
            policy = {}

        # Read the behaviours list and the segment list, keeping only real values.
        behaviours = _clean_text_tuple(entry.get("behaviours", []))
        segment_list = _clean_text_tuple(policy.get("segment_list", []))

        program = PlannedProgram(
            identifier=identifier,
            policy=str(policy.get("name") or ""),
            intent=str(policy.get("intent") or ""),
            headend=str(policy.get("headend") or ""),
            behaviours=behaviours,
            segment_list=segment_list,
        )
        programs[identifier] = program
        index = index + 1
    return programs