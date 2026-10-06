"""Stage 1 - extraction.

Loads the derived evidence CSVs and normalises them. It does not read the
``runs/`` evidence tree directly: that decoding is done once, by
``extraction_scripts/``, which writes the immutable CSVs this stage consumes.
Every row keeps its ``source_file`` and record reference so that any number in
the workbook resolves back to a capture file and frame number.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import pandas as pd

from .config import FORWARD_TOKEN, REVERSE_TOKEN, normalise_representation

DATASETS = (
    "experiment_inventory",
    "run_metadata",
    "policy_definition",
    "policy_expected",
    "control_plane",
    "data_plane",
    "packet_capture",
    "packet_journey",
    "state_transition_raw",
    "performance_support",
)

#: Datasets that must carry a normalised representation column.
_REPRESENTATION_DATASETS = frozenset(DATASETS)


class ExtractionError(RuntimeError):
    """The evidence directory cannot supply what the analysis requires."""


@dataclass
class Evidence:
    """The complete, normalised evidence set for one analysis run."""

    inventory: pd.DataFrame
    runs: pd.DataFrame
    policies: pd.DataFrame
    expected: pd.DataFrame
    control_plane: pd.DataFrame
    data_plane: pd.DataFrame
    packets: pd.DataFrame
    journeys: pd.DataFrame
    transitions_raw: pd.DataFrame
    performance: pd.DataFrame
    source_dir: Path

    def dataset(self, name: str) -> pd.DataFrame:
        return getattr(self, {
            "experiment_inventory": "inventory",
            "run_metadata": "runs",
            "policy_definition": "policies",
            "policy_expected": "expected",
            "control_plane": "control_plane",
            "data_plane": "data_plane",
            "packet_capture": "packets",
            "packet_journey": "journeys",
            "state_transition_raw": "transitions_raw",
            "performance_support": "performance",
        }[name])


def _direction_of(packet_id: pd.Series) -> pd.Series:
    """Forward (declared program) or reverse (undeclared return path).

    The packet identifier is ``<icmp type>|<id>|<seq>|<src>|<dst>``; the leading
    field states which direction the probe was travelling.
    """
    head = packet_id.astype(str).str.split("|").str[0]
    return head.where(head.isin([FORWARD_TOKEN, REVERSE_TOKEN]), "NOT_APPLICABLE")


def _normalise(df: pd.DataFrame, name: str) -> pd.DataFrame:
    out = df.copy()
    if "representation" in out.columns:
        out["representation"] = out["representation"].map(normalise_representation)
    if "packet_id" in out.columns:
        out["probe_direction"] = _direction_of(out["packet_id"])
    out["dataset"] = name
    return out


def extract(evidence_dir: str | Path) -> Evidence:
    """Load and normalise every evidence CSV."""
    path = Path(evidence_dir)
    if not path.is_dir():
        raise ExtractionError(f"evidence directory does not exist: {path}")

    frames: dict[str, pd.DataFrame] = {}
    for name in DATASETS:
        csv_path = path / f"{name}.csv"
        if not csv_path.exists():
            raise ExtractionError(
                f"required dataset {name}.csv is absent from {path}. "
                "Run extraction_scripts/ against runs/ first."
            )
        frames[name] = _normalise(
            pd.read_csv(csv_path, low_memory=False, dtype=str, keep_default_na=False),
            name,
        )

    numeric = {
        "packet_capture": [
            "hop_limit", "packet_length", "payload_length", "segments_left",
            "srh_length", "frame_length_on_wire", "timestamp_epoch",
        ],
        "packet_journey": ["observation_step", "hop_limit", "packet_length", "observation_count"],
        "policy_expected": ["step"],
        "state_transition_raw": ["observation_step_before", "observation_step_after"],
        "performance_support": ["value"],
        "run_metadata": ["packet_count_sent", "packet_count_received", "duration"],
    }
    for dataset, columns in numeric.items():
        df = frames[dataset]
        for column in columns:
            if column in df.columns:
                df[column + "_num"] = pd.to_numeric(df[column], errors="coerce")

    return Evidence(
        inventory=frames["experiment_inventory"],
        runs=frames["run_metadata"],
        policies=frames["policy_definition"],
        expected=frames["policy_expected"],
        control_plane=frames["control_plane"],
        data_plane=frames["data_plane"],
        packets=frames["packet_capture"],
        journeys=frames["packet_journey"],
        transitions_raw=frames["state_transition_raw"],
        performance=frames["performance_support"],
        source_dir=path,
    )


def detect_experiment_matrix(evidence: Evidence) -> pd.DataFrame:
    """The experiment matrix actually present, never the one assumed.

    The intended grid is five policies by two representations, but the analysis
    reports what the archive contains and marks anything absent.
    """
    runs = evidence.runs
    rows = []
    for (policy, representation), group in runs.groupby(["policy_id", "representation"]):
        baseline = group[group["fault_condition"] == "none"]
        rows.append({
            "policy_id": policy,
            "representation": representation,
            "representation_original": group["representation_original"].iloc[0],
            "runs_total": len(group),
            "runs_baseline": len(baseline),
            "runs_fault": len(group) - len(baseline),
            "run_ids_baseline": "; ".join(sorted(baseline["run_id"])),
            "run_ids_fault": "; ".join(sorted(group.loc[group["fault_condition"] != "none", "run_id"])),
            "observation_conditions": "; ".join(sorted(group["observation_condition"].unique())),
            "present": "yes",
        })
    matrix = pd.DataFrame(rows).sort_values(["policy_id", "representation"])
    return matrix.reset_index(drop=True)
