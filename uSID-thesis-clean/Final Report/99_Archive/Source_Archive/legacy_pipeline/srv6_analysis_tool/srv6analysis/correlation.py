"""Stage 2 - correlation.

Two things happen here, and the difference between them is the difference
between a packet field and a claim about execution:

1. **Packet journeys.** Observations of the same packet at different points are
   joined into an ordered journey. The join key, its status and the reason are
   recorded on every row; two observations are never asserted to be the same
   packet without a stated basis.

2. **Node brackets.** A consecutive pair of observations in one journey is a
   *bracket*. The node responsible for any change between them is recovered by
   intersecting the two observation-point links against the declared topology.
   Where the two links do not share exactly one node, more than one node could
   explain the change and the bracket is marked NOT_ESTABLISHABLE rather than
   attributed to the likeliest candidate.

Node state (control plane and data plane) is attached to a bracket by node, as
*supporting* evidence. It never independently establishes that a particular
packet matched a particular entry, and the column names say so.
"""

from __future__ import annotations

import pandas as pd

from .config import NOT_ESTABLISHABLE
from .extraction import Evidence

#: The extraction records this exact phrase when the two observation-point
#: links intersect in exactly one node.
_UNIQUE_NODE_PHRASE = "declared topology: the two observation-point links share exactly one node"

BRACKET_KEYS = [
    "policy_id", "representation", "run_id", "packet_id", "node",
    "observation_step_before", "observation_step_after",
]


def build_journeys(evidence: Evidence) -> pd.DataFrame:
    """Ordered, correlated packet journeys with explicit correlation status."""
    journeys = evidence.journeys.copy()
    journeys["observation_step_num"] = pd.to_numeric(
        journeys["observation_step"], errors="coerce"
    )
    journeys = journeys.sort_values(
        ["policy_id", "representation", "run_id", "packet_id", "observation_step_num"]
    )
    journeys["correlation_status"] = journeys["correlation_confidence"].map(
        lambda c: "CORRELATED_UNIQUE" if str(c) == "unique" else "CORRELATED_AMBIGUOUS"
    )
    journeys["correlation_reason"] = journeys.apply(
        lambda r: (
            f"joined on {r['correlation_method']}; the key resolves to exactly one "
            f"packet in this run"
            if r["correlation_status"] == "CORRELATED_UNIQUE"
            else f"joined on {r['correlation_method']}; the key does not resolve uniquely"
        ),
        axis=1,
    )
    return journeys.reset_index(drop=True)


def journey_summary(journeys: pd.DataFrame) -> pd.DataFrame:
    """One row per reconstructed journey."""
    keys = ["policy_id", "representation", "run_id", "packet_id", "probe_direction"]
    grouped = journeys.groupby(keys, dropna=False)
    summary = grouped.agg(
        observation_points=("observation_step_num", "count"),
        first_node=("node", "first"),
        last_node=("node", "last"),
        node_sequence=("node", lambda s: " -> ".join(s.astype(str))),
        observation_point_sequence=("next_observation_point", lambda s: " -> ".join(s.astype(str))),
        correlation_method=("correlation_method", "first"),
        correlation_status=("correlation_status", "first"),
        correlation_reason=("correlation_reason", "first"),
        source_capture_files=("capture_file", lambda s: "; ".join(sorted(set(s.astype(str))))),
    ).reset_index()
    summary["brackets_available"] = summary["observation_points"] - 1
    return summary


def build_brackets(evidence: Evidence) -> pd.DataFrame:
    """One row per (journey, consecutive observation pair), with attribution."""
    raw = evidence.transitions_raw
    brackets = (
        raw[BRACKET_KEYS + [
            "node_attribution_method",
            "observation_point_before", "observation_point_after",
            "source_before", "source_after", "probe_direction",
            "representation_original",
        ]]
        .drop_duplicates(subset=BRACKET_KEYS)
        .copy()
    )

    unique_node = brackets["node_attribution_method"].eq(_UNIQUE_NODE_PHRASE)
    brackets["node_attribution"] = unique_node.map(
        {True: "UNIQUE", False: NOT_ESTABLISHABLE}
    )
    brackets["node_attribution_reason"] = unique_node.map({
        True: (
            "the two observation-point links intersect in exactly one node of the "
            "declared topology, so no other node can lie between them"
        ),
        False: (
            "the two observation-point links do not intersect in exactly one node; "
            "more than one node could account for the observed change"
        ),
    })
    brackets.loc[~unique_node, "node"] = NOT_ESTABLISHABLE
    return brackets.reset_index(drop=True)


def node_state_availability(evidence: Evidence) -> pd.DataFrame:
    """Per (run, node): is there control-plane and data-plane evidence?

    Attached to brackets as *supporting* evidence for execution attribution.
    """
    control = evidence.control_plane
    data = evidence.data_plane

    installed = control[control["behavior"].ne("NOT_APPLICABLE")]
    cp = installed.groupby(["run_id", "node"]).agg(
        cp_records=("behavior", "size"),
        cp_behaviours=("behavior", lambda s: "; ".join(sorted(set(s)))),
        cp_sids=("sid", lambda s: "; ".join(sorted({v for v in s if v != "NOT_APPLICABLE"}))),
        cp_source=("source_file", "first"),
    ).reset_index()

    forwarding = data[data["seg6local_action"].ne("NOT_APPLICABLE")]
    dp = forwarding.groupby(["run_id", "node"]).agg(
        dp_records=("seg6local_action", "size"),
        dp_actions=("seg6local_action", lambda s: "; ".join(sorted(set(s)))),
        dp_local_sids=("local_sid", lambda s: "; ".join(sorted({v for v in s if v != "NOT_APPLICABLE"}))),
        dp_egress=("egress_interface", lambda s: "; ".join(sorted({v for v in s if v != "NOT_APPLICABLE"}))),
        dp_fib=("fib_match", lambda s: "; ".join(sorted(set(s)))),
        dp_source=("source_file", "first"),
    ).reset_index()

    availability = cp.merge(dp, on=["run_id", "node"], how="outer")
    availability["cp_records"] = availability["cp_records"].fillna(0).astype(int)
    availability["dp_records"] = availability["dp_records"].fillna(0).astype(int)
    availability["control_plane_evidence"] = availability["cp_records"].gt(0).map({True: "yes", False: "no"})
    availability["data_plane_evidence"] = availability["dp_records"].gt(0).map({True: "yes", False: "no"})
    for column in ("cp_behaviours", "cp_sids", "dp_actions", "dp_local_sids", "dp_egress", "dp_fib",
                   "cp_source", "dp_source"):
        availability[column] = availability[column].fillna("NOT_OBSERVED")
    return availability


def attach_node_state(brackets: pd.DataFrame, availability: pd.DataFrame) -> pd.DataFrame:
    """Left-join node-state availability onto brackets.

    ``availability`` carries exactly one row per (run_id, node), which is what
    keeps this join one-to-one. Joining the raw node-state tables here instead
    would multiply every bracket by every forwarding entry at the node.
    """
    if availability.duplicated(subset=["run_id", "node"]).any():
        raise ValueError(
            "node-state availability is not unique per (run_id, node); the join "
            "would multiply bracket rows"
        )
    before = len(brackets)
    out = brackets.merge(availability, on=["run_id", "node"], how="left")
    if len(out) != before:
        raise ValueError(f"bracket join changed row count {before} -> {len(out)}")
    out["control_plane_evidence"] = out["control_plane_evidence"].fillna("no")
    out["data_plane_evidence"] = out["data_plane_evidence"].fillna("no")
    for column in ("cp_behaviours", "cp_sids", "dp_actions", "dp_local_sids",
                   "dp_egress", "dp_fib", "cp_source", "dp_source"):
        if column in out.columns:
            out[column] = out[column].fillna("NOT_OBSERVED")
    return out
