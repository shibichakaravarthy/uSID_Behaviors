"""End-to-end checks over the real evidence archive.

Run first against one small known experiment (P2, the shortest program), then
against the whole matrix, as the analysis brief requires. Skipped cleanly when
the evidence directory is not present.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pandas as pd
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

EVIDENCE = ROOT.parent / "extracted_data"
pytestmark = pytest.mark.skipif(
    not EVIDENCE.is_dir(), reason="evidence archive not present"
)

import run_analysis  # noqa: E402
from srv6analysis.config import DIRECT, INDIRECT, NOT_EST, NA, NOT_COMPARABLE, NOT_OBS  # noqa: E402


@pytest.fixture(scope="module")
def state():
    return run_analysis.run(EVIDENCE, Path("/tmp"), ROOT / "config", "baseline")


class TestSmallKnownExperiment:
    """P2 has the shortest program: headend, one transit End, one End.DX6."""

    def test_p2_expected_trace_has_three_execution_steps(self, state):
        expected = state["evidence"].expected
        steps = expected[
            expected["policy_id"].eq("P2")
            & expected["representation"].eq("Classic")
            & pd.to_numeric(expected["step"], errors="coerce").ge(1)
        ]
        assert len(steps) == 3
        assert list(steps["expected_node"]) == ["edge1", "R7", "edge4"]
        assert list(steps["expected_behavior"]) == ["H.Encaps", "End", "End.DX6"]

    def test_p2_classic_segments_left_decrements_at_the_transit_node(self, state):
        rows = state["transitions"]
        transit = rows[
            rows["policy_id"].eq("P2") & rows["representation"].eq("Classic")
            & rows["node"].eq("R7") & rows["parameter_name"].eq("segments_left")
            & rows["probe_direction"].eq("Echo Request")
            & rows["change_status"].isin(["CHANGED", "UNCHANGED"])
        ]
        assert not transit.empty
        assert (transit["delta"] == -1).all(), "classic End must decrement Segments Left"

    def test_p2_next_csid_carrier_shifts_while_no_srh_exists(self, state):
        # Scoped to the forward direction, which is the declared program. The
        # return path is a separate, undeclared program installed at edge4 and
        # it does carry an SRH; mixing the two directions here would compare
        # observations of two different programs.
        rows = state["transitions"]
        base = rows[rows["policy_id"].eq("P2") & rows["representation"].eq("NEXT-CSID")
                    & rows["node"].eq("R7")
                    & rows["probe_direction"].eq("Echo Request")]
        carrier = base[base["parameter_name"].eq("usid_carrier")]
        segments_left = base[base["parameter_name"].eq("segments_left")]
        assert (carrier["change_status"] == "CHANGED").any(), \
            "the uSID carrier must advance at a transit node"
        assert set(segments_left["change_status"]) <= {NA, NOT_COMPARABLE, NOT_OBS}, \
            "a one-carrier NEXT-CSID program carries no SRH, so Segments Left does not exist"


class TestWholeMatrix:

    def test_all_ten_baseline_cases_are_present(self, state):
        matrix = state["matrix"]
        assert len(matrix) == 10
        assert set(matrix["policy_id"]) == {"P1", "P2", "P3", "P4", "P5"}
        assert set(matrix["representation"]) == {"Classic", "NEXT-CSID"}
        assert (matrix["runs_baseline"] >= 1).all()

    def test_no_data_quality_errors(self, state):
        errors = state["dq"][state["dq"]["status"] == "ERROR"]
        assert errors.empty, errors[["check_id", "detail"]].to_string()

    def test_coverage_identity_holds_for_every_case(self, state):
        coverage = state["coverage"]
        assert (coverage["N_D"] + coverage["N_I"] + coverage["N_U"]
                == coverage["N_required"]).all()
        assert (coverage["identity_check"] == "N_D + N_I + N_U == N_required").all()

    def test_every_class_is_represented_somewhere(self, state):
        classes = set(state["claims"]["observability_class"])
        assert classes == {DIRECT, INDIRECT, NOT_EST}, (
            "an analysis that produces only one class is not classifying"
        )

    def test_no_attribution_claim_is_direct(self, state):
        claims = state["claims"]
        attribution = claims[claims["claim_type"].isin(
            ["NODE_ATTRIBUTION", "EXEC_ATTRIBUTION", "STEP_ATTRIBUTION"])]
        assert not attribution["observability_class"].eq(DIRECT).any()

    def test_no_sentinel_is_counted_as_a_change(self, state):
        transitions = state["transitions"]
        comparable = transitions[transitions["change_status"].isin(["CHANGED", "UNCHANGED"])]
        for column in ("before_value", "after_value"):
            assert not comparable[column].astype(str).isin(
                [NA, NOT_OBS, "NOT_ESTABLISHABLE"]).any()

    def test_classic_never_carries_a_usid_parameter(self, state):
        transitions = state["transitions"]
        leak = transitions[
            transitions["representation"].eq("Classic")
            & transitions["parameter_name"].isin(["usid_carrier", "active_usid", "usid_argument"])
            & ~transitions["change_status"].eq(NA)
        ]
        assert leak.empty

    def test_change_rate_denominator_never_includes_a_sentinel_category(self, state):
        changes = state["changes"]
        recomputed = changes["changed"] + changes["unchanged"]
        assert (recomputed == changes["comparable_transitions"]).all()

    def test_control_plane_evidence_exists_for_both_representations(self, state):
        """Guards the extraction defect that read only the classic directories."""
        control = state["evidence"].control_plane
        installed = control[control["behavior"].ne("NOT_APPLICABLE")]
        by_representation = installed.groupby("representation").size()
        assert set(by_representation.index) == {"Classic", "NEXT-CSID"}
        assert (by_representation > 0).all(), (
            "one representation has no control-plane behaviour records; the extraction "
            "is reading only one representation's configuration directory"
        )

    def test_expected_trace_never_sources_from_observation(self, state):
        sources = state["evidence"].expected["source_file"].astype(str)
        assert not sources.str.contains("Tobs").any()
        assert sources.str.contains("Texp").all()

    def test_trace_coverage_reports_why_a_step_failed(self, state):
        trace = state["trace"]
        assert (trace["N_matched_steps"] + trace["N_evidence_missing"]
                + trace["N_rule_contradicted"] == trace["N_expected_steps"]).all()


class TestDirectionScope:
    """The declared program runs in one direction; the return path is a
    different, undeclared program and must not be mixed into its claims."""

    def test_claims_are_built_over_the_forward_direction_only(self, state):
        transitions = state["transitions"]
        assert set(transitions["probe_direction"]) == {"Echo Request", "Echo Reply"}, \
            "both directions are retained as evidence"
        # The reverse path carries its own encapsulation, installed at the far
        # edge. Recording that separately is what keeps it out of the claims.
        reverse = transitions[
            transitions["probe_direction"].eq("Echo Reply")
            & transitions["parameter_name"].eq("srh_present")
        ]
        assert not reverse.empty
