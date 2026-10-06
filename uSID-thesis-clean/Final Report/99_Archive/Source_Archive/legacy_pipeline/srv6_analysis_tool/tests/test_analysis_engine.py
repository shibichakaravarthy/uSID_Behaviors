"""Tests for the corrected analysis methodology.

Each test names the defect it guards against. A test that only asserts the code
runs would not have caught any of the bugs these were written for.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pandas as pd
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from srv6analysis.config import (  # noqa: E402
    CHANGED, DIRECT, INDIRECT, NA, NOT_COMPARABLE, NOT_EST, NOT_OBS, UNCHANGED,
    AnalysisConfig, is_sentinel,
)
from srv6analysis import metrics as M  # noqa: E402
from srv6analysis import quality as Q  # noqa: E402
from srv6analysis.transition import _status  # noqa: E402


@pytest.fixture(scope="module")
def config():
    return AnalysisConfig(ROOT / "config")


# ---------------------------------------------------------------------------
# NOT_APPLICABLE handling - the defect that inflated every change rate
# ---------------------------------------------------------------------------

class TestApplicabilityBoundaries:

    def test_value_to_not_applicable_is_not_a_change(self):
        assert _status("56", NA) == NOT_COMPARABLE

    def test_not_applicable_to_value_is_not_a_change(self):
        assert _status(NA, "56") == NOT_COMPARABLE

    def test_both_absent_is_not_applicable_not_unchanged(self):
        assert _status(NA, NA) == NA

    def test_genuine_change_is_still_detected(self):
        assert _status("3", "2") == CHANGED

    def test_genuine_non_change_is_still_detected(self):
        assert _status("3", "3") == UNCHANGED

    def test_empty_and_nan_count_as_absent(self):
        assert is_sentinel("") and is_sentinel("nan") and is_sentinel(None)

    def test_only_changed_and_unchanged_are_comparable(self):
        transitions = pd.DataFrame([
            {"policy_id": "P1", "representation": "Classic", "parameter_name": "carrier",
             "change_status": status, "applicable": True}
            for status in (CHANGED, UNCHANGED, NA, NOT_OBS, NOT_COMPARABLE)
        ])
        rates = M.change_rates(transitions)
        row = rates.iloc[0]
        assert row["comparable_transitions"] == 2, "sentinels leaked into the denominator"
        assert row["change_rate_pct"] == 50.0

    def test_inapplicable_parameter_reports_no_rate_rather_than_zero(self):
        transitions = pd.DataFrame([
            {"policy_id": "P1", "representation": "Classic", "parameter_name": "usid_carrier",
             "change_status": NA, "applicable": False} for _ in range(10)
        ])
        row = M.change_rates(transitions).iloc[0]
        assert row["comparable_transitions"] == 0
        assert row["change_rate_pct"] is None or pd.isna(row["change_rate_pct"]), \
            "a parameter that does not exist must not report a 0 % change rate"
        assert row["applicability"] == NA


# ---------------------------------------------------------------------------
# Applicability matrix
# ---------------------------------------------------------------------------

class TestApplicability:

    def test_classic_has_no_usid_parameters(self, config):
        names = {p.name for p in config.applicable("Classic")}
        assert "usid_carrier" not in names
        assert "active_usid" not in names

    def test_next_csid_has_both_conventional_and_compressed(self, config):
        names = {p.name for p in config.applicable("NEXT-CSID")}
        assert {"segments_left", "usid_carrier", "active_usid"} <= names

    def test_common_parameters_exclude_representation_specific_ones(self, config):
        names = {p.name for p in config.common_parameters()}
        assert "usid_carrier" not in names
        assert "destination_address" in names


# ---------------------------------------------------------------------------
# Observability classification - the defect that made everything DIRECT
# ---------------------------------------------------------------------------

class TestObservabilityClasses:

    def test_attribution_claims_can_never_be_direct(self, config):
        for claim_id in ("NODE_ATTRIBUTION", "EXEC_ATTRIBUTION", "STEP_ATTRIBUTION"):
            assert config.claim_types[claim_id].max_class == INDIRECT, (
                f"{claim_id} must never be DIRECT: no field on the wire names the "
                "instruction that ran"
            )

    def test_execution_attribution_requires_five_evidence_sources(self, config):
        required = set(config.claim_types["EXEC_ATTRIBUTION"].required_evidence)
        assert required == {"control_plane", "data_plane", "pcap_in", "pcap_out", "topology"}

    def test_parameter_state_may_be_direct(self, config):
        assert config.claim_types["PARAM_STATE"].max_class == DIRECT

    def test_coverage_identity_holds(self):
        claims = pd.DataFrame({
            "policy_id": ["P1"] * 6, "representation": ["Classic"] * 6,
            "observability_class": [DIRECT, DIRECT, INDIRECT, INDIRECT, NOT_EST, DIRECT],
        })
        row = M.observability_coverage(claims).iloc[0]
        assert row["N_D"] + row["N_I"] + row["N_U"] == row["N_required"]
        assert row["identity_check"] == "N_D + N_I + N_U == N_required"
        assert row["C_obs_pct"] == pytest.approx(100 * 5 / 6)

    def test_coverage_rejects_a_class_outside_the_vocabulary(self):
        claims = pd.DataFrame({
            "policy_id": ["P1"], "representation": ["Classic"],
            "observability_class": ["PASS"],
        })
        with pytest.raises(ValueError):
            M.observability_coverage(claims)


# ---------------------------------------------------------------------------
# Visibility and attribution must stay apart
# ---------------------------------------------------------------------------

class TestVisibilityVersusAttribution:

    def test_a_fully_visible_parameter_can_have_unattributable_execution(self):
        claims = pd.DataFrame([
            {"policy_id": "P1", "representation": "Classic", "claim_type": "PARAM_STATE",
             "parameter": "destination_address", "observability_class": DIRECT,
             "reason": "captured"},
            {"policy_id": "P1", "representation": "Classic", "claim_type": "EXEC_ATTRIBUTION",
             "parameter": "NOT_APPLICABLE", "observability_class": NOT_EST,
             "reason": "no control-plane evidence"},
        ])
        visibility = M.parameter_visibility(claims)
        attribution = M.execution_attribution(claims)
        assert visibility.iloc[0]["visibility_pct"] == 100.0
        assert attribution.iloc[0]["attribution_pct"] == 0.0, (
            "visibility and attribution must be computed separately; a visible "
            "parameter does not imply an attributable instruction"
        )

    def test_visibility_denominator_excludes_inapplicable_parameters(self, config):
        table = M.parameter_visibility_not_applicable(config, ["P1"])
        classic_carrier = table[
            (table["representation"] == "Classic") & (table["parameter"] == "usid_carrier")
        ]
        assert len(classic_carrier) == 1
        assert classic_carrier.iloc[0]["applicable_observations"] == 0
        assert pd.isna(classic_carrier.iloc[0]["visibility_pct"])


# ---------------------------------------------------------------------------
# Declared transition rules
# ---------------------------------------------------------------------------

class TestDeclaredRules:

    def test_decrement(self):
        assert M._rule_satisfied("DECREMENT", CHANGED, "63", "62")[0] is True
        assert M._rule_satisfied("DECREMENT", CHANGED, "63", "61")[0] is False

    def test_unchanged(self):
        assert M._rule_satisfied("UNCHANGED", UNCHANGED, "a", "a")[0] is True
        assert M._rule_satisfied("UNCHANGED", CHANGED, "a", "b")[0] is False

    def test_unconstrained_never_decides(self):
        assert M._rule_satisfied("UNCONSTRAINED", CHANGED, "a", "b")[0] is None

    def test_csid_segments_left_accepts_a_carrier_shift(self):
        # Carrier advances inside the destination address; Segments Left does not move.
        assert M._rule_satisfied("CSID_SEGMENTS_LEFT", UNCHANGED, "1", "1")[0] is True

    def test_csid_segments_left_accepts_no_srh_at_all(self):
        # A one-carrier program emits no SRH, so Segments Left does not exist.
        assert M._rule_satisfied("CSID_SEGMENTS_LEFT", NA, NA, NA)[0] is True

    def test_csid_segments_left_accepts_carrier_exhaustion(self):
        # RFC 9800 4.1.1: with a zero argument the next Segment List entry is
        # loaded, and Segments Left decrements exactly as classic End would.
        assert M._rule_satisfied("CSID_SEGMENTS_LEFT", CHANGED, "1", "0")[0] is True

    def test_csid_segments_left_rejects_an_arbitrary_jump(self):
        assert M._rule_satisfied("CSID_SEGMENTS_LEFT", CHANGED, "4", "1")[0] is False

    def test_removed_accepts_the_parameter_ceasing_to_exist(self):
        assert M._rule_satisfied("REMOVED", NOT_COMPARABLE, "56", NA)[0] is True

    def test_appears_requires_a_false_to_true_transition(self):
        assert M._rule_satisfied("APPEARS", CHANGED, "false", "true")[0] is True
        assert M._rule_satisfied("APPEARS", UNCHANGED, "false", "false")[0] is False


# ---------------------------------------------------------------------------
# Trace coverage must not be circular and must state its rule
# ---------------------------------------------------------------------------

class TestTraceCoverage:

    def test_matching_rule_is_documented(self):
        assert len(M.MATCH_CRITERIA) == 6
        assert all(c.startswith("C") for c in M.MATCH_CRITERIA)

    def test_rule_mentions_node_ordering_and_state(self):
        text = " ".join(M.MATCH_CRITERIA).lower()
        for requirement in ("node", "representation", "ordering" if "ordering" in text else "later",
                            "destination address", "segments left"):
            assert requirement in text, f"the matching rule does not mention {requirement}"


# ---------------------------------------------------------------------------
# Performance must never be presented as execution evidence
# ---------------------------------------------------------------------------

class TestPerformanceSeparation:

    def test_unmeasured_metrics_are_named_not_estimated(self):
        table = M.throughput_not_measured()
        assert set(table["status"]) == {"NOT_MEASURED"}
        assert "throughput" in set(table["metric"])
        assert all("not estimated" in a for a in table["action"])


# ---------------------------------------------------------------------------
# Sanity checks must fire when they should
# ---------------------------------------------------------------------------

class TestSanityChecks:

    def _frames(self, cobs, classes):
        coverage = pd.DataFrame({
            "policy_id": ["P1", "P2"], "representation": ["Classic", "Classic"],
            "C_obs_pct": cobs, "C_D_pct": [50, 50], "C_I_pct": [50, 50], "C_U_pct": [0, 0],
        })
        claims = pd.DataFrame({"observability_class": classes})
        changes = pd.DataFrame({
            "policy_id": ["P1"], "representation": ["Classic"], "parameter": ["hop_limit"],
            "applicability": ["applicable"], "comparable_transitions": [10],
            "change_rate_pct": [50.0], "not_applicable": [0],
        })
        trace = pd.DataFrame({
            "policy_id": ["P1"], "representation": ["Classic"], "run_id": ["r1"],
            "C_trace_pct": [80.0],
        })
        attribution = pd.DataFrame({"direct_attribution": [0], "applicable_claims": [4]})
        visibility = pd.DataFrame({"visibility_pct": [100.0]})
        return coverage, visibility, attribution, changes, trace, claims

    def test_flags_c_obs_at_100_everywhere(self):
        frames = self._frames([100.0, 100.0], [DIRECT, INDIRECT])
        result = Q.sanity_checks(*frames)
        assert result.loc[result["check_id"] == "SC01", "status"].iloc[0] == "WARNING"

    def test_does_not_flag_realistic_coverage(self):
        frames = self._frames([98.4, 97.8], [DIRECT, INDIRECT, NOT_EST])
        result = Q.sanity_checks(*frames)
        assert result.loc[result["check_id"] == "SC01", "status"].iloc[0] == "PASS"

    def test_flags_all_claims_direct(self):
        frames = self._frames([98.4, 97.8], [DIRECT, DIRECT])
        result = Q.sanity_checks(*frames)
        assert result.loc[result["check_id"] == "SC03", "status"].iloc[0] == "WARNING"
        assert result.loc[result["check_id"] == "SC04", "status"].iloc[0] == "WARNING"

    def test_flags_a_direct_execution_attribution(self):
        coverage, visibility, _, changes, trace, claims = self._frames(
            [98.4, 97.8], [DIRECT, INDIRECT])
        attribution = pd.DataFrame({"direct_attribution": [3], "applicable_claims": [4]})
        result = Q.sanity_checks(coverage, visibility, attribution, changes, trace, claims)
        assert result.loc[result["check_id"] == "SC10", "status"].iloc[0] == "WARNING"
