"""Core metric and statistic semantics.

These replace ``tests/test_execution_metrics.py``, which exercised
``srv6obs.metrics`` — a module nothing in the result path imported. The
formulas the test suite validates are now the formulas that produce the
results.

The central property under test is that an undefined value is reported as
undefined. The removed module returned ``0.0`` for the mean of no
observations, the standard deviation of one observation, and the coefficient
of variation of a zero mean, which makes a single run look perfectly
repeatable.
"""

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from srv6obs.core.metrics import delta, packet_transformation_density, state_transition_count
from srv6obs.core.statistics import (agreement_ratio, coefficient_of_variation, describe, mean,
                                     median, sample_stddev)
from srv6obs.experiments.exp1.five_level import packet_level


# --- statistics -------------------------------------------------------------

def test_summary_statistics_on_a_normal_sample():
    values = [10.0, 20.0, 30.0]
    assert mean(values) == 20.0
    assert median(values) == 20.0
    assert sample_stddev(values) == 10.0
    assert coefficient_of_variation(values) == 0.5


@pytest.mark.parametrize("values", [[], [5.0]])
def test_stddev_and_cv_are_undefined_without_two_observations(values):
    assert sample_stddev(values) is None
    assert coefficient_of_variation(values) is None


def test_mean_of_no_observations_is_undefined_not_zero():
    assert mean([]) is None


def test_cv_is_undefined_for_a_zero_mean():
    assert coefficient_of_variation([-1.0, 1.0]) is None


def test_identical_values_have_a_real_zero_stddev():
    """Zero here is a measurement, and must be distinguishable from undefined."""
    assert sample_stddev([7.0, 7.0, 7.0]) == 0.0
    assert coefficient_of_variation([7.0, 7.0, 7.0]) == 0.0


def test_describe_reports_undefined_fields_and_counts_exclusions():
    empty = describe([])
    assert empty["N"] == 0
    for field in ("mean", "median", "stddev", "min", "max", "range", "CV"):
        assert empty[field] is None, f"{field} must be undefined for an empty sample"

    mixed = describe([1.0, None, 3.0, float("inf")])
    assert mixed["N"] == 2 and mixed["n_excluded"] == 2
    assert mixed["mean"] == 2.0


def test_agreement_ratio_is_undefined_when_there_is_nothing_to_agree_on():
    assert agreement_ratio([]) is None
    assert agreement_ratio(["a", "a", "b", "a"]) == 0.75


# --- metrics ----------------------------------------------------------------

def test_ptd_and_stc_share_one_field_set():
    changed = ["a", "b", "c"]
    unchanged = ["d"]
    assert packet_transformation_density(changed, unchanged) == 0.75
    assert state_transition_count(changed) == 3


def test_ptd_is_undefined_when_no_field_could_be_compared():
    """Returning 0.0 would assert that nothing changed, which is not what was
    observed when nothing could be compared at all."""
    assert packet_transformation_density([], []) is None


def test_ptd_bounds():
    assert packet_transformation_density([], ["a", "b"]) == 0.0
    assert packet_transformation_density(["a", "b"], []) == 1.0


def test_delta_is_undefined_across_an_incomparable_layer():
    """A hop limit either side of an encapsulating node belongs to two
    different headers; their difference exists but means nothing."""
    assert delta(57, 62, comparable=False) is None
    assert delta(63, 62, comparable=True) == -1.0


def test_delta_is_undefined_for_non_numeric_or_absent_values():
    assert delta(None, 3) is None
    assert delta(3, None) is None
    assert delta("a", "b") is None
    assert delta(True, False) is None


def _packet_state(*, depth=1, destination="fcbb:3000:1:2::", hop_limit=63,
                  frame_length=230, srh_present=True, segments_left=1,
                  carrier=None, active=None, position=None, remaining=None):
    return {
        "encapsulation_depth": depth,
        "frame_length": frame_length,
        "transport": {
            "source_address": "fc00::1", "destination_address": destination,
            "hop_limit": hop_limit, "traffic_class": None, "flow_label": None,
            "packet_length": frame_length - 14, "payload_length": frame_length - 54,
            "next_header": 43 if srh_present else 58,
        },
        "payload": {
            "source_address": "fc00::1", "destination_address": "fc00::2",
            "hop_limit": 63, "packet_length": 104, "payload_length": 64,
            "next_header": 58,
        },
        "srh": {
            "present": srh_present,
            "size_bytes": 40 if srh_present else 0,
            "segments_left": segments_left if srh_present else None,
            "last_entry": 1 if srh_present else None,
            "segment_list": ["fcbb::1", "fcbb::2"] if srh_present else None,
        },
        "usid": {
            "carrier": carrier, "active_microsid": active,
            "microsid_position": position, "remaining_microsids": remaining,
        },
    }


def test_classic_field_metric_and_common_metric_use_declared_universes():
    before = _packet_state(segments_left=1)
    after = _packet_state(destination="fcbb:3000:2::", hop_limit=62, segments_left=0)
    row = packet_level({"state_before": before, "state_after": after}, "classic")
    assert row["field_n_comparable"] == 11
    assert row["field_n_changed"] == row["stc_field"] == 3
    assert row["ptd_rep"] == pytest.approx(3 / 11)
    assert row["common_n_comparable"] == 7
    assert row["common_n_changed"] == 2
    assert row["ptd_common"] == pytest.approx(2 / 7)


def test_usid_rep_metric_includes_named_semantic_carrier_state():
    before = _packet_state(carrier=[1, 2, 3], active=1, position=0, remaining=3)
    after = _packet_state(destination="fcbb:3000:2:3::", hop_limit=62,
                          carrier=[2, 3], active=2, position=1, remaining=2)
    row = packet_level({"state_before": before, "state_after": after}, "usid")
    assert row["field_n_comparable"] == 15
    assert row["field_n_changed"] == row["stc_field"] == 6
    assert row["ptd_rep"] == pytest.approx(6 / 15)
    assert row["ptd_common"] == pytest.approx(2 / 7)


def test_header_boundary_has_no_field_stc_but_has_structural_metrics():
    before = _packet_state(depth=0, frame_length=118, srh_present=False,
                           segments_left=None)
    after = _packet_state(depth=1, frame_length=230, srh_present=True,
                          segments_left=1)
    row = packet_level({"state_before": before, "state_after": after}, "classic")
    assert row["transformation_class"] == "STRUCTURAL_ENCAPSULATION"
    assert row["field_n_comparable"] == 0
    assert row["stc_field"] == row["STC"] == ""
    assert row["ptd_rep"] == row["PTD"] == ""
    assert row["delta_encap_depth"] == 1
    assert row["delta_packet_length"] == 112
    assert row["srh_transition"] == "CREATED"
    assert row["delta_srh_length"] == ""
    assert row["structural_n_comparable"] > 0
    assert 0 <= row["structural_density"] <= 1
    assert row["inner_preservation_established"] is True
    assert row["inner_ptd"] == 0
