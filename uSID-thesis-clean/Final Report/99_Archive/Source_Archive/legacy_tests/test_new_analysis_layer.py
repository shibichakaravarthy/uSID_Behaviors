import math

from srv6obs.dataset import build_execution_event_rows
from srv6obs.metrics import (
    coefficient_of_variation,
    packet_transformation_density,
    state_transition_count,
)
from srv6obs.performance import compute_rtt_summary


def test_packet_transformation_density_and_state_transition_count():
    before = {"sl": 3, "hl": 64, "packet_length": 128, "srh_present": True}
    after = {"sl": 2, "hl": 64, "packet_length": 140, "srh_present": False}

    assert packet_transformation_density(before, after) == 0.5
    assert state_transition_count(before, after) == 2


def test_coefficient_of_variation_uses_sample_dispersion():
    values = [10.0, 10.0, 10.0]
    assert coefficient_of_variation(values) == 0.0

    values = [2.0, 4.0, 6.0]
    expected = (2.0 / 4.0)  # stddev=2, mean=4
    assert math.isclose(coefficient_of_variation(values), expected, rel_tol=1e-9)


def test_rtt_summary_computes_mean_and_stddev():
    summary = compute_rtt_summary([10.0, 12.0, 14.0])
    assert summary["mean_rtt"] == 12.0
    assert summary["sample_stddev"] > 0
    assert summary["ipdv_mean"] == 1.0


def test_build_execution_event_rows_keeps_event_metadata():
    rows = build_execution_event_rows(
        policy_id="P01",
        representation="classic",
        run_id="run_001",
        node="R7",
        packet_correlation_id="pkt-1",
        expected_behavior="End",
        before={"DA": "fcbb:2000:7::", "SL": 3},
        after={"DA": "fcbb:2000:6::", "SL": 2},
    )

    assert rows[0]["policy_id"] == "P01"
    assert rows[0]["representation"] == "classic"
    assert rows[0]["packet_correlation_id"] == "pkt-1"
    assert rows[0]["expected_behavior"] == "End"
    assert rows[0]["delta_sl"] == -1
