import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from srv6obs.metrics import (
    coefficient_of_variation,
    field_change_indicator,
    mean,
    packet_state_delta,
    packet_transformation_density,
    sample_stddev,
    state_transition_count,
    transition_consistency,
)


def test_packet_state_delta_and_change_indicator():
    before = {"segments_left": 2, "hop_limit": 64, "packet_length": 120}
    after = {"segments_left": 1, "hop_limit": 63, "packet_length": 120}

    assert packet_state_delta(before, after, "segments_left") == -1
    assert packet_state_delta(before, after, "hop_limit") == -1
    assert field_change_indicator(before, after, "segments_left") == 1
    assert field_change_indicator(before, after, "packet_length") == 0


def test_packet_transformation_density_and_state_transition_count():
    before = {"segments_left": 2, "hop_limit": 64, "srh_size": 24, "destination": "A"}
    after = {"segments_left": 1, "hop_limit": 63, "srh_size": 24, "destination": "B"}

    assert packet_transformation_density(before, after) == 0.75
    assert state_transition_count(before, after) == 3


def test_summary_statistics_and_consistency():
    values = [10.0, 20.0, 30.0]
    assert mean(values) == 20.0
    assert sample_stddev(values) == 10.0
    assert coefficient_of_variation(values) == 0.5
    assert transition_consistency([1, 1, 0], [1, 1, 1]) == 2 / 3
