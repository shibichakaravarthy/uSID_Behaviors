"""Regression tests for the defects found by research_validation.audit.

One test per fix, each naming the rule it protects. These are deliberately
written against the observable behaviour that was wrong, not against the
implementation, so a re-introduction of the defect fails here regardless of how
the code is restructured.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))


# ---------------------------------------------------------------------------
# E3.R3 — the SRH size was read from a field that does not exist
# ---------------------------------------------------------------------------


def _write_run(tmp_path: Path, *, representation: str, events: list[dict],
               with_summary_representation: bool = True) -> Path:
    run_dir = tmp_path / f"run_{representation}"
    (run_dir / "derived").mkdir(parents=True)
    (run_dir / "run.yaml").write_text(yaml.safe_dump({
        "run_id": f"P01-{representation}-run_001", "policy_id": "P01",
        "representation": representation,
    }))
    summary = {"run_id": f"P01-{representation}-run_001", "status": "complete"}
    if with_summary_representation:
        summary["events"] = {"representation": representation}
    (run_dir / "run_summary.json").write_text(json.dumps(summary))
    with (run_dir / "derived" / "execution_events.jsonl").open("w") as handle:
        for event in events:
            handle.write(json.dumps(event) + "\n")
    return run_dir


def _state(*, srh_size: int, packet_length: int, segments_left: int, hop_limit: int,
           depth: int = 1) -> dict:
    """A layer-aware packet state, in the shape srv6obs.core.packet_state emits."""
    return {
        "encapsulation_depth": depth,
        "transport": {"destination_address": "fcbb:2000:7:5::", "source_address": "fcbb:2000:11::",
                      "hop_limit": hop_limit, "payload_length": packet_length - 40,
                      "packet_length": packet_length, "next_header": 43},
        "payload": {"destination_address": "fc00:1000:1213::10",
                    "source_address": "fc00:1000:1101::10",
                    "hop_limit": 63, "payload_length": 64, "packet_length": 104,
                    "next_header": 58},
        "srh": {"present": True, "size_bytes": srh_size, "routing_type": 4,
                "segments_left": segments_left, "last_entry": 3,
                "segment_list": [], "tag": 0},
        "usid": {"carrier": None, "block": None, "active_microsid": None,
                 "remaining_microsids": None, "microsid_position": None},
        "encapsulation_overhead_bytes": packet_length - 104,
        "frame_length": packet_length + 14,
    }


def _event(*, srh_size: int, packet_length: int, changed: int = 4,
           traffic_direction: str = "forward") -> dict:
    fields = [f"f{i}" for i in range(16)]
    return {
        "event_id": "e1", "node": "R7", "declared_behaviour": "End",
        "traffic_direction": traffic_direction,
        "observed_transition": "SEGMENT_ADVANCE", "evidence_status": "CONFIRMED",
        "execution_order": 1, "packet_correlation_id": "p1",
        "changed_fields": fields[:changed], "unchanged_fields": fields[changed:],
        "state_before": _state(srh_size=srh_size, packet_length=packet_length,
                               segments_left=2, hop_limit=64),
        "state_after": _state(srh_size=srh_size, packet_length=packet_length,
                              segments_left=1, hop_limit=63),
    }


def test_exp3_reads_srh_size_not_a_nonexistent_srh_length(tmp_path):
    """E3.R3: srh_length_mean was always exactly 0.0 because `srh_length` is
    not a key the state vector carries. The extractor writes `srh_size`."""
    from srv6obs.experiments.exp3.analysis import process_run

    run_dir = _write_run(tmp_path, representation="classic",
                         events=[_event(srh_size=56, packet_length=216),
                                 _event(srh_size=40, packet_length=200)])
    result = process_run(run_dir)
    assert result["valid"]
    assert result["srh_size_bytes"]["mean"] == pytest.approx(48.0), (
        "SRH size must be read from the field the extractor writes; a mean of 0.0 "
        "here means the analysis is reading a key that does not exist"
    )
    assert result["srh_size_bytes"]["N"] > 0


def test_exp3_reads_representation_from_run_metadata(tmp_path):
    """E3.R5: the representation was read from a top-level key of
    run_summary.json that has never existed, so every run was 'unknown' and the
    two arms of the comparison were separated only by directory globbing."""
    from srv6obs.experiments.exp3.analysis import process_run

    from_summary = _write_run(tmp_path / "a", representation="usid",
                              events=[_event(srh_size=8, packet_length=120)])
    assert process_run(from_summary)["representation"] == "usid"

    from_yaml = _write_run(tmp_path / "b", representation="classic",
                           events=[_event(srh_size=56, packet_length=216)],
                           with_summary_representation=False)
    assert process_run(from_yaml)["representation"] == "classic"


def test_exp3_report_states_no_finding_the_data_does_not_support(tmp_path):
    """G08 / RULE 11: the report asserted uSID overhead reduction, logical
    equivalence and an observed SRH difference as fixed text."""
    from srv6obs.experiments.exp3.report import generate_exp3_report

    # uSID measured LARGER, no equivalence check run, no SRH observed.
    #
    # The shape below is the one `analysis.analyse_exp3_data` actually returns.
    # This test previously built `metrics.classic.count` / `packet_length` /
    # `srh_length` / `overhead_reduction`, none of which that function has ever
    # produced, so it exercised only the report's `.get(..., 0)` defaults and
    # passed while the published report stated zero runs and zero bytes over
    # evidence that measured 1200 observations per arm.
    def _pool(mean, observations):
        return {"mean": mean, "observations": observations}

    analysis = {
        "metrics": {
            "classic": {"runs": 2, "forward_events": 8,
                        "transport_packet_length": _pool(200.0, 8),
                        "encapsulation_overhead_bytes": _pool(96.0, 8),
                        "srh_size_bytes": _pool(None, 0),
                        "ptd": _pool(0.25, 8)},
            "usid": {"runs": 2, "forward_events": 8,
                     "transport_packet_length": _pool(240.0, 8),
                     "encapsulation_overhead_bytes": _pool(136.0, 8),
                     "srh_size_bytes": _pool(None, 0),
                     "ptd": _pool(0.25, 8)},
        },
        "comparison": {
            "transport_packet_length": {"classic": 200.0, "usid": 240.0,
                                        "difference": -40.0, "difference_pct": -20.0},
            "encapsulation_overhead_bytes": {"classic": 96.0, "usid": 136.0,
                                             "difference": -40.0, "difference_pct": -41.67},
            "srh_size_bytes": {"classic": None, "usid": None, "difference": None,
                               "difference_pct": None,
                               "note": "not comparable: one arm has no measurement"},
        },
    }
    output = tmp_path / "EXP3_Report.md"
    generate_exp3_report(analysis, output)
    text = output.read_text()

    assert "resulted in lower measured packet representation overhead" not in text
    assert "HIGHER under uSID" in text
    assert "NOT ESTABLISHED" in text, "equivalence must not be asserted when unchecked"
    assert "NOT OBSERVED" in text, "an SRH difference must not be claimed with no observations"
    assert "absolutely identical" not in text
    # The run counts and the measured means must reach the page. A report that
    # silently defaults them to 0 is the defect this test exists to catch.
    assert "Classic Runs Analyzed: 2" in text
    assert "200.00 bytes" in text and "240.00 bytes" in text
    # An unmeasured SRH size is printed as unmeasured, never as a measured 0.00.
    assert "**Mean Classic SRH size:** NOT MEASURED" in text
    assert "**Mean uSID SRH size:** NOT MEASURED" in text


# ---------------------------------------------------------------------------
# E4.R6 / E4.R5 — fields that do not exist, and a recovery time never computed
# ---------------------------------------------------------------------------

