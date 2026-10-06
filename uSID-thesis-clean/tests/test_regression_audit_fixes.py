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


def _exp4_event(node: str, behaviour: str, changed: int) -> dict:
    return {"node": node, "declared_behaviour": behaviour,
            "traffic_direction": "forward", "execution_order": 1,
            "changed_fields": [f"f{i}" for i in range(changed)],
            "evidence": [{"frame_sha256": f"{node}{behaviour}{changed}"}]}


def _exp4_run(tmp_path: Path, events: list[dict], frame_times: dict[str, str]) -> Path:
    run_dir = tmp_path / "exp4run"
    (run_dir / "derived").mkdir(parents=True)
    (run_dir / "raw" / "traffic").mkdir(parents=True)
    with (run_dir / "derived" / "execution_events.jsonl").open("w") as handle:
        for event in events:
            handle.write(json.dumps(event) + "\n")
    import datetime as _dt

    def _epoch(stamp: str) -> float:
        return _dt.datetime.fromisoformat(stamp.replace("Z", "+00:00")).timestamp()

    with (run_dir / "derived" / "frames.jsonl").open("w") as handle:
        for index, (sha, timestamp) in enumerate(frame_times.items(), start=1):
            handle.write(json.dumps({
                "frame_sha256": sha, "frame_timestamp": timestamp,
                "frame_timestamp_epoch": _epoch(timestamp),
                "icmpv6": {"type_name": "Echo Request", "sequence": index},
            }) + "\n")
            handle.write(json.dumps({
                "frame_sha256": sha + "-reply", "frame_timestamp": timestamp,
                "frame_timestamp_epoch": _epoch(timestamp) + 0.001,
                "icmpv6": {"type_name": "Echo Reply", "sequence": index},
            }) + "\n")
    (run_dir / "raw" / "traffic" / "traffic.json").write_text(json.dumps({
        "records": [{"start_time": "2026-01-01T00:00:00Z",
                     "stop_time": "2026-01-01T00:00:30Z",
                     "stdout": "64 bytes from x: icmp_seq=1 ttl=60 time=0.5 ms\n"}]}))
    return run_dir


def test_exp4_counts_state_transitions_and_recovery_ratio_from_real_fields(tmp_path):
    """E4.R6: STC read `state_transformations` and ERR read `behavior`; neither
    key exists on an execution event, so both were 0 in every run ever produced."""
    from srv6obs.experiments.exp4.analysis import run_exp4_analysis

    events = [_exp4_event("R7", "End.X", 5), _exp4_event("edge4", "End.DX6", 3)]
    frame_times = {"R7End.X5": "2026-01-01T00:00:05Z",
                   "edge4End.DX63": "2026-01-01T00:00:25Z"}
    run_dir = _exp4_run(tmp_path, events, frame_times)
    summary = {
        "failure_record": {"wall_clock_timestamp": "2026-01-01T00:00:10Z"},
        "restoration_record": {"wall_clock_timestamp": "2026-01-01T00:00:20Z"},
        "config": {"traffic": {"packet_rate": 0.1}},
    }
    out = run_exp4_analysis(run_dir, summary)

    assert out["stc"]["NORMAL"] == 5, "STC must count changed_fields, not a missing key"
    assert out["stc"]["RECOVERY"] == 3
    assert out["recovery_time_seconds"] == pytest.approx(10.0), (
        "T_recovery = t_recovery - t_failure must be computed and reported"
    )
    assert out["recovery_time_valid"] is True
    # Probe accounting must come from the captures, never from duration/interval.
    assert "observed in the packet captures" in out["probe_accounting_basis"]
    assert out["probes_observed"] == 2


def test_exp4_recovery_ratio_is_undefined_rather_than_zero(tmp_path):
    """G04: ERR was 0.0 whenever no behaviour was observed, which reads as a
    measured total failure to recover rather than as an absent measurement."""
    from srv6obs.experiments.exp4.analysis import run_exp4_analysis

    run_dir = _exp4_run(tmp_path, [], {})
    out = run_exp4_analysis(run_dir, {
        "failure_record": {"wall_clock_timestamp": "2026-01-01T00:00:10Z"},
        "restoration_record": {"wall_clock_timestamp": "2026-01-01T00:00:20Z"},
        "config": {"traffic": {"packet_rate": 0.1}},
    })
    assert out["execution_recovery_ratio"] is None
    for phase in ("NORMAL", "FAILURE", "RECOVERY"):
        assert out["delivery"][phase]["packet_loss_ratio"] is None, (
            "a window with no observed probe has an undefined loss ratio, not 0"
        )


def test_exp4_recovery_time_absent_when_a_timestamp_is_missing(tmp_path):
    """E4.R2: a missing failure record defaulted to the year 2099, so every run
    classified as entirely NORMAL and reported a clean, failure-free result."""
    from srv6obs.experiments.exp4.analysis import run_exp4_analysis

    run_dir = _exp4_run(tmp_path, [], {})
    out = run_exp4_analysis(run_dir, {"config": {"traffic": {"packet_rate": 0.1}}})
    assert out["recovery_time_seconds"] is None
    assert out["failure_record_present"] is False
    assert out["restoration_record_present"] is False


def test_exp4_report_narrative_follows_the_computed_path_result(tmp_path):
    """E4.R7: the report stated the forwarding changed and was reconstructed
    even when its own path_changed was False."""
    from srv6obs.experiments.exp4.report import write_exp4_report

    def _window(sent, received):
        return {"observed_sent": sent, "observed_received": received,
                "observed_lost": sent - received,
                "packet_loss_ratio": (sent - received) / sent if sent else None,
                "packet_delivery_ratio": received / sent if sent else None,
                "rtt_ms": {"mean": 0.5}}

    base = {
        "summary": {"representation": "usid", "config": {"topology": {}}},
        "delivery": {"NORMAL": _window(10, 10), "FAILURE": _window(10, 5),
                     "RECOVERY": _window(10, 10)},
        "probe_accounting_basis": "observed in the packet captures",
        "probes_observed": 30,
        "paths": {"NORMAL": ["a"], "FAILURE": ["a"], "RECOVERY": ["a"]},
        "stc": {"NORMAL": 1, "FAILURE": 2, "RECOVERY": 3},
        "execution_recovery_ratio": None, "recovery_time_seconds": None,
        "verification": "NO_OBSERVED_PATH_CHANGE",
        "path_changed": False, "path_restored": True,
    }
    run_dir = tmp_path / "r"
    run_dir.mkdir()
    write_exp4_report(run_dir, base)
    text = (run_dir / "reports" / "EXP4_Report.md").read_text()
    assert "did NOT differ during the failure window" in text
    assert "was successfully reconstructed" not in text
    # An unrecorded failure window is stated as unrecorded, and the measured
    # time to first delivery after restoration is stated as not establishable
    # when no probe completed. Neither is printed as a number.
    assert "NOT RECORDED" in text
    assert "NOT ESTABLISHABLE FROM AVAILABLE DATA" in text
    assert "UNDEFINED" in text
    # t_restore - t_failure must never be labelled a recovery time: it is the
    # experiment's own failure_duration setting, not a measurement.
    assert "T_recovery" not in text
    assert "input to the experiment, not a measurement" in text


# ---------------------------------------------------------------------------
# E1.R5 — completeness figures that were never counted
# ---------------------------------------------------------------------------

def test_exp1_completeness_counts_packet_length_and_srh_size(tmp_path):
    """E1.R5: packet_length and srh_size appeared in the published completeness
    table as '0.0% coverage (0 observed, 0 unavailable)' — a measured zero for a
    variable that was never examined."""
    from srv6obs.experiments.exp1.analysis import analyse_exp1_run

    run_dir = _write_run(tmp_path, representation="classic",
                         events=[_event(srh_size=56, packet_length=216)])
    result = analyse_exp1_run(run_dir)
    completeness = result["completeness"]
    for variable in ("transport_packet_length", "srh_size", "payload_packet_length"):
        counted = completeness[variable]
        assert counted["observed_count"] + counted["unavailable_count"] == 1, (
            f"{variable} must be counted, not published as an uncounted 0%"
        )
        assert counted["coverage_pct"] == pytest.approx(100.0)
        assert counted["counted"] is True


def test_exp1_run_without_events_is_not_reported_as_valid(tmp_path):
    """G04: a run with no reconstructed events was reported valid with STC 0,
    which reads as a measurement of zero transformation."""
    from srv6obs.experiments.exp1.analysis import analyse_exp1_run

    run_dir = _write_run(tmp_path, representation="classic", events=[])
    result = analyse_exp1_run(run_dir)
    assert result["valid"] is False
    assert "failure_reason" in result


# ---------------------------------------------------------------------------
# G09 — silent success
# ---------------------------------------------------------------------------

def test_exp5_modules_resolve_the_repository_root():
    """G09: REPO_ROOT was the module's own directory, so the analysis found no runs,
    analysed nothing and exited 0. The E5 modules now live one level deeper; every
    one of them must still resolve the repository, not its own package."""
    from srv6obs.experiments.exp5 import acquire, build, repeatability

    for module in (acquire, build, repeatability):
        assert module.REPO_ROOT == ROOT, module.__name__
    assert (acquire.REPO_ROOT / "policies").is_dir()
    assert acquire.RUNS_ROOT == ROOT / "results" / "EXP5" / "runs"
    assert repeatability.E5_ROOT == ROOT / "results" / "EXP5"


def test_exp5_build_returns_nonzero_when_there_is_nothing_to_analyse(monkeypatch):
    """G09: a tool that cannot do its job must exit non-zero, not report success."""
    from srv6obs.experiments.exp5 import build, repeatability

    monkeypatch.setattr(repeatability, "discover_corpus", lambda: [])
    assert build.build_all() == 1


def test_exp1_validate_actually_validates(capsys):
    """G08: do_validate printed READY having checked nothing at all."""
    from srv6obs.experiments.exp1 import runner

    code = runner.do_validate()
    output = capsys.readouterr().out
    assert "P01 [classic]" in output, "validation must exercise the real policies"
    assert code in (0, 1)


# ---------------------------------------------------------------------------
# E5.R2 / E5.R6 — a report that stated its own run count and controls as fixed text
# ---------------------------------------------------------------------------

def test_exp5_report_states_the_run_count_it_actually_analysed():
    """E5.R2: the report said 'Runs per condition: 10' while its own validity table
    listed 20, 19 and 10. Every number a report prints must be computed from the
    analysis it is reporting on, so a changed corpus changes the sentence."""
    from srv6obs.experiments.exp5 import build

    def condition(policy, representation, runs, d_t):
        per_run = [{"policy_id": policy, "representation": representation,
                    "run_label": f"R{i:02d}", "repetition": i,
                    "probes_generated": 100, "probes_correlated_forward": 100,
                    "capture_points": 50, "trace_match": d_t == 1.0,
                    "per_instruction": [], "rtt_summary_ms": {"mean_rtt": 24.0},
                    "observation_coverage": {"C_obs": 1.0, "C_D": 1.0, "C_I": 0.0,
                                             "C_U": 0.0, "N_req": 7}}
                   for i in range(1, runs + 1)]
        return {
            "policy_id": policy, "representation": representation, "runs": runs,
            "D_T": d_t, "TC_P": d_t, "instructions": [],
            "transition_consistency": [], "state_consistency": [],
            "observation_class_stability": [],
            "observation_coverage_pooled": {"N_req": 7 * runs, "C_D": 1.0, "C_I": 0.0,
                                            "C_U": 0.0, "C_obs": 1.0},
            "numerical_stability": {
                name: {"n": runs, "mean": 1.0, "sd": 0.0, "cv_pct": 0.0}
                for name in ("C_trace", "C_obs", "C_corr", "C_cap",
                             "bracket_completeness", "probes_correlated_forward",
                             "observed_instructions", "mean_rtt_ms")},
            "per_run": per_run,
            "runs_matching_expected_trace": round(d_t * runs),
        }

    empty = {"runs": 0}
    analysis = {
        "corpus": ([{"policy_id": "P01", "representation": "classic", "repetition": i,
                     "run_id": f"a{i}", "admitted": True,
                     "run_directory": "x"} for i in range(1, 21)]
                   + [{"policy_id": "P03", "representation": "usid", "repetition": i,
                       "run_id": f"b{i}", "admitted": True,
                       "run_directory": "y"} for i in range(1, 8)]),
        "conditions": {"P01-classic": condition("P01", "classic", 20, 1.0),
                       "P01-usid": empty, "P02-classic": empty, "P02-usid": empty,
                       "P03-classic": empty,
                       "P03-usid": condition("P03", "usid", 7, 5 / 7)},
        "representation_comparison": [],
    }
    text = build.technical_report(analysis, {})

    assert "from 27 admitted independent acquisitions" in text, (
        "the corpus size must be counted, not stated")
    assert "| P01-classic | 20 |" in text or "| P01-classic | 20 |" in text.replace(
        "  ", " "), "each condition must report its own repetition count"
    assert "1.000" in text and "0.714" in text, (
        "D_T must be computed per condition, not printed as one figure for all")
    assert "`P03-usid` (D_T = 0.714)" in text, (
        "a condition that did not fully reproduce the trace must be named, with its "
        "own measured figure")
    assert "20 of 27 repetitions" in text, (
        "the conclusion must count the repetitions that reproduced the trace")
