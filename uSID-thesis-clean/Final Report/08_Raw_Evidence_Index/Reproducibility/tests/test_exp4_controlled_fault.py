"""Synthetic software tests only; these fixtures are never experimental data."""

import json
import hashlib

from srv6obs import runlog
from srv6obs.evidence import write_manifest
from srv6obs.experiments.exp4.analysis import (
    BOUNDARY, FAULT, LINK_ONLY, NORMAL, RECOVERY, classify, execution_boundary,
    program_steps, recovery_evidence,
)


def _timeline():
    return {
        "window_open_epoch": 0.0, "window_close_epoch": 40.0,
        "t_failure_epoch": 10.1, "t_link_restored_epoch": 20.1,
        "t_restore_epoch": 30.1,
        "t_failure": {"epoch_before": 10.0, "epoch_after": 10.1},
        "t_link_restored": {"epoch_before": 20.0, "epoch_after": 20.1},
        "t_restore": {"epoch_before": 30.0, "epoch_after": 30.1,
                      "state_after_event": {"local_sid_installed": True}},
    }


def test_four_phase_classification_excludes_command_intervals():
    timeline = _timeline()
    assert classify(5, timeline) == NORMAL
    assert classify(10.05, timeline) == BOUNDARY
    assert classify(15, timeline) == FAULT
    assert classify(25, timeline) == LINK_ONLY
    assert classify(35, timeline) == RECOVERY


def test_program_extraction_preserves_declared_order(tmp_path):
    policy_dir = tmp_path / "inputs" / "policies"
    policy_dir.mkdir(parents=True)
    (policy_dir / "P01.yaml").write_text(
        "headend: edge1\nbehaviours:\n"
        "  - {node: R4, behaviour: End.X}\n"
        "  - {node: R7, behaviour: End.X}\n"
        "  - {node: edge4, behaviour: End.DX6}\n")
    assert [step["instruction"] for step in program_steps(tmp_path)] == [
        "I0:H.Encaps@edge1", "I1:End.X@R4", "I2:End.X@R7",
        "I3:End.DX6@edge4"]


def test_boundary_is_common_prefix_and_zero_depth_is_representable():
    baseline = ["I0:A@n0", "I1:B@n1", "I2:C@n2"]
    executions = {
        "p1": {"phase": FAULT, "sent_epoch": 12, "executed": {}, "arrivals": {}},
        "p2": {"phase": FAULT, "sent_epoch": 13,
               "executed": {baseline[0]: {}}, "arrivals": {}},
    }
    capture = {"downstream_observation_operational_during_fault": True}
    result = execution_boundary(executions, FAULT, baseline, capture)
    assert result["first_divergent_instruction"] == baseline[0]
    assert result["last_established_instruction"] == "NOT_OBSERVED"


def _state(destination, active, segments_left=1):
    return {"transport": {"destination_address": destination, "hop_limit": 60},
            "srh": {"present": True, "segments_left": segments_left,
                    "last_entry": 0, "segment_list": ["end"]},
            "usid": {"carrier": [active, "0000"], "active_microsid": active,
                     "microsid_position": 2}}


def _probe(sequence, phase, delivered=True, changed=False):
    instructions = ["I0:H@e", "I1:End.X@r"]
    before = _state("fcbb::1", "0001")
    after = _state("fcbb::2" if not changed else "fcbb::9", "0002")
    executed = {instruction: {"observed_transition": "CARRIER_ADVANCE",
                              "state_before": before, "state_after": after}
                for instruction in instructions}
    return {"packet_id": f"p{sequence}", "sequence": sequence,
            "sent_epoch": 31.0 + sequence / 10, "phase": phase,
            "delivered": delivered, "signature_key": " -> ".join(instructions),
            "executed": executed, "first_missing_instruction": None,
            "last_established_instruction": instructions[-1],
            "C_baseline_declared": 1.0}


def test_recovery_requires_delivery_state_equivalence_and_q_consecutive():
    executions = {"normal": _probe(0, NORMAL)}
    executions["normal"]["sent_epoch"] = 5
    executions.update({f"r{i}": _probe(i, RECOVERY, delivered=(i != 1))
                       for i in range(1, 7)})
    baseline = {"signature_key": "I0:H@e -> I1:End.X@r",
                "expected_program": ["I0:H@e", "I1:End.X@r"]}
    result = recovery_evidence(executions, _timeline(), baseline, q=3)
    assert result["recovered"] is True
    assert result["recovery_point_sequence"] == 2


def test_next_csid_progress_does_not_require_segments_left_decrement():
    executions = {"normal": _probe(0, NORMAL),
                  **{f"r{i}": _probe(i, RECOVERY) for i in range(1, 4)}}
    executions["normal"]["sent_epoch"] = 5
    baseline = {"signature_key": "I0:H@e -> I1:End.X@r",
                "expected_program": ["I0:H@e", "I1:End.X@r"]}
    result = recovery_evidence(executions, _timeline(), baseline, q=3)
    assert result["recovered"] is True
    assert all(row["packet_state_baseline_equivalent"] for row in result["rows"])


def test_experiment_log_is_flushed_before_integrity_manifest(tmp_path):
    log_path = tmp_path / "experiment.log"
    runlog.start(log_path=log_path, verbose=False)
    runlog.step("final acquisition record")
    runlog.flush()
    manifest = write_manifest(tmp_path)
    expected = next(line.split("  ", 1)[0] for line in manifest.read_text().splitlines()
                    if line.endswith("  experiment.log"))
    assert hashlib.sha256(log_path.read_bytes()).hexdigest() == expected
    runlog.start(log_path=None, verbose=False)
