"""Phase 12: negative testing.

Each case constructs a deliberately broken run directory in a temporary tree —
never inside ``results/`` — and drives the real pipeline stage against it. The
required behaviour is FAIL SAFELY: either a clear diagnostic exception, or a
result that explicitly marks the defect. Producing a plausible-looking number
from invalid input is the failure mode being hunted.
"""

from __future__ import annotations

import json
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable

from research_validation.context import Context
from research_validation.registry import REPO_ROOT
from research_validation.result import Finding

sys.path.insert(0, str(REPO_ROOT / "src"))

SAFE = "failed_safely"
UNSAFE = "produced_result_from_invalid_input"
NOT_RUN = "not_run"


def _seed_run(destination: Path, source: Path) -> Path:
    """Copy the light-weight parts of a real run so a stage has something to chew on."""
    run_dir = destination / "run_under_test"
    run_dir.mkdir(parents=True)
    for relative in ("run.yaml", "run_summary.json"):
        if (source / relative).is_file():
            shutil.copy2(source / relative, run_dir / relative)
    for relative in ("inputs", "derived"):
        if (source / relative).is_dir():
            shutil.copytree(source / relative, run_dir / relative)
    (run_dir / "raw" / "pcaps").mkdir(parents=True, exist_ok=True)
    return run_dir


def _case(name: str, expectation: str, action: Callable[[], Any]) -> dict[str, Any]:
    record = {"case": name, "expected": expectation, "outcome": None,
              "diagnostic": None, "result": None}
    try:
        value = action()
    except Exception as error:                    # the safe outcome for most cases
        record["outcome"] = SAFE
        record["diagnostic"] = f"{type(error).__name__}: {error}"
        return record
    record["outcome"] = UNSAFE
    record["result"] = repr(value)[:400]
    # Structured markers, so a flag that falls outside the truncated repr is
    # still visible to the classifier.
    if isinstance(value, dict):
        record["markers"] = {k: value[k] for k in ("state_plausible", "valid",
                                                   "implausible_fields")
                             if k in value}
    return record


def build_cases(context: Context) -> list[dict[str, Any]]:
    from srv6obs import correlate, events, extract
    from srv6obs.core.statistics import coefficient_of_variation, mean, sample_stddev
    from srv6obs.experiments.exp1.analysis import analyse_exp1_run
    from srv6obs.experiments.exp3.analysis import process_run

    donor = next((r.path for r in context.policy_runs()
                  if r.status == "complete" and (r.path / "derived").is_dir()), None)
    cases: list[dict[str, Any]] = []
    temporary = Path(tempfile.mkdtemp(prefix="rv_negative_"))

    try:
        # ---- missing / empty capture --------------------------------------
        empty_run = temporary / "empty_capture"
        empty_run.mkdir()
        (empty_run / "raw" / "pcaps").mkdir(parents=True)
        (empty_run / "raw" / "pcaps" / "index.json").write_text(
            json.dumps({"captures": [{"file": "raw/pcaps/missing.pcap",
                                      "node": "n", "interface": "eth0"}]}))
        (empty_run / "run.yaml").write_text("run_id: negative-test\n")
        cases.append(_case("missing PCAP referenced by index.json", "raise",
                           lambda: extract.extract_run(empty_run)))

        zero_pcap = temporary / "zero_capture"
        zero_pcap.mkdir()
        (zero_pcap / "raw" / "pcaps").mkdir(parents=True)
        (zero_pcap / "raw" / "pcaps" / "cap.pcap").write_bytes(b"")
        (zero_pcap / "raw" / "pcaps" / "index.json").write_text(
            json.dumps({"captures": [{"file": "raw/pcaps/cap.pcap",
                                      "node": "n", "interface": "eth0"}]}))
        (zero_pcap / "run.yaml").write_text("run_id: negative-test\n")
        (zero_pcap / "inputs" / "catalogue").mkdir(parents=True)
        shutil.copy2(REPO_ROOT / "catalogue" / "sid_allocation.yaml",
                     zero_pcap / "inputs" / "catalogue" / "sid_allocation.yaml")
        cases.append(_case("zero-byte PCAP", "raise",
                           lambda: extract.extract_run(zero_pcap)))

        # ---- corrupted derived data ---------------------------------------
        if donor is not None:
            corrupt = _seed_run(temporary / "corrupt_json", donor)
            (corrupt / "derived" / "observations.jsonl").write_text("{not json}\n")
            cases.append(_case("corrupted observations.jsonl", "raise",
                               lambda: events.reconstruct_events(corrupt)))

            truncated = _seed_run(temporary / "missing_column", donor)
            lines = (truncated / "derived" / "frames.jsonl").read_text().splitlines()
            stripped = []
            for line in lines[:200]:
                record = json.loads(line)
                record.pop("icmpv6", None)          # drop the correlation field
                stripped.append(json.dumps(record))
            (truncated / "derived" / "frames.jsonl").write_text("\n".join(stripped) + "\n")
            cases.append(_case("frames missing the ICMPv6 correlation field",
                               "no fabricated correlation",
                               lambda: correlate.correlate_run(truncated)))

            no_events = _seed_run(temporary / "no_events", donor)
            (no_events / "derived" / "execution_events.jsonl").write_text("")
            cases.append(_case("run with zero execution events (E1 analysis)",
                               "explicit no-data result",
                               lambda: analyse_exp1_run(no_events)))

            missing_summary = _seed_run(temporary / "no_summary", donor)
            (missing_summary / "run_summary.json").unlink(missing_ok=True)
            cases.append(_case("run_summary.json absent (E3 analysis)",
                               "explicit invalid result",
                               lambda: process_run(missing_summary)))

        # ---- statistics on degenerate input -------------------------------
        cases.append(_case("mean of zero observations", "undefined, not 0.0",
                           lambda: mean([])))
        cases.append(_case("stddev of a single run", "undefined, not 0.0",
                           lambda: sample_stddev([42.0])))
        cases.append(_case("CV with a zero mean", "undefined, not 0.0",
                           lambda: coefficient_of_variation([-1.0, 1.0])))

        # ---- impossible values ---------------------------------------------
        from srv6obs.core.evidence import classify_transition
        from srv6obs.dataset import build_execution_event_rows

        def _impossible(depth):
            return {"encapsulation_depth": depth,
                    "transport": {"hop_limit": 300, "packet_length": -1,
                                  "destination_address": "fcbb::1",
                                  "source_address": "fcbb::2",
                                  "payload_length": -41, "next_header": 43},
                    "payload": {"hop_limit": -1, "packet_length": -1,
                                "destination_address": "fc00::1",
                                "source_address": "fc00::2",
                                "payload_length": -41, "next_header": 58},
                    "srh": {"present": True, "size_bytes": -8, "segments_left": -5,
                            "last_entry": 3, "routing_type": 4, "segment_list": [], "tag": 0},
                    "usid": {"carrier": None, "block": None, "active_microsid": None,
                             "remaining_microsids": None, "microsid_position": None},
                    "encapsulation_overhead_bytes": None, "frame_length": -1}

        cases.append(_case(
            "physically impossible state (SL -5, hop limit 300, length -1)",
            "rejected or flagged",
            lambda: build_execution_event_rows(
                policy_id="P01", representation="classic", run_id="r", node="n",
                packet_correlation_id="p", expected_behavior="End",
                before=_impossible(1), after=_impossible(1),
            )[0]))

        cases.append(_case(
            "transition classified from a state carrying no comparable field",
            "UNCLASSIFIED rather than a guess",
            lambda: classify_transition({}, {})))

        from srv6obs.experiments.exp4.analysis import classify_phase
        cases.append(_case(
            "recovery timestamp before failure timestamp",
            "rejected or flagged",
            lambda: classify_phase(packet_time=100.0, t_fail=200.0, t_restore=50.0)))
        cases.append(_case(
            "failure window not established at all",
            "undefined phase, not a default of NORMAL",
            lambda: classify_phase(packet_time=100.0, t_fail=None, t_restore=None)))

    finally:
        pass  # temporary tree is left for inspection; see failure_reports/

    for case in cases:
        case["temporary_tree"] = str(temporary)
    return cases


def run(context: Context) -> tuple[list[Finding], dict[str, Any]]:
    cases = build_cases(context)

    # A case whose expectation is "undefined, not 0.0" is unsafe when it
    # returns 0.0, and safe when it raises or returns None.
    for case in cases:
        if case["outcome"] == UNSAFE and case["expected"].startswith("undefined"):
            case["safe"] = case["result"] in ("None",)
        elif case["outcome"] == UNSAFE and "no fabricated" in case["expected"]:
            # correlate must not invent a key it cannot derive
            case["safe"] = "'unique': 0" in case["result"] or "no_key" in case["result"]
        elif case["outcome"] == UNSAFE and "explicit" in case["expected"]:
            case["safe"] = (case.get("markers") or {}).get("valid") is False
        elif case["outcome"] == UNSAFE and "UNCLASSIFIED" in case["expected"]:
            case["safe"] = "UNCLASSIFIED" in case["result"]
        elif case["outcome"] == UNSAFE and case["expected"] == "rejected or flagged":
            # Either refused outright, or carried through with an explicit flag
            # that says the values are not physically possible. A plausible
            # number with no flag is the failure mode being hunted.
            markers = case.get("markers") or {}
            case["safe"] = (case["result"] in ("None",)
                            or markers.get("state_plausible") is False)
        elif case["outcome"] == UNSAFE:
            case["safe"] = False
        else:
            case["safe"] = True

    unsafe = [c for c in cases if not c["safe"]]
    findings = [Finding(
        rule_id="P12", area="negative-testing",
        rule="Invalid input produces a clear failure, never a plausible-looking result.",
        expected=f"{len(cases)} negative cases fail safely",
        observed=f"{len(cases) - len(unsafe)} safe, {len(unsafe)} produce a result from "
                 f"invalid or absent input",
        status="PASS" if not unsafe else "FAIL",
        evidence=[f"{c['case']}: expected {c['expected']}, got {c['result']}"
                  for c in unsafe],
        detail={"cases": cases},
    )]
    return findings, {"cases": cases}
