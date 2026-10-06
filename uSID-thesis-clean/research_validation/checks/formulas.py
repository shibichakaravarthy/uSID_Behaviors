"""Phase 9 + 12: formula validation and negative testing.

Every formula in the registry is implemented here a SECOND time, from the
registry's own expression and independently of ``srv6obs``. The repository's
implementation is then driven against this reference over normal, zero,
missing, boundary and invalid inputs. Disagreement is reported; it is never
resolved in favour of either implementation.

The reference deliberately returns ``None`` for an undefined result. The
registry (G04) forbids substituting zero for a measurement that does not
exist, so "the repo returns 0.0 where the reference returns None" is a
finding, not a rounding difference.
"""

from __future__ import annotations

import math
import sys
from pathlib import Path
from typing import Any, Callable

from research_validation.context import Context
from research_validation.registry import REPO_ROOT
from research_validation.result import Finding

sys.path.insert(0, str(REPO_ROOT / "src"))


# ---------------------------------------------------------------------------
# Reference implementations (independent of the repository)
# ---------------------------------------------------------------------------

def ref_mean(values: list[float]) -> float | None:
    return sum(values) / len(values) if values else None


def ref_sample_stddev(values: list[float]) -> float | None:
    if len(values) < 2:
        return None
    mu = sum(values) / len(values)
    return math.sqrt(sum((v - mu) ** 2 for v in values) / (len(values) - 1))


def ref_cv(values: list[float]) -> float | None:
    sd = ref_sample_stddev(values)
    mu = ref_mean(values)
    if sd is None or mu is None or mu == 0:
        return None
    return sd / abs(mu)


def ref_delta(before: Any, after: Any) -> float | None:
    if isinstance(before, bool) or isinstance(after, bool):
        return None
    if not isinstance(before, (int, float)) or not isinstance(after, (int, float)):
        return None
    return float(after) - float(before)


def ref_ptd(changed: int, observed: int) -> float | None:
    return changed / observed if observed else None


def ref_stc(per_event_changed: list[int]) -> int:
    return sum(per_event_changed)


def ref_plr(sent: int, received: int) -> float | None:
    return (sent - received) / sent if sent else None


def ref_pdr(sent: int, received: int) -> float | None:
    return received / sent if sent else None


def ref_throughput(byte_count: int, duration: float) -> float | None:
    return 8 * byte_count / duration if duration and duration > 0 else None


def ref_recovery_time(t_failure: float | None, t_recovery: float | None) -> float | None:
    if t_failure is None or t_recovery is None:
        return None
    return t_recovery - t_failure


def ref_transition_consistency(expected: list, observed: list) -> float | None:
    if not expected or not observed or len(expected) != len(observed):
        return None
    return sum(1 for a, b in zip(expected, observed) if a == b) / len(expected)


# ---------------------------------------------------------------------------
# Differential cases: (label, reference value, callable producing the repo value)
# ---------------------------------------------------------------------------

def _cases() -> list[dict[str, Any]]:
    from srv6obs.core import metrics, statistics as core_statistics

    cases: list[dict[str, Any]] = []

    def add(formula_id, name, kind, args, reference, actual):
        cases.append({
            "formula_id": formula_id, "name": name, "case": kind,
            "input": repr(args), "reference": reference, "actual": actual,
        })

    # F11 mean
    for kind, values in [("normal", [10.0, 20.0, 30.0]), ("single", [5.0]),
                         ("empty", []), ("zeros", [0.0, 0.0]),
                         ("negative", [-1.0, 1.0])]:
        add("F11", "mean", kind, values, ref_mean(values), core_statistics.mean(values))

    # F12 sample stddev
    for kind, values in [("normal", [10.0, 20.0, 30.0]), ("single", [5.0]),
                         ("empty", []), ("identical", [7.0, 7.0, 7.0])]:
        add("F12", "sample_stddev", kind, values,
            ref_sample_stddev(values), core_statistics.sample_stddev(values))

    # F13 CV
    for kind, values in [("normal", [10.0, 20.0, 30.0]), ("single", [5.0]),
                         ("empty", []), ("zero_mean", [-1.0, 1.0]),
                         ("identical", [7.0, 7.0])]:
        add("F13", "coefficient_of_variation", kind, values,
            ref_cv(values), core_statistics.coefficient_of_variation(values))

    # F01/F02/F03/F04 deltas, through the normalized-dataset builder
    from srv6obs.dataset import build_execution_event_rows

    def _state(depth, hop, length, segments, srh_size):
        return {"encapsulation_depth": depth,
                "transport": {"hop_limit": hop, "packet_length": length,
                              "destination_address": "fcbb::1", "source_address": "fcbb::2",
                              "payload_length": length - 40, "next_header": 43},
                "payload": {"hop_limit": 63, "packet_length": 104,
                            "destination_address": "fc00::1", "source_address": "fc00::2",
                            "payload_length": 64, "next_header": 58},
                "srh": {"present": srh_size > 0, "size_bytes": srh_size,
                        "segments_left": segments, "last_entry": 3, "routing_type": 4,
                        "segment_list": [], "tag": 0},
                "usid": {"carrier": None, "block": None, "active_microsid": None,
                         "remaining_microsids": None, "microsid_position": None},
                "encapsulation_overhead_bytes": (length - 104) if depth else None,
                "frame_length": length + 14}

    delta_cases = [
        # same layer: every delta is defined
        ("same_layer", _state(1, 64, 216, 3, 56), _state(1, 63, 216, 2, 56), True),
        # across an encapsulation boundary: transport deltas are NOT defined
        ("layer_boundary", _state(0, 64, 104, None, 0), _state(1, 63, 216, 3, 56), False),
    ]
    for kind, before, after, comparable in delta_cases:
        row = build_execution_event_rows(
            policy_id="X", representation="classic", run_id="r", node="n",
            packet_correlation_id="p", expected_behavior="End",
            before=before, after=after,
        )[0]
        for formula_id, field, section, key in [
            ("F01", "delta_sl", "srh", "segments_left"),
            ("F02", "delta_transport_hop_limit", "transport", "hop_limit"),
            ("F03", "delta_transport_packet_length", "transport", "packet_length"),
            ("F04", "delta_srh_size_bytes", "srh", "size_bytes"),
        ]:
            left = (before[section] or {}).get(key)
            right = (after[section] or {}).get(key)
            expected = ref_delta(left, right) if comparable else None
            add(formula_id, field, kind, (left, right), expected, row[field])

    # F05/F06 PTD and STC as the experiment modules compute them
    for kind, changed, unchanged in [
        ("normal", ["a", "b", "c"], ["d"]),
        ("none_changed", [], ["a", "b"]),
        ("all_changed", ["a", "b"], []),
        ("no_fields", [], []),
    ]:
        add("F05", "packet_transformation_density", kind, (changed, unchanged),
            ref_ptd(len(changed), len(changed) + len(unchanged)),
            metrics.packet_transformation_density(changed, unchanged))

    # F06 STC must count the same field set PTD divides by.
    add("F06", "state_transition_count", "shares_ptd_field_set", (["a", "b", "c"],),
        3, metrics.state_transition_count(["a", "b", "c"]))

    # F14 transition consistency
    for kind, expected, observed in [
        ("normal", [1, 1, 0], [1, 1, 1]),
        ("unequal_length", [1, 1], [1, 1, 1]),
        ("empty", [], []),
        ("identical", [1, 2], [1, 2]),
    ]:
        add("F14", "transition_consistency", kind, (expected, observed),
            ref_transition_consistency(expected, observed),
            core_statistics.agreement_ratio(
                [a == b for a, b in zip(expected, observed)]
            ) if expected and observed and len(expected) == len(observed) else None)

    return cases


# ---------------------------------------------------------------------------
# Formulas the registry requires but which no module implements
# ---------------------------------------------------------------------------

def _missing_implementations(context: Context) -> list[dict[str, str]]:
    corpus = "\n".join(p.read_text(errors="replace") for p in context.source_files)
    wanted = {
        "F07": ("packet_loss_ratio", ["loss_fraction", "packet_loss", "plr"]),
        "F08": ("packet_delivery_ratio", ["delivery_ratio", "pdr"]),
        "F09": ("throughput", ["throughput"]),
        "F10": ("recovery_time", ["recovery_time", "t_recovery", "recovery_seconds"]),
    }
    lowered = corpus.lower()
    missing = []
    for formula_id, (name, tokens) in wanted.items():
        if not any(token in lowered for token in tokens):
            missing.append({"formula_id": formula_id, "name": name})
    return missing


def run(context: Context) -> tuple[list[Finding], dict[str, Any]]:
    cases = _cases()
    disagreements = [
        c for c in cases
        if not (
            c["reference"] == c["actual"]
            or (isinstance(c["reference"], float) and isinstance(c["actual"], float)
                and math.isclose(c["reference"], c["actual"], rel_tol=1e-12))
        )
    ]
    zero_for_undefined = [
        c for c in disagreements if c["reference"] is None and c["actual"] in (0, 0.0)
    ]
    other = [c for c in disagreements if c not in zero_for_undefined]

    findings = [Finding(
        rule_id="F00", area="formulas",
        rule="Every registry formula agrees with an independent reference implementation.",
        expected=f"{len(cases)} differential cases agree",
        observed=f"{len(cases) - len(disagreements)} agree, {len(disagreements)} disagree",
        status="PASS" if not disagreements else "FAIL",
        evidence=[f"{c['formula_id']} {c['name']} [{c['case']}] {c['input']}: "
                  f"reference={c['reference']} implementation={c['actual']}"
                  for c in disagreements],
        detail={"cases": cases},
    ), Finding(
        rule_id="G04", area="formulas",
        rule="Missing or undefined measurements are never silently returned as zero.",
        expected="an undefined result is reported as undefined",
        observed=f"{len(zero_for_undefined)} case(s) return 0 where the value is undefined",
        status="PASS" if not zero_for_undefined else "FAIL",
        evidence=[f"{c['formula_id']} {c['name']} [{c['case']}] {c['input']} -> 0"
                  for c in zero_for_undefined],
    ), Finding(
        rule_id="F0X", area="formulas",
        rule="Numerical results match the registry expression.",
        expected="no non-zero-substitution disagreement",
        observed=f"{len(other)} numerical disagreement(s)",
        status="PASS" if not other else "FAIL",
        evidence=[f"{c['formula_id']} {c['name']} [{c['case']}] {c['input']}: "
                  f"reference={c['reference']} implementation={c['actual']}" for c in other],
    )]

    missing = _missing_implementations(context)
    findings.append(Finding(
        rule_id="F0M", area="formulas",
        rule="Every formula the registry declares has an implementation.",
        expected="all 14 registry formulas implemented somewhere in the pipeline",
        observed=f"{len(missing)} registry formula(s) have no implementation",
        status="PASS" if not missing else "FAIL",
        evidence=[f"{m['formula_id']} {m['name']}" for m in missing],
    ))

    # X03: PTD and STC must share a denominator/field set.
    corpus = "\n".join(p.read_text(errors="replace") for p in context.source_files)
    local_definitions = corpus.count("def _compute_ptd(")
    findings.append(Finding(
        rule_id="X03", area="formulas",
        rule="STC counts the same field set that PTD divides by, from one definition.",
        expected="one implementation of PTD/STC, shared by every experiment",
        observed=(f"{local_definitions} local re-implementation(s) of PTD remain alongside "
                  "srv6obs.core.metrics" if local_definitions else
                  "PTD and STC are defined once in srv6obs.core.metrics and shared"),
        status="FAIL" if local_definitions else "PASS",
        evidence=["src/srv6obs/core/metrics.py"],
    ))

    return findings, {"cases": cases, "disagreements": disagreements, "missing": missing}
