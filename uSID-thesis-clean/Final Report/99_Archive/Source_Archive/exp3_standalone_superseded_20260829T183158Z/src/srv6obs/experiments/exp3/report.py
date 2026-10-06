from __future__ import annotations
from pathlib import Path
from typing import Any


def _n(value: Any, digits: int = 2, unit: str = "") -> str:
    """A number, or an explicit statement that it was not measured.

    A missing measurement formatted as ``0.00`` is indistinguishable from a
    measured zero, and this report previously printed a full page of them
    because it read keys the analysis does not emit. Absent is printed as
    absent.
    """
    if value is None:
        return "NOT MEASURED"
    return f"{value:.{digits}f}{unit}"


def _arm(metrics: dict[str, Any], name: str) -> dict[str, Any]:
    return (metrics or {}).get(name) or {}


def _mean(arm: dict[str, Any], field: str) -> Any:
    return (arm.get(field) or {}).get("mean")


def _observations(arm: dict[str, Any], field: str) -> Any:
    return (arm.get(field) or {}).get("observations")


def generate_exp3_report(analysis_data: dict[str, Any], output_path: Path) -> None:
    """Generates the Master Markdown Report for Experiment 3.

    Every statement below is derived from ``analysis_data``. The template holds
    no finding of its own: an assertion that is printed whatever the numbers say
    is not a result, and this report previously carried several.

    The field names below are the ones ``analysis.analyse_exp3_data`` actually
    produces. They used to be a different set entirely -- ``metrics.classic.count``,
    ``srh_length``, ``overhead_reduction`` -- none of which that function has ever
    emitted, so every ``.get(..., 0)`` default fired and the report stated zero
    runs, zero bytes and zero PTD over evidence that measured all three.
    """
    metrics = analysis_data.get("metrics", {})
    mc, mu = _arm(metrics, "classic"), _arm(metrics, "usid")
    comparison = analysis_data.get("comparison", {})

    classic_count, usid_count = mc.get("runs", 0), mu.get("runs", 0)
    classic_events, usid_events = mc.get("forward_events", 0), mu.get("forward_events", 0)

    classic_srh, usid_srh = _mean(mc, "srh_size_bytes"), _mean(mu, "srh_size_bytes")
    classic_len, usid_len = _mean(mc, "transport_packet_length"), _mean(mu, "transport_packet_length")
    classic_ptd, usid_ptd = _mean(mc, "ptd"), _mean(mu, "ptd")
    classic_ovh, usid_ovh = (_mean(mc, "encapsulation_overhead_bytes"),
                             _mean(mu, "encapsulation_overhead_bytes"))

    length_diff = (comparison.get("transport_packet_length") or {})
    overhead_diff = (comparison.get("encapsulation_overhead_bytes") or {})
    srh_diff = (comparison.get("srh_size_bytes") or {})

    equivalence = analysis_data.get("equivalence")
    if equivalence is None:
        equivalence_text = (
            "NOT ESTABLISHED — no logical-equivalence check was run for this analysis, "
            "so the controlled-comparison premise is unverified."
        )
    else:
        equivalence_text = (
            f"{equivalence.get('status', 'UNKNOWN')} — "
            + "; ".join(equivalence.get("reasons", []))
            + ". This compares the two DECLARED programs; it is a statement about the "
              "policy encoding, not an observation of the packets."
        )

    reduction = length_diff.get("difference")
    reduction_pct = length_diff.get("difference_pct")
    if not classic_count or not usid_count:
        overhead_text = (
            f"NOT COMPARABLE — {classic_count} Classic run(s) and {usid_count} uSID run(s) "
            "were analysed. An overhead comparison needs both arms."
        )
    elif reduction is None:
        overhead_text = (
            "NOT COMPUTED — no packet-length difference was derived: "
            + (length_diff.get("note") or "one arm has no measurement.")
        )
    elif reduction > 0:
        overhead_text = (
            f"Under the tested emulated conditions, the mean observed packet length was "
            f"{reduction:.2f} bytes ({reduction_pct:.2f}%) lower under uSID than under "
            f"Classic SRv6, over {classic_count} Classic run(s) ({classic_events} forward "
            f"events) and {usid_count} uSID run(s) ({usid_events} forward events). "
            "This is a measurement of packet length at the observed capture points, not "
            "a general efficiency claim."
        )
    elif reduction < 0:
        overhead_text = (
            f"The mean observed packet length was {abs(reduction):.2f} bytes HIGHER under "
            f"uSID than under Classic SRv6. No uSID overhead reduction is supported by "
            "these measurements."
        )
    else:
        overhead_text = (
            "The two arms produced identical mean packet lengths, so no overhead "
            "difference is observable in this data."
        )

    srh_observed = (_observations(mc, "srh_size_bytes") or 0, _observations(mu, "srh_size_bytes") or 0)
    if classic_srh is None or usid_srh is None or not any(srh_observed):
        srh_text = (
            "NOT OBSERVED — the SRH size was not measured in both arms "
            f"(classic observations={srh_observed[0]}, uSID observations={srh_observed[1]}); "
            "the data as it stands supports no statement about SRH representation."
        )
    else:
        srh_text = (
            f"Mean SRH size was {classic_srh:.2f} bytes under Classic SRv6 "
            f"({srh_observed[0]} observations) and {usid_srh:.2f} bytes under uSID "
            f"({srh_observed[1]} observations), a difference of "
            f"{_n(srh_diff.get('difference'))} bytes "
            f"({_n(srh_diff.get('difference_pct'))}%)."
        )

    validation = analysis_data.get("validation") or {}
    checks = validation.get("checks") or []
    check_lines = "\n".join(
        f"- {c['status']}: {c['check']}" + (f" ({c['detail']})" if c.get("detail") else "")
        for c in checks
    ) or "- no self-checks were run"

    controlled = analysis_data.get("controlled_comparison") or {}

    content = f"""# Experiment 3: Classic SRv6 vs uSID Representation Comparison

## 1. Objective
This report details the controlled comparison of SRv6 logical program execution under
Classic SRv6 and uSID packet representations.

## 2. Research Questions
- Do both representations execute the exact same logical instructions?
- What is the difference in packet overhead and header length?
- How do observable transformational characteristics (PTD, STC) differ?

## 3. Experimental Controls
Control over topology, traffic parameters and capture points is a property of how the
runs were produced, not of this analysis. This report does not assert it; see the
run manifests and `research_validation/reports/EXPERIMENT_COMPLIANCE.md`.

Pooled policies: {controlled.get("policies_pooled")}; single policy: \
{controlled.get("single_policy")}; misfiled runs: {controlled.get("misfiled_runs")}; \
controlled comparison valid: {controlled.get("valid")}.

## 5 & 6. Representations
- Classic Runs Analyzed: {classic_count} ({classic_events} forward execution events)
- uSID Runs Analyzed: {usid_count} ({usid_events} forward execution events)

## 7. Logical Equivalence
{equivalence_text}

## 11. Packet Transformation & 12. Overhead
- **Classic mean transport packet length:** {_n(classic_len)} bytes \
({_observations(mc, "transport_packet_length")} observations)
- **uSID mean transport packet length:** {_n(usid_len)} bytes \
({_observations(mu, "transport_packet_length")} observations)
- **Classic mean encapsulation overhead:** {_n(classic_ovh)} bytes
- **uSID mean encapsulation overhead:** {_n(usid_ovh)} bytes \
(difference {_n(overhead_diff.get("difference"))} bytes, \
{_n(overhead_diff.get("difference_pct"))}%)
- **Mean Classic SRH size:** {_n(classic_srh)} bytes
- **Mean uSID SRH size:** {_n(usid_srh)} bytes

{overhead_text}

{srh_text}

## 13. PTD
- **Classic PTD mean:** {_n(classic_ptd, 4)} ({_observations(mc, "ptd")} events)
- **uSID PTD mean:** {_n(usid_ptd, 4)} ({_observations(mu, "ptd")} events)

## 14. STC
NOT COMPUTED BY THIS ANALYSIS — the state-transition count is not among the pooled
quantities `analyse_exp3_data` produces. It is reported per condition in the E5
repeatability analysis (`results/E5/E5_Repeatability_Report.md`, §8) and per run in
`results/figure_data/E2_program_structure.csv`. It is stated as absent here rather
than printed as 0.00.

## 18. Self-checks
{check_lines}

Overall: {validation.get("overall", "NOT RUN")}

## 19. Findings
{overhead_text}

{srh_text}

Logical equivalence: {equivalence_text}
"""
    output_path.write_text(content)
    print(f"Report successfully written to {output_path}")
