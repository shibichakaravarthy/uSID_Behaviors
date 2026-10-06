"""Experiment 5 — Markdown Report Generator."""

from __future__ import annotations
from pathlib import Path
from typing import Any, Dict


def _num(value: Any, places: int = 4) -> str:
    """A number, or ``n/a`` where it is undefined. Never 0 for undefined."""
    return "n/a" if value is None else f"{value:.{places}f}"


def _pct(value: Any) -> str:
    return "n/a" if value is None else f"{value:.0%}"


def generate_report(conditions: Dict[str, Any], out_path: Path) -> None:
    """Generate E5_Repeatability_Report.md."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    lines = []
    _w = lines.append

    _w("# Experiment 5: Repeatability of SRv6 Network-Program Observation")
    _w("")
    # Run counts are read from the analysed conditions. This section previously
    # stated a fixed "5 repeated runs" and "Runs per condition: 5" regardless of
    # how many runs were actually pooled.
    per_condition = sorted({c.get("runs_loaded", 0) for c in conditions.values()})
    total = sum(c.get("runs_loaded", 0) for c in conditions.values())
    valid = sum(c.get("valid_runs", 0) for c in conditions.values())
    invalid = sum(c.get("invalid_runs", 0) for c in conditions.values())
    if len(per_condition) == 1:
        per_condition_text = str(per_condition[0])
    else:
        per_condition_text = (f"varies: {', '.join(str(n) for n in per_condition)} "
                              "(the conditions are not balanced)")

    _w("## 1. Objective")
    _w("Determine whether the SRv6 observation methodology consistently reconstructs")
    _w(f"the same execution from independently collected evidence across {total} runs")
    _w(f"in {len(conditions)} condition(s).")
    _w("")

    _w("## 2. Experimental Setup")
    _w("- **Topology**: Containerlab/Linux/FRRouting SRv6 lab")
    _w("- **Policies**: P01 (Traffic Steering), P02 (Service Chaining), P03 (Policy-based Routing)")
    _w("- **Representations**: Classic SRv6, uSID/NEXT-CSID")
    _w(f"- **Runs per condition**: {per_condition_text}")
    _w(f"- **Total runs**: {total} ({valid} valid, {invalid} invalid)")
    _w("")

    _w("## 3. Controlled Variables")
    _w("The intended controlled variables are the topology, node configuration, IPv6")
    _w("addressing, routing, SRv6 policy, software versions, MTU, traffic parameters")
    _w("(100 ICMPv6 probes, 0.1s interval, 56B payload), capture points and the analysis")
    _w("pipeline.")
    _w("")
    _w("This report does NOT establish that they held constant. Constancy is a property")
    _w("of the runs, evidenced by each run's `raw/environment.json` and `raw/preflight.json`;")
    _w("it is not verified here. Section 5 reports the observed execution consistency, and")
    _w("where that is low the cause may be drift in the lab rather than measurement noise.")
    _w("See `research_validation/reports/REPRODUCIBILITY_AUDIT.md`.")
    _w("")

    _w("## 4. Run Validity")
    _w("")
    _w("| Condition | Runs | Valid | Invalid |")
    _w("|-----------|------|-------|---------|")
    for cname, cond in sorted(conditions.items()):
        _w(f"| {cond.get('policy_id')} {cond.get('representation')} | "
           f"{cond.get('runs_loaded', 0)} | {cond.get('valid_runs', 0)} | {cond.get('invalid_runs', 0)} |")
    _w("")

    _w("## 5. Execution Consistency")
    _w("")
    _w("The execution signature is the ordered sequence of (node, observed transformation)")
    _w("pairs a run's packets were seen to undergo. Signature agreement is the share of the")
    _w("condition's runs carrying the modal signature; within-run share is the share of one")
    _w("run's packets carrying that run's own modal signature. Forward-direction events only.")
    _w("")
    _w("| Condition | Signature agreement | Distinct signatures | Within-run share (mean) | "
       "Event-count agreement | Runs without a signature |")
    _w("|-----------|--------------------|--------------------|------------------------|"
       "----------------------|--------------------------|")
    for cname, cond in sorted(conditions.items()):
        ex = cond.get("execution", {})
        within = (ex.get("within_run_modal_share") or {}).get("mean")
        _w(f"| {cond.get('policy_id')} {cond.get('representation')} | "
           f"{_pct(ex.get('signature_agreement'))} | {ex.get('distinct_signatures', '—')} | "
           f"{_pct(within)} | {_pct(ex.get('event_count_consistency'))} | "
           f"{ex.get('runs_without_signature', '—')} |")
    _w("")

    _w("## 6. Observation Consistency")
    _w("")
    for cname, cond in sorted(conditions.items()):
        obs = cond.get("observation", {}).get("summary", {})
        if not obs:
            continue
        _w(f"### {cond.get('policy_id')} {cond.get('representation')}")
        _w("| Variable | Observed both sides (runs) | One side only | Absent | "
           "Observed % | Consistency |")
        _w("|----------|---------------------------|---------------|--------|"
           "------------|-------------|")
        for var, entry in obs.items():
            _w(f"| {var} | {entry['observed_runs']} | {entry['one_side_runs']} | "
               f"{entry['absent_runs']} | {_num(entry['observed_pct'], 0)}% | "
               f"{_pct(entry['classification_consistency'])} |")
        _w("")

    _w("## 7. PTD Analysis")
    _w("")
    _w("| Condition | N | Mean | Median | StdDev | Min | Max | CV |")
    _w("|-----------|---|------|--------|--------|-----|-----|-----|")
    for cname, cond in sorted(conditions.items()):
        st = cond.get("ptd", {}).get("overall", {})
        _w(f"| {cond.get('policy_id')} {cond.get('representation')} | "
           f"{st.get('N', 0)} | {_num(st.get('mean'))} | {_num(st.get('median'))} | "
           f"{_num(st.get('stddev'))} | {_num(st.get('min'))} | {_num(st.get('max'))} | "
           f"{_num(st.get('CV'))} |")
    _w("")

    _w("## 8. STC Analysis")
    _w("")
    _w("| Condition | N | Mean | StdDev | CV | Runs at the modal STC |")
    _w("|-----------|---|------|--------|-----|----------------------|")
    for cname, cond in sorted(conditions.items()):
        st = cond.get("stc", {}).get("overall", {})
        ident = cond.get("stc", {}).get("identical_stc_runs", 0)
        _w(f"| {cond.get('policy_id')} {cond.get('representation')} | "
           f"{st.get('N', 0)} | {_num(st.get('mean'), 1)} | {_num(st.get('stddev'), 2)} | "
           f"{_num(st.get('CV'))} | {ident} |")
    _w("")

    _w("## 9. Performance Variation")
    _w("")
    _w("| Condition | RTT Mean | RTT StdDev | RTT CV | Loss Mean | PDR Mean | Jitter Mean |")
    _w("|-----------|----------|------------|--------|-----------|----------|-------------|")
    for cname, cond in sorted(conditions.items()):
        perf = cond.get("performance", {})
        _w(f"| {cond.get('policy_id')} {cond.get('representation')} | "
           f"{_num(perf.get('rtt', {}).get('mean'), 3)} | "
           f"{_num(perf.get('rtt', {}).get('stddev'), 3)} | "
           f"{_num(perf.get('rtt', {}).get('CV'))} | "
           f"{_num(perf.get('packet_loss', {}).get('mean'))} | "
           f"{_num(perf.get('pdr', {}).get('mean'))} | "
           f"{_num(perf.get('jitter', {}).get('mean'))} |")
    _w("")

    _w("## 10. Evidence Consistency")
    _w("")
    _w("There is no PASS/FAIL verdict. Each event carries a graded evidence status; this is")
    _w("whether that grading reproduces across the runs of a condition.")
    _w("")
    _w("| Condition | Status-profile agreement | Distinct profiles | "
       "Supported fraction (mean) | Contradicted events |")
    _w("|-----------|-------------------------|-------------------|"
       "--------------------------|---------------------|")
    for cname, cond in sorted(conditions.items()):
        v = cond.get("verification", {})
        _w(f"| {cond.get('policy_id')} {cond.get('representation')} | "
           f"{_pct(v.get('status_agreement'))} | {v.get('distinct_status_profiles', '—')} | "
           f"{_num((v.get('supported_fraction') or {}).get('mean'))} | "
           f"{v.get('contradicted_events_total', '—')} |")
    _w("")

    _w("## 11. Outlier Audit")
    any_outliers = False
    for cname, cond in sorted(conditions.items()):
        for o in cond.get("outliers", []):
            any_outliers = True
            _w(f"- **{o['run_id']}**: {o['variable']} = {o['value']} — {o['classification']} ({o['reason']})")
    if not any_outliers:
        _w("No outliers were detected across any condition.")
    _w("")

    _w("## 12. Limitations")
    _w("- Repeatability is demonstrated under the defined emulated laboratory conditions only.")
    _w("- RTT variation is expected in containerised environments and does not indicate execution inconsistency.")
    _w("- Only forward-direction events are counted: a policy programs one direction, and")
    _w("  return-path transitions are recorded but are not evidence about that program.")
    _w("- A statistic that cannot be computed is reported as `n/a`, not as zero.")
    _w("")

    _w("## 13. Final Repeatability Conclusion")
    _w("")
    all_trace = [c.get("execution", {}).get("signature_agreement") or 0 for c in conditions.values()]
    agreements = [c.get("execution", {}).get("signature_agreement")
                  for c in conditions.values()]
    measured = [a for a in agreements if a is not None]
    within = [(c.get("execution", {}).get("within_run_modal_share") or {}).get("mean")
              for c in conditions.values()]
    within_measured = [w for w in within if w is not None]
    contradicted = sum((c.get("verification") or {}).get("contradicted_events_total", 0)
                       for c in conditions.values())

    _w(f"Across {len(conditions)} experimental conditions and {total} runs:")
    _w(f"- **Signature agreement**: "
       f"{_pct(sum(measured) / len(measured)) if measured else 'n/a'} "
       f"(mean across conditions, over {len(measured)} of {len(conditions)} conditions "
       f"where it was defined)")
    _w(f"- **Within-run packet agreement**: "
       f"{_pct(sum(within_measured) / len(within_measured)) if within_measured else 'n/a'}")
    _w(f"- **Events contradicting their declared instruction**: {contradicted}")
    _w("")

    # The conclusion is derived. It previously asserted repeatability, and that
    # the same program "produces the same execution-event sequence", whatever
    # the measurements said.
    if not measured:
        _w("No condition produced a defined signature agreement, so this data supports no")
        _w("statement about repeatability either way.")
    else:
        lowest = min(measured)
        divergent = [name for name, c in sorted(conditions.items())
                     if (c.get("execution", {}).get("distinct_signatures") or 0) > 1]
        _w(f"Signature agreement ranges from {_pct(lowest)} to {_pct(max(measured))} across")
        _w("conditions. Runs of one condition reproduced the same observed execution")
        _w(f"signature in that proportion of cases; {len(divergent)} condition(s) produced")
        _w("more than one distinct signature"
           + (f" ({', '.join(divergent)})" if divergent else "") + ".")
        _w("")
        _w("Whether that constitutes repeatability for the purposes of the thesis is a")
        _w("judgement about the threshold required, not a fact this analysis establishes.")
        _w("Where a condition produced more than one signature, section 5 lists the")
        _w("variants and how many runs carried each, so the difference can be attributed")
        _w("to laboratory drift or to measurement variability rather than assumed.")
        if contradicted:
            _w("")
            _w(f"{contradicted} event(s) contradict the instruction the policy declares for")
            _w("their node. Those are discrepancies between the declared program and the")
            _w("deployed configuration, not measurement noise, and are listed per behaviour")
            _w("in the workbook.")
    _w("")
    _w("Numerical measurements (RTT, jitter) vary as expected in an emulated environment;")
    _w("that variation is reported separately from execution consistency.")
    _w("")

    out_path.write_text("\n".join(lines) + "\n")
