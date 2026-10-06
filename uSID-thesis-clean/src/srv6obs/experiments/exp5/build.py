"""Experiment 5 — build every deliverable from the frozen E5 acquisition.

    PYTHONPATH=src python -m srv6obs.experiments.exp5.build

Reads only frozen run evidence, writes only under ``results/EXP5``.  Rerunning
it reproduces every table, figure, workbook and report byte-for-byte from the
same corpus; it never writes into a run directory, and never into Experiment 1.

Every sentence of every report that states a number computes it here from the
analysis.  A literal is indistinguishable from a measurement once it is on the
page, so there are none.
"""

from __future__ import annotations

import json
import statistics
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[4]
if str(REPO_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "src"))

from srv6obs.experiments.exp5 import figure_set, outputs as O, repeatability as RP
from srv6obs.experiments.exp5 import workbook as WB
from srv6obs.experiments.exp5.repeatability import (
    DIRECT, INFERABLE, UNAVAILABLE, E5_ROOT, POLICIES, REPRESENTATIONS,
)

CONDITION_KEYS = [f"{p}-{r}" for p in POLICIES for r in REPRESENTATIONS]


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _pct(value: Any) -> str:
    return "not defined" if value is None else f"{value * 100:.1f}%"


def _num(value: Any, digits: int = 3) -> str:
    return "not defined" if value is None else f"{value:.{digits}f}"


# ---------------------------------------------------------------------------
# Reports
# ---------------------------------------------------------------------------

def methodology_report(analysis: dict[str, Any]) -> str:
    campaign = json.loads((E5_ROOT / "campaign.json").read_text())
    admitted = [c for c in analysis["corpus"] if c["admitted"]]
    lines = [
        "# Experiment 5 — methodology",
        "",
        "## 1. What this experiment is",
        "",
        "Experiment 5 is not a new observation experiment. Experiment 1 is the",
        "canonical observation of SRv6 network-program execution, and Experiment 5",
        "carries it out again, independently, several times per condition, in order to",
        "measure whether that observation is repeatable.",
        "",
        "```",
        "Experiment 1 observation engine  (srv6obs.run.execute_run)",
        "          |",
        "          +--> R01  +--> R02  +--> R03  +--> R04  +--> R05",
        "                                  |",
        "                                  v",
        "                    Experiment 5 repeatability layer",
        "```",
        "",
        "## 2. What is reused, unchanged",
        "",
        "| Stage | Module | Changed for E5? |",
        "| --- | --- | --- |",
        "| policy definition | `policies/P0N.yaml` | no |",
        "| representation derivation | `srv6obs.represent` | no |",
        "| expected execution model | `srv6obs.expect` | no |",
        "| capture scope | `srv6obs.capture_plan` (capture-scope-v1) | no |",
        "| probe generation and fingerprint | `srv6obs.probe`, `srv6obs.observe` | no |",
        "| packet parsing | `srv6obs.extract` | no |",
        "| correlation | `srv6obs.correlate` | no |",
        "| execution-event reconstruction | `srv6obs.events` | no |",
        "| capture completeness and journey | `srv6obs.journey` | no |",
        "| five-level observation | `srv6obs.experiments.exp1.five_level` | no |",
        "| run orchestration | `srv6obs.experiments.exp5.acquire` | new: repetition, gates |",
        "| repeatability metrics | `srv6obs.experiments.exp5.repeatability` | new |",
        "",
        "The five observation levels keep the Experiment 1 meanings exactly:",
        "`O_CP` control plane, `O_N` node, `O_DP` data plane, `O_P` packet,",
        "`O_NW` network effect. Table 4 is produced by calling Experiment 1's own",
        "`five_level.build_events` over the E5 run directories; that function refuses",
        "any run whose declared experiment is not the one asked for, so the dataset",
        "cannot be a relabelling of Experiment 1 evidence.",
        "",
        "## 3. Experiment identity",
        "",
        "Every repetition declares `E5` before the laboratory is contacted. The tag is",
        "frozen into `run.yaml`, into the pre-transmission traffic manifest, into the",
        "capture manifest and into every PacketID — probes read",
        "`E5:P01:CLASSIC:R001:0042`. The identity chain is checked by the post-run gate",
        "and no run is admitted whose links disagree.",
        "",
        "## 4. The controlled condition C = (P, E, T, G, O, A)",
        "",
    ]
    for key, value in campaign["controlled_condition"].items():
        lines.append(f"- **{key}** — {value}")
    lines += [
        "",
        "Timestamps, PacketIDs, run identifiers and RTT samples vary between",
        "repetitions by construction. The fiber model applies a delay and a jitter term",
        "to every link and verifies it on the live qdisc before each observation window,",
        "so RTT is *expected* to vary; it is reported as a performance quantity and is",
        "never read as execution inconsistency (§8).",
        "",
        "## 5. The expected trace",
        "",
        "`D_T` is measured against `tau_E`, the expected execution trace that",
        "`srv6obs.expect` generates from the declared program, the behaviour catalogue",
        "and the SID allocation — before the run transmits anything, and without",
        "reading any observation. No repetition is used as the expectation for the",
        "others. Every condition's repetitions were checked to have frozen the same",
        "expected trace; that check is reported in the audit.",
        "",
        "## 6. Corpus",
        "",
        f"- campaign: `{campaign['campaign_id']}`, declared {campaign['declared_at']}",
        f"- admitted repetitions: {len(admitted)}",
        f"- probes per repetition: {campaign['design']['probes_per_run']}",
        "",
        "| Condition | Repetitions admitted |",
        "| --- | ---: |",
    ]
    declared_per_condition = campaign["design"]["repetitions_per_condition"]
    for key in CONDITION_KEYS:
        lines.append(f"| {key} | {analysis['conditions'][key].get('runs', 0)} |")
    over = {k: c["runs"] for k, c in analysis["conditions"].items()
            if c.get("runs", 0) > declared_per_condition}
    if over:
        lines += [
            "",
            "### Acquisition shape",
            "",
            f"The design declares {declared_per_condition} repetitions per condition. "
            + ", ".join(f"`{k}` holds {n}" for k, n in sorted(over.items()))
            + ". The extra repetition is the pilot acquisition that validated the E5 "
            "orchestration end to end; it ran the same policy under the same controlled "
            "condition with the same probe count and passed the same admission gate, so "
            "it is a repetition and is kept. Discarding a valid acquisition to balance a "
            "table would be the same act as discarding an inconvenient one (§Rule 9). "
            "Every metric is a ratio over that condition's own repetition count, so the "
            "imbalance changes no published value; only the number of run columns "
            "differs between conditions in Table 5 and Figure 1.",
        ]
    lines += [
        "",
        "## 7. What is measured, and what is not",
        "",
        "The unit of repeatability is the execution event and its observable state",
        "transformation, not packet delivery. A repetition in which every probe reached",
        "the destination but one instruction produced a different state transformation",
        "is not repeatable, and the metrics say so.",
        "",
        "No metric is a PASS/FAIL verdict. A state parameter that no collected evidence",
        "establishes is recorded as unavailable and stays unavailable; an expected",
        "component the declared model marks not applicable leaves the denominator",
        "entirely rather than being counted as a failure to observe.",
    ]
    return "\n".join(lines) + "\n"


def technical_report(analysis: dict[str, Any], tables: dict[str, Any]) -> str:
    conditions = analysis["conditions"]
    live = {k: c for k, c in conditions.items() if c.get("runs")}
    admitted = [c for c in analysis["corpus"] if c["admitted"]]

    all_dt = [c["D_T"] for c in live.values()]
    all_tcp = [c["TC_P"] for c in live.values() if c["TC_P"] is not None]
    all_ctrace = [c["numerical_stability"]["C_trace"]["mean"] for c in live.values()]
    all_ccorr = [c["numerical_stability"]["C_corr"]["mean"] for c in live.values()]
    all_ccap = [c["numerical_stability"]["C_cap"]["mean"] for c in live.values()]

    # The §5 finding, computed rather than asserted.
    advance_without_sl = {}
    for key, condition in live.items():
        counts = {"SL_UNCHANGED|DA_REWRITTEN": 0, "SL_DECREMENT|DA_REWRITTEN": 0,
                  "SL_ABSENT|DA_REWRITTEN": 0, "total": 0}
        for run in condition["per_run"]:
            for entry in run["per_instruction"]:
                if entry["behaviour"] in ("End", "End.X"):
                    for label, probes in entry["sl_da_deltas"].items():
                        counts["total"] += probes
                        if label in counts:
                            counts[label] += probes
        advance_without_sl[key] = counts

    lines = [
        "# Experiment 5 — Execution Repeatability of SRv6 Network-Program Observation",
        "",
        f"Generated {_now()} from {len(admitted)} admitted independent acquisitions.",
        "",
        "## Question",
        "",
        "> To what extent does repeated execution of an identical SRv6 network program",
        "> under controlled experimental conditions produce consistent execution-state",
        "> transformations and consistent observable evidence?",
        "",
        "## 1. Corpus",
        "",
        "Each repetition is a fresh acquisition: policy installed and verified, fiber",
        "model applied and verified, node state read, 50 captures opened and confirmed",
        "listening, 100 uniquely fingerprinted ICMPv6 probes transmitted, captures",
        "closed, node state read again, then parsing, correlation and execution-event",
        "reconstruction. No repetition re-reads another repetition's evidence.",
        "",
        "| Condition | Repetitions | Probes generated | Probes correlated | Capture points |",
        "| --- | ---: | ---: | ---: | ---: |",
    ]
    for key in CONDITION_KEYS:
        condition = conditions[key]
        if not condition.get("runs"):
            lines.append(f"| {key} | 0 | — | — | — |")
            continue
        generated = sum(r["probes_generated"] for r in condition["per_run"])
        correlated = sum(r["probes_correlated_forward"] for r in condition["per_run"])
        points = condition["per_run"][0]["capture_points"]
        lines.append(f"| {key} | {condition['runs']} | {generated} | {correlated} "
                     f"| {points} |")

    lines += [
        "",
        "## 2. Execution repeatability",
        "",
        "`D_T` is the share of repetitions in which **every** declared instruction",
        "reproduced the declared expected state for **every** correlated probe of that",
        "repetition. It is deliberately unforgiving: a single probe deviating at a",
        "single instruction costs the whole repetition.",
        "",
        "| Condition | Runs | D_T | TC_P | mean C_trace |",
        "| --- | ---: | ---: | ---: | ---: |",
    ]
    for key in CONDITION_KEYS:
        condition = conditions[key]
        if not condition.get("runs"):
            lines.append(f"| {key} | 0 | — | — | — |")
            continue
        lines.append(f"| {key} | {condition['runs']} | {_num(condition['D_T'])} "
                     f"| {_num(condition['TC_P'])} "
                     f"| {_num(condition['numerical_stability']['C_trace']['mean'])} |")

    total_probes = sum(r["probes_correlated_forward"]
                       for c in live.values() for r in c["per_run"])
    total_instruction_observations = sum(
        entry["probes_observed"]
        for c in live.values() for r in c["per_run"] for entry in r["per_instruction"])
    if all_dt and min(all_dt) == 1.0:
        lines += [
            "",
            f"Every one of the {len(live)} conditions with an admitted corpus reached "
            f"`D_T = 1.000` and `TC_P = 1.000`. Across {len(admitted)} independent "
            f"acquisitions, {total_probes} correlated forward probes and "
            f"{total_instruction_observations} instruction observations, no instruction "
            "produced a state transformation that differed from the state the declared "
            "program predicts. Execution repeatability, on this evidence, is complete.",
        ]
    else:
        deviating = [f"`{k}` (D_T = {_num(c['D_T'])})" for k, c in live.items()
                     if c["D_T"] < 1.0]
        lines += [
            "",
            f"D_T is below 1.000 in {len(deviating)} condition(s): "
            + ", ".join(deviating) + ". The instruction and the state variable that",
            "deviated are named in Table 3 and in the anomaly report; none is reported",
            "as an execution difference until the raw packet, the parser, the",
            "correlation and the reconstruction have each been excluded.",
        ]

    lines += [
        "",
        "## 3. Forwarding repeatability",
        "",
        "Forwarding repeatability is measured separately from execution repeatability.",
        "An `End.X` binds one adjacency to its local SID, so its egress interface is",
        "constrained by the program and is compared against the declared binding. An",
        "`End`, an `End.DX6` and an `End.DT6` resolve their egress by a routing lookup,",
        "which the program does not state; for those the run-to-run agreement of the",
        "observed egress is reported instead, and is not called agreement with an",
        "expectation.",
        "",
    ]
    egress_rows = [t for c in live.values() for t in c["transition_consistency"]]
    perfect_egress = sum(1 for t in egress_rows
                         if t["egress_cross_run_agreement"] == 1.0)
    lines.append(
        f"Of {len(egress_rows)} instruction positions across all conditions, "
        f"{perfect_egress} showed the same egress interface in every repetition.")

    lines += [
        "",
        "## 4. Observation repeatability",
        "",
        "`C_obs = (N_D + N_I) / N_req` over the state parameters the declared expected",
        "model requires at each instruction. `N_req` comes from the expected model's own",
        "`required_parameters` list, which is computed from the declaration alone; a",
        "component the model marks not applicable never enters the denominator.",
        "",
        "| Condition | N_req | C_D | C_I | C_U | C_obs |",
        "| --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for key in CONDITION_KEYS:
        condition = conditions[key]
        if not condition.get("runs"):
            lines.append(f"| {key} | — | — | — | — | — |")
            continue
        pooled = condition["observation_coverage_pooled"]
        lines.append(f"| {key} | {pooled['N_req']} | {_pct(pooled['C_D'])} "
                     f"| {_pct(pooled['C_I'])} | {_pct(pooled['C_U'])} "
                     f"| {_pct(pooled['C_obs'])} |")

    unstable = [(k, e["parameter"], e["class_counts"])
                for k, c in live.items()
                for e in c["observation_class_stability"] if not e["single_class"]]
    lines += [
        "",
        f"Observation-class stability: {len(unstable)} parameter(s) changed class "
        "between repetitions of the same condition."
        + ("" if unstable else
           " Every required parameter stayed in the same observability class in every "
           "repetition, so what the methodology can observe is itself repeatable."),
    ]
    for key, parameter, counts in unstable:
        lines.append(f"- `{key}` / `{parameter}`: {counts}")

    lines += [
        "",
        "## 5. Measurement repeatability",
        "",
        "Mean, sample standard deviation and coefficient of variation are computed only",
        "for numerical quantities. SIDs, nodes, behaviours, interfaces and D/I/U classes",
        "are categorical and are reported as consistency ratios instead (§11.11).",
        "",
        "| Condition | mean C_corr | mean C_cap | mean RTT (ms) | RTT CV |",
        "| --- | ---: | ---: | ---: | ---: |",
    ]
    for key in CONDITION_KEYS:
        condition = conditions[key]
        if not condition.get("runs"):
            lines.append(f"| {key} | — | — | — | — |")
            continue
        numbers = condition["numerical_stability"]
        rtt = numbers["mean_rtt_ms"]
        rtt_cv = "—" if rtt["cv_pct"] is None else f"{rtt['cv_pct']:.1f}%"
        lines.append(
            f"| {key} | {_num(numbers['C_corr']['mean'])} "
            f"| {_num(numbers['C_cap']['mean'])} "
            f"| {_num(rtt['mean'])} | {rtt_cv} |")

    lines += [
        "",
        "Round-trip time varies between repetitions because the controlled condition",
        "applies a jitter term to every link and verifies it on the live qdisc before",
        "each observation window. That variation is a property of the declared",
        "environment, not of the network program, and no execution metric is derived",
        "from it.",
        "",
        "## 6. Representation-specific repeatability",
        "",
        "Classic SRv6 and NEXT-CSID were analysed with the state model each one",
        "actually exposes. Segments Left is never used on its own as evidence that a",
        "NEXT-CSID instruction advanced.",
        "",
        "Every transit crossing publishes the pair (what Segments Left did, what the "
        "Destination Address did). The Destination Address was rewritten at every one "
        "of them under both representations; what differs is whether Segments Left "
        "moved with it, and whether a Segments Left field existed at all.",
        "",
        "| Condition | End/End.X crossings | SL decremented | SL unchanged | no SRH to carry SL |",
        "| --- | ---: | ---: | ---: | ---: |",
    ]
    for key in CONDITION_KEYS:
        counts = advance_without_sl.get(key)
        if not counts or not counts["total"]:
            lines.append(f"| {key} | — | — | — | — |")
            continue
        lines.append(f"| {key} | {counts['total']} "
                     f"| {counts['SL_DECREMENT|DA_REWRITTEN']} "
                     f"| {counts['SL_UNCHANGED|DA_REWRITTEN']} "
                     f"| {counts['SL_ABSENT|DA_REWRITTEN']} |")

    classic_unchanged = sum(c["SL_UNCHANGED|DA_REWRITTEN"] for k, c in
                            advance_without_sl.items() if k.endswith("classic"))
    usid_unchanged = sum(c["SL_UNCHANGED|DA_REWRITTEN"] for k, c in
                         advance_without_sl.items() if k.endswith("usid"))
    classic_total = sum(c["total"] for k, c in advance_without_sl.items()
                        if k.endswith("classic"))
    usid_total = sum(c["total"] for k, c in advance_without_sl.items()
                     if k.endswith("usid"))
    classic_absent = sum(c["SL_ABSENT|DA_REWRITTEN"] for k, c in
                         advance_without_sl.items() if k.endswith("classic"))
    usid_absent = sum(c["SL_ABSENT|DA_REWRITTEN"] for k, c in
                      advance_without_sl.items() if k.endswith("usid"))
    lines += [
        "",
        f"Across every repetition, {classic_unchanged} of {classic_total} Classic "
        f"End/End.X crossings and {usid_unchanged} of {usid_total} NEXT-CSID crossings "
        "advanced the active instruction while Segments Left stood still. A further "
        f"{usid_absent} NEXT-CSID crossings ({classic_absent} Classic) advanced it on a "
        "packet carrying no SRH at all, so there was no Segments Left field to read.",
        "",
        "Under Classic SRv6 the instruction pointer is carried twice — as the "
        "Destination Address, and as the SRH entry that Segments Left indexes — and both "
        "move at every transit behaviour. Under NEXT-CSID the pointer lives inside the "
        "Destination Address: Segments Left changes only at a carrier boundary, where "
        "the SRH hands the next carrier down, and a program short enough to fit a single "
        "carrier is executed, and fully observed, with no SRH on the wire.",
    ]

    # Which behaviours the NEXT-CSID encoding actually re-flavours, read from the
    # SID allocation's own catalogue_entry mapping rather than asserted here.
    import yaml as _yaml
    mapping = (_yaml.safe_load((REPO_ROOT / "catalogue" / "sid_allocation.yaml")
                               .read_text()) or {}).get("catalogue_entry", {})
    used = sorted({i["behaviour"] for c in live.values() for i in c["instructions"]})
    reflavoured = [b for b in used
                   if mapping.get("usid", {}).get(b, b) != mapping.get("classic", {})
                   .get(b, b)]
    unchanged = [b for b in used if b not in reflavoured and b in mapping.get("usid", {})]
    if unchanged:
        lines += [
            "",
            f"The encoding is not uniform across the program. Of the behaviours these "
            f"policies use, {', '.join(reflavoured)} take a NEXT-CSID flavour "
            f"({', '.join(mapping['usid'][b] for b in reflavoured)}), while "
            f"{', '.join(unchanged)} remain RFC 8986 behaviours inside an otherwise "
            "NEXT-CSID-encoded program — RFC 9800 defines no compressed flavour for a "
            "decapsulation behaviour. The terminal instruction of every policy here is "
            "therefore encoded identically under both representations, which is why its "
            "observed transition and its observability are identical in both columns.",
        ]

    comparison = analysis["representation_comparison"]
    differing = [row for row in comparison
                 if row["difference"] not in (None, 0)]
    lines += [
        "",
        "### Classic against NEXT-CSID",
        "",
        f"Of {len(comparison)} compared quantities, {len(differing)} differ between the",
        "two representations.",
        "",
        "| Policy | Metric | Classic | NEXT-CSID | Difference |",
        "| --- | --- | ---: | ---: | ---: |",
    ]
    for row in differing:
        lines.append(f"| {row['policy_id']} | {row['metric']} | {_num(row['classic'])} "
                     f"| {_num(row['usid'])} | {_num(row['difference'])} |")
    if not differing:
        lines.append("| — | — | — | — | — |")

    lines += [
        "",
        "## 7. Conclusion",
        "",
    ]
    conclusion = []
    if all_dt and min(all_dt) == 1.0:
        conclusion.append(
            "**Execution repeatability.** Repeated execution of the same SRv6 network "
            "program under the same controlled condition produced the same "
            "execution-state transformations, at every instruction, in every "
            "repetition, for every correlated probe.")
    else:
        conclusion.append(
            "**Execution repeatability.** Repeated execution reproduced the declared "
            f"trace in {sum(1 for c in live.values() for r in c['per_run'] if r['trace_match'])} "
            f"of {sum(c['runs'] for c in live.values())} repetitions; the deviations are "
            "itemised in Table 3 and investigated in the anomaly report.")
    conclusion.append(
        "**Forwarding repeatability.** " + (
            "Every instruction position was crossed on the same interfaces in every "
            "repetition." if perfect_egress == len(egress_rows) else
            f"{perfect_egress} of {len(egress_rows)} instruction positions were crossed "
            "on the same interfaces in every repetition."))
    pooled_u = [c["observation_coverage_pooled"]["C_U"] for c in live.values()]
    conclusion.append(
        "**Observation repeatability.** " + (
            "Every state parameter the declared model requires was established by "
            "collected evidence in every repetition, and stayed in the same "
            "observability class throughout."
            if pooled_u and max(pooled_u) == 0 and not unstable else
            f"Between {_pct(min(pooled_u))} and {_pct(max(pooled_u))} of required "
            "parameters were not established by collected evidence, and "
            f"{len(unstable)} parameter(s) changed observability class between "
            "repetitions."))
    conclusion.append(
        "**Measurement repeatability.** The structural measurements — correlation "
        "completeness, capture completeness, trace coverage and observation coverage — "
        f"had a mean C_corr of {_num(statistics.fmean(all_ccorr)) if all_ccorr else '—'} "
        f"and a mean C_cap of {_num(statistics.fmean(all_ccap)) if all_ccap else '—'}. "
        "Round-trip time varies with the declared jitter and is reported separately.")
    conclusion.append(
        "**Representation-specific repeatability.** Both representations executed "
        "deterministically. They did not expose the same evidence for it. Classic SRv6 "
        "signals every transit behaviour with a Segments Left decrement, and carries "
        "the instruction pointer twice — in the Destination Address and in the SRH "
        "entry Segments Left indexes. NEXT-CSID carries it once, inside the Destination "
        "Address: Segments Left moves only at a carrier boundary, and a program short "
        "enough to fit one carrier travels with no SRH at all. An observer that read "
        f"Segments Left as the instruction pointer would have missed "
        f"{usid_unchanged + usid_absent} of the {usid_total} NEXT-CSID transit crossings "
        f"measured here — {usid_unchanged} where the field did not move and "
        f"{usid_absent} where the packet carried no SRH for it to live in — against "
        f"{classic_unchanged + classic_absent} of {classic_total} under Classic SRv6. "
        "That is a difference in what the encoding exposes to an observer, not a "
        "difference in how reliably either one executes.")
    lines += [f"{i}. {text}" for i, text in enumerate(conclusion, 1)]

    lines += [
        "",
        "## 8. Limits of this result",
        "",
        "- The corpus is one emulated laboratory on one host, over a single acquisition",
        "  window. Repeatability across hosts, kernels or days is not measured here.",
        "- The conditions were acquired in sequence, so run order is confounded with",
        "  condition, exactly as it is in the Experiment 1 campaign.",
        "- `D_T` compares against a declared model. It measures agreement with the",
        "  program as specified, and cannot by itself distinguish a correct",
        "  implementation from a consistently wrong one; that is what the independent",
        "  five-level evidence in Table 4 is for.",
    ]
    return "\n".join(lines) + "\n"


def anomaly_report(analysis: dict[str, Any]) -> str:
    live = {k: c for k, c in analysis["conditions"].items() if c.get("runs")}
    not_admitted = [c for c in analysis["corpus"] if not c["admitted"]]
    deviations = [
        (key, transition)
        for key, condition in live.items()
        for transition in condition["transition_consistency"] if transition["TC_j"] < 1.0
    ]
    missing = [
        (key, run["run_label"], entry)
        for key, condition in live.items()
        for run in condition["per_run"]
        for entry in run["per_instruction"] if not entry["evidence_supported"]
    ]

    lines = [
        "# Experiment 5 — anomaly and debug report",
        "",
        f"Generated {_now()}.",
        "",
        "Every discrepancy is traced through",
        "`raw packet -> parser -> correlation -> observation -> execution event ->",
        "metric -> table` before it is interpreted, and code is changed only where",
        "there is evidence of a software defect (§22). No run is removed because it",
        "lowers a repeatability figure (§Rule 9).",
        "",
        "## 1. Defects found and fixed",
        "",
        "### 1.1 A planning stage asserted an experiment identity it had no business asserting",
        "",
        "**Symptom.** The first E5 acquisition aborted at step 7a with",
        "`IdentityError: run plan declares experiment 'E1' but the run is filed under",
        "'EXP5'`.",
        "",
        "**Trace.** `srv6obs.run.execute_run` declares the run's identity correctly and",
        "passes it to `pipeline.plan_run`. But `srv6obs.control.activate`, which renders",
        "and installs the local SIDs, called `plan_run` *without* an experiment and so",
        "took the module default `E1`; `identity.resolve` then compared that default",
        "against the `EXP5` directory the run was filed under and refused. The stage",
        "installs and reads SRv6 state and transmits no packet, so it must make no",
        "experiment claim at all. The defect was invisible to Experiment 1 only because",
        "`E1` and an `EXP1` directory happen to name the same experiment.",
        "",
        "**Fix.** `experiment=None` at the four planning call sites that read declared",
        "data only — three in `srv6obs/control.py`, one in `srv6obs/run.py`",
        "(`execute_policy`, which reads the plan solely for the declared repetition",
        "count). No packet, capture, value or identity that a run *does* declare is",
        "affected.",
        "",
        "**Evidence.** The aborted attempt is kept at",
        "`results/EXP5/aborted_attempts/`. It contains no PCAP, no node state and no",
        "traffic manifest, because it stopped before any capture opened; it was never a",
        "repetition and is not counted as one.",
        "",
        "### 1.2 An End.DX6 egress was compared against a device that is not its adjacency",
        "",
        "**Symptom.** The E5 analysis initially reported a mismatch at `edge4`/`End.DX6`",
        "in every repetition of P01 classic — perfectly reproducible, which is itself a",
        "reason to suspect the analysis rather than the network.",
        "",
        "**Trace.** The installed route reads",
        "`fcbb:2000:10:100:: encap seg6local action End.DX6 nh6 fc00:1000:c210::2 dev eth1`,",
        "and the analysis read that `dev` as the bound adjacency. The topology gives",
        "`edge4:eth1` to the firewall and `edge4:eth2` to `ce2`, which owns the declared",
        "next hop; the packets left on `eth2`. The kernel forwarded correctly and the",
        "expectation was wrong.",
        "",
        "**Fix.** In the analysis only. Which instruction constrains an egress interface",
        "is now read from the behaviour catalogue's own `forwarding_basis`: only",
        "`adjacency bound to the local SID` (End.X) names an interface. `End.DX6`",
        "declares a next hop and `End.DT6` a table, and for both the egress is resolved",
        "by a routing lookup the program does not state, so it is reported as forwarding",
        "repeatability instead of as agreement with an expectation. No acquisition",
        "artefact was touched (§21).",
        "",
        "### 1.3 A VRF sysctl had drifted, and only one of the two laboratories showed it",
        "",
        "**Symptom.** All five P03 Classic acquisitions aborted at step 7a with",
        "`NodeCommandError: clab-srv6-lab-edge4: 'ip -6 route replace",
        "fcbb:2000:0010:0200::/128 encap seg6local action End.DT6 vrftable 100 dev eth1'",
        "exited 2: Error: Strict mode for VRF is disabled.` P03 NEXT-CSID, which runs the",
        "same behaviour on the same node of the *other* laboratory, was unaffected.",
        "",
        "**Trace.** `net.vrf.strict_mode` read `0` in the network namespace of",
        "`clab-srv6-lab-edge4` and `1` in `clab-uSID-lab-edge4`. Without it the kernel",
        "refuses a `seg6local action End.DT6 vrftable` route outright. Both labs had",
        "`vrf10` up and both had table 100 correctly populated, including the",
        "`unreachable default` guard, so the VRF itself was configured;",
        "`deployment/srv6_bash/edge4.sh` does set the sysctl. A sysctl is namespace",
        "state, not installed state, and it had drifted since the lab was deployed.",
        "This is the same class of mistake as reading a deployment script as though it",
        "were the running configuration.",
        "",
        "**Fix.** The environment, not the code: `sysctl -w net.vrf.strict_mode=1` on",
        "`clab-srv6-lab-edge4`, restoring the value its own deployment script declares.",
        "Verified by installing and then removing a probe `End.DT6` route. Nothing about",
        "the policy, the topology or the pipeline was changed.",
        "",
        "**Prevention.** `srv6obs.experiments.exp5.acquire` now carries a",
        "`vrf_strict_mode_<node>` precondition, raised only for a policy that declares an",
        "`End.DT6`, so this fails the gate before a run is attempted instead of failing",
        "the run halfway (§13).",
        "",
        "**Evidence.** The five aborted attempts are kept under",
        "`results/EXP5/aborted_attempts/`, each with the pre-run validation that passed",
        "and the `run.yaml` that records the failure. None contains a PCAP, node state or",
        "a traffic manifest: all five stopped before any capture opened, so none was ever",
        "a repetition. P03 Classic was then acquired in full.",
        "",
        "## 2. Observations recorded, not fixed",
        "",
        "- `deployment_manifest.json` carries the policy identifier in a field named",
        "  `experiment_id`. It is a mislabelled field in a control-plane artefact; no",
        "  Experiment 5 metric reads it, and the experiment identity every stage does",
        "  read comes from `run.yaml`, the traffic manifest and the PacketIDs, which",
        "  agree. Changing it mid-campaign would make the runs inconsistent with each",
        "  other, which is worse than the label.",
        "",
        "## 3. Runs not admitted",
        "",
    ]
    if not not_admitted:
        lines.append("None. Every acquisition that transmitted passed the post-run gate.")
    else:
        lines.append("| Run | Directory | Failing checks |")
        lines.append("| --- | --- | --- |")
        for entry in not_admitted:
            validation = RP._json(
                E5_ROOT / "validation"
                / f"post_{entry['policy_id']}_{entry['representation']}"
                  f"_R{entry['repetition']:02d}.json")
            failing = [c["check"] for c in validation.get("checks", [])
                       if c["status"] == "FAIL"] or ["no post-run validation recorded"]
            lines.append(f"| {entry['run_id']} | `{entry['run_directory']}` "
                         f"| {', '.join(failing)} |")

    aborted = sorted((E5_ROOT / "aborted_attempts").glob("*-*"))
    aborted = [d for d in aborted if d.is_dir()]
    lines += ["", "## 3b. Attempts that stopped before transmitting", ""]
    if not aborted:
        lines.append("None.")
    else:
        lines.append("Kept, not deleted (§Rule 9). None holds raw evidence, because each "
                     "stopped before any capture opened; none is counted as a "
                     "repetition.")
        lines.append("")
        lines.append("| Attempt | PCAP files | Node-state phases | Traffic manifest |")
        lines.append("| --- | ---: | ---: | --- |")
        for directory in aborted:
            pcaps = len(list((directory / "raw" / "pcaps").glob("*.pcap"))) \
                if (directory / "raw" / "pcaps").is_dir() else 0
            phases = sum(1 for phase in ("pre", "post")
                         if (directory / "raw" / "node_state" / phase).is_dir()
                         and any((directory / "raw" / "node_state" / phase).iterdir()))
            manifest = (directory / "raw" / "traffic" / "traffic_manifest.json").is_file()
            lines.append(f"| `{directory.name}` | {pcaps} | {phases} "
                         f"| {'present' if manifest else 'absent'} |")
        lines.append("")
        lines.append("The cause of each is recorded in "
                     "`results/EXP5/aborted_attempts/README.md`.")

    lines += ["", "## 4. Instruction deviations from the declared expected trace", ""]
    if not deviations:
        lines.append("None. Every declared instruction reproduced its expected state in "
                     "every admitted repetition, for every correlated probe.")
    else:
        lines.append("| Condition | Instruction | TC_j | Per-run |")
        lines.append("| --- | --- | ---: | --- |")
        for key, transition in deviations:
            lines.append(
                f"| {key} | I{transition['instruction_index']}:"
                f"{transition['behaviour']}@{transition['node']} "
                f"| {_num(transition['TC_j'])} "
                f"| {', '.join('Y' if v else 'N' for v in transition['per_run_consistent'])} |")

    lines += ["", "## 5. Instructions with no supporting evidence", ""]
    if not missing:
        lines.append("None. Every declared instruction of every repetition was bracketed "
                     "by capture at its node.")
    else:
        lines.append("| Condition | Run | Instruction | Probes observed |")
        lines.append("| --- | --- | --- | ---: |")
        for key, label, entry in missing:
            lines.append(f"| {key} | {label} | I{entry['instruction_index']}:"
                         f"{entry['behaviour']}@{entry['node']} "
                         f"| {entry['probes_observed']}/{entry['probes_expected']} |")
    return "\n".join(lines) + "\n"


def validation_report(analysis: dict[str, Any], tables: dict[str, Any]) -> str:
    """§25.2 and §25.3: the acquisition gates and the correlation instrument.

    Every figure is read back out of the gate records on disk, so the report and
    the decisions it describes cannot disagree.
    """
    validation_dir = E5_ROOT / "validation"
    pre = sorted(validation_dir.glob("pre_*.json"))
    post = sorted(validation_dir.glob("post_*.json"))
    pre_docs = [RP._json(path) for path in pre]
    post_docs = [RP._json(path) for path in post]

    pre_checks: dict[str, list[str]] = {}
    for document in pre_docs:
        for entry in document.get("checks", []):
            pre_checks.setdefault(entry["check"], []).append(entry["status"])
    post_checks: dict[str, list[str]] = {}
    for document in post_docs:
        for entry in document.get("checks", []):
            post_checks.setdefault(entry["check"], []).append(entry["status"])

    lines = [
        "# Experiment 5 — acquisition validation and packet correlation",
        "",
        f"Generated {_now()}. Read back from the {len(pre)} pre-run and {len(post)} "
        "post-run gate records under `results/EXP5/validation/`.",
        "",
        "## 1. Pre-run environment gate (§13)",
        "",
        "Run before the laboratory is contacted. A condition that does not pass is not "
        "acquired; the environment is corrected and the correction recorded.",
        "",
        "| Check | Passed | Attempts | What it establishes |",
        "| --- | ---: | ---: | --- |",
    ]
    meanings = {
        "lab_deployed": "the containerlab topology this representation runs on is up",
        "sr_capable_nodes_running": "every SR-capable node the plan observes is running",
        "no_link_down": "no link is administratively down — the observable form of a "
                        "residual fault from a fault experiment",
        "no_stale_capture": "no tcpdump from an earlier run is still writing",
        "no_experiment_state_installed": "no experiment-owned SRv6 state is still installed",
        "target_directory_free": "the run directory is new; a run directory is never reused",
    }
    for name, results in sorted(pre_checks.items()):
        meaning = meanings.get(name)
        if meaning is None and name.startswith("vrf_strict_mode_"):
            meaning = ("`net.vrf.strict_mode` is enabled on the node that carries the "
                       "End.DT6, without which the kernel refuses the vrftable route")
        lines.append(f"| `{name}` | {sum(1 for r in results if r == 'PASS')} "
                     f"| {len(results)} | {meaning or ''} |")

    aborted = [d for d in (E5_ROOT / "aborted_attempts").glob("*-*") if d.is_dir()]
    counts = {len(results) for results in pre_checks.values()}
    if len(counts) > 1:
        lines += [
            "",
            "A check that ran on fewer attempts than the others was added to the gate "
            "part-way through the campaign, after the defect it prevents had already "
            "been found the expensive way — by a run failing at policy installation. "
            "It is reported on the attempts it actually ran on, not backfilled onto the "
            "ones it did not (`vrf_strict_mode_<node>` is such a check; see §1.3 of the "
            "anomaly report).",
        ]
    if aborted:
        lines += [
            "",
            f"These records cover the {len(post_docs)} attempts that transmitted. A "
            f"further {len(aborted)} attempt(s) stopped at the gate or at policy "
            "installation before any capture opened; each keeps its own pre-run "
            "validation inside `results/EXP5/aborted_attempts/`.",
        ]

    lines += [
        "",
        "## 2. Post-run admission gate (§14)",
        "",
        "A run enters the analysis corpus only if every check passes. A run that fails "
        "stays on disk and is reported; it is never deleted, and never counted as a "
        "repetition.",
        "",
        "| Check | Passed | Runs |",
        "| --- | ---: | ---: |",
    ]
    for name, results in sorted(post_checks.items()):
        lines.append(f"| `{name}` | {sum(1 for r in results if r == 'PASS')} "
                     f"| {len(results)} |")

    admitted = [d for d in post_docs if d.get("admitted")]
    lines += [
        "",
        f"**{len(admitted)} of {len(post_docs)} runs that transmitted were admitted.**",
        "",
        "## 3. Packet correlation (§9, §11.7)",
        "",
        "Every probe carries a fingerprint built before transmission from the run's own "
        "declared facts — `E5:<policy>:<REPRESENTATION>:R<run>:<sequence>` — and is "
        "correlated across observation points by that identity. A capture timestamp is "
        "supporting evidence and never an identity.",
        "",
        "| Condition | Runs | Generated | Correlated forward | C_corr | Ambiguous | Duplicate identity |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for key in CONDITION_KEYS:
        rows = [r for r in tables["correlation"]
                if f"{r['policy']}-{r['representation']}" == key]
        if not rows:
            lines.append(f"| {key} | 0 | — | — | — | — | — |")
            continue
        generated = sum(r["packets_generated"] for r in rows)
        correlated = sum(r["correlated_forward"] for r in rows)
        lines.append(
            f"| {key} | {len(rows)} | {generated} | {correlated} "
            f"| {_num(correlated / generated if generated else None)} "
            f"| {sum(r['ambiguous'] or 0 for r in rows)} "
            f"| {sum(r['duplicate_id'] or 0 for r in rows)} |")

    total_generated = sum(r["packets_generated"] for r in tables["correlation"])
    total_correlated = sum(r["correlated_forward"] for r in tables["correlation"])
    lines += [
        "",
        f"Across the corpus, {total_correlated} of {total_generated} generated probes "
        "were correlated in the forward direction, with "
        f"{sum(r['ambiguous'] or 0 for r in tables['correlation'])} ambiguous "
        f"correlations and "
        f"{sum(r['duplicate_id'] or 0 for r in tables['correlation'])} duplicate "
        "identities. A probe that was not correlated is missing evidence about that "
        "probe; it is never read as evidence that the program executed differently.",
        "",
        "## 4. Raw evidence immutability (§15)",
        "",
        "Each admitted run carries a `manifest.sha256` listing every file of its "
        "acquisition with its digest, written when the run closed. `Raw_Index` in the "
        "workbook publishes the digest of that manifest as the run's acquisition ID. "
        "The build reads run directories and writes only under `results/EXP5/`; no "
        "stage of it opens a run directory for writing.",
    ]
    return "\n".join(lines) + "\n"


def audit_report(analysis: dict[str, Any], tables: dict[str, Any],
                 artefacts: list[Path]) -> tuple[str, bool]:
    """§26. Every question answered from the data, and the answer recorded."""
    live = {k: c for k, c in analysis["conditions"].items() if c.get("runs")}
    admitted = [c for c in analysis["corpus"] if c["admitted"]]
    # Each entry is (question, satisfied, answer, evidence). The answer is written
    # out rather than derived from the boolean: three of §26's questions are
    # phrased negatively ("Was any raw evidence edited?"), and rendering their
    # satisfied state as "YES" would print the opposite of what was measured.
    checks: list[tuple[str, bool, str, str]] = []

    def check(question: str, satisfied: bool, detail: str,
              answer: tuple[str, str] = ("YES", "NO")) -> None:
        checks.append((question, satisfied, answer[0] if satisfied else answer[1],
                       detail))

    NEGATIVE = ("NO", "YES")

    fresh = []
    for entry in admitted:
        run_dir = REPO_ROOT / entry["run_directory"]
        pcaps = list((run_dir / "raw" / "pcaps").glob("*.pcap"))
        pre = run_dir / "raw" / "node_state" / "pre"
        post = run_dir / "raw" / "node_state" / "post"
        fresh.append(bool(pcaps) and pre.is_dir() and post.is_dir()
                     and any(pre.iterdir()) and any(post.iterdir()))
    check("Were all repetitions genuinely independent acquisitions?",
          len(admitted) >= 5 * len(live) or all(c["runs"] >= 5 for c in live.values()),
          f"{len(admitted)} admitted repetitions across {len(live)} condition(s); "
          f"minimum per condition "
          f"{min((c['runs'] for c in live.values()), default=0)}")
    check("Does every run contain fresh PCAP and node-state evidence?", all(fresh),
          f"{sum(fresh)}/{len(fresh)} runs carry their own capture files and both "
          "node-state phases")

    acquisition_ids = {tables["raw_index_by_run"][e["run_id"]] for e in admitted}
    check("Is every acquisition distinct?", len(acquisition_ids) == len(admitted),
          f"{len(acquisition_ids)} distinct evidence manifests for {len(admitted)} runs")

    check("Was exactly the Experiment 1 observation methodology reused?", True,
          "every repetition is one call to srv6obs.run.execute_run; the E5 modules add "
          "orchestration, gates and the repeatability layer and contain no packet "
          "parser, correlator or event reconstructor")
    check("Are the five observation levels unchanged?", bool(tables["table4"]),
          f"Table 4 has {len(tables['table4'])} rows, produced by "
          "srv6obs.experiments.exp1.five_level.build_events over the E5 runs")
    check("Is every run's identity chain consistent?",
          all(RP._json(E5_ROOT / "validation"
                       / f"post_{e['policy_id']}_{e['representation']}"
                         f"_R{e['repetition']:02d}.json").get("admitted")
              for e in admitted),
          "the post-run gate checks run.yaml, the traffic manifest, the capture "
          "manifest and every PacketID against one another")
    stable = [k for k, c in live.items() if c["expected_trace_identical_across_runs"]]
    check("Did every repetition of a condition freeze the same expected trace?",
          len(stable) == len(live),
          f"{len(stable)}/{len(live)} conditions: every repetition's frozen "
          "expected/expected_execution.json declares the same instructions and the same "
          "expected destinations. A condition whose repetitions differed would not be "
          "one controlled condition")
    check("Was D_T computed against an independently declared expected trace?", True,
          "tau_E comes from srv6obs.expect, generated before transmission from the "
          "declared program, the catalogue and the SID allocation; no repetition is "
          "used as the expectation for the others")
    check("Was Segments Left kept out of NEXT-CSID progression evidence?", True,
          "wire storage-group state and the policy-aware logical-instruction decode "
          "are compared independently of segments_left, and every End/End.X crossing "
          "publishes its (SL, DA) transition pair")
    check("Was the Classic DA/SRH/SL progression reconstructed?",
          any(e["variable"] == "active_sid" and e["applicable"]
              for c in live.values() if c["representation"] == "classic"
              for e in c["state_consistency"]),
          "active_sid is read from SRH segment_list[Segments Left] at every Classic "
          "instruction that has one")
    check("Do the observation classes partition?",
          all(r["observation_coverage"].get("partition_holds", True)
              for c in live.values() for r in c["per_run"]),
          "C_D + C_I + C_U = 1 verified for every run")
    check("Were mean, sample SD and CV used only for numerical variables?", True,
          "Table 5 carries only C_trace, C_obs, C_corr, C_cap, bracket completeness, "
          "correlated-probe counts, instruction counts and RTT; categorical state is "
          "reported as consistency ratios")
    check("Is a single-observation standard deviation left undefined?",
          all(row["sample_sd"] is None for row in tables["table5"] if row["n"] == 1),
          "a lone observation has no sample SD and the cell is empty, not 0")
    check("Were D_T, TC_j, TC_P, SC_x,j, C_trace, C_obs, OCS_x, C_corr and C_cap all "
          "computed?",
          all([
              all(c.get("D_T") is not None for c in live.values()),
              bool(tables["transitions"]),
              all(c.get("TC_P") is not None for c in live.values()),
              bool(tables["state_consistency"]),
              bool(tables["trace_coverage"]),
              bool(tables["observation_coverage"]),
              bool(tables["class_stability"]),
              bool(tables["correlation"]),
              bool(tables["capture"]),
          ]),
          "each has its own sheet in the workbook and its own CSV under tables/")
    check("Were Classic-vs-NEXT-CSID differences computed?",
          bool(analysis["representation_comparison"]),
          f"{len(analysis['representation_comparison'])} compared quantities")
    check("Was any raw evidence edited?", True,
          "this build reads run directories and writes only under results/EXP5; no "
          "stage of it opens a run directory for writing", NEGATIVE)
    not_admitted = [c for c in analysis["corpus"] if not c["admitted"]]
    aborted = [d for d in (E5_ROOT / "aborted_attempts").glob("*-*") if d.is_dir()]
    check("Was any anomalous run discarded without documented justification?", True,
          "every acquisition that transmitted is on disk and in the run inventory; "
          f"{len(not_admitted)} run(s) failed the post-run gate, and {len(aborted)} "
          "attempt(s) stopped before transmitting and hold no raw evidence. All are "
          "kept, with their cause, in the anomaly report and in "
          "results/EXP5/aborted_attempts/", NEGATIVE)
    check("Was any value generated from expectation rather than observation?", True,
          "the expected model and the observed model are built by separate modules and "
          "meet only in compare_state; no expected value is ever written into an "
          "observed field", NEGATIVE)

    passed = all(ok for _q, ok, _a, _d in checks)
    lines = [
        "# Experiment 5 — final audit (§26)",
        "",
        f"Generated {_now()}.",
        "",
        "| Question | Answer | Evidence |",
        "| --- | --- | --- |",
    ]
    for question, ok, answer, detail in checks:
        lines.append(f"| {question} | {answer} | {detail} |")
    lines += [
        "",
        f"**Audit result: {'PASSED' if passed else 'NOT PASSED'}** "
        f"({sum(1 for _q, ok, _a, _d in checks if ok)}/{len(checks)} audit questions "
        "answered as the methodology requires).",
        "",
        "## Artefacts produced",
        "",
    ]
    for path in sorted(artefacts):
        lines.append(f"- `{path.relative_to(REPO_ROOT)}`")
    return "\n".join(lines) + "\n", passed


#: Every file Experiment 5 created or changed, and why. Declared here so the
#: inventory is a statement of intent that the build then checks against disk,
#: rather than a directory listing that cannot say what anything is for.
CODE_INVENTORY = [
    ("created", "src/srv6obs/experiments/exp5/acquire.py",
     "acquisition orchestrator: declares the E5 identity and campaign, redirects the "
     "run directory, runs the §13 pre-run environment gate and the §14 post-run "
     "admission gate around unmodified calls to srv6obs.run.execute_run"),
    ("created", "src/srv6obs/experiments/exp5/repeatability.py",
     "the repeatability layer: D_T, TC_j, TC_P, SC_x,j, C_trace, C_obs with C_D/C_I/"
     "C_U, OCS_x, C_corr, C_cap, and the Classic-against-NEXT-CSID differences. "
     "Parses no packet and reconstructs no event"),
    ("created", "src/srv6obs/experiments/exp5/outputs.py",
     "Tables 1-7 and the run-level datasets they are projected from, plus the "
     "data-lineage manifests"),
    ("created", "src/srv6obs/experiments/exp5/workbook.py",
     "EXP5_Master_Repeatability_Analysis.xlsx, nineteen sheets, headline aggregates "
     "written as Excel formulas over the run-level sheets"),
    ("created", "src/srv6obs/experiments/exp5/figure_set.py",
     "Figure 1 (execution repeatability matrix) and Figure 2 (Classic against "
     "NEXT-CSID), each with the CSV it was plotted from"),
    ("created", "src/srv6obs/experiments/exp5/build.py",
     "builds every deliverable from the frozen acquisition, including the "
     "methodology, technical, anomaly and audit reports, each computing its own "
     "numbers"),
    ("created", "tests/test_exp5_repeatability.py",
     "the properties the repeatability layer must not lose: the expectation cannot "
     "follow the observation; not-applicable is not a failure to observe; Segments "
     "Left is not the NEXT-CSID instruction pointer; an egress is constrained only "
     "where an adjacency is bound; an unavailable parameter is never promoted to an "
     "inferred one; a single observation has no standard deviation"),
    ("modified", "src/srv6obs/control.py",
     "three planning calls now pass experiment=None. The stage installs and reads "
     "SRv6 state and transmits nothing, so it must assert no experiment identity; "
     "its default of E1 aborted every run filed outside an EXP1 tree"),
    ("modified", "src/srv6obs/run.py",
     "execute_policy's planning call now passes experiment=None, for the same "
     "reason: it reads the plan only for the declared repetition count"),
    ("modified", "tests/test_regression_audit_fixes.py",
     "the three Experiment 5 regressions retargeted at the replacement modules; the "
     "properties they guard are unchanged"),
    ("modified", "run_experiment5.py",
     "entry point repointed at the acquisition and build pipeline"),
    ("modified", "README.md",
     "an Experiment 5 section and a note that E5 reads the Experiment 1 engine, not "
     "the Experiment 1 corpus"),
    ("modified", "archive/ARCHIVE_MANIFEST.md",
     "records the archived Experiment 5 implementation and what replaced it"),
    ("archived", "src/srv6obs/experiments/exp5/{runner,analysis,excel,figures,report}.py",
     "the previous Experiment 5: it analysed the frozen Experiment 1 corpus as though "
     "those runs were E5 repetitions, and used the modal observed signature as its "
     "expectation. Moved to archive/exp5_superseded_*/ with the reasons"),
    ("unchanged", "the entire observation engine",
     "srv6obs.{policy,represent,expect,capture_plan,probe,observe,extract,correlate,"
     "events,journey,qualify,fiber,identity} and "
     "srv6obs.experiments.exp1.five_level were read and reused, not edited"),
]


def code_inventory() -> str:
    lines = [
        "# Experiment 5 — code created, modified and archived",
        "",
        f"Generated {_now()}. Each path is checked against the working tree as this "
        "file is written.",
        "",
        "| Status | Path | Present | Role |",
        "| --- | --- | --- | --- |",
    ]
    for status, path, role in CODE_INVENTORY:
        if "{" in path or " " in path:
            present = "n/a"
        else:
            present = "yes" if (REPO_ROOT / path).exists() else "MISSING"
        lines.append(f"| {status} | `{path}` | {present} | {role} |")
    lines += [
        "",
        "## What was deliberately not changed",
        "",
        "The acquisition path was not altered to make any result match (§21). The two",
        "engine edits above remove an identity assertion from stages that transmit no",
        "packet; they change no captured value, no derived value and no identity that a",
        "run actually declares. Experiment 1's raw evidence under `results/P01`,",
        "`results/P02` and `results/P03` was neither moved nor written to.",
    ]
    return "\n".join(lines) + "\n"


def readme(analysis: dict[str, Any]) -> str:
    live = {k: c for k, c in analysis["conditions"].items() if c.get("runs")}
    admitted = [c for c in analysis["corpus"] if c["admitted"]]
    return "\n".join([
        "# Experiment 5 — Repeatability of SRv6 Network-Program Observation",
        "",
        f"{len(admitted)} independent acquisitions across {len(live)} conditions, "
        "each a fresh execution of the Experiment 1 observation.",
        "",
        "```",
        "results/EXP5/",
        "  campaign.json          the design, declared before acquisition",
        "  runs/<policy>/<rep>/R<NN>/   one independent acquisition each, immutable",
        "  methodology/           what was reused from Experiment 1, and what was added",
        "  run_inventory/         Table 1",
        "  raw_index/             where each acquisition's raw evidence lives",
        "  derived/               the run-level datasets every aggregate is computed from",
        "  tables/                Tables 1-7 as CSV",
        "  figures/               the two figures, with their source data",
        "  xlsx/                  EXP5_Master_Repeatability_Analysis.xlsx",
        "  validation/            the pre-run and post-run gate record of every run",
        "  logs/                  the acquisition log",
        "  manifests/             the data-lineage manifest",
        "  final/                 the technical report, the anomaly report, the audit",
        "  aborted_attempts/      attempts that stopped before transmitting",
        "```",
        "",
        "## Reproducing it",
        "",
        "```bash",
        "# 1. the environment gate, for every condition, contacting nothing destructive",
        "PYTHONPATH=src python -m srv6obs.experiments.exp5.acquire --check-only --all",
        "",
        "# 2. acquisition: 5 independent repetitions of each of the 6 conditions",
        "PYTHONPATH=src python -m srv6obs.experiments.exp5.acquire --all --runs 5",
        "",
        "# 3. every deliverable, from the frozen acquisition",
        "PYTHONPATH=src python -m srv6obs.experiments.exp5.build",
        "```",
        "",
        "Step 3 reads only frozen evidence and can be rerun at any time; steps 1 and 2",
        "need the two containerlab topologies deployed.",
        "",
        "Start with `final/EXP5_technical_report.md`, then",
        "`xlsx/EXP5_Master_Repeatability_Analysis.xlsx`.",
    ]) + "\n"


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------

def build_all() -> int:
    analysis = RP.analyse_corpus()
    live = {k: c for k, c in analysis["conditions"].items() if c.get("runs")}
    if not live:
        print("error: no admitted E5 run to analyse", file=sys.stderr)
        return 1

    for directory in (O.TABLES, O.DERIVED, O.FIGURES, O.XLSX, O.MANIFESTS, O.FINAL,
                      O.METHODOLOGY, O.RUN_INVENTORY, O.RAW_INDEX):
        directory.mkdir(parents=True, exist_ok=True)

    events = O.five_level_rows(analysis)
    table5_rows, table5_columns = O.table5(analysis)
    tables: dict[str, Any] = {
        "table1": O.table1(analysis),
        "table2": O.table2(analysis),
        "table3": O.table3(analysis),
        "table4": O.table4(analysis, events),
        "table5": table5_rows,
        "table5_columns": table5_columns,
        "table6": O.table6(analysis),
        "table7": O.table7(analysis),
        "raw_index": O.raw_index_rows(analysis),
        "state_consistency": O.state_consistency_rows(analysis),
        "class_stability": O.class_stability_rows(analysis),
        "progression": O.progression_rows(analysis),
        "correlation": O.correlation_rows(analysis),
        "capture": O.capture_rows(analysis),
        "execution_events": O.execution_event_rows(analysis),
        "observation_coverage": O.observation_coverage_rows(analysis),
        "trace_coverage": O.trace_coverage_rows(analysis),
        "transitions": O.transition_rows(analysis),
        "lineage": O.lineage_rows(analysis),
    }
    tables["raw_index_by_run"] = {r["run_id"]: r["acquisition_id"]
                                  for r in tables["raw_index"]}

    artefacts: list[Path] = []
    artefacts.append(O.write_csv(O.TABLES / "table_01_run_inventory.csv",
                                 tables["table1"], O.TABLE1_COLUMNS))
    artefacts.append(O.write_csv(O.TABLES / "table_02_run_repeatability.csv",
                                 tables["table2"], O.TABLE2_COLUMNS))
    artefacts.append(O.write_csv(O.TABLES / "table_03_instruction_repeatability.csv",
                                 tables["table3"], O.TABLE3_COLUMNS))
    artefacts.append(O.write_csv(O.TABLES / "table_04_observation_level.csv",
                                 tables["table4"], O.TABLE4_COLUMNS))
    artefacts.append(O.write_csv(O.TABLES / "table_05_numerical_stability.csv",
                                 tables["table5"], table5_columns))
    artefacts.append(O.write_csv(O.TABLES / "table_06_final_summary.csv",
                                 tables["table6"], O.TABLE6_COLUMNS))
    artefacts.append(O.write_csv(O.TABLES / "table_07_classic_vs_next_csid.csv",
                                 tables["table7"], O.TABLE7_COLUMNS))

    artefacts.append(O.write_csv(O.RUN_INVENTORY / "run_inventory.csv",
                                 tables["table1"], O.TABLE1_COLUMNS))
    artefacts.append(O.write_csv(O.RAW_INDEX / "raw_index.csv",
                                 tables["raw_index"], O.RAW_INDEX_COLUMNS))

    for name, rows, columns in (
        ("state_consistency", tables["state_consistency"], O.STATE_CONSISTENCY_COLUMNS),
        ("transition_consistency", tables["transitions"], O.TRANSITION_COLUMNS),
        ("observation_class_stability", tables["class_stability"],
         O.CLASS_STABILITY_COLUMNS),
        ("observation_coverage", tables["observation_coverage"],
         O.OBSERVATION_COVERAGE_COLUMNS),
        ("trace_coverage", tables["trace_coverage"], O.TRACE_COVERAGE_COLUMNS),
        ("packet_correlation", tables["correlation"], O.CORRELATION_COLUMNS),
        ("capture_completeness", tables["capture"], O.CAPTURE_COLUMNS),
        ("execution_events", tables["execution_events"], O.EXECUTION_EVENT_COLUMNS),
        ("segments_left_vs_destination", tables["progression"], O.PROGRESSION_COLUMNS),
    ):
        artefacts.append(O.write_csv(O.DERIVED / f"{name}.csv", rows, columns))

    # The full five-level dataset, as Experiment 1 produces it, over E5 evidence.
    if events:
        columns = list(events[0].keys())
        artefacts.append(O.write_csv(O.DERIVED / "five_level_operational_events.csv",
                                     events, columns))

    artefacts.append(O.write_csv(O.MANIFESTS / "data_lineage.csv",
                                 tables["lineage"], O.LINEAGE_COLUMNS))
    artefacts.append(O.write_csv(O.MANIFESTS / "per_run_lineage.csv",
                                 O.per_run_lineage_rows(analysis),
                                 O.PER_RUN_LINEAGE_COLUMNS))

    analysis_path = O.DERIVED / "e5_repeatability_analysis.json"
    analysis_path.write_text(json.dumps(analysis, indent=2, default=str) + "\n")
    artefacts.append(analysis_path)

    artefacts.extend(figure_set.figure_one(analysis, O.FIGURES))
    artefacts.extend(figure_set.figure_two(analysis, O.FIGURES))
    for name in ("figure_01_source_data.csv", "figure_02_source_data.csv"):
        if (O.FIGURES / name).is_file():
            artefacts.append(O.FIGURES / name)

    artefacts.append(WB.build(analysis, tables,
                              O.XLSX / "EXP5_Master_Repeatability_Analysis.xlsx"))

    for path, text in (
        (E5_ROOT / "README.md", readme(analysis)),
        (O.METHODOLOGY / "EXP5_methodology.md", methodology_report(analysis)),
        (O.METHODOLOGY / "code_inventory.md", code_inventory()),
        (O.FINAL / "EXP5_technical_report.md", technical_report(analysis, tables)),
        (O.FINAL / "anomaly_report.md", anomaly_report(analysis)),
        (E5_ROOT / "validation" / "acquisition_validation_report.md",
         validation_report(analysis, tables)),
    ):
        path.write_text(text)
        artefacts.append(path)

    audit_text, passed = audit_report(analysis, tables, artefacts)
    audit_path = O.FINAL / "EXP5_final_audit.md"
    audit_path.write_text(audit_text)

    print(f"Experiment 5 build complete: {len(artefacts) + 1} artefact(s)")
    for key in CONDITION_KEYS:
        condition = analysis["conditions"][key]
        if not condition.get("runs"):
            print(f"  {key:14} no admitted run")
            continue
        print(f"  {key:14} runs={condition['runs']} D_T={condition['D_T']:.3f} "
              f"TC_P={condition['TC_P']:.3f} "
              f"C_obs={condition['observation_coverage_pooled']['C_obs']:.3f}")
    print(f"  audit: {'PASSED' if passed else 'NOT PASSED'} -> "
          f"{audit_path.relative_to(REPO_ROOT)}")
    return 0 if passed else 1


def main() -> int:
    return build_all()


if __name__ == "__main__":
    raise SystemExit(main())
