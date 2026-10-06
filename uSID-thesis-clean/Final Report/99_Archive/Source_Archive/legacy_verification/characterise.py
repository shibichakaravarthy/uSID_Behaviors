"""Cross-run characterisation (§4.7 Eq. 4.14, §4.4 Eq. 4.5-4.6).

A cross-run step rather than a run stage: it reads a set of completed run
directories and writes evidence tables under `analysis/<study>/`.

It computes the paired classic/uSID comparison of Table 4.4, consistency
`cons = N_matching / r` (Eq. 4.14), the k_eff determination from observed
carrier counts, and observed L_srh/L_pkt against Eq. 4.5-4.6.

It draws no conclusion. §4.9 names explanations to be investigated if the
expected difference between the representations fails to appear, and they are
emitted here as explicit checks with their outcomes rather than as prose. Where
a comparison cannot be made — no paired run of the other representation, r = 1
so Eq. 4.14 is undefined, no program length that discriminates k_eff — that is
stated as not establishable rather than filled in.
"""

from __future__ import annotations

import argparse
import json
from collections import defaultdict
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]


def _load_run(run_dir: Path) -> dict[str, Any] | None:
    """One run's identity and results, or ``None`` if it is not analysable."""
    run_yaml = run_dir / "run.yaml"
    coverage = run_dir / "derived" / "coverage.json"
    if not run_yaml.is_file() or not coverage.is_file():
        return None
    identity = yaml.safe_load(run_yaml.read_text())
    if identity.get("status") != "raw_evidence_collected":
        return None

    def read(name: str) -> dict[str, Any] | None:
        path = run_dir / "derived" / name
        return json.loads(path.read_text()) if path.is_file() else None

    return {
        "run_dir": str(run_dir.relative_to(REPO_ROOT)) if run_dir.is_relative_to(REPO_ROOT) else str(run_dir),
        "run_id": identity["run_id"],
        "program": identity.get("program"),
        "representation": identity.get("representation"),
        "observation_condition": identity.get("observation_condition"),
        "fault_condition": identity.get("fault_condition"),
        "n": identity.get("program_length_n"),
        "h": identity.get("path_length_h"),
        "predicted_verdict": identity.get("predicted_verdict"),
        "texp_sha256": identity.get("texp_sha256"),
        "coverage": json.loads(coverage.read_text()),
        "verification": read("verification.json"),
        "size_control": read("size_control.json"),
        "observability": read("observability.json"),
        "environment": json.loads((run_dir / "raw" / "environment.json").read_text())
        if (run_dir / "raw" / "environment.json").is_file() else None,
    }


def _environments_match(a: dict[str, Any] | None, b: dict[str, Any] | None) -> dict[str, Any]:
    """Whether two runs ran on the same software and host (§4.10.1).

    Only the *versions* are compared, and only on the nodes both runs recorded.
    Which nodes a run collects state from is a function of its instrumentation,
    so a differing node set is a difference in instrumentation, not in the
    environment, and reporting it as one would make a paired classic/uSID
    comparison look unmatched.
    """
    if a is None or b is None:
        return {"match": None, "reason": "one run recorded no environment"}
    shared = sorted(set(a.get("nodes", {})) & set(b.get("nodes", {})))
    fields = ("frr_version", "iproute2_version", "os_release")
    differing = [
        {"node": node, "field": field, "a": a["nodes"][node].get(field), "b": b["nodes"][node].get(field)}
        for node in shared for field in fields
        if a["nodes"][node].get(field) != b["nodes"][node].get(field)
    ]
    return {
        "match": a.get("host") == b.get("host") and not differing,
        "host_match": a.get("host") == b.get("host"),
        "nodes_compared": len(shared),
        "nodes_only_in_one_run": sorted(set(a.get("nodes", {})) ^ set(b.get("nodes", {}))),
        "differing_versions": differing,
    }


def _consistency(runs: list[dict[str, Any]]) -> dict[str, Any]:
    """Eq. 4.14: cons = N_matching / r, over runs of one identical condition.

    Categorical outcomes are never averaged: a divergent run is named and kept.
    """
    groups: dict[tuple, list[dict[str, Any]]] = defaultdict(list)
    for run in runs:
        groups[(run["program"], run["representation"], run["observation_condition"],
                run["fault_condition"])].append(run)

    results = []
    for key, group in sorted(groups.items(), key=lambda item: str(item[0])):
        program, representation, condition, fault = key
        r = len(group)
        if r < 2:
            results.append({
                "program": program, "representation": representation,
                "observation_condition": condition, "fault_condition": fault,
                "r": r, "cons": None,
                "not_establishable": (
                    "Eq. 4.14 is undefined at r = 1: one run cannot show whether the reconstructed "
                    "trace is reproducible. The repetition count is an open decision."
                ),
            })
            continue
        # The reference trace is the first run's; a run matches when its
        # per-transition verdicts and its observability classes are identical.
        def signature(run: dict[str, Any]) -> str:
            verdicts = [(v["step"], v["v_i"]) for v in (run["verification"] or {}).get("transition_verdicts", [])]
            classes = [
                (t["step"], p["parameter"], p["class"])
                for t in (run["observability"] or {}).get("transitions", [])
                for p in t["parameters"]
            ]
            return json.dumps({"verdicts": verdicts, "classes": classes}, sort_keys=True)

        reference = signature(group[0])
        matching = [run for run in group if signature(run) == reference]
        divergent = [run["run_id"] for run in group if signature(run) != reference]
        results.append({
            "program": program, "representation": representation,
            "observation_condition": condition, "fault_condition": fault,
            "r": r, "N_matching": len(matching), "cons": len(matching) / r,
            "reference_run": group[0]["run_id"],
            "divergent_runs": divergent,
            "note": "divergent runs are retained and named; categorical outcomes are never averaged",
        })
    return {"equation": "4.14", "conditions": results}


def _keff_implied(slots: int | None, observed_m: list[int] | None, v_p: str | None) -> str | None:
    """What a discriminating run's carrier count and verdict imply about k_eff.

    Returns ``None`` — not a guess — whenever the evidence does not settle it:
    an unread carrier count, a carrier count that varies across observation
    points, or a verdict that is neither PASS nor FAIL. §4.7's uniqueness rule
    is applied literally here.
    """
    if slots != 6 or not observed_m or len(observed_m) != 1:
        return None
    m = observed_m[0]
    if m == 1 and v_p == "PASS":
        return "6"
    if m == 2:
        return "5"
    if m == 1 and v_p == "FAIL":
        return "5"
    return None


def _keff(runs: list[dict[str, Any]]) -> dict[str, Any]:
    """The k_eff determination, from observed carrier counts (§4.4).

    k_eff is never configured. A program discriminates k_eff = 6 from k_eff = 5
    only at exactly six micro-instruction slots, where m = 1 under the first and
    m = 2 under the second. The observed carrier count is what decides it.
    """
    observations = []
    for run in runs:
        if run["representation"] != "usid" or not run["size_control"]:
            continue
        predicted = (run["size_control"].get("predicted_bytes") or {})
        slots = predicted.get("slots")
        candidates = predicted.get("usid") or {}
        discriminates = len({value for value in candidates.values()}) > 1
        distinct = run["size_control"].get("distinct_observed") or []
        # Eq. 4.6 reads m from the carrier count, and the SRH is supposed to
        # hold the m-1 carriers beyond the active one. That reading only holds
        # if every SRH segment IS an additional carrier. Where the headend does
        # not use a reduced encapsulation the SRH also holds a copy of the
        # active carrier, and a segment count is then not a carrier count. The
        # observed quantities are reported; m is not asserted from them.
        residual_copy_possible = any(
            entry["srh_present"] and entry["segment_count"] > 0 for entry in distinct
        ) and (candidates.get("k_eff_6") == 0 or candidates.get("k_eff_5") == 0)
        observed_m = None if residual_copy_possible else sorted(
            {1 + entry["segment_count"] for entry in distinct}
        )
        v_p = (run.get("verification") or {}).get("v_P")
        observations.append({
            "run_id": run["run_id"], "program": run["program"], "slots": slots,
            "predicted_L_srh_by_k_eff": candidates,
            "discriminates_k_eff": discriminates,
            "observed_srh_segment_counts": sorted({entry["segment_count"] for entry in distinct}),
            "observed_carrier_count_m": observed_m,
            "v_P": v_p,
            "k_eff_implied": _keff_implied(slots, observed_m, v_p) if discriminates else None,
            "m_not_determined_reason": (
                "the SRH carries a segment where Eq. 4.6 predicts no SRH at all, so at least one "
                "segment is a copy of a carrier rather than an additional one; the segment count "
                "cannot be read as a carrier count until the encapsulation mode is settled"
            ) if residual_copy_possible else None,
            "note": None if discriminates else (
                f"at {slots} slots both candidate k_eff give the same prediction, so this program "
                "cannot distinguish them; §4.4 requires a program of exactly six slots"
            ),
        })
    discriminating = [o for o in observations if o["discriminates_k_eff"]]
    implied = sorted({o["k_eff_implied"] for o in discriminating if o["k_eff_implied"]})
    if not discriminating:
        determination, not_establishable = None, (
            "no archived run uses a program whose slot count discriminates k_eff = 6 from "
            "k_eff = 5. k_eff remains undetermined and must not be configured."
        )
    elif len(implied) == 1:
        determination, not_establishable = implied[0], None
    elif not implied:
        determination, not_establishable = None, (
            "a discriminating program was run, but no run yielded a carrier count and a "
            "verdict together, so k_eff is not established by the evidence set."
        )
    else:
        determination, not_establishable = None, (
            f"discriminating runs imply different values for k_eff ({', '.join(implied)}). "
            "More than one execution history is consistent with the evidence, so k_eff is U."
        )
    return {
        "determination": determination,
        "not_establishable": not_establishable,
        "method": (
            "A program of exactly six micro-instruction slots discriminates the two candidates: "
            "m = 1 under k_eff = 6 and m = 2 under k_eff = 5 (§4.4). The encoder packs to the "
            "nominal k of Eq. 4.2, so a six-slot program is emitted as one fully occupied carrier "
            "with no room for an End-of-Carrier value. Observing m = 1 *and* an aggregate verdict "
            "of PASS therefore establishes that no slot is reserved for the terminator "
            "(k_eff = 6); a program that does not execute establishes that one is (k_eff = 5). "
            "The verdict is required: m = 1 alone only restates how the headend was configured."
        ),
        "observations": observations,
    }


def _refutation_checks(runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """§4.9's named explanations, as checks with outcomes.

    They are emitted whatever the outcome, so the check is on record rather
    than invoked only when convenient. The third explanation §4.9 listed was a
    statement about ΔC_obs and was withdrawn with Eq. 4.17; the two that
    remain are read from the multi-point captures alone and do not depend on
    a paired observation condition.
    """
    residual = []
    for run in runs:
        control = run.get("size_control") or {}
        for entry in control.get("distinct_observed") or []:
            if run["representation"] == "usid" and entry["srh_present"] and entry["segment_count"] > 0:
                residual.append({
                    "run_id": run["run_id"], "L_srh_bytes": entry["L_srh_bytes"],
                    "segment_count": entry["segment_count"],
                })
    divergences = [
        {"run_id": run["run_id"], "divergences": run["size_control"]["divergences"]}
        for run in runs if (run.get("size_control") or {}).get("divergences")
    ]

    return [
        {
            "explanation": "the tested implementation retains a residual copy of consumed micro-instructions within the packet",
            "outcome": "OBSERVED" if residual else "not observed",
            "evidence": residual[:6],
            "detail": (
                "uSID packets carry an SRH holding segment(s) beyond the active carrier. Under Eq. 4.6 "
                "an m = 1 program carries no SRH at all, so any segment present is a copy of a carrier "
                "the Destination Address has already advanced past — and it is readable at a single "
                "observation point."
            ) if residual else "no uSID run carries an SRH segment beyond the active carrier",
        },
        {
            "explanation": "the carrier model of Eq. 4.6 may not accurately represent the emitted packets",
            "outcome": "DIVERGENCE OBSERVED" if divergences else "no divergence observed",
            "evidence": divergences[:6],
            "detail": "observed L_srh against the predictions of Eq. 4.5 / 4.6, from the same captures",
        },
    ]


def _table_4_4(runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Table 4.4's reporting structure, filled from the archived runs."""
    rows = []
    for run in sorted(runs, key=lambda r: (r["representation"] or "", r["observation_condition"] or "")):
        control = run.get("size_control") or {}
        distinct = control.get("distinct_observed") or []
        rows.append({
            "run_id": run["run_id"],
            "logical_program": run["program"],
            "representation": run["representation"],
            "observation_condition": run["observation_condition"],
            "fault_condition": run["fault_condition"],
            "n": run["n"], "h": run["h"],
            "srh_present_observed": sorted({entry["srh_present"] for entry in distinct}),
            "observed_L_srh_bytes": sorted({entry["L_srh_bytes"] for entry in distinct}),
            "C_trace": run["coverage"]["trace_coverage"]["C_trace"],
            "C_obs": run["coverage"]["observability_coverage"]["C_obs"],
            "N_D": run["coverage"]["observability_coverage"]["N_D"],
            "N_I": run["coverage"]["observability_coverage"]["N_I"],
            "N_U": run["coverage"]["observability_coverage"]["N_U"],
            "v_P": (run["verification"] or {}).get("v_P"),
            "predicted_verdict": run["predicted_verdict"],
            "prediction_matched": (run["verification"] or {}).get("prediction_matched"),
        })
    return rows


def characterise(run_dirs: list[Path], study: str, out_root: Path) -> dict[str, Any]:
    runs = [run for run in (_load_run(d) for d in run_dirs) if run is not None]
    if not runs:
        raise SystemExit("no analysable run directory was given (each needs run.yaml and derived/coverage.json)")

    output_dir = out_root / study
    output_dir.mkdir(parents=True, exist_ok=True)

    comparison = {
        "schema": "comparison-v1", "study": study,
        "runs_included": [run["run_id"] for run in runs],
        "table_4_4": _table_4_4(runs),
        "refutation_checks": _refutation_checks(runs),
        "representations_present": sorted({run["representation"] for run in runs}),
        "paired_comparison_possible": len({run["representation"] for run in runs}) == 2,
    }
    consistency = {"schema": "consistency-v1", "study": study, **_consistency(runs)}
    keff = {"schema": "keff-v1", "study": study, **_keff(runs)}

    (output_dir / "comparison.json").write_text(json.dumps(comparison, indent=2) + "\n")
    (output_dir / "consistency.json").write_text(json.dumps(consistency, indent=2) + "\n")
    (output_dir / "keff.json").write_text(json.dumps(keff, indent=2) + "\n")
    (output_dir / "characterisation.md").write_text(_markdown(comparison, consistency, keff))

    return {
        "study_dir": str(output_dir),
        "runs": len(runs),
        "paired_comparison_possible": comparison["paired_comparison_possible"],
        "representations_present": comparison["representations_present"],
    }


def _markdown(comparison: dict[str, Any], consistency: dict[str, Any], keff: dict[str, Any]) -> str:
    """Evidence tables for manual analysis. States what was observed and what
    remained unestablished; draws no conclusion."""
    lines = [
        f"# Characterisation — {comparison['study']}",
        "",
        "Evidence tables assembled from the archived runs named below. This document states what "
        "was observed and what remained unestablished. It draws no conclusion; the research "
        "analysis is the author's.",
        "",
        "## Table 4.4 — comparison dimensions, per run",
        "",
        "| run | E | obs | fault | n | h | SRH | L_srh | C_trace | C_obs | D | I | U | v_P | predicted |",
        "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for row in comparison["table_4_4"]:
        lines.append(
            f"| {row['run_id']} | {row['representation']} | {row['observation_condition']} | "
            f"{row['fault_condition']} | {row['n']} | {row['h']} | {row['srh_present_observed']} | "
            f"{row['observed_L_srh_bytes']} | {row['C_trace']} | "
            f"{row['C_obs'] if row['C_obs'] is None else round(row['C_obs'], 4)} | "
            f"{row['N_D']} | {row['N_I']} | {row['N_U']} | {row['v_P']} | {row['predicted_verdict']} |"
        )

    if not comparison["paired_comparison_possible"]:
        lines += [
            "",
            f"The paired classic/uSID comparison is **not establishable** from this run set: only "
            f"{comparison['representations_present']} is archived. Table 4.4's contrast needs both.",
        ]

    lines += ["", "## §4.9 — the three named refutation explanations", ""]
    for check in comparison["refutation_checks"]:
        lines += [f"**{check['explanation']}**", "", f"- outcome: `{check['outcome']}`",
                   f"- {check['detail']}", ""]

    lines += ["## Eq. 4.14 — consistency", ""]
    for entry in consistency["conditions"]:
        label = f"{entry['program']} / {entry['representation']} / {entry['observation_condition']} / {entry['fault_condition']}"
        if entry.get("not_establishable"):
            lines.append(f"- **{label}**: r = {entry['r']}, not establishable — {entry['not_establishable']}")
        else:
            lines.append(f"- **{label}**: r = {entry['r']}, cons = {entry['cons']:.3f}, divergent: {entry['divergent_runs'] or 'none'}")

    lines += ["", "## §4.4 — the k_eff determination", ""]
    if keff.get("not_establishable"):
        lines.append(f"Not establishable: {keff['not_establishable']}")
    for entry in keff["observations"]:
        lines.append(
            f"- {entry['run_id']}: {entry['slots']} slots, observed SRH segment counts "
            f"{entry['observed_srh_segment_counts']}, carrier count m = "
            f"{entry['observed_carrier_count_m'] or 'not determined'}, "
            f"discriminates k_eff: {entry['discriminates_k_eff']}"
            + (f" — {entry['m_not_determined_reason']}" if entry.get("m_not_determined_reason") else "")
            + (f" — {entry['note']}" if entry.get("note") else "")
        )
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_dirs", nargs="+", type=Path, help="completed run directories")
    parser.add_argument("--study", default="default", help="name of the analysis/<study>/ directory")
    parser.add_argument("--out", type=Path, default=REPO_ROOT / "analysis")
    args = parser.parse_args()
    print(json.dumps(characterise(args.run_dirs, args.study, args.out), indent=2))


if __name__ == "__main__":
    main()
