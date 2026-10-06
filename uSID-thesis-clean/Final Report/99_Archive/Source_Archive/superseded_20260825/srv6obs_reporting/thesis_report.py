import argparse
import csv
import json
import logging
import os
import shutil
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
POLICIES = ["P1", "P2", "P3", "P4", "P5"]
REPRESENTATIONS = ["classic", "usid"]
# `multi` is the only observation condition. The one-point `single` control
# existed to make Eq. 4.17 computable and was withdrawn with it.
CONDITIONS = ["multi"]

def normalize_label(rep: str) -> str:
    r = rep.lower()
    if r in ("classic", "classic_srv6", "srv6"): return "Classic SRv6"
    if r in ("usid", "next-csid", "compressed", "micro-sid"): return "uSID / NEXT-CSID"
    return rep

NO_FAULT = "none"


def class_counts(run: Optional[Dict[str, Any]]) -> Tuple[int, int, int]:
    """Count D/I/U over every required parameter of every transition.

    observability-v1 publishes the classification per parameter and carries no
    pre-aggregated N_D/N_I/N_U totals, so the counts are summed here. Reading
    absent keys silently yielded zero and emptied the D/I/U columns.
    """
    obs = (run.get("observability") or {}) if run else {}
    counts = {"D": 0, "I": 0, "U": 0}
    for transition in obs.get("transitions", []):
        for parameter in transition.get("parameters", []):
            klass = parameter.get("class")
            if klass in counts:
                counts[klass] += 1
    return counts["D"], counts["I"], counts["U"]


def build_run_maps(runs: List[Dict[str, Any]]) -> Tuple[Dict[Tuple, Dict[str, Any]], Dict[Tuple, Dict[str, Any]]]:
    """Index runs by full identity, and separately by baseline identity.

    A fault run shares program, representation and observation condition with
    the clean run it perturbs; only fault_condition separates them. Keying on
    the first three alone let an injected-fault run overwrite the baseline it
    was meant to be compared against, so a deliberately failing run could be
    reported as the policy's result. The comparison tables read `baseline`,
    which admits only fault_condition == "none".
    """
    by_identity: Dict[Tuple, Dict[str, Any]] = {}
    baseline: Dict[Tuple, Dict[str, Any]] = {}
    for r in runs:
        record = r.get("run")
        if not record:
            continue
        key = (record["program"], record["representation"], record["observation_condition"])
        fault = str(record.get("fault_condition", NO_FAULT) or NO_FAULT).lower()
        by_identity[key + (fault,)] = r
        if fault == NO_FAULT:
            baseline[key] = r
    return by_identity, baseline


def find_run(runs_dir: Path, program: str, representation: str, condition: str) -> Optional[Path]:
    matches = sorted(runs_dir.glob(f"{program}-{representation}-{condition}_*"))
    return matches[-1] if matches else None

def load_run(run_dir: Path) -> Dict[str, Any]:
    def read_json(relative: str) -> Any:
        path = run_dir / relative
        return json.loads(path.read_text()) if path.exists() else None
    import yaml
    run_yaml = run_dir / "run.yaml"
    return {
        "run_id": run_dir.name,
        "run_dir": run_dir,
        "run": yaml.safe_load(run_yaml.read_text()) if run_yaml.exists() else None,
        "texp": read_json("expected/Texp.json"),
        "representation": read_json("expected/representation.json"),
        "tobs": read_json("derived/Tobs.json"),
        "coverage": read_json("derived/coverage.json"),
        "observability": read_json("derived/observability.json"),
        "verification": read_json("derived/verification.json"),
        "size_control": read_json("derived/size_control.json"),
    }

def check_data_quality(runs: List[Dict[str, Any]], out_dir: Path) -> bool:
    lines = ["# Data Quality Report\n"]
    errors = []
    
    _, baseline = build_run_maps(runs)
    found = set(baseline)
             
    for p in POLICIES:
        for rep in REPRESENTATIONS:
            for cond in CONDITIONS:
                if (p, rep, cond) not in found:
                    errors.append(f"Missing baseline (fault_condition: none) run for {p} {rep} {cond}")

    for r in runs:
        if not r["run"]: continue
        rid = r["run_id"]
        obs = r.get("observability") or {}
        cov = r.get("coverage") or {}
        
        n_req = sum(class_counts(r))
        cobs = (cov.get("observability_coverage") or {}).get("C_obs")
        ctrace = (cov.get("trace_coverage") or {}).get("C_trace")
        
        if cobs is not None and not (0 <= cobs <= 1): errors.append(f"[{rid}] Impossible C_obs: {cobs}")
        if ctrace is not None and not (0 <= ctrace <= 1): errors.append(f"[{rid}] Impossible C_trace: {ctrace}")
        # An analysed run always requires at least one parameter. Zero means the
        # derived evidence is absent or unreadable, which must not be reported
        # as a policy result.
        if not obs: errors.append(f"[{rid}] No observability report; run has not been analysed")
        elif n_req == 0: errors.append(f"[{rid}] Observability report classifies no required parameter")
        
    out_dir.mkdir(parents=True, exist_ok=True)
    if not errors:
        lines.append("✅ **All data quality checks passed.**")
    else:
        lines.append("❌ **Data quality checks failed:**\n")
        lines.extend([f"- {e}" for e in errors])
    
    (out_dir / "DATA_QUALITY.md").write_text("\n".join(lines) + "\n")
    return len(errors) == 0

def write_md_table(path: Path, headers: List[str], rows: List[List[Any]]) -> None:
    lines = []
    lines.append("| " + " | ".join(headers) + " |")
    lines.append("|" + "|".join(["---" for _ in headers]) + "|")
    for r in rows:
        lines.append("| " + " | ".join(str(x) if x is not None else "NA" for x in r) + " |")
    path.write_text("\n".join(lines) + "\n")

def get_metric(run: Dict[str, Any], group: str, sub: str, default: Any = None) -> Any:
    if not run or not run.get(group): return default
    return run[group].get(sub, default)

def get_srh_size(run: Dict[str, Any]) -> str:
    sz = run.get("size_control") or {}
    dist = sz.get("distinct_observed") or []
    sizes = sorted({d["L_srh_bytes"] for d in dist})
    return ", ".join(map(str, sizes)) if sizes else "not established"

def get_pkt_size(run: Dict[str, Any]) -> str:
    sz = run.get("size_control") or {}
    obs = sz.get("observed_states") or []
    sizes = sorted({s["L_pkt_bytes"] for s in obs if s.get("in_srv6_domain") and s.get("L_pkt_bytes") is not None})
    return ", ".join(map(str, sizes)) if sizes else "not established"

def get_prog_len(run: Dict[str, Any]) -> str:
    rep = run.get("representation") or {}
    classic = rep.get("classic") or {}
    sl = classic.get("segment_list", [])
    return str(len(sl)) if sl else "not established"
    
def get_carrier_count(run: Dict[str, Any]) -> str:
    if run["run"]["representation"] != "usid": return "NA"
    rep = run.get("representation") or {}
    usid = rep.get("usid") or {}
    c = usid.get("carriers", [])
    return str(len(c)) if c else "not established"

def generate_tables(runs: List[Dict[str, Any]], out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    
    # Organize runs. Table 1 enumerates every run including fault variants;
    # every comparison table below reads baselines only.
    by_identity, run_map = build_run_maps(runs)

    # TABLE 1: Experimental condition summary
    # Policy | Representation | Observation | Fault | Runs | Verification
    t1_rows = []
    for p in POLICIES:
        for rep in REPRESENTATIONS:
            for cond in CONDITIONS:
                for key, r in sorted(by_identity.items()):
                    if key[:3] != (p, rep, cond): continue
                    fault = r["run"].get("fault_condition", "None")
                    verdict = get_metric(r, "verification", "v_P", "not established")
                    t1_rows.append([p, normalize_label(rep), cond.capitalize(), fault, 1, verdict])
    write_md_table(out_dir / "01_experimental_condition_summary.md", 
                   ["Policy", "Representation", "Observation", "Fault", "Runs", "Verification"], t1_rows)

    # TABLE 2: Structural representation summary
    # Policy | Representation | Program length | Carrier count | SRH size | Packet length
    t2_rows = []
    for p in POLICIES:
        for rep in REPRESENTATIONS:
            r = run_map.get((p, rep, "multi"))
            if not r: continue
            t2_rows.append([p, normalize_label(rep), get_prog_len(r), get_carrier_count(r), 
                            get_srh_size(r), get_pkt_size(r)])
    write_md_table(out_dir / "02_structural_representation.md", 
                   ["Policy", "Representation", "Program length", "Carrier count", "SRH size", "Packet length"], t2_rows)

    # TABLE 3: MAIN OBSERVABILITY TABLE
    # Policy | Representation | Observation | D | I | U | Nreq | Ctrace | Cobs | Verdict
    t3_rows = []
    for p in POLICIES:
        for rep in REPRESENTATIONS:
            for cond in CONDITIONS:
                r = run_map.get((p, rep, cond))
                if not r: continue
                d, i, u = class_counts(r)
                nreq = d+i+u
                ctrace = get_metric(r, "coverage", "trace_coverage", {}).get("C_trace")
                cobs = get_metric(r, "coverage", "observability_coverage", {}).get("C_obs")
                
                ct_str = f"{ctrace*100:.1f}%" if ctrace is not None else "NA"
                co_str = f"{cobs*100:.1f}%" if cobs is not None else "NA"
                verdict = get_metric(r, "verification", "v_P", "not established")
                t3_rows.append([p, normalize_label(rep), cond.capitalize(), d, i, u, nreq, ct_str, co_str, verdict])
    write_md_table(out_dir / "03_main_observability.md", 
                   ["Policy", "Representation", "Observation", "D", "I", "U", "Nreq", "Ctrace", "Cobs", "Verdict"], t3_rows)

    # TABLE 4: Classic vs uSID comparison (Multi)
    # Policy | Ctrace Classic | Ctrace uSID | Delta Ctrace | Cobs Classic | Cobs uSID | Delta Cobs | U Classic | U uSID | Delta U
    t4_rows = []
    for p in POLICIES:
        rc = run_map.get((p, "classic", "multi"))
        ru = run_map.get((p, "usid", "multi"))
        if not rc or not ru: continue
        
        ct_c = get_metric(rc, "coverage", "trace_coverage", {}).get("C_trace", 0)
        ct_u = get_metric(ru, "coverage", "trace_coverage", {}).get("C_trace", 0)
        co_c = get_metric(rc, "coverage", "observability_coverage", {}).get("C_obs", 0)
        co_u = get_metric(ru, "coverage", "observability_coverage", {}).get("C_obs", 0)
        u_c = class_counts(rc)[2]
        u_u = class_counts(ru)[2]
        
        t4_rows.append([
            p, f"{ct_c*100:.1f}%", f"{ct_u*100:.1f}%", f"{(ct_u-ct_c)*100:.1f}%",
            f"{co_c*100:.1f}%", f"{co_u*100:.1f}%", f"{(co_u-co_c)*100:.1f}%",
            u_c, u_u, u_u - u_c
        ])
    write_md_table(out_dir / "04_classic_vs_usid.md", 
                   ["Policy", "Ctrace Classic", "Ctrace uSID", "Delta Ctrace", "Cobs Classic", "Cobs uSID", "Delta Cobs", "U Classic", "U uSID", "Delta U"], t4_rows)


def format_fig(ax, title: str, xlabel: str, ylabel: str):
    ax.set_title(title, fontsize=11, pad=10)
    ax.set_xlabel(xlabel, fontsize=9)
    ax.set_ylabel(ylabel, fontsize=9)
    ax.tick_params(labelsize=8)
    ax.spines[["top", "right"]].set_visible(False)
    ax.grid(axis="y", alpha=0.25, linewidth=0.6)

def generate_graphs(runs: List[Dict[str, Any]], out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    _, run_map = build_run_maps(runs)

    # Graph 1: Cobs by Policy and Representation (Multi)
    fig, ax = plt.subplots(figsize=(8, 4))
    x = range(len(POLICIES))
    
    cobs_classic = [get_metric(run_map.get((p, "classic", "multi")), "coverage", "observability_coverage", {}).get("C_obs", 0) * 100 for p in POLICIES]
    cobs_usid = [get_metric(run_map.get((p, "usid", "multi")), "coverage", "observability_coverage", {}).get("C_obs", 0) * 100 for p in POLICIES]
    
    ax.bar([i - 0.2 for i in x], cobs_classic, width=0.4, label="Classic SRv6", color="#3b6ea5")
    ax.bar([i + 0.2 for i in x], cobs_usid, width=0.4, label="uSID / NEXT-CSID", color="#a8443c")
    
    ax.set_xticks(list(x)); ax.set_xticklabels(POLICIES)
    ax.set_ylim(0, 105)
    format_fig(ax, "Observability Coverage (Cobs) by Policy and Representation", "Policy", "Observability Coverage, Cobs (%)")
    ax.legend(fontsize=8, frameon=False, loc="lower right")
    fig.tight_layout(); fig.savefig(out_dir / "02_cobs_by_policy_representation.png", dpi=150); plt.close(fig)

    # Graph 2: Observability Classification by Policy and Representation (100% stacked bar)
    fig, ax = plt.subplots(figsize=(10, 5))
    labels = []
    d_vals, i_vals, u_vals = [], [], []
    for p in POLICIES:
        for rep in REPRESENTATIONS:
            r = run_map.get((p, rep, "multi"))
            d, i, u = class_counts(r)
            tot = d + i + u
            if tot == 0:
                d_vals.append(0); i_vals.append(0); u_vals.append(0)
            else:
                d_vals.append(100 * d / tot)
                i_vals.append(100 * i / tot)
                u_vals.append(100 * u / tot)
            labels.append(f"{p}\n{normalize_label(rep).replace(' / NEXT-CSID', '')}")
            
    x_idx = range(len(labels))
    ax.bar(x_idx, d_vals, label="Directly Observed (D)", color="#3f7d4e")
    ax.bar(x_idx, i_vals, bottom=d_vals, label="Inferred (I)", color="#c08a3e")
    ax.bar(x_idx, u_vals, bottom=[dv + iv for dv, iv in zip(d_vals, i_vals)], label="Not Establishable (U)", color="#a8443c")
    
    ax.set_xticks(list(x_idx)); ax.set_xticklabels(labels, rotation=45, ha="right")
    ax.set_ylim(0, 105)
    format_fig(ax, "Observability Classification by Policy and Representation", "Policy and Representation", "Share of Required Observations (%)")
    ax.legend(fontsize=8, frameon=False, bbox_to_anchor=(1.0, 1.0))
    fig.tight_layout(); fig.savefig(out_dir / "03_diu_composition.png", dpi=150); plt.close(fig)

    # Graph 4: Trace Coverage Ctrace
    fig, ax = plt.subplots(figsize=(8, 4))
    ct_classic = [get_metric(run_map.get((p, "classic", "multi")), "coverage", "trace_coverage", {}).get("C_trace", 0)*100 for p in POLICIES]
    ct_usid = [get_metric(run_map.get((p, "usid", "multi")), "coverage", "trace_coverage", {}).get("C_trace", 0)*100 for p in POLICIES]
    
    ax.bar([i - 0.2 for i in x], ct_classic, width=0.4, label="Classic SRv6", color="#3b6ea5")
    ax.bar([i + 0.2 for i in x], ct_usid, width=0.4, label="uSID / NEXT-CSID", color="#a8443c")
    ax.set_xticks(list(x)); ax.set_xticklabels(POLICIES)
    ax.set_ylim(0, 105)
    format_fig(ax, "Trace Coverage (Ctrace) by Policy and Representation", "Policy", "Trace Coverage, Ctrace (%)")
    ax.legend(fontsize=8, frameon=False, loc="lower right")
    fig.tight_layout(); fig.savefig(out_dir / "05_ctrace_by_policy_representation.png", dpi=150); plt.close(fig)

    # Graph 5: SRH Size
    fig, ax = plt.subplots(figsize=(8, 4))
    srh_classic = []
    srh_usid = []
    for p in POLICIES:
        rc = run_map.get((p, "classic", "multi"))
        ru = run_map.get((p, "usid", "multi"))
        
        def pick_first_srh(r):
            sz = str(get_srh_size(r)).split(",")[0]
            if sz.isdigit(): return int(sz)
            return 0
            
        srh_classic.append(pick_first_srh(rc) if rc else 0)
        srh_usid.append(pick_first_srh(ru) if ru else 0)

    ax.bar([i - 0.2 for i in x], srh_classic, width=0.4, label="Classic SRv6", color="#3b6ea5")
    ax.bar([i + 0.2 for i in x], srh_usid, width=0.4, label="uSID / NEXT-CSID", color="#a8443c")
    ax.set_xticks(list(x)); ax.set_xticklabels(POLICIES)
    # y-axis auto scaling is fine here since it's bytes, but wait - brief says "Do not automatically rescale the y-axis" 
    # but that was for 0-100% Cobs graphs. For bytes, we can use default, but let's just make it start at 0 and add 20%.
    max_val = max(max(srh_classic), max(srh_usid))
    ax.set_ylim(0, max(max_val + 20, 100))
    format_fig(ax, "Observed SRH Size by Policy and Representation", "Policy", "SRH Size (bytes)")
    ax.legend(fontsize=8, frameon=False, loc="upper left")
    fig.tight_layout(); fig.savefig(out_dir / "06_srh_size_by_policy_representation.png", dpi=150); plt.close(fig)

def generate_findings_and_summary(runs: List[Dict[str, Any]], out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    by_identity, run_map = build_run_maps(runs)
    
    findings = []
    
    # Heuristics for Table 7
    for p in POLICIES:
        rcm = run_map.get((p, "classic", "multi"))
        rum = run_map.get((p, "usid", "multi"))
        
        # 2. Classic vs uSID differences
        if rcm and rum:
            cobs_c = get_metric(rcm, "coverage", "observability_coverage", {}).get("C_obs", 0)
            cobs_u = get_metric(rum, "coverage", "observability_coverage", {}).get("C_obs", 0)
            if cobs_c > cobs_u:
                findings.append([
                    "Machine-generated candidate finding",
                    "Table 4 (Classic vs uSID)",
                    "C_obs",
                    f"uSID Cobs is lower than Classic SRv6 for {p} under Multi observation ({cobs_c*100:.1f}% vs {cobs_u*100:.1f}%)",
                    "uSID compression reduces observable parameters."
                ])

        # 3. Fault conditions. Keyed on full identity so a fault run is read as
        # itself rather than as the baseline it shares three fields with.
        for key, r in sorted(by_identity.items()):
            if key[0] != p or key[3] == NO_FAULT: continue
            fault = r["run"]["fault_condition"]
            verdict = get_metric(r, "verification", "v_P")
            predicted = get_metric(r, "verification", "predicted_verdict")
            agreed = "matched" if verdict == predicted else "did NOT match"
            findings.append([
                "Machine-generated candidate finding",
                f"Run {r['run_id']}",
                "Verification Verdict",
                f"Fault '{fault}' resulted in {verdict} (Predicted: {predicted})",
                f"The observed verdict {agreed} the prediction declared for this fault."
            ])
                    
    write_md_table(out_dir / "tables" / "07_important_findings.md", 
                   ["Finding", "Evidence", "Metric", "Result", "Interpretation"], findings)
                   
    # Create SUMMARY.md
    lines = [
        "# Experimental Results Summary\n",
        "## Overall Result",
        "This summary characterizes the observational capability of the SRv6 research workbench for both Classic SRv6 and uSID/NEXT-CSID network programming.",
        "\n## Observability",
        "See `tables/03_main_observability.md` for full metrics.",
        "\n## Classic vs uSID",
        "See `tables/04_classic_vs_usid.md` for comparisons on equivalent logical programs.",
        "\n## Verification",
        "See `tables/01_experimental_condition_summary.md`.",
        "\n## Structural Representation",
        "See `tables/02_structural_representation.md`.",
        "\n## Important Findings"
    ]
    
    for idx, f in enumerate(findings, 1):
        lines.append(f"{idx}. **{f[3]}** (Metric: {f[2]}) - {f[4]}")
        
    lines.append("\n## Evidence References")
    for r in runs:
        if r["run"]:
            lines.append(f"- `{r['run_id']}`: `raw/captures/`")
            
    (out_dir / "SUMMARY.md").write_text("\n".join(lines) + "\n")

def main():
    parser = argparse.ArgumentParser(description="SRv6 Thesis Analysis Generator")
    parser.add_argument("--runs-dir", type=Path, default=REPO_ROOT / "runs")
    parser.add_argument("--out-dir", type=Path, default=REPO_ROOT / "results")
    args = parser.parse_args()
    
    if not args.runs_dir.exists():
        print(f"Error: Runs directory {args.runs_dir} does not exist.")
        sys.exit(1)
        
    runs = []
    for d in args.runs_dir.iterdir():
        if d.is_dir() and "_" in d.name and d.name.startswith("P"):
            try:
                runs.append(load_run(d))
            except Exception as e:
                logging.warning(f"Failed to load run {d.name}: {e}")
                
    if not check_data_quality(runs, args.out_dir):
        print("Data quality checks failed. See DATA_QUALITY.md in the output directory.")
        sys.exit(1)
        
    generate_tables(runs, args.out_dir / "tables")
    generate_graphs(runs, args.out_dir / "figures")
    generate_findings_and_summary(runs, args.out_dir)
    print(f"Analysis completed successfully. Outputs written to {args.out_dir}")

if __name__ == "__main__":
    main()
