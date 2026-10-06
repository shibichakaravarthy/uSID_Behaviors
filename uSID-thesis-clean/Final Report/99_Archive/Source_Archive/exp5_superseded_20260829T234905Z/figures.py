"""Experiment 5 — Thesis-ready figure generator (8 figures)."""

from __future__ import annotations
from pathlib import Path
from typing import Any, Dict
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np


def _ensure(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)


def generate_all_figures(conditions: Dict[str, Any], out_dir: Path) -> list[str]:
    """Generate all 8 E5 figures. Returns list of generated file paths."""
    out_dir.mkdir(parents=True, exist_ok=True)
    generated = []
    generated.append(_fig_r1_trace_heatmap(conditions, out_dir))
    generated.append(_fig_r2_state_transition(conditions, out_dir))
    generated.append(_fig_r3_ptd_boxplot(conditions, out_dir))
    generated.append(_fig_r4_stc_boxplot(conditions, out_dir))
    generated.append(_fig_r5_rtt_boxplot(conditions, out_dir))
    generated.append(_fig_r6_obs_heatmap(conditions, out_dir))
    generated.append(_fig_r7_trace_by_policy(conditions, out_dir))
    generated.append(_fig_r8_master_summary(conditions, out_dir))
    return [g for g in generated if g]


def _fig_r1_trace_heatmap(conditions: Dict[str, Any], out_dir: Path) -> str:
    """R1: Execution Trace Consistency Heatmap."""
    fig, axes = plt.subplots(2, 3, figsize=(16, 10))
    fig.suptitle("R1: Execution Trace Consistency Across Runs", fontsize=14, fontweight="bold")
    cond_list = sorted(conditions.items())
    for idx, (cname, cond) in enumerate(cond_list[:6]):
        ax = axes[idx // 3][idx % 3]
        ex = cond.get("execution", {})
        per_run = ex.get("per_run", [])
        if not per_run:
            ax.set_title(cname); ax.text(0.5, 0.5, "No data", ha="center"); continue
        # Build binary matrix: 1=match, 0=mismatch
        # None (no signature) is distinguished from False (a different one).
        data = [[np.nan if pr.get("matches_modal_signature") is None
                 else (1 if pr["matches_modal_signature"] else 0)] for pr in per_run]
        ax.imshow(np.array(data), cmap="RdYlGn", aspect="auto", vmin=0, vmax=1)
        ax.set_yticks(range(len(per_run)))
        ax.set_yticklabels([f"R{i+1:02d}" for i in range(len(per_run))], fontsize=8)
        ax.set_xticks([0]); ax.set_xticklabels(["Signature match"])
        ax.set_title(f"{cond.get('policy_id')} {cond.get('representation')}", fontsize=10)
    plt.tight_layout()
    path = out_dir / "R1_trace_consistency_heatmap.png"
    plt.savefig(path, dpi=150); plt.close()
    return str(path)


def _fig_r2_state_transition(conditions: Dict[str, Any], out_dir: Path) -> str:
    """R2: Segments Left evolution across runs for each condition."""
    fig, axes = plt.subplots(2, 3, figsize=(16, 10))
    fig.suptitle("R2: Segments Left Across Execution Events (per run)", fontsize=14, fontweight="bold")
    cond_list = sorted(conditions.items())
    for idx, (cname, cond) in enumerate(cond_list[:6]):
        ax = axes[idx // 3][idx % 3]
        ex = cond.get("execution", {})
        per_run = ex.get("per_run", [])
        # For each run, plot SL values from first packet's events
        for i, pr in enumerate(per_run):
            rid = pr["run_id"]
            # Find matching run data and extract SL
            matching = [r for r in _find_runs(cond, rid)]
            if not matching:
                continue
            events = matching[0].get("events", [])
            # Group by first packet
            by_pkt = {}
            for e in events:
                pid = e.get("packet_correlation_id", "")
                by_pkt.setdefault(pid, []).append(e)
            if by_pkt:
                first = next(iter(by_pkt.values()))
                sl_vals = [e.get("state_after", {}).get("segments_left") for e in first]
                sl_vals = [v if v is not None else 0 for v in sl_vals]
                ax.plot(range(len(sl_vals)), sl_vals, alpha=0.5, label=f"R{i+1:02d}", linewidth=1)
        ax.set_title(f"{cond.get('policy_id')} {cond.get('representation')}", fontsize=10)
        ax.set_xlabel("Event Index"); ax.set_ylabel("Segments Left")
    plt.tight_layout()
    path = out_dir / "R2_state_transition_SL.png"
    plt.savefig(path, dpi=150); plt.close()
    return str(path)


def _fig_r3_ptd_boxplot(conditions: Dict[str, Any], out_dir: Path) -> str:
    """R3: PTD Distribution boxplot."""
    fig, ax = plt.subplots(figsize=(12, 6))
    labels, data = [], []
    for cname, cond in sorted(conditions.items()):
        ptd = cond.get("ptd", {})
        vals = []
        for pr in ptd.get("per_run", []):
            vals.extend(pr.get("ptd_values", []))
        if vals:
            labels.append(f"{cond.get('policy_id')}\n{cond.get('representation')}")
            data.append(vals)
    if data:
        bp = ax.boxplot(data, tick_labels=labels, patch_artist=True)
        colors = ["#4472C4", "#ED7D31", "#A5A5A5", "#FFC000", "#5B9BD5", "#70AD47"]
        for patch, color in zip(bp["boxes"], colors[:len(data)]):
            patch.set_facecolor(color); patch.set_alpha(0.7)
    ax.set_title("R3: Packet Transformation Density (PTD) Distribution", fontsize=14, fontweight="bold")
    ax.set_ylabel("PTD"); ax.grid(axis="y", alpha=0.3)
    plt.tight_layout()
    path = out_dir / "R3_ptd_distribution.png"
    plt.savefig(path, dpi=150); plt.close()
    return str(path)


def _fig_r4_stc_boxplot(conditions: Dict[str, Any], out_dir: Path) -> str:
    """R4: STC Distribution boxplot."""
    fig, ax = plt.subplots(figsize=(12, 6))
    labels, data = [], []
    for cname, cond in sorted(conditions.items()):
        stc = cond.get("stc", {})
        vals = [pr["stc"] for pr in stc.get("per_run", [])]
        if vals:
            labels.append(f"{cond.get('policy_id')}\n{cond.get('representation')}")
            data.append(vals)
    if data:
        bp = ax.boxplot(data, tick_labels=labels, patch_artist=True)
        colors = ["#4472C4", "#ED7D31", "#A5A5A5", "#FFC000", "#5B9BD5", "#70AD47"]
        for patch, color in zip(bp["boxes"], colors[:len(data)]):
            patch.set_facecolor(color); patch.set_alpha(0.7)
    ax.set_title("R4: State Transition Count (STC) Distribution", fontsize=14, fontweight="bold")
    ax.set_ylabel("STC"); ax.grid(axis="y", alpha=0.3)
    plt.tight_layout()
    path = out_dir / "R4_stc_distribution.png"
    plt.savefig(path, dpi=150); plt.close()
    return str(path)


def _fig_r5_rtt_boxplot(conditions: Dict[str, Any], out_dir: Path) -> str:
    """R5: RTT Distribution boxplot."""
    fig, ax = plt.subplots(figsize=(12, 6))
    labels, data = [], []
    for cname, cond in sorted(conditions.items()):
        perf = cond.get("performance", {})
        vals = [pr["mean_rtt"] for pr in perf.get("per_run", [])]
        if vals:
            labels.append(f"{cond.get('policy_id')}\n{cond.get('representation')}")
            data.append(vals)
    if data:
        bp = ax.boxplot(data, tick_labels=labels, patch_artist=True)
        colors = ["#4472C4", "#ED7D31", "#A5A5A5", "#FFC000", "#5B9BD5", "#70AD47"]
        for patch, color in zip(bp["boxes"], colors[:len(data)]):
            patch.set_facecolor(color); patch.set_alpha(0.7)
    ax.set_title("R5: RTT Distribution Across Runs (Performance Variation)", fontsize=14, fontweight="bold")
    ax.set_ylabel("Mean RTT (ms)"); ax.grid(axis="y", alpha=0.3)
    plt.tight_layout()
    path = out_dir / "R5_rtt_distribution.png"
    plt.savefig(path, dpi=150); plt.close()
    return str(path)


def _fig_r6_obs_heatmap(conditions: Dict[str, Any], out_dir: Path) -> str:
    """R6: Observation Classification Heatmap."""
    fig, axes = plt.subplots(2, 3, figsize=(16, 10))
    fig.suptitle("R6: Observation Classification Stability", fontsize=14, fontweight="bold")
    class_map = {"DIRECT": 2, "INFERABLE": 1, "UNAVAILABLE": 0}
    cond_list = sorted(conditions.items())
    for idx, (cname, cond) in enumerate(cond_list[:6]):
        ax = axes[idx // 3][idx % 3]
        obs = cond.get("observation", {})
        matrix = obs.get("matrix", {})
        if not matrix:
            ax.set_title(cname); continue
        vars_list = list(matrix.keys())
        data = [[class_map.get(v, 0) for v in matrix[var]] for var in vars_list]
        if data and data[0]:
            im = ax.imshow(data, cmap="RdYlGn", aspect="auto", vmin=0, vmax=2)
            ax.set_yticks(range(len(vars_list)))
            ax.set_yticklabels(vars_list, fontsize=7)
            ax.set_xticks(range(len(data[0])))
            ax.set_xticklabels([f"R{i+1}" for i in range(len(data[0]))], fontsize=7)
        ax.set_title(f"{cond.get('policy_id')} {cond.get('representation')}", fontsize=10)
    plt.tight_layout()
    path = out_dir / "R6_observation_classification.png"
    plt.savefig(path, dpi=150); plt.close()
    return str(path)


def _fig_r7_trace_by_policy(conditions: Dict[str, Any], out_dir: Path) -> str:
    """R7: Trace Consistency by Policy."""
    fig, ax = plt.subplots(figsize=(10, 6))
    policies = sorted(set(c.get("policy_id", "") for c in conditions.values()))
    x = np.arange(len(policies))
    classic_vals, usid_vals = [], []
    for pol in policies:
        for cond in conditions.values():
            if cond.get("policy_id") == pol and cond.get("representation") == "classic":
                classic_vals.append(cond.get("execution", {}).get("signature_agreement") or 0 * 100)
            elif cond.get("policy_id") == pol and cond.get("representation") == "usid":
                usid_vals.append(cond.get("execution", {}).get("signature_agreement") or 0 * 100)
    w = 0.35
    if classic_vals:
        ax.bar(x - w/2, classic_vals, w, label="Classic SRv6", color="#4472C4")
    if usid_vals:
        ax.bar(x + w/2, usid_vals, w, label="uSID/NEXT-CSID", color="#ED7D31")
    ax.set_xticks(x); ax.set_xticklabels(policies)
    ax.set_ylabel("Trace Consistency (%)"); ax.set_ylim(0, 105)
    ax.set_title("R7: Trace Consistency by Policy", fontsize=14, fontweight="bold")
    ax.legend(); ax.grid(axis="y", alpha=0.3)
    plt.tight_layout()
    path = out_dir / "R7_trace_consistency_by_policy.png"
    plt.savefig(path, dpi=150); plt.close()
    return str(path)


def _fig_r8_master_summary(conditions: Dict[str, Any], out_dir: Path) -> str:
    """R8: Master Repeatability Summary radar chart."""
    fig, ax = plt.subplots(figsize=(10, 8), subplot_kw=dict(polar=True))
    categories = ["Trace", "Transition", "Path", "Observation", "Verification"]
    N = len(categories)
    angles = [n / float(N) * 2 * 3.14159 for n in range(N)]
    angles += angles[:1]

    for cname, cond in sorted(conditions.items()):
        ex = cond.get("execution", {})
        obs_summ = cond.get("observation", {}).get("summary", {})
        obs_cons = sum(s["classification_consistency"] for s in obs_summ.values()) / len(obs_summ) if obs_summ else 0
        ver = cond.get("verification", {}).get("status_agreement") or 0
        values = [
            ex.get("signature_agreement") or 0, ex.get("within_run_modal_share", {}).get("mean") or 0,
            ex.get("signature_agreement") or 0, obs_cons, ver,
        ]
        values += values[:1]
        ax.plot(angles, values, linewidth=1.5, label=f"{cond.get('policy_id')} {cond.get('representation')}")
        ax.fill(angles, values, alpha=0.1)

    ax.set_xticks(angles[:-1]); ax.set_xticklabels(categories)
    ax.set_ylim(0, 1.1)
    ax.set_title("R8: Master Repeatability Summary", fontsize=14, fontweight="bold", pad=20)
    ax.legend(loc="upper right", bbox_to_anchor=(1.3, 1.1), fontsize=8)
    plt.tight_layout()
    path = out_dir / "R8_master_repeatability_summary.png"
    plt.savefig(path, dpi=150, bbox_inches="tight"); plt.close()
    return str(path)


def _find_runs(cond, run_id):
    """Return the raw run data matching the given run_id."""
    return [r for r in cond.get("_runs", []) if r.get("summary", {}).get("run_id") == run_id]
