"""Experiment 2, stage D — the figures.

Every figure is drawn from the tables ``build_tables`` produced and the
workbook wrote. Nothing is recomputed here and nothing is hard-coded, so a bar
on a chart is a cell in ``14_SID_100Packet_Summary`` or ``17_Graph_Data``.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402

def _width(count, per=0.45, floor=9.0, ceiling=18.0):
    """Figure width in inches: wide enough to read 32 labels, not wider."""
    return min(ceiling, max(floor, count * per))


PASS_COLOUR = "#2e7d32"
FAIL_COLOUR = "#c62828"
INCONCLUSIVE_COLOUR = "#f9a825"


def generate_figures(results: list[dict[str, Any]], output_dir: Path,
                     tables: dict[str, Any] | None = None) -> list[Path]:
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    if tables is None:
        from srv6obs.experiments.exp2.excel_generator import build_tables
        tables = build_tables(results, repo_root=output_dir.parents[2], inventory=[], missing=[],
                              rfc_validations=[], rfc_rules=[], programs=[], conditions=[],
                              population_audits=[], attribution_audits=[])
    per_sid = tables.get("per_sid") or []
    per_policy = tables.get("per_policy") or []
    coverage = tables.get("coverage") or []
    if not per_sid:
        return []

    labels = [row["Label"] for row in per_sid]
    written: list[Path] = []

    # 1 — mean match score per SID, with the denominator on the axis label.
    written.append(_bars(
        output_dir / "graph1_match_percentage.png", labels,
        [row["Mean Match Score %"] for row in per_sid],
        "Mean mandatory-criterion match score per declared SID execution",
        "Mean match score (%)", "#1565c0", ylim=(0, 105)))

    # 2 — verification rate per SID.
    written.append(_bars(
        output_dir / "graph2_verification_rate.png", labels,
        [row["PASS %"] for row in per_sid],
        "Verification rate per declared SID execution (N = 100 packets each)",
        "PASS rate (%)", PASS_COLOUR, ylim=(0, 105)))

    # 3 — the three verdicts per SID, stacked so the 100 is visible.
    figure, axes = plt.subplots(figsize=(_width(len(labels)), 6.5))
    passes = np.array([row["PASS"] for row in per_sid], dtype=float)
    fails = np.array([row["FAIL"] for row in per_sid], dtype=float)
    inconclusive = np.array([row["INCONCLUSIVE"] for row in per_sid], dtype=float)
    positions = np.arange(len(labels))
    axes.bar(positions, passes, 0.65, label="PASS", color=PASS_COLOUR)
    axes.bar(positions, fails, 0.65, bottom=passes, label="FAIL", color=FAIL_COLOUR)
    axes.bar(positions, inconclusive, 0.65, bottom=passes + fails,
             label="INCONCLUSIVE", color=INCONCLUSIVE_COLOUR)
    axes.set_title("PASS / FAIL / INCONCLUSIVE per declared SID execution")
    axes.set_ylabel("Execution records (out of 100 packets)")
    axes.set_xticks(positions)
    axes.set_xticklabels(labels, rotation=45, ha="right", fontsize=6.5)
    axes.set_ylim(0, 118)
    axes.legend(ncol=3, loc="upper center", fontsize=8, framealpha=0.9)
    _save(figure, output_dir / "graph3_verdict_counts.png", written)

    # 4 — transformation against attribution, which is the distinction the
    #     methodology turns on and no single bar can show.
    figure, axes = plt.subplots(figsize=(_width(len(labels)), 6.5))
    width = 0.38
    axes.bar(positions - width / 2, [row["Transformation MATCH"] for row in per_sid], width,
             label="Packet transformation MATCH", color="#5e35b1")
    axes.bar(positions + width / 2, [row["Attribution ATTRIBUTED"] for row in per_sid], width,
             label="Behaviour attribution ATTRIBUTED", color="#00897b")
    axes.set_title("Packet transformation observed against behaviour attribution established")
    axes.set_ylabel("Execution records (out of 100 packets)")
    axes.set_xticks(positions)
    axes.set_xticklabels(labels, rotation=45, ha="right", fontsize=6.5)
    axes.set_ylim(0, 118)
    axes.legend(ncol=2, loc="upper center", fontsize=8, framealpha=0.9)
    _save(figure, output_dir / "graph4_transformation_vs_attribution.png", written)

    # 5 — expected against observed executions.
    figure, axes = plt.subplots(figsize=(_width(len(labels)), 6.5))
    axes.bar(positions, [row["Packets Analysed (N)"] for row in per_sid], 0.65,
             label="Expected executions (100 per SID)", color="#cfd8dc")
    axes.bar(positions, [row["Executions Observed"] for row in per_sid], 0.65,
             label="Executions observed", color="#1565c0")
    axes.bar(positions, [row["PASS"] for row in per_sid], 0.4,
             label="Executions verified (PASS)", color=PASS_COLOUR)
    axes.set_title("Expected, observed and verified executions per declared SID")
    axes.set_ylabel("Execution records")
    axes.set_xticks(positions)
    axes.set_xticklabels(labels, rotation=45, ha="right", fontsize=6.5)
    axes.set_ylim(0, 118)
    axes.legend(ncol=3, loc="upper center", fontsize=8, framealpha=0.9)
    _save(figure, output_dir / "graph5_expected_vs_observed.png", written)

    # 6 — One combined Cleveland-style dot/lollipop plot for P01, P02, P03
    policies = sorted({row["Policy"] for row in per_sid})
    if policies:
        figure, axes = plt.subplots(1, len(policies), figsize=(14, 5.5), sharey=False)
        if not isinstance(axes, np.ndarray):
            axes = [axes]
            
        colour_classic = "#4a708b"
        colour_usid = "#7e57c2"
        max_steps = max(len(set(row["Step"] for row in per_sid if row["Policy"] == p)) for p in policies)
        
        for i, policy in enumerate(policies):
            ax = axes[i]
            subset = [row for row in per_sid if row["Policy"] == policy]
            steps = sorted({row["Step"] for row in subset})
            
            y_positions = np.arange(len(steps))[::-1]
            y_labels = []
            offset = 0.15
            
            for y_pos, step in zip(y_positions, steps):
                c_row = next((r for r in subset if r["Step"] == step and r["Representation"] == "classic"), None)
                u_row = next((r for r in subset if r["Step"] == step and r["Representation"] == "usid"), None)
                
                c_val = float(c_row["PASS %"]) if c_row else None
                u_val = float(u_row["PASS %"]) if u_row else None
                
                if c_row:
                    assert c_val == float(c_row["PASS %"]), f"Classic mismatch: {c_val} != {c_row['PASS %']}"
                if u_row:
                    assert u_val == float(u_row["PASS %"]), f"uSID mismatch: {u_val} != {u_row['PASS %']}"
                
                beh = c_row["Catalog_Behaviour"] if c_row else (u_row["Catalog_Behaviour"] if u_row else "")
                y_labels.append(f"S{step} {beh}")
                
                if c_val is not None:
                    ax.plot([0, c_val], [y_pos + offset, y_pos + offset], color=colour_classic, linestyle='-', linewidth=1.5, alpha=0.5)
                    ax.plot(c_val, y_pos + offset, marker='o', color=colour_classic, markersize=7, label="Classic SRv6" if (i == 0 and y_pos == y_positions[0]) else "")
                    p, f, inc = int(c_row["PASS %"]), int(c_row["FAIL %"]), int(c_row["INCONCLUSIVE %"])
                    txt = f"{p}%"
                    if p < 100:
                        if f > 0 and inc > 0: txt += f" ({f}% F, {inc}% I)"
                        elif f > 0: txt += f" (FAIL)"
                        elif inc > 0: txt += f" (INCONCLUSIVE)"
                    ax.text(c_val + 2, y_pos + offset, txt, va='center', ha='left', fontsize=9, color="#333333")
                
                if u_val is not None:
                    ax.plot([0, u_val], [y_pos - offset, y_pos - offset], color=colour_usid, linestyle='-', linewidth=1.5, alpha=0.5)
                    ax.plot(u_val, y_pos - offset, marker='D', color=colour_usid, markersize=7, label="uSID" if (i == 0 and y_pos == y_positions[0]) else "")
                    p, f, inc = int(u_row["PASS %"]), int(u_row["FAIL %"]), int(u_row["INCONCLUSIVE %"])
                    txt = f"{p}%"
                    if p < 100:
                        if f > 0 and inc > 0: txt += f" ({f}% F, {inc}% I)"
                        elif f > 0: txt += f" (FAIL)"
                        elif inc > 0: txt += f" (INCONCLUSIVE)"
                    ax.text(u_val + 2, y_pos - offset, txt, va='center', ha='left', fontsize=9, color="#333333")
            
            ax.set_title(f"({chr(97+i)}) {policy}", fontsize=12)
            ax.set_yticks(y_positions)
            ax.set_yticklabels(y_labels, fontsize=10)
            ax.set_xlim(0, 130)
            ax.set_ylim(-1, max_steps)
            ax.set_xlabel("RFC-based verification rate (%)", fontsize=10)
            ax.set_xticks([0, 25, 50, 75, 100])
            ax.grid(axis='x', linestyle='-', color='#d3d3d3', alpha=0.7)
            ax.set_axisbelow(True)
            
            ax.spines["top"].set_visible(False)
            ax.spines["right"].set_visible(False)
            ax.spines["left"].set_visible(False)
            
        handles, labels = axes[0].get_legend_handles_labels()
        if handles:
            figure.legend(handles, labels, loc="lower center", ncol=2, fontsize=11, frameon=False, bbox_to_anchor=(0.5, -0.02))
            
        figure.suptitle("RFC-Based Verification of SRv6 Behaviours Across Policies and Representations", fontsize=14, y=0.98, fontweight='bold')
        figure.tight_layout(rect=[0, 0.05, 1, 0.95])
        
        path = output_dir / "graph6_per_policy_combined.png"
        figure.savefig(path, dpi=300, bbox_inches='tight')
        plt.close(figure)
        written.append(path)

    # 7 — the policy-level aggregate, on its own 100 x S denominator.
    if per_policy:
        policy_labels = [f"{row['Policy']}/{row['Representation']}\n"
                         f"100x{row['SIDs In Policy (S)']}={row['Expected Execution Opportunities (100 x S)']}"
                         for row in per_policy]
        figure, axes = plt.subplots(figsize=(_width(len(per_policy), per=1.3, floor=9.0, ceiling=12.0), 6))
        policy_positions = np.arange(len(per_policy))
        policy_pass = np.array([row["PASS %"] for row in per_policy], dtype=float)
        policy_fail = np.array([row["FAIL %"] for row in per_policy], dtype=float)
        policy_inc = np.array([row["INCONCLUSIVE %"] for row in per_policy], dtype=float)
        axes.bar(policy_positions, policy_pass, 0.6, label="PASS", color=PASS_COLOUR)
        axes.bar(policy_positions, policy_fail, 0.6, bottom=policy_pass, label="FAIL",
                 color=FAIL_COLOUR)
        axes.bar(policy_positions, policy_inc, 0.6, bottom=policy_pass + policy_fail,
                 label="INCONCLUSIVE", color=INCONCLUSIVE_COLOUR)
        axes.set_title("Policy-level verification over all declared execution opportunities")
        axes.set_ylabel("Share of 100 x S execution opportunities (%)")
        axes.set_xticks(policy_positions)
        axes.set_xticklabels(policy_labels, fontsize=8)
        axes.set_ylim(0, 118)
        axes.legend(ncol=3, loc="upper center", fontsize=8, framealpha=0.9)
        _save(figure, output_dir / "graph7_policy_summary.png", written)

    # 8 — observation coverage, which is not the same as the verdict.
    if coverage:
        coverage_labels = [f"{row['Policy']}/{row['Representation']}" for row in coverage]
        figure, axes = plt.subplots(figsize=(_width(len(coverage), per=1.2, floor=8.0, ceiling=12.0), 5))
        coverage_positions = np.arange(len(coverage))
        width = 0.28
        axes.bar(coverage_positions - width, [row["Packet Coverage %"] for row in coverage],
                 width, label="Packet coverage", color="#1565c0")
        axes.bar(coverage_positions, [row["Transition Coverage %"] for row in coverage],
                 width, label="Transition coverage", color="#00897b")
        axes.bar(coverage_positions + width,
                 [row["Complete-Journey Coverage %"] for row in coverage],
                 width, label="Packets with every transition observed", color="#5e35b1")
        axes.set_title("Observation coverage per condition")
        axes.set_ylabel("Coverage (%)")
        axes.set_xticks(coverage_positions)
        axes.set_xticklabels(coverage_labels, fontsize=8)
        axes.set_ylim(0, 110)
        axes.legend(fontsize=8)
        _save(figure, output_dir / "graph8_observation_coverage.png", written)

    return written


def _bars(path, labels, values, title, ylabel, colour, ylim=None):
    figure, axes = plt.subplots(figsize=(_width(len(labels)), 6.5))
    axes.bar(np.arange(len(labels)), values, 0.65, color=colour)
    axes.set_title(title)
    axes.set_ylabel(ylabel)
    axes.set_xticks(np.arange(len(labels)))
    axes.set_xticklabels(labels, rotation=45, ha="right", fontsize=6.5)
    if ylim:
        axes.set_ylim(*ylim)
    figure.tight_layout()
    figure.savefig(path, dpi=150)
    plt.close(figure)
    return path


def _save(figure, path, written):
    figure.tight_layout()
    figure.savefig(path, dpi=150)
    plt.close(figure)
    written.append(path)
