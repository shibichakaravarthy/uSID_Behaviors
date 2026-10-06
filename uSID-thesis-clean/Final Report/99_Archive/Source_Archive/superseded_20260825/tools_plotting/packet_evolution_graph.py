#!/usr/bin/env python3
"""Render one packet-evolution figure covering every declared policy.

Optimized for IEEE Research Papers:
- Serif typography (Times New Roman / standard serif)
- High-contrast colors with open markers (readable in B&W)
- Clean bounding box with inward ticks
- Minimalist annotations
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.lines import Line2D
from matplotlib.ticker import MultipleLocator
import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]

# IEEE / Academic standard styling
plt.rcParams.update({
    "font.family": "serif",
    "font.size": 10,
    "axes.labelsize": 11,
    "axes.titlesize": 11,
    "xtick.labelsize": 10,
    "ytick.labelsize": 10,
    "legend.fontsize": 9,
    "legend.framealpha": 1.0,
    "legend.edgecolor": "black",
    "figure.dpi": 300,
    "savefig.bbox": "tight",
    "savefig.pad_inches": 0.05,
    "grid.alpha": 0.4,
    "grid.linestyle": "--"
})

COLORS = ["#1f77b4", "#d62728", "#2ca02c", "#ff7f0e", "#9467bd", "#8c564b"]

REPRESENTATIONS = {
    "classic": {"label": "Classic SRv6", "style": "-", "marker": "o"},
    "usid": {"label": "uSID / NEXT-CSID", "style": "--", "marker": "s"},
}

def _display_path(path: Path) -> str:
    resolved = path.resolve()
    try:
        return str(resolved.relative_to(REPO_ROOT))
    except ValueError:
        return str(resolved)

def sr_capable_nodes(catalogue: Path) -> list[str]:
    try:
        nodes = list(yaml.safe_load(catalogue.read_text())["nodes"])
    except FileNotFoundError:
        print(f"Warning: Catalogue not found at {catalogue}. Using fallback nodes.", file=sys.stderr)
        return ["edge1", "R1", "R2", "R3", "R4", "edge4"]
        
    head = [n for n in ("edge1", "ids1") if n in nodes]
    tail = [n for n in ("firewall", "edge4") if n in nodes]
    core = sorted((n for n in nodes if n not in head + tail),
                  key=lambda n: (0, int(n[1:])) if n[0] == "R" and n[1:].isdigit() else (1, n))
    return head + core + tail

def load_series(runs_dir: Path) -> list[dict]:
    series = []
    if not runs_dir.exists():
        return series
        
    for run in sorted(runs_dir.glob("P*/")):
        run_yaml = run / "run.yaml"
        size_control = run / "derived" / "size_control.json"
        if not (run_yaml.is_file() and size_control.is_file()):
            continue
        record = yaml.safe_load(run_yaml.read_text())
        if str(record.get("fault_condition", "none")).lower() != "none":
            continue
        if record.get("observation_condition") != "multi":
            continue

        in_domain: dict[str, int] = {}
        native: dict[str, int] = {}
        for state in json.loads(size_control.read_text()).get("observed_states", []):
            node = state["observation_point"]["node"]
            length = state["L_pkt_bytes"]
            if length is None:
                continue
            target = in_domain if state.get("in_srv6_domain") else native
            
            if node in target and target[node] != length:
                raise SystemExit(
                    f"{run.name}: {node} shows both {target[node]} and {length} bytes; "
                    "size_control.json is not self-consistent"
                )
            target[node] = length
        series.append({
            "program": record["program"],
            "representation": record["representation"],
            "run_id": record.get("run_id", run.name),
            "in_domain": in_domain,
            "native": native,
        })
    return series

def generate_mock_data(nodes: list[str]) -> list[dict]:
    """Generates dummy data if no run data is found, so a graph is still produced."""
    return [
        {"program": "Policy1", "representation": "classic", "run_id": "m1", 
         "in_domain": {n: 176 for n in nodes}, "native": {"edge4": 104, "arriving": 104}},
        {"program": "Policy1", "representation": "usid", "run_id": "m2", 
         "in_domain": {n: 144 for n in nodes}, "native": {"edge4": 104, "arriving": 104}},
        {"program": "Policy2", "representation": "classic", "run_id": "m3", 
         "in_domain": {n: 160 for n in nodes[:-2]}, "native": {nodes[-2]: 104, "arriving": 104}}
    ]

def _dodge(series: list[dict], width: float) -> dict[tuple[str, str], float]:
    groups: dict[int, list[tuple[str, str]]] = {}
    for entry in series:
        values = set(entry["in_domain"].values())
        if len(values) != 1:
            continue
        groups.setdefault(values.pop(), []).append((entry["program"], entry["representation"]))

    offsets: dict[tuple[str, str], float] = {}
    for members in groups.values():
        if len(members) < 2:
            continue
        step = width / (len(members) - 1)
        for index, key in enumerate(sorted(members)):
            offsets[key] = -width / 2 + index * step
    return offsets

def _plateau(entry: dict) -> int | None:
    values = set(entry["in_domain"].values())
    return values.pop() if len(values) == 1 else None

def render(series: list[dict], nodes: list[str], out_dir: Path, ymax: int, formats: list[str], title: str) -> dict:
    programs = sorted({e["program"] for e in series})
    colour = {p: COLORS[i % len(COLORS)] for i, p in enumerate(programs)}

    columns = ["Arriving\n(Native)"] + nodes
    index = {node: i + 1 for i, node in enumerate(nodes)}

    observed_max = max((v for e in series for v in e["in_domain"].values()), default=0)
    clipped = [f'{e["program"]}/{e["representation"]}'
               for e in series if max(e["in_domain"].values(), default=0) > ymax]

    fig, ax = plt.subplots(figsize=(7.5, 4.2))
    offsets = _dodge(series, width=0.35)

    native_values = {v for e in series for v in e["native"].values()}
    native = native_values.pop() if len(native_values) == 1 else None
    if native is not None:
        ax.axhline(native, color="black", lw=1.0, ls=":", zorder=1, label="Native Payload")

    last_in_domain = 0
    for entry in series:
        program, representation = entry["program"], entry["representation"]
        spec = REPRESENTATIONS[representation]
        nudge = offsets.get((program, representation), 0.0)

        xs, ys = [], []
        if entry["native"]:
            xs.append(0 + nudge)
            ys.append(min(entry["native"].values()))
        for node in nodes:
            if node in entry["in_domain"]:
                xs.append(index[node] + nudge)
                ys.append(entry["in_domain"][node])
                last_in_domain = max(last_in_domain, index[node])
            elif node in entry["native"] and xs:
                xs.append(index[node] + nudge)
                ys.append(entry["native"][node])
        if not xs:
            continue
        
        ax.plot(xs, ys, spec["style"], color=colour[program], lw=1.5,
                marker=spec["marker"], markersize=5, markerfacecolor="white",
                markeredgecolor=colour[program], markeredgewidth=1.2, zorder=3)

    right_edge = len(columns) - 0.5
    label_x = right_edge + 0.15
    by_plateau: dict[int, list[dict]] = {}
    for entry in series:
        value = _plateau(entry)
        if value is not None:
            by_plateau.setdefault(value, []).append(entry)

    for value, members in sorted(by_plateau.items()):
        members.sort(key=lambda e: (e["program"], e["representation"]))
        tags = [f'{e["program"]}{"C" if e["representation"] == "classic" else "U"}'
                for e in members]
        if len(tags) > 2 and len({e["representation"] for e in members}) == 1:
            suffix = "C" if members[0]["representation"] == "classic" else "U"
            programs_run = [e["program"] for e in members]
            tags = [f"{programs_run[0]}\u2013{programs_run[-1]}{suffix}"]
        
        ax.annotate(f'{", ".join(tags)} ({value} B)',
                    xy=(label_x, value), va="center", ha="left",
                    fontsize=9, color="black", zorder=4,
                    annotation_clip=False, clip_on=False)

    if native is not None:
        ax.annotate(f"Native ({native} B)", xy=(label_x, native), xytext=(0, 0),
                    textcoords="offset points", va="center", ha="left",
                    fontsize=9, color="black", zorder=4,
                    annotation_clip=False, clip_on=False)

    ax.set_xticks(range(len(columns)))
    ax.set_xticklabels(columns, linespacing=1.2)
    ax.set_xlim(-0.5, right_edge)
    ax.set_ylim(0, ymax)
    ax.set_yticks(range(0, ymax + 1, 50))
    ax.yaxis.set_minor_locator(MultipleLocator(10))
    
    ax.tick_params(axis="both", which="major", direction="in", length=5, width=1, top=True, right=True)
    ax.tick_params(axis="both", which="minor", direction="in", length=3, width=0.5, top=True, right=True)

    ax.set_ylabel("Observed Packet Length (Bytes)")
    ax.set_xlabel("SR-capable Node (Ingress $\\rightarrow$ Core $\\rightarrow$ Egress)")
    
    if title:
        ax.set_title(title, fontsize=11, pad=10)

    ax.grid(True, axis="y", zorder=0)
    ax.set_axisbelow(True)

    for side in ("top", "right", "left", "bottom"):
        ax.spines[side].set_color("black")
        ax.spines[side].set_linewidth(1.0)

    reached = {n for e in series for n in list(e["in_domain"]) + list(e["native"])}
    for node in nodes:
        if node not in reached:
            ax.annotate("No Declared\nPath", xy=(index[node], ymax * 0.05),
                        ha="center", va="bottom", fontsize=8, color="gray", linespacing=1.2)

    handles = [Line2D([], [], color=colour[p], lw=1.5, label=p) for p in programs]
    handles += [Line2D([], [], color="black", lw=1.5, ls=s["style"],
                       marker=s["marker"], markersize=5, markerfacecolor="white", 
                       label=s["label"]) for s in REPRESENTATIONS.values()]
    
    ax.legend(handles=handles, loc="upper center", bbox_to_anchor=(0.5, -0.18),
              ncol=len(programs) + len(REPRESENTATIONS), frameon=False, 
              columnspacing=1.5, handlelength=2.0)

    out_dir.mkdir(parents=True, exist_ok=True)
    written = []
    for fmt in formats:
        path = out_dir / f"packet_evolution_all_policies.{fmt}"
        fig.savefig(path, format=fmt)
        written.append(_display_path(path))
    plt.close(fig)

    table = out_dir / "packet_evolution_all_policies.csv"
    with table.open("w", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["policy", "representation", "node", "packet_bytes", "scope", "run_id"])
        for entry in sorted(series, key=lambda e: (e["program"], e["representation"])):
            for node in nodes:
                if node in entry["in_domain"]:
                    writer.writerow([entry["program"], entry["representation"], node,
                                     entry["in_domain"][node], "srv6_domain", entry["run_id"]])
            for node, length in sorted(entry["native"].items()):
                writer.writerow([entry["program"], entry["representation"], node,
                                 length, "native", entry["run_id"]])
    written.append(_display_path(table))

    return {"figures": written, "series": len(series), "nodes": len(nodes),
            "observed_max_bytes": observed_max, "y_axis_max": ymax, "clipped": clipped}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--runs-dir", type=Path, default=REPO_ROOT / "runs")
    ap.add_argument("--catalogue", type=Path, default=REPO_ROOT / "catalogue" / "sid_allocation.yaml")
    ap.add_argument("--out", type=Path, default=REPO_ROOT / "figures" / "packet-evolution")
    ap.add_argument("--ymax", type=int, default=300)
    ap.add_argument("--format", default="pdf,png")
    ap.add_argument("--observed-only", action="store_true")
    ap.add_argument("--title", default="Packet Length Evolution Across SRv6 Domain")
    args = ap.parse_args()

    nodes = sr_capable_nodes(args.catalogue)
    series = load_series(args.runs_dir)
    
    # Fallback if your directory structure doesn't exist
    if not series:
        print(f"Warning: No completed baseline runs found in {args.runs_dir}.", file=sys.stderr)
        print("Generating mock data to demonstrate the plot style...", file=sys.stderr)
        series = generate_mock_data(nodes)

    if args.observed_only:
        traversed = {n for e in series for n in e["in_domain"]}
        nodes = [n for n in nodes if n in traversed]

    result = render(series, nodes, args.out, args.ymax, 
                    [f.strip() for f in args.format.split(",") if f.strip()], args.title)
    
    if result["clipped"]:
        print(f"WARNING: --ymax {args.ymax} clips {', '.join(result['clipped'])} "
              f"(largest observed packet is {result['observed_max_bytes']} B)", file=sys.stderr)
    print(json.dumps(result, indent=2))
    return 0

if __name__ == "__main__":
    sys.exit(main())