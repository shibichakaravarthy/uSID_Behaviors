#!/usr/bin/env python3
"""
Node-vs-Instruction policy trace graph.
Y = SR-capable nodes, X = I1…I15, SID transformations shown.
"""
import csv
from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

BASE = Path(__file__).resolve().parent
OBS_CSV = BASE / "observations" / "interface_observations.csv"
OUT = BASE / "figures" / "all_policy_traces_compact.png"
(BASE / "figures").mkdir(exist_ok=True)

NODE_ORDER = ["edge1","ids1","R1","R3","R4","R7","R8","R6","firewall","edge4"]
NODE_Y = {n: len(NODE_ORDER)-1-i for i,n in enumerate(NODE_ORDER)}
X_MAX = 15

COLORS = {"P01":"#1565C0","P02":"#8E24AA","P03":"#00897B"}
LIGHT  = {"P01":"#BBDEFB","P02":"#E1BEE7","P03":"#B2DFDB"}
MK_C   = {"P01":"o","P02":"s","P03":"D"}
MK_U   = {"P01":"^","P02":"v","P03":"P"}

def load():
    with open(OBS_CSV) as f: return list(csv.DictReader(f))

def get_trace(rows, pol, rep):
    t = [r for r in rows if r["Run ID"].startswith(f"{pol}-{rep}")
         and r["ICMPv6 type"]=="Echo Request" and r["ICMPv6 seq"]=="1"]
    t.sort(key=lambda r: r["Time"])
    return t

def hop_sequence(trace):
    hops = []
    # edge1 egress (post-encap)
    eg = [r for r in trace if r["Node"]=="edge1" and r["Observation direction"]=="egress"]
    if eg:
        o = eg[0]
        hops.append(("edge1", o["DA"], int(float(o["Hop limit"])), int(float(o["Length"]))))
    # ingress at each subsequent node
    prev = None
    for r in trace:
        if r["Observation direction"] != "ingress": continue
        n = r["Node"]
        if n == "edge1": continue
        if n == prev: continue
        hops.append((n, r["DA"], int(float(r["Hop limit"])), int(float(r["Length"]))))
        prev = n
    # edge4 egress (post-decap)
    eg4 = [r for r in trace if r["Node"]=="edge4" and r["Observation direction"]=="egress"]
    if eg4:
        o = eg4[0]
        hops.append(("edge4", o["DA"], int(float(o["Hop limit"])), int(float(o["Length"]))))
    return hops

def abbrev(da):
    """Compact DA: keep only the variable suffix."""
    for pfx, tag in [("fcbb:2000:", "c:"), ("fcbb:3000:", "u:")]:
        if da.startswith(pfx):
            rest = da[len(pfx):]
            # collapse trailing :0 and ::
            parts = rest.split(":")
            # strip trailing empty/zero parts
            while parts and parts[-1] in ("", "0", "0000"):
                parts.pop()
            return tag + ":".join(parts) if parts else tag + "0"
    # plain ipv6
    if "::" in da:
        return da.split("::")[0].split(":")[-1] + "::…"
    return da[-12:]

def main():
    rows = load()
    print("Loaded observations")

    fig, ax = plt.subplots(figsize=(26, 14))
    fig.patch.set_facecolor("white")
    ax.set_facecolor("#FAFAFF")

    # ── Horizontal bands for each node row ────────────────────────────
    for i, node in enumerate(NODE_ORDER):
        y = NODE_Y[node]
        if i % 2 == 0:
            ax.axhspan(y - 0.4, y + 0.4, color="#F0F0F8", zorder=0)

    plotted = []
    for pol in ["P01", "P02", "P03"]:
      for rep in ["classic", "usid"]:
        trace = get_trace(rows, pol, rep)
        hops = hop_sequence(trace)
        c = COLORS[pol]
        ls = "-" if rep == "classic" else "--"
        lw = 3.0 if rep == "classic" else 2.2
        mk = MK_C[pol] if rep == "classic" else MK_U[pol]
        ms = 13 if rep == "classic" else 11
        rl = "Classic" if rep == "classic" else "uSID"

        xs = list(range(len(hops)))
        ys = [NODE_Y[h[0]] for h in hops]

        ax.plot(xs, ys, color=c, ls=ls, lw=lw, marker=mk, ms=ms,
                markerfacecolor="white", markeredgecolor=c, markeredgewidth=2.3,
                label=f"{pol} {rl}", zorder=5, alpha=0.88)

        # ── Annotate each hop ─────────────────────────────────────────
        prev_da = None
        for i, (node, da, hl, size) in enumerate(hops):
            y = NODE_Y[node]
            changed = prev_da is not None and da != prev_da
            prev_da = da

            # Vertical offset: classic above, usid below
            if rep == "classic":
                oy = 30 + {"P01": -5, "P02": 0, "P03": 5}[pol]
            else:
                oy = -32 + {"P01": -5, "P02": 0, "P03": 5}[pol]

            da_s = abbrev(da)
            txt = f"HL={hl}  {size}B\nDA {da_s}"

            bg = LIGHT[pol] if changed else "white"
            ec = c if changed else "#BBB"
            ax.annotate(
                txt, xy=(i, y), xytext=(0, oy),
                textcoords="offset points",
                fontsize=6.2, color=c,
                fontweight="bold" if changed else "normal",
                fontfamily="monospace", ha="center", va="center",
                bbox=dict(boxstyle="round,pad=0.25", facecolor=bg,
                          edgecolor=ec, alpha=0.9, lw=1.0 if changed else 0.6),
                arrowprops=dict(arrowstyle="-", color=ec, lw=0.4) if changed else None,
                zorder=9 if changed else 7)

            # Star marker at SID transformations
            if changed:
                ax.plot(i, y, "*", ms=22, color=c, alpha=0.25, zorder=4)

        print(f"  {pol} {rep}: {len(hops)} hops")

    # ── Y-axis ────────────────────────────────────────────────────────
    ax.set_yticks(range(len(NODE_ORDER)))
    ylabels = list(reversed(NODE_ORDER))
    ax.set_yticklabels(ylabels, fontsize=12, fontweight="bold", fontfamily="monospace")
    for lbl in ax.get_yticklabels():
        n = lbl.get_text()
        if n.startswith("edge"): lbl.set_color("#C62828")
        elif n in ("ids1", "firewall"): lbl.set_color("#E65100")
        else: lbl.set_color("#1565C0")

    # Node role annotations
    roles = {"edge1": "Headend", "edge4": "Egress PE",
             "ids1": "IDS service", "firewall": "FW service",
             "R1": "Core", "R3": "Core", "R4": "Core",
             "R6": "Core", "R7": "Core", "R8": "Core"}
    for node in NODE_ORDER:
        ax.text(-0.6, NODE_Y[node], roles[node], ha="right", va="center",
                fontsize=7.5, color="#999", fontstyle="italic")

    # ── X-axis ────────────────────────────────────────────────────────
    ax.set_xticks(range(X_MAX))
    ax.set_xticklabels([f"I{i+1}" for i in range(X_MAX)],
                       fontsize=11, fontweight="bold", color="#444")
    ax.set_xlim(-1.2, X_MAX - 0.3)
    ax.set_ylim(-1.0, len(NODE_ORDER) + 0.5)

    ax.grid(True, axis="x", alpha=0.12, ls=":")
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.spines["left"].set_linewidth(1.3)
    ax.spines["bottom"].set_linewidth(1.3)

    ax.set_xlabel("Instruction Step  (packet hop sequence →)",
                  fontsize=14, fontweight="bold", labelpad=12)
    ax.set_ylabel("SR-Capable Node",
                  fontsize=14, fontweight="bold", labelpad=15)
    ax.set_title(
        "EXP1 — SRv6 Policy Execution Traces  ·  All Policies\n"
        "★ coloured box = SID transformation (DA changed)  |  "
        "Each label: Hop Limit, Size, active DA",
        fontsize=15, fontweight="bold", color="#1A1A2E", pad=18)

    leg = ax.legend(loc="lower right", fontsize=11, framealpha=0.95,
                    edgecolor="#CCC", fancybox=True, shadow=True, ncol=2,
                    title="Policy / Representation", title_fontsize=12)
    leg.get_frame().set_linewidth(1.3)

    plt.tight_layout()
    fig.savefig(str(OUT), dpi=200, bbox_inches="tight",
                facecolor="white", edgecolor="none")
    print(f"\n✓ {OUT}  ({OUT.stat().st_size//1024} KB)")
    plt.close(fig)

if __name__ == "__main__":
    main()
