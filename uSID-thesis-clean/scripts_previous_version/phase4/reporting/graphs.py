
from pathlib import Path

import numpy as np
import matplotlib.pyplot as plt
from matplotlib.patches import Patch

# pyrefly: ignore [missing-import]
from common import log
from reporting import style
from reporting.exports import (encapsulated_nodes, forwarding_latency_samples,
                               jitter_deltas, one_way_delay_samples,
                               srv6_nodes)
from reporting.style import (COL_W, GRID, MUTED, REFERENCE_GRAY, ROW_H,
                             SURFACE, TEXT, behavior_color, journey_colors,
                             save)


def _register(cat, key, path):
    cat[key]["graphs"].append(path)


def _gdir(cat, key, root: Path) -> Path:
    return root / cat[key]["dimension"] / "graphs"


def _ref_grouped_bar(items, colors, ref_label, ylabel, title, fmt="{:g}",
                     ymax=None):
    """Journey-grouped bars: observed value (journey color) beside a gray
    reference bar — the shared form for every observed-vs-reference count.
    ymax pins the axis to a fixed ceiling instead of scaling to the data."""
    fig, ax = plt.subplots(figsize=(COL_W, ROW_H))
    xs = np.arange(len(items))
    observed = [v if v is not None else 0 for _, v, _ in items]
    reference = [r if r is not None else 0 for _, _, r in items]
    ax.bar(xs - 0.21, observed, width=0.38,
           color=[colors[j] for j, _, _ in items], zorder=3)
    ax.bar(xs + 0.21, reference, width=0.38, color=REFERENCE_GRAY, zorder=3)
    top = max(observed + reference + [1])
    ax.set_ylim(0, ymax if ymax is not None else top * 1.18)
    style.bar_value_labels(ax, xs - 0.21, observed, fmt)
    style.bar_value_labels(ax, xs + 0.21, reference, fmt, color=MUTED)
    ax.set_xticks(xs, [j for j, _, _ in items])
    ax.set_ylabel(ylabel)
    ax.set_title(title, loc="left")
    ax.legend(handles=[Patch(color=REFERENCE_GRAY, label=ref_label)],
              loc="upper right")
    return fig


def _simple_bar(items, colors, ylabel, title, fmt="{:g}", ylim=None):
    fig, ax = plt.subplots(figsize=(COL_W, ROW_H))
    xs = np.arange(len(items))
    values = [v or 0 for _, v in items]
    ax.bar(xs, values, width=0.45, color=[colors[j] for j, _ in items],
           zorder=3)
    ax.set_ylim(*(ylim or (0, max(values + [1]) * 1.18)))
    style.bar_value_labels(ax, xs, values, fmt)
    ax.set_xticks(xs, [j for j, _ in items])
    ax.set_ylabel(ylabel)
    ax.set_title(title, loc="left")
    return fig


# ── behavior characteristics ────────────────────────────────────────────

def _behavior_count(js, colors, out, cat, root):
    fig = _ref_grouped_bar(
        [(j, m["behavior"]["behavior_count"]["modal"],
          m["behavior"]["behavior_count"]["expected"]) for j, m in js],
        colors, "expected (programmed policy)",
        "SRv6 behaviors executed (count)",
        "Behavior count — observed vs programmed expectation",
        ymax=15)
    _register(cat, "behavior_count",
              save(fig, out("behavior_count") / "behavior_count.png"))


HATCHES = [None, "//", "..", "xx"]  # journey distinction inside one behavior


def _behavior_diversity(js, colors, out, cat, root):
    """Behavior frequency, bars colored by behavior TYPE (readers know
    End/uN/End.DX6, not experiment names); journeys via hatch + legend."""
    ops = sorted({op for _, m in js
                  for op in m["behavior"]["behavior_diversity"]["frequency"]})
    fig, ax = plt.subplots(figsize=(COL_W, ROW_H))
    xs = np.arange(len(ops))
    width = 0.8 / len(js)
    top = 1
    for i, (jid, m) in enumerate(js):
        freq = m["behavior"]["behavior_diversity"]["frequency"]
        values = [freq.get(op, 0) for op in ops]
        top = max(top, *values)
        pos = xs + (i - (len(js) - 1) / 2) * width
        ax.bar(pos, values, width=width * 0.92,
               color=[behavior_color(op) for op in ops],
               hatch=HATCHES[i % len(HATCHES)], edgecolor=SURFACE,
               linewidth=1.2, zorder=3)
        style.bar_value_labels(ax, pos, values)
    ax.set_ylim(0, top * 1.25)
    ax.set_xticks(xs, ops)
    ax.set_xlabel("SRv6 behavior type")
    ax.set_ylabel("execution frequency (count)")
    ax.set_title("Behavior diversity — how often each behavior type "
                 "executes", loc="left")
    if len(js) > 1:
        ax.legend(handles=[
            Patch(facecolor=REFERENCE_GRAY, hatch=HATCHES[i % len(HATCHES)],
                  edgecolor=SURFACE, label=jid)
            for i, (jid, _) in enumerate(js)], loc="upper left")
    _register(cat, "behavior_diversity",
              save(fig, out("behavior_diversity") / "behavior_diversity.png"))


def _execution_timeline(js, colors, out, cat, root):
    """When every operation occurred: relative capture time on X, router
    lane on Y, behaviors as colored markers (packet-execution timeline)."""
    markers = {"H.Encaps": "^", "uN": "o", "End.DX6": "s",
               "unknown-rewrite": "D"}
    for jid, m in js:
        hops = m["behavior"]["execution_timeline"]["hops"]
        if not hops:
            continue
        lanes = [h["node"] for h in hops]  # capture order, top to bottom
        lane_y = {node: len(lanes) - 1 - i for i, node in enumerate(lanes)}
        fig, ax = plt.subplots(figsize=(COL_W, 0.42 * len(lanes) + 1.2))
        ax.grid(False)
        xs = [h["t_rel_us"] for h in hops]
        ys = [lane_y[h["node"]] for h in hops]
        ax.plot(xs, ys, color=GRID, linewidth=1.4, zorder=1)
        seen = {}
        for h, x, y in zip(hops, xs, ys):
            if h["is_behavior"]:
                ax.scatter([x], [y], s=90, zorder=3,
                           marker=markers.get(h["operation"], "o"),
                           color=behavior_color(h["operation"]),
                           edgecolors=SURFACE, linewidths=1.5)
                seen[h["operation"]] = markers.get(h["operation"], "o")
            else:
                ax.scatter([x], [y], s=30, zorder=2, marker="o",
                           color=REFERENCE_GRAY, edgecolors=SURFACE,
                           linewidths=1)
        ax.set_yticks(sorted(lane_y.values()),
                      [n for n in reversed(lanes)])
        ax.set_ylim(-0.7, len(lanes) - 0.3)
        ax.set_xlabel("relative time since first capture (µs)")
        ax.set_ylabel("router / host")
        ax.set_title(f"Execution timeline — {jid}", loc="left")
        handles = [plt.Line2D([], [], linestyle="", marker=mk, markersize=8,
                              color=behavior_color(op),
                              markeredgecolor=SURFACE, label=op)
                   for op, mk in seen.items()]
        handles.append(plt.Line2D([], [], linestyle="", marker="o",
                                  markersize=5, color=REFERENCE_GRAY,
                                  label="transit / host"))
        # lanes run top-left → bottom-right, so the upper right is free
        ax.legend(handles=handles, loc="upper right")
        _register(cat, "execution_timeline",
                  save(fig, out("execution_timeline")
                       / f"execution_timeline_{jid}.png"))


def _behavior_sequence(js, colors, out, cat, root):
    steps = max(len(m["behavior"]["behavior_sequence"]["modal"])
                for _, m in js)
    fig, ax = plt.subplots(figsize=(max(COL_W, 1.15 * steps),
                                    1.6 * len(js) + 0.8))
    ax.grid(False)
    for lane, (jid, m) in enumerate(js):
        seq = m["behavior"]["behavior_sequence"]["modal"]
        y = len(js) - 1 - lane
        xs = np.arange(1, len(seq) + 1)
        ax.plot(xs, [y] * len(seq), color=GRID, linewidth=1.2, zorder=1)
        ax.scatter(xs, [y] * len(seq), s=90, color=colors[jid], zorder=3,
                   edgecolors=SURFACE, linewidths=2)
        for x, (node, op) in zip(xs, seq):
            ax.annotate(node, (x, y), (0, 11), "data", "offset points",
                        ha="center", fontsize=8, fontweight="bold",
                        color=TEXT)
            ax.annotate(op, (x, y), (0, -17), "data", "offset points",
                        ha="center", fontsize=8, family="monospace",
                        color=MUTED)
    ax.set_yticks(range(len(js)), [jid for jid, _ in reversed(js)])
    ax.set_ylim(-0.6, len(js) - 0.4)
    ax.set_xlim(0.4, steps + 0.6)
    ax.set_xticks(range(1, steps + 1))
    ax.set_xlabel("execution step (behavior order)")
    ax.set_title("Behavior sequence — modal execution timeline per journey",
                 loc="left")
    _register(cat, "behavior_sequence",
              save(fig, out("behavior_sequence") / "behavior_sequence.png"))


def _execution_order(js, colors, out, cat, root):
    fig = style.percentage_bars(
        {j: m["behavior"]["execution_order"]["match_ratio"] for j, m in js},
        colors, "Execution order — probes matching the expected behavior "
        "order", "probes with expected execution order (%)")
    _register(cat, "execution_order",
              save(fig, out("execution_order") / "execution_order_match.png"))


# ── packet characteristics ──────────────────────────────────────────────
#
# Packet figures size their axes from the programmed policy rather than
# from a constant: the segment list and waypoint chain in the expected
# model set how far each counter could travel, so a policy with more
# uSIDs or a longer encapsulated span grows the axis with it.

def _policy(state, jid) -> dict:
    """The expected-model journey behind one policy execution."""
    return (state.get("expected_journeys") or {}).get(jid) or {}


def _policy_sl_range(state, jid) -> int:
    """Segments Left the policy's segment list would occupy under classic
    (uncompressed) SRv6 — one SRH segment per programmed SID, so the
    counter would start at usid_count - 1. The uSID container keeps it at
    0; the axis spans the range it could have used."""
    waypoints = _policy(state, jid).get("waypoints") or []
    return max(len(waypoints) - 2, 0)  # drop the headend and the last SID


def _policy_encap_span(state, jid) -> int:
    """Hops the policy keeps the packet encapsulated: every waypoint that
    re-emits the container (all but the decapsulating one) plus the
    longest transit path between them."""
    p = _policy(state, jid)
    waypoints = p.get("waypoints") or []
    if not waypoints:
        return 0
    transit = sum(max((len(path) for path in leg.get("paths") or [[]]),
                      default=0)
                  for leg in p.get("transit_legs") or [])
    return len(waypoints) - 1 + transit


def _ladders(js, colors, out, cat, root):
    for jid, m in js:
        evolution = m["packet"]["da_evolution"]
        if not evolution:
            continue
        encapped = encapsulated_nodes(m)
        fig, ax = plt.subplots(
            figsize=(COL_W, 0.42 * len(evolution) + 1.0))
        ax.grid(False)
        n = len(evolution)
        ax.plot([0.03, 0.03], [0, n - 1], color=GRID, zorder=1)
        for i, step in enumerate(evolution):
            y = n - 1 - i
            on_wire = step["node"] in encapped
            ax.plot([0.03], [y], "o", markersize=8,
                    color=colors[jid] if on_wire else REFERENCE_GRAY,
                    markeredgecolor=SURFACE, markeredgewidth=1.5, zorder=3)
            ax.text(0.07, y, step["node"], va="center", fontsize=8.5,
                    fontweight="bold", color=TEXT)
            ax.text(0.30, y, step["da_out"], va="center", fontsize=8.5,
                    family="monospace", color=TEXT if on_wire else MUTED)
        ax.set_xlim(0, 1)
        ax.set_ylim(-0.7, n - 0.3)
        ax.set_xticks([])
        ax.set_yticks([])
        for spine in ax.spines.values():
            spine.set_visible(False)
        ax.set_title(f"Outer destination address per hop — {jid}",
                     loc="left")
        ax.legend(handles=[
            Patch(color=colors[jid], label="encapsulated (uSID container)"),
            Patch(color=REFERENCE_GRAY, label="native IPv6")],
            loc="lower right", handlelength=1, handleheight=1)
        _register(cat, "da_evolution",
                  save(fig, out("da_evolution") / f"da_evolution_{jid}.png"))

        sids = m["packet"]["sid_evolution"]
        if not sids:
            continue
        total = len(sids[0]["remaining_usids"])
        fig, ax = plt.subplots(figsize=(COL_W, 0.5 * len(sids) + 1.0))
        ax.grid(False)
        for i, e in enumerate(sids):
            y = len(sids) - 1 - i
            consumed = total - len(e["remaining_usids"])
            ax.text(0.5, y, e["node"], va="center", ha="right",
                    fontsize=8.5, fontweight="bold", color=TEXT)
            for slot in range(total):
                x = 1.2 + slot
                if slot < consumed:
                    ax.text(x, y, "····", va="center", ha="center",
                            fontsize=8, family="monospace", color=GRID)
                else:
                    usid = e["remaining_usids"][slot - consumed]
                    active = slot == consumed
                    ax.text(x, y, usid, va="center", ha="center",
                            fontsize=8, family="monospace",
                            color=TEXT if active else MUTED,
                            bbox=dict(boxstyle="round,pad=0.35",
                                      facecolor=colors[jid]
                                      if active else SURFACE,
                                      alpha=0.25 if active else 1.0,
                                      edgecolor=GRID))
        ax.set_xlim(-0.6, total + 1.0)
        ax.set_ylim(-0.7, len(sids) - 0.3)
        ax.set_xticks([])
        ax.set_yticks([])
        for spine in ax.spines.values():
            spine.set_visible(False)
        ax.set_title(f"uSID container evolution — {jid} "
                     "(one 16-bit uSID consumed per uN shift)", loc="left")
        _register(cat, "sid_evolution",
                  save(fig, out("sid_evolution") / f"sid_evolution_{jid}.png"))


def _segments_left(js, colors, out, cat, root, state):
    """Segments Left per hop, on an axis spanning the range the programmed
    policy could reach (see _policy_sl_range) — the flat line is read
    against the counter's policy-sized room to move, not a constant."""
    fig, ax = plt.subplots(figsize=(COL_W, 2.6))
    top = 0
    # journeys typically share the identical flat series — nest the line
    # widths (with a surface ring between) so every journey stays visible
    for i, (jid, m) in enumerate(js):
        per_hop = m["packet"]["sl_evolution"]["per_hop"]
        xs = np.arange(len(per_hop))
        ys = [e["segments_left"] for e in per_hop]
        top = max(top, max(ys), _policy_sl_range(state, jid))
        width = 2 + 2.4 * (len(js) - 1 - i)
        if i:
            ax.step(xs, ys, where="post", color=SURFACE,
                    linewidth=width + 1.6, zorder=2 + i)
        ax.step(xs, ys, where="post", color=colors[jid], label=jid,
                linewidth=width, zorder=2.5 + i)
    ax.set_ylim(-0.4, top + 0.6)
    ax.set_yticks(range(0, top + 1))
    ax.set_xlabel("encapsulated hop index")
    ax.set_ylabel("SRH Segments Left")
    ax.set_title("Segments Left per encapsulated hop — the uSID program "
                 "advances in the DA, not the SRH", loc="left")
    ax.legend(loc="upper right")
    _register(cat, "segments_left_evolution",
              save(fig, out("segments_left_evolution")
                   / "segments_left_evolution.png"))


def _srh_lifetime(js, colors, out, cat, root, state):
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(COL_W, ROW_H))
    xs = np.arange(len(js))
    hops = [m["packet"]["srh_lifetime"]["hops_modal"] or 0 for _, m in js]
    ax1.bar(xs, hops, width=0.45, color=[colors[j] for j, _ in js], zorder=3)
    # the encapsulated span the policy programs sets the ceiling, so a
    # journey that decapsulates early reads short against it
    span = [_policy_encap_span(state, j) for j, _ in js]
    ax1.set_ylim(0, max(hops + span + [1]) * 1.2)
    style.bar_value_labels(ax1, xs, hops)
    ax1.set_xticks(xs, [j for j, _ in js], fontsize=7.5)
    ax1.set_ylabel("encapsulated hops (count)")
    ax1.set_title("SRH lifetime — hops", loc="left", fontsize=9)

    stats = [m["packet"]["srh_lifetime"]["microseconds"] or {}
             for _, m in js]
    med = [s.get("median", 0) for s in stats]
    ax2.bar(xs, med, width=0.45, color=[colors[j] for j, _ in js], zorder=3)
    ax2.errorbar(xs, med,
                 yerr=[[m - s.get("q1", m) for m, s in zip(med, stats)],
                       [s.get("q3", m) - m for m, s in zip(med, stats)]],
                 fmt="none", ecolor=TEXT, elinewidth=1, capsize=3, zorder=4)
    ax2.set_ylim(0, max([s.get("q3", 0) for s in stats] + [1]) * 1.2)
    ax2.set_xticks(xs, [j for j, _ in js], fontsize=7.5)
    ax2.set_ylabel("headend → decap time (µs, median + IQR)")
    ax2.set_title("SRH lifetime — time", loc="left", fontsize=9)
    fig.tight_layout()
    _register(cat, "srh_lifetime",
              save(fig, out("srh_lifetime") / "srh_lifetime.png"))

    # binary presence: where the SRH exists (1) and where it is gone (0)
    fig, axes = plt.subplots(len(js), 1,
                             figsize=(COL_W, 1.5 * len(js) + 0.8),
                             squeeze=False)
    for ax, (jid, m) in zip(axes[:, 0], js):
        presence = m["packet"]["srh_lifetime"]["presence"]
        xs = np.arange(len(presence))
        values = [int(e["srh_present"]) for e in presence]
        ax.bar(xs, values, width=0.55,
               color=[colors[jid] if v else REFERENCE_GRAY
                      for v in values], zorder=3)
        for x, v in zip(xs, values):
            ax.text(x, 0.06 if v == 0 else v - 0.14, str(v), ha="center",
                    fontsize=7.5, fontweight="bold",
                    color=TEXT if v == 0 else SURFACE, zorder=4)
        ax.set_xticks(xs, [e["node"] for e in presence], fontsize=7.5)
        ax.set_yticks([0, 1], ["removed", "present"])
        ax.set_ylim(0, 1.25)  # two-state indicator: the domain IS {0, 1}
        ax.set_ylabel(jid, fontsize=8)
    fig.suptitle("SRH presence per hop — 1 = encapsulated on the wire, "
                 "0 = SRH removed", x=0.01, ha="left", fontsize=10,
                 fontweight="bold")
    fig.tight_layout(rect=(0, 0, 1, 0.92))
    _register(cat, "srh_lifetime",
              save(fig, out("srh_lifetime") / "srh_lifetime_presence.png"))


# ── execution characteristics ───────────────────────────────────────────

def _header_overhead(js, colors, out, cat, root):
    fig = _ref_grouped_bar(
        [(j, m["execution"]["header_overhead"]["added_bytes_modal"],
          m["execution"]["header_overhead"]
          ["uncompressed_equivalent_added_bytes"]) for j, m in js],
        colors, "classic SRv6 equivalent (uncompressed SID list)",
        "encapsulation bytes added (B)",
        "Header overhead — observed uSID container vs classic SRv6",
        fmt="{:g} B")
    _register(cat, "header_overhead",
              save(fig, out("header_overhead") / "header_overhead.png"))


def _sid_shift_count(js, colors, out, cat, root):
    fig = _ref_grouped_bar(
        [(j, m["execution"]["sid_shift_count"]["modal"],
          m["execution"]["sid_shift_count"]["expected"]) for j, m in js],
        colors, "expected (uSID arithmetic)",
        "uN shift-and-forward operations (count)",
        "SID shift count — observed vs expected")
    _register(cat, "sid_shift_count",
              save(fig, out("sid_shift_count") / "sid_shift_count.png"))


def _execution_complexity(js, colors, out, cat, root):
    fig = _simple_bar(
        [(j, m["execution"]["execution_complexity"]["modal"])
         for j, m in js],
        colors, "complexity score (weighted operations)",
        "Execution complexity per journey")
    _register(cat, "execution_complexity",
              save(fig, out("execution_complexity")
                   / "execution_complexity.png"))


def _forwarding_latency(js, colors, out, cat, root, observations):
    samples = forwarding_latency_samples(observations)
    fig, axes = plt.subplots(1, len(js), figsize=(COL_W * len(js) / 1.6,
                                                  ROW_H), squeeze=False,
                             sharey=True)
    for ax, (jid, m) in zip(axes[0], js):
        per_node = samples[jid]
        path_order = [s["node"] for s in m["packet"]["da_evolution"]]
        nodes = [n for n in path_order if per_node.get(n)]
        nodes += [n for n in per_node if per_node[n] and n not in nodes]
        srv6 = srv6_nodes(m)
        artists = ax.boxplot([per_node[n] for n in nodes],
                             positions=range(len(nodes)),
                             showfliers=False, patch_artist=True,
                             widths=0.5,
                             medianprops=dict(color=TEXT, linewidth=1.4),
                             whiskerprops=dict(color=MUTED, linewidth=1),
                             capprops=dict(color=MUTED, linewidth=1))
        for patch, n in zip(artists["boxes"], nodes):
            patch.set_facecolor(colors[jid] if n in srv6
                                else REFERENCE_GRAY)
            patch.set_alpha(0.85)
            patch.set_edgecolor(SURFACE)
        ax.set_xticks(range(len(nodes)),
                      [f"{n}\n(n={len(per_node[n])})" for n in nodes],
                      fontsize=7)
        ax.set_title(jid, loc="left", fontsize=9)
    axes[0][0].set_ylabel("inter-hop delay (µs)")
    handles = [Patch(color=colors[j], label=f"{j} — SRv6 behavior router")
               for j, _ in js] + [Patch(color=REFERENCE_GRAY,
                                        label="transit router")]
    axes[0][-1].legend(handles=handles, loc="upper right", fontsize=7)
    fig.suptitle("Relative forwarding latency — arrival at next hop minus "
                 "arrival at current hop, per router (Containerlab "
                 "approximation, not router processing time)",
                 x=0.01, ha="left", fontsize=10, fontweight="bold")
    fig.tight_layout(rect=(0, 0, 1, 0.90))
    _register(cat, "relative_forwarding_latency",
              save(fig, out("relative_forwarding_latency")
                   / "relative_forwarding_latency.png"))


def _policy_complexity(js, colors, out, cat, root):
    measures = [("segments", "SRH segments"),
                ("micro_sids", "micro-SIDs"),
                ("behaviors_programmed", "behaviors programmed")]
    fig, ax = plt.subplots(figsize=(COL_W, ROW_H))
    xs = np.arange(len(measures))
    width = 0.8 / len(js)
    top = 1
    for i, (jid, m) in enumerate(js):
        p = m["execution"]["policy_complexity"]
        values = [p[k] for k, _ in measures]
        top = max(top, *values)
        pos = xs + (i - (len(js) - 1) / 2) * width
        ax.bar(pos, values, width=width * 0.92, color=colors[jid],
               label=jid, zorder=3)
        style.bar_value_labels(ax, pos, values)
    ax.set_ylim(0, top * 1.2)
    ax.set_xticks(xs, [label for _, label in measures])
    ax.set_ylabel("count")
    ax.set_title("Policy complexity — programmed steering policy "
                 "(SRH bytes in the table)", loc="left")
    ax.legend(loc="upper left")
    _register(cat, "policy_complexity",
              save(fig, out("policy_complexity") / "policy_complexity.png"))


# ── network characteristics ─────────────────────────────────────────────

def _rtt(js, colors, out, cat, root):
    fig, ax = plt.subplots(figsize=(COL_W, ROW_H))
    for jid, m in js:
        series = m["network"]["rtt_series"]
        ax.plot([r["seq"] for r in series], [r["rtt_ms"] for r in series],
                color=colors[jid], label=jid, zorder=3)
        baseline = ((m["network"]["baseline"] or {}).get("rtt_ms") or {})
        if baseline.get("avg") is not None:
            ax.axhline(baseline["avg"], color=REFERENCE_GRAY, linewidth=1.2,
                       linestyle="--", zorder=2)
            ax.annotate(f"IGP baseline ({jid})",
                        (0.99, baseline["avg"]),
                        xycoords=ax.get_yaxis_transform(),
                        ha="right", va="bottom", fontsize=7, color=MUTED)
    ax.set_ylim(bottom=0)
    ax.set_xlabel("ICMP sequence number")
    ax.set_ylabel("round-trip time (ms)")
    ax.set_title("End-to-end RTT per probe (steered path)", loc="left")
    ax.legend(loc="upper right")
    _register(cat, "rtt", save(fig, out("rtt") / "end_to_end_rtt.png"))

    fig, ax = plt.subplots(figsize=(COL_W * 0.75, ROW_H))
    data = [[r["rtt_ms"] for r in m["network"]["rtt_series"]]
            for _, m in js]
    artists = ax.boxplot(data, positions=range(len(js)), widths=0.45,
                         patch_artist=True, showfliers=False,
                         medianprops=dict(color=TEXT, linewidth=1.4),
                         whiskerprops=dict(color=MUTED),
                         capprops=dict(color=MUTED))
    for patch, (jid, _) in zip(artists["boxes"], js):
        patch.set_facecolor(colors[jid])
        patch.set_alpha(0.85)
        patch.set_edgecolor(SURFACE)
    ax.set_ylim(bottom=0)
    ax.set_xticks(range(len(js)), [j for j, _ in js])
    ax.set_ylabel("round-trip time (ms)")
    ax.set_title("RTT distribution per journey", loc="left")
    _register(cat, "rtt", save(fig, out("rtt") / "rtt_boxplot.png"))


def _one_way_delay(js, colors, out, cat, root, observations):
    samples = one_way_delay_samples(observations)
    fig, axes = plt.subplots(len(js), 1, figsize=(COL_W, 1.7 * len(js) + 0.8),
                             squeeze=False, sharex=True)
    all_values = [d for j, _ in js for _, d in samples[j]]
    bins = np.histogram_bin_edges(all_values, bins=12)
    for ax, (jid, m) in zip(axes[:, 0], js):
        values = [d for _, d in samples[jid]]
        ax.hist(values, bins=bins, color=colors[jid], zorder=3,
                edgecolor=SURFACE, linewidth=1.2)
        median = (m["network"]["one_way_delay_us"] or {}).get("median")
        if median is not None:
            ax.axvline(median, color=TEXT, linewidth=1.2, linestyle="--",
                       zorder=4)
            ax.annotate(f"median {median:.0f} µs", (median, 1),
                        xycoords=("data", "axes fraction"),
                        xytext=(4, -10), textcoords="offset points",
                        fontsize=7.5, color=TEXT)
        ax.set_ylabel(f"probes\n({jid})", fontsize=8)
    axes[-1, 0].set_xlabel("one-way delay, origin → delivery (µs)")
    fig.suptitle("One-way delay distribution per journey "
                 f"({len(all_values) // max(len(js), 1)} probes each)",
                 x=0.01, ha="left", fontsize=10, fontweight="bold")
    fig.tight_layout(rect=(0, 0, 1, 0.93))
    _register(cat, "one_way_delay",
              save(fig, out("one_way_delay") / "one_way_delay_histogram.png"))


def _jitter(js, colors, out, cat, root):
    deltas = jitter_deltas({"journeys": dict(js)})
    fig, ax = plt.subplots(figsize=(COL_W, ROW_H))
    for jid, m in js:
        xs = [seq for seq, _ in deltas[jid]]
        ys = [d for _, d in deltas[jid]]
        ax.plot(xs, ys, color=colors[jid], label=jid, zorder=3)
        mean = m["network"]["jitter_ms"]["mean_abs_consecutive_diff"]
        if mean is not None:
            ax.axhline(mean, color=colors[jid], linewidth=1,
                       linestyle="--", alpha=0.6, zorder=2)
    ax.set_ylim(bottom=0)
    ax.set_xlabel("ICMP sequence number")
    ax.set_ylabel("|ΔRTT| between consecutive probes (ms)")
    ax.set_title("Jitter — consecutive RTT variation "
                 "(dashed: per-journey mean)", loc="left")
    ax.legend(loc="upper right")
    _register(cat, "jitter", save(fig, out("jitter") / "jitter.png"))


def _packet_size_rtt(js, colors, out, cat, root):
    if not any(m["network"].get("packet_size_rtt") for _, m in js):
        return

    fig, ax = plt.subplots(figsize=(8, 5))
    ax.grid(True, linestyle="--", alpha=0.7, zorder=1)

    for jid, m in js:
        ps_rtt = m["network"].get("packet_size_rtt", [])
        if not ps_rtt:
            continue
            
        valid = [p for p in ps_rtt if p.get("rtt_ms") and p["rtt_ms"].get("avg") is not None]
        if not valid:
            continue
            
        xs = [p["packet_size"] for p in valid]
        ys = [p["rtt_ms"]["avg"] for p in valid]
        
        ax.plot(xs, ys, color=colors[jid], label=jid, marker="o", linewidth=2, zorder=3)
        
        for x, y in zip(xs, ys):
            ax.annotate(f"{y:.1f}", (x, y), textcoords="offset points", xytext=(0, 7), 
                        ha="center", fontsize=8, color=colors[jid], zorder=4)

    all_packet_sizes = set()
    for jid, m in js:
        ps_rtt = m["network"].get("packet_size_rtt", [])
        for p in ps_rtt:
            if p.get("rtt_ms") and p["rtt_ms"].get("avg") is not None:
                all_packet_sizes.add(p["packet_size"])
                
    if all_packet_sizes:
        ax.set_xticks(sorted(list(all_packet_sizes)))
    ax.set_xlabel("Packet Size (Bytes)")
    ax.set_ylabel("Average RTT (ms)")
    ax.set_title("RTT vs Packet Size", loc="left")
    ax.legend()

    fig.tight_layout()
    _register(cat, "packet_size_rtt", save(fig, out("packet_size_rtt") / "rtt_vs_packet_size.png"))


def _throughput(js, colors, out, cat, root):
    values = [(j, (m["network"]["throughput"] or {}).get("bits_per_second"))
              for j, m in js]
    if not any(v for _, v in values):
        cat["throughput"]["notes"].append(
            "figure skipped — no iperf3 data in this run (re-run with "
            "--iperf); JSON/CSV record the absence")
        return
    fig = _simple_bar([(j, (v or 0) / 1e6) for j, v in values], colors,
                      "throughput (Mbit/s)",
                      "Throughput per journey (iperf3, 5 s TCP)",
                      fmt="{:.0f}")
    _register(cat, "throughput",
              save(fig, out("throughput") / "throughput_comparison.png"))


def _packet_loss(js, colors, out, cat, root):
    losses = [(j, m["network"]["packet_loss"]["loss_pct"]) for j, m in js]
    top = max([v for _, v in losses if v is not None] + [0])
    fig = _simple_bar(losses, colors, "packet loss (%)",
                      "Packet loss per journey (ICMPv6 probe run)",
                      fmt="{:.1f} %", ylim=(0, max(top * 1.3, 5)))
    _register(cat, "packet_loss",
              save(fig, out("packet_loss") / "packet_loss.png"))


def _hop_count(js, colors, out, cat, root):
    fig = _ref_grouped_bar(
        [(j, m["network"]["hop_count"]["observed_modal"],
          m["network"]["hop_count"]["igp_shortest"]) for j, m in js],
        colors, "IGP shortest path (unconstrained)",
        "router hops (count)",
        "Hop count — steered path vs IGP shortest path")
    _register(cat, "hop_count", save(fig, out("hop_count") / "hop_count.png"))


def _path_shares(js, colors, out, cat, root):
    figures = [
        ("determinism", "determinism.png",
         "Determinism — share of probes on the modal path",
         "probes on modal path (%)",
         {j: m["network"]["determinism"]["modal_share"] for j, m in js}),
        ("path_stability", "path_stability.png",
         "Path stability — probe windows matching the run modal path",
         "stable windows (%)",
         {j: m["network"]["path_stability"]["stable_share"]
          for j, m in js}),
        ("forwarding_consistency", "forwarding_consistency.png",
         "Forwarding consistency — probes on an acceptable expected path",
         "probes on expected path (%)",
         {j: m["network"]["forwarding_consistency"]["match_ratio"]
          for j, m in js}),
    ]
    for key, name, title, xlabel, shares in figures:
        fig = style.percentage_bars(shares, colors, title, xlabel)
        _register(cat, key, save(fig, out(key) / name))


# ── composite indicators ────────────────────────────────────────────────

COMPONENT_LABELS = {
    "behavior_count_norm": "Behavior Count (Normalized)",
    "sid_shift_norm": "SID Shift Count (Normalized)",
    "header_overhead_norm": "Header Overhead (Normalized)",
    "latency_norm": "Relative Forwarding Latency (Normalized)",
    "complexity_norm": "Execution Complexity (Normalized)",
}


def _composites(summary, colors, out, cat, root):
    blocks = [("execution_cost", "Execution Cost",
               "higher = more work per delivered packet"),
              ("overall_network_performance", "Overall Network Performance",
               "higher = better delivery")]
    journeys = sorted(summary["journeys"].items())
    for key, title, direction in blocks:
        fig, ax = plt.subplots(figsize=(COL_W, 0.6 * len(journeys) + 1.1))
        ax.grid(False)
        ys = range(len(journeys))
        for y, (jid, rec) in zip(ys, journeys):
            value = rec[key]["value"] or 0
            ax.barh(y, 1, height=0.5, color=GRID, zorder=2)
            ax.barh(y, value, height=0.5, color=colors[jid], zorder=3)
            ax.text(value - 0.01 if value > 0.15 else value + 0.01, y,
                    f"{value:.3f}", va="center",
                    ha="right" if value > 0.15 else "left",
                    fontsize=8, fontweight="bold",
                    color=SURFACE if value > 0.15 else TEXT, zorder=4)
        ax.set_yticks(list(ys), [j for j, _ in journeys])
        ax.set_xlim(0, 1)
        ax.invert_yaxis()
        ax.set_xlabel("normalized composite (0–1)")
        ax.set_title(f"{title} — composite indicator proposed in this "
                     f"thesis ({direction})", loc="left", fontsize=9)
        _register(cat, key, save(fig, out(key) / f"{key}.png"))

        fig, axes = plt.subplots(1, len(journeys),
                                 figsize=(COL_W * len(journeys) / 1.4, 2.9),
                                 squeeze=False, sharex=True)
        for ax, (jid, rec) in zip(axes[0], journeys):
            block = rec[key]
            names = [n for n, c in block["components"].items()]
            values = [block["components"][n]["normalized"] for n in names]
            ys = np.arange(len(names))
            excluded = [i for i, v in enumerate(values) if v is None]
            ax.barh(ys, [v or 0 for v in values], height=0.55,
                    color=colors[jid], zorder=3)
            for i in excluded:
                ax.text(0.02, ys[i], "excluded (no reference data)",
                        va="center", fontsize=7, color=MUTED, style="italic")
            if block["value"] is not None:
                ax.axvline(block["value"], color=TEXT, linewidth=1.3,
                           linestyle="--", zorder=4)
            ax.set_yticks(ys, [COMPONENT_LABELS.get(n, n.replace("_", " "))
                               for n in names], fontsize=7.5)
            ax.set_xlim(0, 1.02)
            ax.invert_yaxis()
            ax.set_title(f"{jid} — composite {block['value']:.3f} (dashed)"
                         if block["value"] is not None else jid,
                         loc="left", fontsize=9)
            ax.set_xlabel("normalized component (0–1)")
        fig.suptitle(f"{title} — component breakdown (read the components, "
                     "never the composite alone)", x=0.01, ha="left",
                     fontsize=10, fontweight="bold")
        fig.tight_layout(rect=(0, 0, 1, 0.90))
        _register(cat, key,
                  save(fig, out(key) / f"{key}_components.png"))


# ── entry point ─────────────────────────────────────────────────────────

def write_graphs(ctx: dict, cat: dict):
    metrics, summary, root = ctx["metrics"], ctx["summary"], ctx["root"]
    js = sorted(metrics["journeys"].items())
    colors = journey_colors([j for j, _ in js])

    def out(key):
        return _gdir(cat, key, root)

    _behavior_count(js, colors, out, cat, root)
    _behavior_diversity(js, colors, out, cat, root)
    _behavior_sequence(js, colors, out, cat, root)
    _execution_timeline(js, colors, out, cat, root)
    _execution_order(js, colors, out, cat, root)
    _ladders(js, colors, out, cat, root)
    _segments_left(js, colors, out, cat, root, ctx["state"])
    _srh_lifetime(js, colors, out, cat, root, ctx["state"])
    _header_overhead(js, colors, out, cat, root)
    _sid_shift_count(js, colors, out, cat, root)
    _execution_complexity(js, colors, out, cat, root)
    _forwarding_latency(js, colors, out, cat, root, ctx["observations"])
    _policy_complexity(js, colors, out, cat, root)
    _rtt(js, colors, out, cat, root)
    _one_way_delay(js, colors, out, cat, root, ctx["observations"])
    _jitter(js, colors, out, cat, root)
    _packet_size_rtt(js, colors, out, cat, root)
    _throughput(js, colors, out, cat, root)
    _packet_loss(js, colors, out, cat, root)
    _hop_count(js, colors, out, cat, root)
    _path_shares(js, colors, out, cat, root)
    _composites(summary, colors, out, cat, root)

    n = sum(len(e["graphs"]) for e in cat.values())
    log.info("graphs: %d publication figures (300 DPI) under %s", n, root)
