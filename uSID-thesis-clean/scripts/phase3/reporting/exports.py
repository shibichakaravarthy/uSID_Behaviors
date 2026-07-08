"""reporting/exports.py — per-metric JSON artifacts and CSV tables.

Splits the merged pipeline artifacts (metrics.json, summary.json,
validation.json, observations.json) into one JSON + at least one CSV per
metric, filed under the metric's research-dimension directory:

    results/<dimension>/json/<metric>.json
    results/<dimension>/tables/<metric>_summary.csv   (+ detail/series)

Every figure in graphs.py renders from one of these CSVs, so each PNG
has an inspectable numeric source. Values are copied from the analysis
artifacts, never recomputed — the two derived series (per-probe one-way
delays, consecutive |ΔRTT|) reuse the exact formulas of analysis/.
"""

import csv
from pathlib import Path

import usid_math
from common import log, provenance


# ── derived series shared with graphs.py ────────────────────────────────

def one_way_delay_samples(observations: dict) -> dict:
    """Per-probe origin→delivery delay in µs (same arithmetic as
    analysis/network.py; valid because containers share the host clock)."""
    out = {}
    for jid, observed in observations["journeys"].items():
        traffic = observed["traffic"]
        samples = []
        for probe in observed["probes"]:
            first, last = probe["hops"][0], probe["hops"][-1]
            if (first["node"] == traffic["src_host"]
                    and last["node"] == traffic["dst_host"]):
                samples.append((probe["probe_id"],
                                (last["t_in"] - first["t_out"]) * 1e6))
        out[jid] = samples
    return out


def jitter_deltas(metrics: dict) -> dict:
    """|ΔRTT| between consecutive ICMP replies, keyed by the later seq
    (the RFC3550-style series behind jitter's mean_abs_consecutive_diff)."""
    out = {}
    for jid, m in metrics["journeys"].items():
        series = sorted(m["network"]["rtt_series"], key=lambda r: r["seq"])
        out[jid] = [(b["seq"], abs(b["rtt_ms"] - a["rtt_ms"]))
                    for a, b in zip(series, series[1:])]
    return out


def forwarding_latency_samples(observations: dict) -> dict:
    """Per-probe inter-hop delay per router in µs — t_in(next hop) −
    t_in(current hop), attributed to the current router (same arithmetic
    as analysis/execution.py)."""
    out = {}
    for jid, observed in observations["journeys"].items():
        per_node: dict[str, list] = {}
        for probe in observed["probes"]:
            for hop, nxt in zip(probe["hops"], probe["hops"][1:]):
                if hop["operation"] in ("origin", "delivery"):
                    continue
                per_node.setdefault(hop["node"], []).append(
                    (nxt["t_in"] - hop["t_in"]) * 1e6)
        out[jid] = per_node
    return out


def encapsulated_nodes(m: dict) -> set:
    """Nodes that emitted the packet still wearing the uSID container."""
    return {e["node"] for e in m["packet"]["sid_evolution"]}


def srv6_nodes(m: dict) -> set:
    """Nodes that executed an SRv6 behavior (modal sequence)."""
    return {n for n, _op in m["behavior"]["behavior_sequence"]["modal"]}


# ── writers ─────────────────────────────────────────────────────────────

def _r(value, nd=3):
    return round(value, nd) if isinstance(value, float) else value


def _emit_json(cat: dict, key: str, root: Path, payload: dict):
    from common import write_json
    path = (root / cat[key]["dimension"] / "json" / f"{key}.json")
    write_json(path, {"provenance": provenance("reporting/exports.py"),
                      "metric": cat[key]["title"], **payload})
    cat[key]["json"] = path


def _emit_csv(cat: dict, key: str, root: Path, name: str,
              header: list, rows: list):
    path = root / cat[key]["dimension"] / "tables" / name
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(header)
        writer.writerows([[_r(v) for v in row] for row in rows])
    cat[key]["tables"].append(path)


def _stats_row(stats: dict | None, keys=("median", "q1", "q3", "min",
                                         "max", "n")):
    return [(stats or {}).get(k) for k in keys]


def write_exports(ctx: dict, cat: dict):
    root, metrics, summary = ctx["root"], ctx["metrics"], ctx["summary"]
    journeys = metrics["journeys"]
    js = sorted(journeys.items())

    # ── behavior characteristics ────────────────────────────────────
    _emit_json(cat, "behavior_count", root, {"journeys": {
        j: m["behavior"]["behavior_count"] for j, m in js}})
    _emit_csv(cat, "behavior_count", root, "behavior_count_summary.csv",
              ["journey", "behaviors_observed_modal [count]",
               "behaviors_expected [count]", "match"],
              [[j, m["behavior"]["behavior_count"]["modal"],
                m["behavior"]["behavior_count"]["expected"],
                m["behavior"]["behavior_count"]["modal"]
                == m["behavior"]["behavior_count"]["expected"]]
               for j, m in js])
    _emit_csv(cat, "behavior_count", root, "behavior_count_by_router.csv",
              ["journey", "router", "behavior", "count"],
              [[j, e["node"], e["operation"], e["count"]]
               for j, m in js
               for e in m["behavior"]["behavior_count"]["per_node"]])

    _emit_json(cat, "behavior_diversity", root, {"journeys": {
        j: m["behavior"]["behavior_diversity"] for j, m in js}})
    _emit_csv(cat, "behavior_diversity", root,
              "behavior_diversity_summary.csv",
              ["journey", "unique_behaviors [count]",
               "diversity_ratio [distinct/total, 0-1]",
               "distinct_operations"],
              [[j, m["behavior"]["behavior_diversity"]["unique_behaviors"],
                m["behavior"]["behavior_diversity"]["ratio"],
                " ".join(sorted(m["behavior"]["behavior_diversity"]
                                ["distinct_operations"]))]
               for j, m in js])
    _emit_csv(cat, "behavior_diversity", root, "behavior_frequency.csv",
              ["journey", "behavior", "frequency [count]"],
              [[j, op, count] for j, m in js
               for op, count in sorted(m["behavior"]["behavior_diversity"]
                                       ["frequency"].items())])

    _emit_json(cat, "behavior_sequence", root, {"journeys": {
        j: m["behavior"]["behavior_sequence"] for j, m in js}})
    _emit_csv(cat, "behavior_sequence", root, "behavior_sequence.csv",
              ["journey", "step", "node", "operation"],
              [[j, i + 1, node, op] for j, m in js
               for i, (node, op) in enumerate(
                   m["behavior"]["behavior_sequence"]["modal"])])
    _emit_csv(cat, "behavior_sequence", root,
              "behavior_sequence_summary.csv",
              ["journey", "observed_sequence", "expected_sequence",
               "sequence_match [PASS/FAIL]"],
              [[j, " > ".join(f"{n}({op})" for n, op in s["modal"]),
                " > ".join(f"{n}({op})" for n, op in s["expected"]),
                s["sequence_match"]]
               for j, m in js
               for s in [m["behavior"]["behavior_sequence"]]])

    _emit_json(cat, "execution_timeline", root, {"journeys": {
        j: m["behavior"]["execution_timeline"] for j, m in js}})
    _emit_csv(cat, "execution_timeline", root, "execution_timeline.csv",
              ["journey", "hop", "relative_time [us]", "router",
               "behavior", "is_srv6_behavior"],
              [[j, h["hop"], h["t_rel_us"], h["node"], h["operation"],
                h["is_behavior"]]
               for j, m in js
               for h in m["behavior"]["execution_timeline"]["hops"]])

    _emit_json(cat, "execution_order", root, {"journeys": {
        j: m["behavior"]["execution_order"] for j, m in js}})
    _emit_csv(cat, "execution_order", root, "execution_order_summary.csv",
              ["journey", "match_ratio [0-1]", "match [%]"],
              [[j, m["behavior"]["execution_order"]["match_ratio"],
                100 * m["behavior"]["execution_order"]["match_ratio"]]
               for j, m in js])

    # ── packet characteristics ──────────────────────────────────────
    _emit_json(cat, "da_evolution", root, {"journeys": {
        j: m["packet"]["da_evolution"] for j, m in js}})
    _emit_csv(cat, "da_evolution", root, "da_evolution.csv",
              ["journey", "hop_index", "node", "da_out",
               "encapsulated"],
              [[j, i, s["node"], s["da_out"],
                s["node"] in encapsulated_nodes(m)]
               for j, m in js
               for i, s in enumerate(m["packet"]["da_evolution"])])

    _emit_json(cat, "sid_evolution", root, {"journeys": {
        j: m["packet"]["sid_evolution"] for j, m in js}})
    _emit_csv(cat, "sid_evolution", root, "sid_evolution.csv",
              ["journey", "hop_index", "node", "active_sid",
               "remaining_container", "remaining_count"],
              [[j, i, e["node"], e["active_sid"],
                " ".join(e["remaining_usids"]),
                len(e["remaining_usids"])]
               for j, m in js
               for i, e in enumerate(m["packet"]["sid_evolution"])])

    _emit_json(cat, "segments_left_evolution", root, {"journeys": {
        j: m["packet"]["sl_evolution"] for j, m in js}})
    _emit_csv(cat, "segments_left_evolution", root,
              "segments_left_evolution.csv",
              ["journey", "hop_index", "node", "segments_left",
               "constant_zero"],
              [[j, i, e["node"], e["segments_left"],
                m["packet"]["sl_evolution"]["constant_zero"]]
               for j, m in js
               for i, e in enumerate(
                   m["packet"]["sl_evolution"]["per_hop"])])

    _emit_json(cat, "srh_lifetime", root, {"journeys": {
        j: m["packet"]["srh_lifetime"] for j, m in js}})
    _emit_csv(cat, "srh_lifetime", root, "srh_lifetime_summary.csv",
              ["journey", "encapsulated_hops_modal [hops]",
               "lifetime_median [us]", "lifetime_q1 [us]",
               "lifetime_q3 [us]", "lifetime_min [us]",
               "lifetime_max [us]", "samples"],
              [[j, m["packet"]["srh_lifetime"]["hops_modal"],
                *_stats_row(m["packet"]["srh_lifetime"]["microseconds"])]
               for j, m in js])
    _emit_csv(cat, "srh_lifetime", root, "srh_lifetime_presence.csv",
              ["journey", "hop", "node", "srh_present [1/0]"],
              [[j, i, e["node"], int(e["srh_present"])]
               for j, m in js
               for i, e in enumerate(
                   m["packet"]["srh_lifetime"]["presence"])])

    # ── execution characteristics ───────────────────────────────────
    _emit_json(cat, "header_overhead", root, {"journeys": {
        j: m["execution"]["header_overhead"] for j, m in js}})
    _emit_csv(cat, "header_overhead", root, "header_overhead_summary.csv",
              ["journey", "added_bytes_observed [B]",
               "added_bytes_expected [B]",
               "uncompressed_equivalent [B]",
               "compression_saving [B]", "added_pct_median [%]"],
              [[j, o["added_bytes_modal"], o["expected_added_bytes"],
                o["uncompressed_equivalent_added_bytes"],
                o["compression_saving_bytes"],
                (o["added_pct"] or {}).get("median")]
               for j, m in js for o in [m["execution"]["header_overhead"]]])

    _emit_json(cat, "sid_shift_count", root, {"journeys": {
        j: m["execution"]["sid_shift_count"] for j, m in js}})
    _emit_csv(cat, "sid_shift_count", root, "sid_shift_count_summary.csv",
              ["journey", "shifts_observed_modal [count]",
               "shifts_expected [count]", "match"],
              [[j, m["execution"]["sid_shift_count"]["modal"],
                m["execution"]["sid_shift_count"]["expected"],
                m["execution"]["sid_shift_count"]["modal"]
                == m["execution"]["sid_shift_count"]["expected"]]
               for j, m in js])
    _emit_csv(cat, "sid_shift_count", root, "sid_shift_per_hop.csv",
              ["journey", "hop", "node", "sid_shift [1/0]"],
              [[j, i, e["node"], int(e["sid_shift"])]
               for j, m in js
               for i, e in enumerate(
                   m["execution"]["sid_shift_count"]["per_hop"])])

    _emit_json(cat, "execution_complexity", root, {"journeys": {
        j: m["execution"]["execution_complexity"] for j, m in js}})
    _emit_csv(cat, "execution_complexity", root,
              "execution_complexity_summary.csv",
              ["journey", "complexity_score [weighted ops]",
               "weights"],
              [[j, m["execution"]["execution_complexity"]["modal"],
                "; ".join(f"{k}={v}" for k, v in
                          m["execution"]["execution_complexity"]
                          ["weights"].items() if k != "note")]
               for j, m in js])

    _emit_json(cat, "relative_forwarding_latency", root, {"journeys": {
        j: m["execution"]["relative_forwarding_latency"] for j, m in js}})
    _emit_csv(cat, "relative_forwarding_latency", root,
              "relative_forwarding_latency_summary.csv",
              ["journey", "router", "router_class", "median [us]",
               "q1 [us]", "q3 [us]", "min [us]", "max [us]", "samples"],
              [[j, node,
                "srv6_behavior" if node in srv6_nodes(m) else "transit",
                *_stats_row(stats)]
               for j, m in js
               for node, stats in m["execution"][
                   "relative_forwarding_latency"]["per_node_us"].items()
               if stats])
    latency_samples = forwarding_latency_samples(ctx["observations"])
    _emit_csv(cat, "relative_forwarding_latency", root,
              "relative_forwarding_latency_samples.csv",
              ["journey", "router", "delay [us]"],
              [[j, node, d] for j in dict(js)
               for node, values in sorted(latency_samples[j].items())
               for d in values])
    _emit_csv(cat, "relative_forwarding_latency", root,
              "relative_forwarding_latency_ratio.csv",
              ["journey", "srv6_hops_median [us]",
               "transit_hops_median [us]", "srv6_vs_transit_ratio"],
              [[j, (r["srv6_hops_us"] or {}).get("median"),
                (r["transit_hops_us"] or {}).get("median"),
                r["srv6_vs_transit_ratio"]]
               for j, m in js
               for r in [m["execution"]["relative_forwarding_latency"]]])

    _emit_json(cat, "policy_complexity", root, {"journeys": {
        j: m["execution"]["policy_complexity"] for j, m in js}})
    _emit_csv(cat, "policy_complexity", root,
              "policy_complexity_summary.csv",
              ["journey", "segments [count]", "micro_sids [count]",
               "behaviors_programmed [count]", "srh_bytes [B]"],
              [[j, p["segments"], p["micro_sids"],
                p["behaviors_programmed"], p["srh_bytes"]]
               for j, m in js
               for p in [m["execution"]["policy_complexity"]]])

    # ── network characteristics ─────────────────────────────────────
    _emit_json(cat, "rtt", root, {"journeys": {
        j: {"rtt_ms": m["network"]["rtt_ms"],
            "baseline": m["network"]["baseline"],
            "series": m["network"]["rtt_series"]} for j, m in js}})
    _emit_csv(cat, "rtt", root, "rtt_summary.csv",
              ["journey", "rtt_min [ms]", "rtt_avg [ms]", "rtt_max [ms]",
               "rtt_mdev [ms]", "baseline_rtt_avg [ms]", "baseline_note"],
              [[j, *[(n["rtt_ms"] or {}).get(k) for k in
                     ("min", "avg", "max", "mdev")],
                ((n["baseline"] or {}).get("rtt_ms") or {}).get("avg"),
                (n["baseline"] or {}).get("note", "")]
               for j, m in js for n in [m["network"]]])
    _emit_csv(cat, "rtt", root, "rtt_series.csv",
              ["journey", "icmp_seq", "ttl", "rtt [ms]"],
              [[j, r["seq"], r["ttl"], r["rtt_ms"]]
               for j, m in js for r in m["network"]["rtt_series"]])

    delays = one_way_delay_samples(ctx["observations"])
    _emit_json(cat, "one_way_delay", root, {"journeys": {
        j: m["network"]["one_way_delay_us"] for j, m in js}})
    _emit_csv(cat, "one_way_delay", root, "one_way_delay_summary.csv",
              ["journey", "median [us]", "q1 [us]", "q3 [us]", "min [us]",
               "max [us]", "samples"],
              [[j, *_stats_row(m["network"]["one_way_delay_us"])]
               for j, m in js])
    _emit_csv(cat, "one_way_delay", root, "one_way_delay_samples.csv",
              ["journey", "probe_id", "delay [us]"],
              [[j, pid, d] for j in dict(js) for pid, d in delays[j]])

    deltas = jitter_deltas(metrics)
    _emit_json(cat, "jitter", root, {"journeys": {
        j: m["network"]["jitter_ms"] for j, m in js}})
    _emit_csv(cat, "jitter", root, "jitter_summary.csv",
              ["journey", "ping_mdev [ms]",
               "mean_abs_consecutive_diff [ms]"],
              [[j, m["network"]["jitter_ms"]["ping_mdev"],
                m["network"]["jitter_ms"]["mean_abs_consecutive_diff"]]
               for j, m in js])
    _emit_csv(cat, "jitter", root, "jitter_series.csv",
              ["journey", "icmp_seq", "abs_rtt_diff [ms]"],
              [[j, seq, d] for j in dict(js) for seq, d in deltas[j]])

    _emit_json(cat, "throughput", root, {"journeys": {
        j: m["network"]["throughput"] for j, m in js}})
    _emit_csv(cat, "throughput", root, "throughput_summary.csv",
              ["journey", "throughput [bit/s]", "throughput [Mbit/s]",
               "note"],
              [[j, bps, bps / 1e6 if bps else None,
                "" if bps else "not collected — run with --iperf"]
               for j, m in js
               for bps in [(m["network"]["throughput"] or {}).get(
                   "bits_per_second")]])

    _emit_json(cat, "packet_loss", root, {"journeys": {
        j: m["network"]["packet_loss"] for j, m in js}})
    _emit_csv(cat, "packet_loss", root, "packet_loss_summary.csv",
              ["journey", "transmitted [packets]", "received [packets]",
               "loss [%]"],
              [[j, p["transmitted"], p["received"], p["loss_pct"]]
               for j, m in js for p in [m["network"]["packet_loss"]]])

    _emit_json(cat, "hop_count", root, {"journeys": {
        j: m["network"]["hop_count"] for j, m in js}})
    _emit_csv(cat, "hop_count", root, "hop_count_summary.csv",
              ["journey", "hops_observed_modal [router hops]",
               "hops_igp_shortest [router hops]", "detour_hops"],
              [[j, h["observed_modal"], h["igp_shortest"],
                h["detour_hops"]]
               for j, m in js for h in [m["network"]["hop_count"]]])

    _emit_json(cat, "determinism", root, {"journeys": {
        j: m["network"]["determinism"] for j, m in js}})
    _emit_csv(cat, "determinism", root, "determinism_summary.csv",
              ["journey", "modal_share [0-1]", "modal_share [%]",
               "distinct_paths", "modal_path"],
              [[j, d["modal_share"], 100 * d["modal_share"],
                d["distinct_paths"], " > ".join(d["modal_path"])]
               for j, m in js for d in [m["network"]["determinism"]]])

    _emit_json(cat, "path_stability", root, {"journeys": {
        j: m["network"]["path_stability"] for j, m in js}})
    _emit_csv(cat, "path_stability", root, "path_stability_summary.csv",
              ["journey", "windows", "stable_share [0-1]",
               "stable_share [%]"],
              [[j, s["windows"], s["stable_share"],
                100 * s["stable_share"]]
               for j, m in js for s in [m["network"]["path_stability"]]])

    _emit_json(cat, "forwarding_consistency", root, {"journeys": {
        j: m["network"]["forwarding_consistency"] for j, m in js}})
    _emit_csv(cat, "forwarding_consistency", root,
              "forwarding_consistency_summary.csv",
              ["journey", "match_ratio [0-1]", "match [%]"],
              [[j, f["match_ratio"], 100 * f["match_ratio"]]
               for j, m in js
               for f in [m["network"]["forwarding_consistency"]]])

    # ── composite indicators ────────────────────────────────────────
    for key in ("execution_cost", "overall_network_performance"):
        _emit_json(cat, key, root, {
            "framing": summary["framing"],
            "journeys": {j: rec[key]
                         for j, rec in summary["journeys"].items()}})
        _emit_csv(cat, key, root, f"{key}_summary.csv",
                  ["journey", f"{key} [0-1]"],
                  [[j, rec[key]["value"]]
                   for j, rec in sorted(summary["journeys"].items())])
        _emit_csv(cat, key, root, f"{key}_components_detail.csv",
                  ["journey", "component", "raw_value",
                   "normalized [0-1]", "weight", "reference"],
                  [[j, name, c["raw"], c["normalized"], c["weight"],
                    c["reference"]]
                   for j, rec in sorted(summary["journeys"].items())
                   for name, c in rec[key]["components"].items()])

    # the spec's wide component table — every column explicitly normalized
    _emit_csv(cat, "execution_cost", root, "execution_cost_components.csv",
              ["journey", "Behavior Count (Normalized)",
               "SID Shift Count (Normalized)",
               "Header Overhead (Normalized)",
               "Relative Forwarding Latency (Normalized)",
               "Execution Complexity (Normalized)", "Execution Cost"],
              [[j,
                *[rec["execution_cost"]["components"][name]["normalized"]
                  for name in ("behavior_count_norm", "sid_shift_norm",
                               "header_overhead_norm", "latency_norm",
                               "complexity_norm")],
                rec["execution_cost"]["value"]]
               for j, rec in sorted(summary["journeys"].items())])

    n_json = sum(1 for e in cat.values() if e["json"])
    n_csv = sum(len(e["tables"]) for e in cat.values())
    log.info("exports: %d metric JSONs, %d CSV tables under %s",
             n_json, n_csv, root)


def write_observations_summary(observations: dict, out_dir: Path) -> Path:
    """The master observation table: one row per captured hop of every
    probe, straight from observations.json — every metric in results/ can
    be traced back to these rows."""
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / "observations_summary.csv"
    with path.open("w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["journey", "probe", "hop", "router", "behavior",
                         "destination_address", "segments_left",
                         "timestamp [s epoch]", "relative_time [us]",
                         "srh_present [1/0]", "active_sid",
                         "remaining_usid_container"])
        for jid, observed in sorted(observations["journeys"].items()):
            for probe in observed["probes"]:
                t0 = probe["hops"][0]["t_in"]
                for i, h in enumerate(probe["hops"]):
                    remaining = ([usid_math.usid_hex(u) for u in
                                  usid_math.usid_list(h["da_out"])]
                                 if h["encap_out"] else [])
                    writer.writerow([
                        jid, probe["probe_id"], i, h["node"],
                        h["operation"], h["da_out"],
                        (h["srh_out"] or {}).get("segments_left"),
                        f"{h['t_in']:.6f}",
                        round((h["t_in"] - t0) * 1e6, 1),
                        int(bool(h["encap_out"])),
                        remaining[0] if remaining else "",
                        " ".join(remaining)])
    log.info("exports: master observation table %s", path)
    return path


def write_validation_tables(validation: dict, out_dir: Path) -> list[Path]:
    """Expected-vs-observed tables beside the observation artifacts."""
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = []

    path = out_dir / "validation_summary.csv"
    with path.open("w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["journey", "probes", "completed",
                         "behavior_match [0-1]", "path_match [0-1]",
                         "da_match [0-1]"])
        for jid, v in sorted(validation["journeys"].items()):
            s = v["summary"]
            writer.writerow([jid, s["probes"], s["completed"],
                             s["behavior_match"], s["path_match"],
                             s["da_match"]])
    paths.append(path)

    path = out_dir / "deviations.csv"
    with path.open("w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["journey", "probe_id", "deviation"])
        writer.writerows([[jid, p["probe_id"], d]
                          for jid, v in sorted(validation["journeys"].items())
                          for p in v["probes"] for d in p["deviations"]])
    paths.append(path)
    return paths
