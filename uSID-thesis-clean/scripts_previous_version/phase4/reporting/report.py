"""reporting/report.py — report/report.md + results/README.md.

report.md is the narrative: every section cites the JSON/CSV artifact it
was rendered from and embeds the dimension figures; the header carries
the experiment identity and git revision, so each thesis figure traces
to one execution and one source revision.

README.md is the generated map of results/: the regeneration policy,
the layout, and the full metric catalog (metric → figure form → files)
rendered from the same catalog the writers registered into — the
documentation cannot drift from what was produced.
"""

from pathlib import Path

# pyrefly: ignore [missing-import]
from common import log, utc_now
from reporting.catalog import DIMENSION_DIRS


def _pct(value) -> str:
    return f"{100 * value:.1f}%" if value is not None else "–"


def _fmt(value, spec=".3f") -> str:
    return format(value, spec) if value is not None else "–"


def _img(path: Path, root: Path) -> str:
    """Embed an image from report/report.md by relative path."""
    return f"![{path.stem}](../{path.relative_to(root).as_posix()})"


def _figures(cat: dict, key: str, root: Path) -> list[str]:
    return [_img(p, root) for p in cat[key]["graphs"]] + [""]


def write_report(ctx: dict, cat: dict) -> Path:
    state, metrics, validation, summary, root = (
        ctx["state"], ctx["metrics"], ctx["validation"], ctx["summary"],
        ctx["root"])
    experiment = state["experiment"]
    git_revision = state["sources"].get("git_revision")
    knowledge_source = f"`{state['sources']['topology']}`"
    if git_revision:
        knowledge_source += f" @ git `{git_revision[:12]}`"
    lines = [
        "# Phase 4 — SRv6 Observation & Analysis Report",
        "",
        f"- **Scenario:** {experiment['scenario']} "
        f"({experiment['srv6_mode']}, {experiment['routing_protocol']})",
        f"- **Locator block:** {experiment['locator_block']}",
        f"- **Generated:** {utc_now()} (results/ always holds the latest "
        "execution; previous outputs are overwritten)",
        f"- **Knowledge source:** {knowledge_source} (via Phase 1 "
        "collected/ section files)",
        "",
        "Pipeline: knowledge → collect → observe → validate → analyze "
        "→ aggregate → report. Every stage boundary is a JSON artifact in "
        "this results directory; every metric below has a JSON artifact, "
        "a CSV table, and a 300 DPI figure in its dimension directory "
        "(see `README.md` for the full catalog).",
        "",
    ]

    lines += ["## 1. Observation validation (expected vs observed)", ""]
    lines += ["| journey | probes | completed | behavior order | path | "
              "outer DA |", "|---|---|---|---|---|---|"]
    for jid, v in sorted(validation["journeys"].items()):
        s = v["summary"]
        lines.append(
            f"| {jid} | {s['probes']} | {s['completed']} | "
            f"{_pct(s['behavior_match'])} | {_pct(s['path_match'])} | "
            f"{_pct(s['da_match'])} |")
    deviations = [(jid, p["probe_id"], d)
                  for jid, v in validation["journeys"].items()
                  for p in v["probes"] for d in p["deviations"]]
    if deviations:
        lines += ["", f"{len(deviations)} deviation(s) — see "
                  "`observations/deviations.csv`."]
    else:
        lines += ["", "No deviations: every probe executed the expected "
                  "behavior chain on an acceptable path with the "
                  "arithmetically expected outer destinations "
                  "(`observations/validation_summary.csv`)."]
    lines += ["", "Observed paths (`observations/validation.json`):", ""]
    for jid, v in sorted(validation["journeys"].items()):
        for path, count in v["summary"]["observed_path_counts"].items():
            lines.append(f"- **{jid}** ×{count}: {path}")
    lines.append("")

    lines += ["## 2. Behavior characteristics "
              "(`behavior_characteristics/`)", ""]
    for jid, m in sorted(metrics["journeys"].items()):
        b = m["behavior"]
        chain = " → ".join(f"{n} ({op})" for n, op
                           in b["behavior_sequence"]["modal"])
        lines += [f"**{jid}** — {b['behavior_count']['modal']} behaviors "
                  f"(expected {b['behavior_count']['expected']}), "
                  f"{b['behavior_diversity']['unique_behaviors']} distinct "
                  "behavior types, sequence vs expected: "
                  f"{b['behavior_sequence']['sequence_match']}, execution "
                  f"order match {_pct(b['execution_order']['match_ratio'])}",
                  "", f"> {chain}", ""]
    for key in ("behavior_sequence", "execution_timeline", "behavior_count",
                "behavior_diversity", "execution_order"):
        lines += _figures(cat, key, root)

    lines += ["## 3. Packet characteristics (`packet_characteristics/`)",
              ""]
    for jid, m in sorted(metrics["journeys"].items()):
        p = m["packet"]
        us = p["srh_lifetime"]["microseconds"]
        lines += [f"**{jid}** — SRH lifetime "
                  f"{p['srh_lifetime']['hops_modal']} hops "
                  f"({_fmt((us or {}).get('median'), '.0f')} µs median); "
                  f"Segments Left constant at 0: "
                  f"{p['sl_evolution']['constant_zero']} — the uSID "
                  "program advances in the destination address, not the "
                  "SRH.", ""]
    for key in ("da_evolution", "sid_evolution", "segments_left_evolution",
                "srh_lifetime"):
        lines += _figures(cat, key, root)

    lines += ["## 4. Execution characteristics "
              "(`execution_characteristics/`)", ""]
    lines += ["| journey | encap added | classic SRv6 equiv. | saved | "
              "uN shifts | complexity | SRv6/transit delay ratio |",
              "|---|---|---|---|---|---|---|"]
    for jid, m in sorted(metrics["journeys"].items()):
        e = m["execution"]
        o = e["header_overhead"]
        lines.append(
            f"| {jid} | {o['added_bytes_modal']} B | "
            f"{o['uncompressed_equivalent_added_bytes']} B | "
            f"{o['compression_saving_bytes']} B | "
            f"{e['sid_shift_count']['modal']} "
            f"(exp. {e['sid_shift_count']['expected']}) | "
            f"{e['execution_complexity']['modal']} | "
            f"{_fmt(e['relative_forwarding_latency']['srv6_vs_transit_ratio'], '.2f')}× |")
    lines += ["",
              "Relative forwarding latency is the inter-hop delay — "
              "arrival at the next hop minus arrival at the current hop, "
              "attributed to the current router — a **Containerlab "
              "approximation** (veth capture-point deltas on a shared "
              "host kernel), never router processing time; medians + IQR "
              "+ sample counts only.", ""]
    for key in ("header_overhead", "sid_shift_count", "execution_complexity",
                "relative_forwarding_latency", "policy_complexity"):
        lines += _figures(cat, key, root)

    lines += ["## 5. Network characteristics (`network_characteristics/`)",
              ""]
    lines += ["| journey | hops (IGP) | determinism | stability | "
              "consistency | RTT avg | jitter (mad) | loss | baseline RTT |",
              "|---|---|---|---|---|---|---|---|---|"]
    for jid, m in sorted(metrics["journeys"].items()):
        n = m["network"]
        lines.append(
            f"| {jid} | {n['hop_count']['observed_modal']} "
            f"({n['hop_count']['igp_shortest']}) | "
            f"{_pct(n['determinism']['modal_share'])} | "
            f"{_pct(n['path_stability']['stable_share'])} | "
            f"{_pct(n['forwarding_consistency']['match_ratio'])} | "
            f"{_fmt((n['rtt_ms'] or {}).get('avg'), '.2f')} ms | "
            f"{_fmt(n['jitter_ms']['mean_abs_consecutive_diff'], '.2f')} ms | "
            f"{_fmt(n['packet_loss']['loss_pct'], '.1f')}% | "
            f"{_fmt(((n['baseline'] or {}).get('rtt_ms') or {}).get('avg'), '.2f')} ms |")
    baseline_notes = {n["baseline"]["note"]
                      for m in metrics["journeys"].values()
                      for n in [m["network"]]
                      if n["baseline"] and "note" in n["baseline"]}
    for note in sorted(baseline_notes):
        lines += ["", f"*Baseline note:* {note}"]
    lines.append("")
    for key in ("rtt", "one_way_delay", "jitter", "packet_size_rtt", "packet_loss",
                "throughput", "hop_count", "determinism", "path_stability",
                "forwarding_consistency"):
        lines += _figures(cat, key, root)
        for note in cat[key]["notes"]:
            lines += [f"*{cat[key]['title']}:* {note}", ""]

    lines += ["## 6. Composite indicators (`execution_cost/`, "
              "`overall_network_performance/`)", "",
              f"> {summary['framing']}", "",
              "| journey | Execution Cost | Overall Network Performance |",
              "|---|---|---|"]
    for jid, rec in sorted(summary["journeys"].items()):
        lines.append(
            f"| {jid} | {_fmt(rec['execution_cost']['value'])} | "
            f"{_fmt(rec['overall_network_performance']['value'])} |")
    lines.append("")
    for key in ("execution_cost", "overall_network_performance"):
        lines += _figures(cat, key, root)
    lines += ["Component-level values (raw, reference, normalized, weight) "
              "are in `execution_cost/tables/` and "
              "`overall_network_performance/tables/`; normalization "
              "references and weights live in `weights.json`.", ""]

    lines += ["## Appendix — artifact map", "",
              "- `observations/` — expected-vs-observed validation "
              "(+ CSV twins)",
              "- `observations/observations_summary.csv` — the master "
              "observation table: one row per captured hop of every probe "
              "(journey, probe, hop, router, behavior, DA, Segments Left, "
              "timestamps, SRH presence, active SID, remaining container) "
              "— every metric traces back to these rows",
              "- `evidence/` — the per-event evidence records and their "
              "derived per-program summary",
              "- `../phase3/results/observations/` — the Phase 3 evidence "
              "this report is derived from: knowledge snapshot and "
              "per-probe journey records (read-only input)",
              "- `../phase3/results/raw/<journey>/` — pcaps, ping/traceroute "
              "output, router snapshots, collection manifest",
              "- `analysis/` — the four dimension artifacts and merged "
              "`metrics.json` (stage boundaries)",
              "- `summary.json` / `metrics.json` — composite indicators / "
              "merged metrics (results root)",
              "- `<dimension>/{json,tables,graphs}/` — one JSON, one CSV "
              "table, and one 300 DPI figure per metric",
              "- `README.md` — the generated metric catalog for this "
              "layout",
              ""]

    path = root / "report" / "report.md"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines))
    log.info("report: %s", path)
    return path


def write_readme(ctx: dict, cat: dict) -> Path:
    root = ctx["root"]
    lines = [
        "# Phase 4 results — latest interpretation",
        "",
        f"Generated {utc_now()}. **This directory always holds the latest "
        "framework execution**: every run regenerates and overwrites all "
        "JSON artifacts, CSV tables, figures, and the report. Create a "
        "manual backup of this directory before re-running if an "
        "experiment must be preserved.",
        "",
        "Everything here is derived. The evidence it is derived from lives "
        "in `scripts/phase3/results/` (`observations/`, `raw/`) and is "
        "never written to by Phase 4.",
        "",
        "## Layout",
        "",
        "```",
        "results/",
    ]
    for dim in DIMENSION_DIRS.values():
        lines.append(f"├── {dim}/".ljust(38) + "json/  tables/  graphs/")
    lines += [
        "├── observations/" .ljust(38) + "validation.json + CSV tables, "
        "observations_summary.csv (master table)",
        "├── evidence/".ljust(38) + "per-event records + derived summary",
        "├── analysis/".ljust(38) + "stage artifacts (4 dimensions + "
        "metrics.json)",
        "├── report/report.md".ljust(38) + "the narrative report",
        "├── metrics.json · summary.json".ljust(38) + "merged metrics · "
        "composite indicators",
        "└── README.md".ljust(38) + "this catalog (generated)",
        "```",
        "",
        "Input evidence (read-only, produced by `scripts/phase3/run.py`):",
        "",
        "```",
        "../phase3/results/",
        "├── observations/".ljust(38) + "knowledge.json, observations.json",
        "└── raw/".ljust(38) + "pcaps, ping/traceroute, manifests",
        "```",
        "",
        "Every metric is published three ways in its dimension directory: "
        "`json/<metric>.json` (full values + provenance), "
        "`tables/<metric>_summary.csv` (+ series/detail tables), and a "
        "300 DPI white-background figure in `graphs/`. Every figure has a "
        "CSV twin — the exact numbers behind each plot are always "
        "inspectable.",
        "",
        "## Metric catalog",
        "",
        "| Metric | Dimension | Figure form | Files |",
        "|---|---|---|---|",
    ]
    for key, entry in cat.items():
        files = []
        if entry["json"]:
            files.append(f"`{entry['json'].relative_to(root).as_posix()}`")
        files += [f"`{p.relative_to(root).as_posix()}`"
                  for p in entry["tables"] + entry["graphs"]]
        note = "".join(f" *({n})*" for n in entry["notes"])
        lines.append(f"| {entry['title']} | {entry['dimension']} | "
                     f"{entry['graph_type']}{note} | {'<br>'.join(files)} |")

    lines += [
        "",
        "## Figure-form rationale",
        "",
    ]
    for key, entry in cat.items():
        lines.append(f"- **{entry['title']}** → {entry['graph_type']}: "
                     f"{entry['rationale']}.")
    lines += [
        "",
        "Composite indicators use horizontal bars with a component "
        "breakdown instead of a radar chart: radar axis order is "
        "arbitrary and the enclosed area misleads; bars keep every "
        "component readable against one 0–1 scale.",
        "",
    ]

    path = root / "README.md"
    path.write_text("\n".join(lines))
    log.info("readme: %s", path)
    return path
