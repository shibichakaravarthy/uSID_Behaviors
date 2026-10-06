"""Build the thesis multi-level observation deliverables from frozen run evidence.

This is deliberately a reporting projection, not a second packet parser.  It
only reads execution-event records produced by the existing extractor and the
frozen run artefacts.  Thus every workbook row, figure value and Markdown
statement can be traced back to an immutable capture/state source.

Run with::

    PYTHONPATH=src python -m srv6obs.multilevel
"""
from __future__ import annotations

import argparse
import ast
import csv
import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Iterable

import yaml

ROOT = Path(__file__).resolve().parents[2]
RESULTS = ROOT / "results"


def _read_json(path: Path) -> dict[str, Any]:
    try:
        return json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        return {}


def _jsonl(path: Path) -> Iterable[dict[str, Any]]:
    for line in path.read_text().splitlines():
        if line.strip():
            try:
                yield json.loads(line)
            except json.JSONDecodeError:
                continue


def _experiment_for(path: Path) -> str:
    parts = path.parts
    if "EXP1" in parts:
        return "EXP1"
    if "EXP4" in parts:
        return "EXP4"
    # The repeated, policy-centred runs are the evidence base of Experiment 5.
    return "EXP5"


def _exp4_analysis() -> tuple[dict[str, Any], str | None]:
    """The failure run's analysis, and the path it came from.

    Discovered rather than hard-coded: a named run directory pins this report to
    one execution of one experiment, and it goes on reporting that run's numbers
    after the run has been superseded. The most recent EXP4 analysis is used and
    its path is returned so the statement can name its own source.
    """
    candidates = sorted((RESULTS / "EXP4").rglob("metrics/exp4_analysis.json"))
    if not candidates:
        return {}, None
    chosen = candidates[-1]
    return _read_json(chosen), str(chosen.relative_to(ROOT))


def _exp4_delivery_statement() -> tuple[str, str]:
    """The EXP4 delivery sentence, COMPUTED, plus its evidence source.

    This sentence used to be a string literal reading "47/47 observed replies in
    NORMAL, 2/96 in FAILURE and 0/99 in RECOVERY". Those were the right numbers
    on the day it was written and would have stayed on the page unchanged
    whatever the evidence later said, which makes a literal indistinguishable
    from a measurement. It is now read from exp4_analysis.json, and the run's own
    status is carried with it: this run's collection stage recorded status
    "failed", and a reader must be told that before being given its numbers.
    """
    analysis, source = _exp4_analysis()
    if not analysis:
        return ("NOT ESTABLISHABLE FROM AVAILABLE DATA - no EXP4 analysis "
                "(metrics/exp4_analysis.json) is present under results/EXP4.",
                "no EXP4 analysis artefact found")
    delivery = analysis.get("delivery") or {}
    parts = []
    for phase in ("NORMAL", "FAILURE", "RECOVERY"):
        entry = delivery.get(phase) or {}
        received, sent = entry.get("observed_received"), entry.get("observed_sent")
        if received is None or sent is None:
            parts.append(f"{phase}: not measured")
        else:
            parts.append(f"{received}/{sent} in {phase}")
    status = (analysis.get("summary") or {}).get("status", "unknown")
    converged = analysis.get("restoration_to_first_delivery_seconds")
    recovery_clause = (
        f"The first probe delivered after the link was restored arrived "
        f"{converged:.3f} s later." if converged is not None else
        "No probe completed end to end after the link was restored, so the time to "
        "first delivery is NOT ESTABLISHABLE FROM AVAILABLE DATA and no recovery is "
        "claimed."
    )
    caveat = (
        f" The run's collection status is '{status}': its captures, correlation and "
        "events were produced, but the run did not finish cleanly, and these numbers "
        "rest on a single run."
    ) if status != "complete" else " These numbers rest on a single run."
    return (f"Observed replies per observed probe: {'; '.join(parts)}. "
            f"{recovery_clause}{caveat}",
            f"EXP4 failure injection/restoration, packet captures and {source}.")


def collect_events() -> list[dict[str, Any]]:
    """Collect each reconstructed event once, retaining its frozen source path."""
    sources = list((RESULTS / "EXP1").rglob("execution_events.jsonl"))
    sources += list((RESULTS / "EXP4").rglob("execution_events.jsonl"))
    for policy in ("P01", "P02", "P03"):
        sources += list((RESULTS / policy).rglob("execution_events.jsonl"))
    events: list[dict[str, Any]] = []
    for source in sorted(set(sources)):
        for event in _jsonl(source):
            event = dict(event)
            event["evidence_source"] = str(source.relative_to(ROOT))
            event["experiment"] = _experiment_for(source)
            event["run_directory"] = str(source.parents[1].relative_to(ROOT))
            events.append(event)
    return events


def _value(state: dict[str, Any], dotted: str) -> Any:
    value: Any = state
    for part in dotted.split("."):
        value = value.get(part) if isinstance(value, dict) else None
    return value


def flat_rows(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows = []
    for event in events:
        before, after = event.get("state_before") or {}, event.get("state_after") or {}
        fwd = event.get("forwarding_transition") or {}
        row = {
            "experiment": event["experiment"], "policy": event.get("policy_id"),
            "representation": event.get("representation"), "run": event.get("run_id"),
            "packet_id": event.get("packet_correlation_id"), "event_id": event.get("event_id"),
            "instruction": event.get("declared_order"), "node": event.get("node"),
            "behaviour": event.get("declared_behaviour"), "direction": event.get("traffic_direction"),
            "transition": event.get("observed_transition"), "evidence_status": event.get("evidence_status"),
            "changed_fields": "; ".join(event.get("changed_fields") or []),
            "forwarding_entry": (fwd.get("matched_forwarding_entry") or {}).get("entry"),
            "evidence_source": event["evidence_source"],
        }
        for label, state in (("before", before), ("after", after)):
            for field in ("transport.destination_address", "transport.hop_limit", "transport.packet_length",
                          "payload.destination_address", "payload.hop_limit", "srh.present", "srh.size_bytes",
                          "srh.segments_left", "usid.carrier", "usid.active_microsid",
                          "usid.remaining_microsids", "encapsulation_depth"):
                row[f"{label}_{field.replace('.', '_')}"] = _value(state, field)
        rows.append(row)
    return rows


def select_event(events: list[dict[str, Any]], experiment: str, policy: str | None = None,
                 representation: str | None = None) -> dict[str, Any] | None:
    candidates = [e for e in events if e["experiment"] == experiment
                  and e.get("traffic_direction") == "forward" and e.get("declared_behaviour")]
    if policy:
        candidates = [e for e in candidates if e.get("policy_id") == policy]
    if representation:
        candidates = [e for e in candidates if e.get("representation") == representation]
    # Prefer actual confirmation, then directly supported packet evidence.
    ranking = {"CONFIRMED": 0, "SUPPORTED": 1, "INSUFFICIENT": 2}
    return min(candidates, key=lambda e: (ranking.get(e.get("evidence_status"), 9),
                                           e.get("declared_order") or 99, e.get("event_id", ""))) if candidates else None


def _state(event: dict[str, Any], phase: str) -> str:
    state = event.get(f"state_{phase}") or {}
    fields = [
        f"d={_value(state, 'transport.destination_address')}",
        f"SL={_value(state, 'srh.segments_left')}",
        f"HL={_value(state, 'transport.hop_limit')}",
        f"L_pkt={_value(state, 'transport.packet_length')}",
        f"L_SRH={_value(state, 'srh.size_bytes')}",
    ]
    if event.get("representation") == "usid":
        fields.append(f"uSID={_value(state, 'usid.carrier')}")
    return ", ".join(fields)


def _program(policy: str) -> list[dict[str, Any]]:
    document = yaml.safe_load((ROOT / "policies" / f"{policy}.yaml").read_text()) or {}
    return document.get("behaviours", [])


def _expected(event: dict[str, Any]) -> str:
    program = _program(event["policy_id"])
    return "P=(" + ", ".join(f"I_{i}: {x['node']}/{x['behaviour']}" for i, x in enumerate(program, 1)) + ")"


def _observed_path(events: list[dict[str, Any]], event: dict[str, Any]) -> str:
    siblings = [x for x in events if x.get("run_id") == event.get("run_id")
                and x.get("packet_correlation_id") == event.get("packet_correlation_id")
                and x.get("traffic_direction") == "forward" and x.get("declared_behaviour")]
    siblings.sort(key=lambda x: x.get("declared_order") or 999)
    nodes = []
    for sibling in siblings:
        if sibling.get("node") not in nodes:
            nodes.append(sibling.get("node"))
    return "(" + ", ".join(nodes) + ")" if nodes else "unavailable"


def layers(event: dict[str, Any], all_events: list[dict[str, Any]]) -> list[dict[str, str]]:
    fwd = event.get("forwarding_transition") or {}
    entry = fwd.get("matched_forwarding_entry") or {}
    node = event.get("node")
    return [
        {"layer": "Control Plane", "symbol": r"O_{CP,i}",
         "evidence": "Frozen pre/post node-state snapshots include route, IS-IS-neighbour and locator commands.",
         "observation": "The snapshot establishes available routing/SID context; it is not packet-execution proof."},
        {"layer": "Node", "symbol": r"(N_i,B_i)",
         "evidence": f"Paired ingress/egress captures bracket {node}; declared behaviour is {event.get('declared_behaviour')}.",
         "observation": f"Node {node} is the attributed execution location ({event.get('bracket_basis')})."},
        {"layer": "Data Plane", "symbol": r"FW_i", "evidence": entry.get("entry") or "No matching forwarding entry extracted.",
         "observation": "The matching entry is static local state: it supports forwarding context, not an unobserved internal step."},
        {"layer": "Packet", "symbol": r"X_i^{before}\rightarrow X_i^{after}",
         "evidence": f"{_state(event, 'before')} → {_state(event, 'after')}",
         "observation": f"Observed fields: {', '.join(event.get('changed_fields') or ['none'])}; status {event.get('evidence_status')}."},
        {"layer": "Network Effect", "symbol": r"\Pi_{obs}",
         "evidence": f"Programmed-direction correlated event path {_observed_path(all_events, event)}.",
         "observation": "This is an observed, instrumented path prefix only; delivery alone does not establish the whole program."},
    ]


def _table(rows: list[dict[str, str]]) -> str:
    text = "| Observation Layer | State / Evidence | Mathematical Representation | Observation |\n|---|---|---|---|\n"
    return text + "".join(f"| {x['layer']} | {x['evidence']} | $${x['symbol']}$$ | {x['observation']} |\n" for x in rows)


def event_demo(event: dict[str, Any], events: list[dict[str, Any]]) -> str:
    fwd = event.get("forwarding_transition") or {}
    layer_rows = layers(event, events)
    detail = "\n\n".join(f"### {index}. {row['layer']}\n\n{row['evidence']} {row['observation']}"
                         for index, row in enumerate(layer_rows, 1))
    return f"""## Observation Example

Selected measured event: `{event['event_id']}` from `{event['evidence_source']}`.

{_table(layer_rows)}

{detail}

### Mathematical State Transformation

$$X_i^{{before}}=[{_state(event, 'before')}]\\quad\\xrightarrow{{{event.get('declared_behaviour')}}}\\quad X_i^{{after}}=[{_state(event, 'after')}].$$

### Complete Execution Event

$$E_i=(I_{event.get('declared_order')}, {event.get('node')}, {event.get('declared_behaviour')}, X_i^{{before}}, X_i^{{after}}, F_i, O_i).$$

Here $F_i$ is the observed ingress/egress bracket plus the extracted matching local entry. Its entry is `{(fwd.get('matched_forwarding_entry') or {}).get('entry')}`.
"""


def exp_report(number: int, question: str, event: dict[str, Any] | None, events: list[dict[str, Any],],
               result: str, interpretation: str, sources: str, figure: str) -> str:
    if not event:
        demo = "## Observation Example\n\nNo correlated programmed execution event is available in the canonical evidence dataset; no example is manufactured.\n"
        program = "Unavailable from measured execution evidence."
    else:
        demo, program = event_demo(event, events), _expected(event)
    return f"""# Experiment {number} — Multi-Level Observation

## Research Question

{question}

## Experimental Condition

This report is generated from the canonical evidence dataset. Values marked unavailable are not replaced by zero or inferred observations.

## Logical Program

$$ {program} $$

{demo}

## Result

{result}

## Interpretation

{interpretation}

## Evidence Source

{sources}

## Figure / Table Reference

{figure}
"""


def _csv(path: Path, rows: list[dict[str, Any]]) -> None:
    keys = sorted({k for row in rows for k in row})
    with path.open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=keys)
        writer.writeheader(); writer.writerows(rows)


def _workbook(events: list[dict[str, Any]], flat: list[dict[str, Any]], selected: list[dict[str, Any]]) -> None:
    from openpyxl import Workbook
    out = RESULTS / "tables" / "multi_level_observation.xlsx"; out.parent.mkdir(exist_ok=True)
    wb = Workbook(); wb.remove(wb.active)
    sheets: dict[str, list[dict[str, Any]]] = {
        "Raw_Evidence": flat,
        "Control_Plane": [{"event_id": e["event_id"], "node": e.get("node"), "evidence_source": e["evidence_source"],
                           "state": "frozen node-state route/IS-IS/locator snapshots available"} for e in selected],
        "Node_Observation": [{"event_id": e["event_id"], "node": e.get("node"), "behaviour": e.get("declared_behaviour"),
                              "bracket": e.get("bracket_basis"), "status": e.get("evidence_status")} for e in selected],
        "Data_Plane": [{"event_id": e["event_id"], "node": e.get("node"), "forwarding_entry": ((e.get("forwarding_transition") or {}).get("matched_forwarding_entry") or {}).get("entry"),
                        "limitation": "Static state establishes available forwarding context, not internal packet execution."} for e in selected],
        "Packet_Observation": flat,
        "Network_Effect": [{"event_id": e["event_id"], "observed_path_prefix": _observed_path(events, e),
                            "limitation": "Instrumented correlated path prefix; not a claim of complete execution."} for e in selected],
        "Expected_Trace": [{"policy": p, "instruction": i, "node": x["node"], "behaviour": x["behaviour"]}
                           for p in ("P01", "P02", "P03") for i, x in enumerate(_program(p), 1)],
        "Observed_Trace": [{"event_id": e["event_id"], "run": e.get("run_id"), "instruction": e.get("declared_order"),
                           "node": e.get("node"), "behaviour": e.get("declared_behaviour"), "transition": e.get("observed_transition")} for e in events if e.get("traffic_direction") == "forward"],
        "State_Transitions": [{"event_id": e["event_id"], "changed_fields": "; ".join(e.get("changed_fields") or []),
                               "before": _state(e, "before"), "after": _state(e, "after")} for e in events],
        "Behaviour_Catalog": [{"behaviour": e.get("declared_behaviour"), "node": e.get("node"), "instruction": e.get("declared_order"),
                                "before": _state(e, "before"), "after": _state(e, "after"), "transition": e.get("observed_transition"), "source": e["evidence_source"]} for e in selected],
        "Classic_vs_uSID": [], "Failure": [], "Repeatability": [], "Figure_Data": [],
    }
    # Measured-only representation summary.
    # Same correction as the figure: the SRH size is averaged only over the
    # observations that carry an SRH, and the share carrying one is a separate
    # column. See _srh_by_condition.
    sheets["Classic_vs_uSID"].extend(_srh_by_condition(events))
    metric, _metric_source = _exp4_analysis()
    for phase, data in (metric.get("delivery") or {}).items():
        sheets["Failure"].append({"phase": phase, "observed_sent": data.get("observed_sent"), "observed_received": data.get("observed_received"),
                                  "packet_loss_ratio": data.get("packet_loss_ratio"), "events": (metric.get("events_by_phase_counts") or {}).get(phase)})
    for key, group in _groups(events, "EXP5").items():
        sheets["Repeatability"].append({"policy": key[0], "representation": key[1], "runs": len({e.get('run_id') for e in group}),
                                         "forward_events": sum(e.get('traffic_direction') == 'forward' for e in group),
                                         "transitions": "; ".join(sorted({str(e.get('observed_transition')) for e in group}))})
    sheets["Figure_Data"] = sheets["Classic_vs_uSID"] + [{"figure": "failure_delivery", **x} for x in sheets["Failure"]]
    for name, rows in sheets.items():
        ws = wb.create_sheet(name)
        if not rows:
            ws.append(["status", "detail"]); ws.append(["NO DATA", "No measured rows available."]); continue
        headers = list(dict.fromkeys(k for row in rows for k in row)); ws.append(headers)
        for row in rows:
            ws.append([json.dumps(row.get(h), sort_keys=True) if isinstance(row.get(h), (list, dict))
                       else row.get(h) for h in headers])
        ws.freeze_panes = "A2"; ws.auto_filter.ref = ws.dimensions
        for col in ws.columns:
            ws.column_dimensions[col[0].column_letter].width = min(55, max(12, max(len(str(c.value or "")) for c in col) + 2))
    wb.save(out)


def _groups(events: list[dict[str, Any]], experiment: str) -> dict[tuple[str, str], list[dict[str, Any]]]:
    groups: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for event in events:
        if event["experiment"] == experiment:
            groups[(event.get("policy_id", "unknown"), event.get("representation", "unknown"))].append(event)
    return groups


def _srh_by_condition(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Per condition: how big an observed SRH is, and how often there is one.

    Two separate quantities, because averaging them together is meaningless.
    ``packet_state`` records ``srh.size_bytes = 0`` where no SRH is present, so
    a mean over ALL forward events mixes "this SRH is 72 bytes" with "there is
    no SRH at this observation". That produced 61.71 bytes for P01 classic --
    a number no packet ever carried, since every SRH observed in that condition
    is exactly 72 bytes -- and it collapsed P03 uSID to a bar of height 0 that
    reads as missing data when it is in fact the result: that program needs no
    SRH at all, because the whole instruction sequence fits in the destination
    address carrier.

    So the size is averaged over the observations that HAVE an SRH, with its N,
    and the share of observations carrying one is reported beside it.
    """
    rows = []
    for (policy, rep), group in _groups(events, "EXP1").items():
        forward = [e for e in group if e.get("traffic_direction") == "forward"]
        sizes, present, considered = [], 0, 0
        for event in forward:
            state = event.get("state_after") or {}
            carries = _value(state, "srh.present")
            size = _value(state, "srh.size_bytes")
            if carries is None and size is None:
                continue
            considered += 1
            if carries:
                present += 1
                if size is not None:
                    sizes.append(size)
        rows.append({
            "policy": policy,
            "representation": rep,
            "forward_events": len(forward),
            "observations_considered": considered,
            "observations_with_srh": present,
            "srh_present_share": (present / considered) if considered else None,
            "mean_srh_bytes_where_present": (sum(sizes) / len(sizes)) if sizes else None,
            "distinct_srh_sizes_observed": sorted(set(sizes)),
        })
    return rows


def _figures(events: list[dict[str, Any]]) -> None:
    import matplotlib.pyplot as plt
    out = RESULTS / "figures"; out.mkdir(exist_ok=True)
    rows = _srh_by_condition(events)
    if not rows:
        return
    labels = [f"{r['policy']}\n{r['representation']}" for r in rows]
    sizes = [r["mean_srh_bytes_where_present"] or 0.0 for r in rows]
    shares = [(r["srh_present_share"] or 0.0) * 100 for r in rows]
    positions = range(len(rows))

    fig, (top, bottom) = plt.subplots(2, 1, figsize=(7.5, 6.2), sharex=True)
    top.bar(labels, sizes,
            color=["#376092" if r["representation"] == "classic" else "#c55a11" for r in rows])
    top.set_ylabel("Mean SRH size where present (bytes)")
    # Headroom so the per-bar annotation does not collide with the title.
    top.set_ylim(0, (max(sizes) or 1) * 1.30)
    top.set_title("Observed SRH, by policy and encoding\n"
                  "size averaged over observations that carry an SRH; share shown below")
    top.grid(axis="y", alpha=.25)
    for x, row in zip(positions, rows):
        # An absent SRH is labelled as absent rather than drawn as a zero-height
        # bar that reads as a missing measurement.
        if row["mean_srh_bytes_where_present"] is None:
            top.annotate("no SRH observed", (x, 0), ha="center", va="bottom",
                         fontsize=8, rotation=90, xytext=(0, 4), textcoords="offset points")
        else:
            top.annotate(f"{row['mean_srh_bytes_where_present']:.0f} B\nn={row['observations_with_srh']}",
                         (x, row["mean_srh_bytes_where_present"]), ha="center", va="bottom",
                         fontsize=8, xytext=(0, 2), textcoords="offset points")

    bottom.bar(labels, shares,
               color=["#376092" if r["representation"] == "classic" else "#c55a11" for r in rows])
    bottom.set_ylabel("Observations carrying an SRH (%)")
    bottom.set_ylim(0, 105)
    bottom.grid(axis="y", alpha=.25)
    for x, (share, row) in enumerate(zip(shares, rows)):
        bottom.annotate(f"{share:.0f}%\n{row['observations_with_srh']}/{row['observations_considered']}",
                        (x, share), ha="center", va="bottom", fontsize=8,
                        xytext=(0, 2), textcoords="offset points")
    fig.tight_layout()
    fig.savefig(out / "classic_usid_observed_srh.png", dpi=200)
    plt.close(fig)


def _catalogue(events: list[dict[str, Any]]) -> str:
    chosen: dict[tuple[str, str], dict[str, Any]] = {}
    for e in events:
        if e["experiment"] != "EXP1" or not e.get("declared_behaviour") or e.get("traffic_direction") != "forward": continue
        key = (e.get("declared_behaviour"), e.get("representation"))
        if key not in chosen or e.get("evidence_status") == "CONFIRMED": chosen[key] = e
    lines = ["# Restricted Behaviour Catalog\n", "Only behaviours used by the declared policies and represented by reconstructed EXP1 evidence are included. Static state is labelled as context, not execution proof.\n"]
    for (behaviour, representation), e in sorted(chosen.items()):
        lines += [f"## {behaviour} ({representation})\n", f"- $I_i$: {e.get('declared_order')}; $N_i$: {e.get('node')}\n", f"- $X_i^{{before}}$: {_state(e, 'before')}\n", f"- $X_i^{{after}}$: {_state(e, 'after')}\n", f"- $F_i$: {e.get('observed_transition')}; evidence status: {e.get('evidence_status')}\n", f"- Real observation: `{e.get('event_id')}` in `{e['evidence_source']}`.\n"]
    return "\n".join(lines)


def _tool_audit() -> str:
    lines = ["# Python Tool Audit\n", "This inventory is generated from the current `src/srv6obs` source tree. Purpose is inferred from module docstrings and imports; it does not claim execution of a tool merely because it exists.\n", "## Findings requiring attention\n", "- **EXP3 report/analysis contract mismatch (fixed 2026-08-28):** the EXP3 report read `metrics.classic.count`, `srh_length` and `overhead_reduction`, none of which `analyse_exp3_data` produces. Every `.get(..., 0)` default fired, so the published report stated 0 runs and 0.00 bytes over evidence that measured 1200 observations per arm (112 vs 64 bytes of encapsulation overhead, 72 vs 24 bytes of SRH). An earlier note here blamed run discovery; the run directories were present all along. The report now reads the emitted contract and prints an unmeasured value as unmeasured.\n", "- **Global monkey-patching (risk):** the EXP1 runner replaces `pipeline.run_directory` and `pipeline.next_run_number` at import time. This works for its command-line process but is unsafe for a shared interpreter or concurrent experiment runner; pass a results-root/layout parameter instead.\n", "- **Static forwarding-entry boundary (methodological):** correlation records correctly describe a matched local route as static state, but any report that converts it into proof of an internal kernel action would overclaim. The canonical projection preserves that limitation.\n", "\n| Tool | Purpose / evidence role | Dependencies observed | Audit focus |\n|---|---|---|---|\n"]
    for path in sorted((ROOT / "src/srv6obs").rglob("*.py")):
        tree = ast.parse(path.read_text())
        doc = ast.get_docstring(tree) or "No module docstring."
        imports = sorted({alias.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, (ast.Import, ast.ImportFrom)) for alias in (n.names if hasattr(n, 'names') else [])})
        focus = "packet/correlation" if any(x in path.name for x in ("extract", "correlate", "packet", "observe")) else "reporting/derived evidence"
        lines.append(f"| `{path.relative_to(ROOT)}` | {doc.splitlines()[0][:120]} | {', '.join(imports[:8])} | {focus}; inspect inputs/outputs at call site. |\n")
    return "".join(lines)


def build(write_workbook: bool = True) -> None:
    events = collect_events(); flat = flat_rows(events)
    data = RESULTS / "data"; observations = RESULTS / "observations"
    data.mkdir(exist_ok=True); observations.mkdir(exist_ok=True)
    with (data / "canonical_execution_events.jsonl").open("w") as out:
        for event in events: out.write(json.dumps(event, sort_keys=True) + "\n")
    _csv(data / "canonical_evidence.csv", flat)
    e1 = select_event(events, "EXP1", "P01", "classic")
    e2 = select_event(events, "EXP1", "P02", "classic")
    e3classic, e3usid = select_event(events, "EXP1", "P01", "classic"), select_event(events, "EXP1", "P01", "usid")
    e4, e5 = select_event(events, "EXP4", "P01", "classic"), select_event(events, "EXP5", "P01", "classic")
    _exp4_statement, _exp4_source = _exp4_delivery_statement()
    reports = {
        1: ("What observable transformation does an executed SRv6 behaviour produce at a node?", e1,
            "The selected event provides correlated node, packet and local-forwarding-context evidence.", "Packet state is direct evidence; control/data-plane snapshots describe available context and remain non-causal.", "EXP1 frozen event and node-state artefacts.", "`figures/classic_usid_observed_srh.png`; `tables/multi_level_observation.xlsx`"),
        2: ("How does the declared program appear as an observed sequence of execution events?", e2,
            "The declared instruction order is preserved separately from the reconstructed correlated event path.", "The execution signature is the ordered tuple of observed `(node, transition)` values; missing points remain missing.", "Policy YAML and EXP1 reconstructed events.", "`tables/multi_level_observation.xlsx`, Expected_Trace and Observed_Trace"),
        3: ("How do Classic SRv6 and NEXT-CSID represent the same logical program differently?", e3classic,
            "The report pairs measured classic and uSID examples under P01; their full program equivalence is declared in the shared policy.", "Header measurements are reported per observed arm. A packet-level uSID carrier is not treated as a retained history of consumed micro-SIDs.", "EXP1 P01 classic/uSID frozen events; allocation geometry in catalogue/sid_allocation.yaml.", "`figures/classic_usid_observed_srh.png`; Classic_vs_uSID sheet"),
        4: ("How does a link failure change observed execution and delivery?", e4,
            _exp4_statement, "No reroute is claimed: the recovery window has no reconstructed execution events, so the available evidence supports loss, not a complete alternate trace.", _exp4_source, "Failure sheet; existing EXP4 phase-performance figure"),
        5: ("Does the observation pipeline reconstruct a repeatable execution signature across runs?", e5,
            "Repeated-run evidence is retained separately by policy/representation; no balance or causal performance conclusion is introduced here.", "Repeatability concerns reproduced observation records and signatures, not proof that all unobserved internal actions were identical.", "Policy-centred repeated run directories and existing E5 analysis.", "Repeatability sheet; existing E5 figures"),
    }
    for number, values in reports.items():
        (observations / f"EXP{number}_observation.md").write_text(exp_report(number, *values[:2], events, *values[2:]))
    # Add the paired uSID event explicitly to EXP3 instead of leaving it implicit.
    if e3usid:
        with (observations / "EXP3_observation.md").open("a") as out:
            out.write("\n## Paired uSID Observation Example\n\n" + event_demo(e3usid, events))
    (RESULTS / "behaviour_catalog.md").write_text(_catalogue(events))
    (RESULTS / "mathematical_model.md").write_text("""# Multi-Level Mathematical Model

$$O=(O_{CP},O_N,O_{DP},O_P,O_{NW}).$$

$$E_i=(I_i,N_i,B_i,X_i^{before},X_i^{after},F_i,O_i),\\quad O_i=(O_{CP,i},O_{N,i},O_{DP,i},O_{P,i},O_{NW,i}).$$

Classic SRv6 has $L_{SRH}=8+16n$ when the complete segment list is carried. The canonical NEXT-CSID relations are $AL=128-LBL-LNFL$ and $K=\\lfloor(128-LBL)/LNFL\\rfloor$. This laboratory does NOT use a single NEXT-CSID geometry. RFC 9800 requires support for $LBL=32$, $LNFL=16$ but permits others, and the frozen node state shows two in use: a transit `End`/`uN` runs at function `0000` and is installed `lblen 32 nflen 16` (a /48 local SID, $AL=80$, $K=6$), whereas an `End.X`/`uA` carries a non-zero function and is installed `lblen 32 nflen 32` (a /64 local SID, $AL=64$, $K=3$). P01 is uniformly 32-bit, P02 uniformly 16-bit, and P03 MIXES both inside one carrier. The observed Destination-Address shift width equals the installed `nflen` at every node (10/10). Quoting $AL=80$, $K=6$ as the laboratory's geometry is correct only for the `End`/`uN` nodes. These are representation calculations, not measured performance results.\n""")
    summary = ["# Final Results Summary\n", "All statements below are projections from `results/data/canonical_execution_events.jsonl`; unavailable evidence is not filled with a measurement.\n"]
    for n, values in reports.items():
        question, event, result, interpretation, sources, figure = values
        summary.append(f"""## Experiment {n}

### Research Question

{question}

### Main Observation

{result}

### Control-Plane Observation

Frozen route/IS-IS/locator snapshots establish available state only; they do not prove a packet executed a SID.

### Node-Level Observation

{('Correlated ingress/egress observations bracket ' + str(event.get('node')) + '.' if event else 'Unavailable.')}

### Data-Plane Observation

{('A matching local forwarding entry is recorded as static forwarding context.' if event else 'Unavailable.')}

### Packet-Level Observation

{(_state(event, 'before') + ' → ' + _state(event, 'after') if event else 'Unavailable.')}

### Network Effect

{(_observed_path(events, event) if event else 'Unavailable; no path is inferred.')}

### Mathematical Representation

$$E_i=(I_i,N_i,B_i,X_i^{{before}},X_i^{{after}},F_i,O_i),\\quad O_i=(O_{{CP,i}},O_{{N,i}},O_{{DP,i}},O_{{P,i}},O_{{NW,i}}).$$

### Demonstration Example

See [EXP{n} observation](observations/EXP{n}_observation.md).

### Main Result

{result}

### Supporting Figure

{figure}

### Supporting Table

`tables/multi_level_observation.xlsx`

### Evidence Source

{sources}

### What the Evidence Supports

{result}

### What the Evidence Does Not Establish

{interpretation}
""")
    (RESULTS / "final_results_summary.md").write_text("\n".join(summary))
    (RESULTS / "tool_audit.md").write_text(_tool_audit())
    if write_workbook:
        _workbook(events, flat, [x for x in (e1, e2, e3classic, e3usid, e4, e5) if x])
    _figures(events)
    print(f"generated canonical evidence for {len(events)} events")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--skip-workbook", action="store_true",
                        help="Regenerate canonical Markdown/data/figures without rewriting the large workbook.")
    build(write_workbook=not parser.parse_args().skip_workbook)
