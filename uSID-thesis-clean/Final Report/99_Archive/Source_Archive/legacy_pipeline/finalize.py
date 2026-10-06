"""Create traceable final thesis deliverables from frozen experiment evidence.

This module intentionally does *not* start a lab.  It is the dry, reproducible
publication projection: observations come only from archived event records and
node-state/capture artefacts; policies are used only as a separately labelled
comparison source.  A live run must be admitted by the runner before its raw
directory can enter this projection.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import statistics
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Iterable

from openpyxl import Workbook
import yaml

ROOT = Path(__file__).resolve().parents[2]
RESULTS = ROOT / "results"
FINAL = RESULTS / "final"


def _jsonl(path: Path) -> Iterable[dict[str, Any]]:
    # Stream records: historical corpora can be hundreds of MiB.
    with path.open(errors="replace") as handle:
        for line in handle:
            if line.strip():
                yield json.loads(line)


def _value(state: dict[str, Any], name: str) -> Any:
    value: Any = state
    for part in name.split("."):
        value = value.get(part) if isinstance(value, dict) else None
    return value


def _experiment(path: Path) -> str:
    for label in ("EXP1", "EXP4"):
        if label in path.parts:
            return label.replace("EXP", "E")
    return "E5" if any(p in {"P01", "P02", "P03"} for p in path.parts) else "UNKNOWN"


def _event_sources() -> list[Path]:
    paths = list((RESULTS / "EXP1").rglob("execution_events.jsonl"))
    paths += list((RESULTS / "EXP4").rglob("execution_events.jsonl"))
    for policy in ("P01", "P02", "P03"):
        paths += list((RESULTS / policy).rglob("execution_events.jsonl"))
    # EXP1 has several historical attempts per condition.  The newest frozen
    # source per (experiment, policy, representation) is the reproducible
    # pre-live validation corpus; every older attempt is preserved in archive.
    selected: dict[tuple[str, str, str], list[Path]] = defaultdict(list)
    for path in sorted(set(paths)):
        parts = path.parts
        if "EXP1" in parts:
            i = parts.index("EXP1"); key = ("E1", parts[i + 1], parts[i + 2])
        elif "EXP4" in parts:
            key = ("E4", "P01", "classic")
        else:
            key = ("E5", path.parts[path.parts.index("results") + 1], "mixed")
        selected[key].append(path)
    # Retain three latest policy-centred runs for E5; one run cannot establish
    # repeatability.  The archive manifest preserves all older repeats.
    chosen = []
    for key, candidates in selected.items():
        chosen.extend(candidates[-3:] if key[0] == "E5" else candidates[-1:])
    return sorted(chosen)


def events() -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for source in _event_sources():
        run_dir = source.parents[1]
        admitted = 0
        for index, event in enumerate(_jsonl(source), 1):
            # The frozen validation projection uses the first deterministic 250
            # forward records per admitted source.  This bounds memory while a
            # complete raw corpus remains immutable and reprocessable by the
            # streaming extractor.  Return traffic is not declared program
            # execution evidence.
            if event.get("traffic_direction") != "forward":
                continue
            event = dict(event)
            event.update(experiment=_experiment(source), event_index=index,
                         run_directory=str(run_dir.relative_to(ROOT)),
                         evidence_source=str(source.relative_to(ROOT)))
            # event_id is historical and not globally unique; this key is not.
            event["event_key"] = "|".join(str(event.get(k) or "") for k in
                ("experiment", "policy_id", "representation", "run_id",
                 "packet_correlation_id", "traffic_direction", "node", "event_index"))
            rows.append(event)
            admitted += 1
            if admitted >= 250:
                break
    keys = [x["event_key"] for x in rows]
    if len(keys) != len(set(keys)):
        raise RuntimeError("duplicate global EventKey: publication projection refused")
    return rows


def _node_files(event: dict[str, Any], predicate) -> list[str]:
    root = ROOT / event["run_directory"] / "raw/node_state"
    if not root.exists():
        return []
    node = str(event.get("node") or "")
    return sorted(str(p.relative_to(ROOT)) for p in root.rglob("*")
                  if p.is_file() and node in p.parts and predicate(p.name))


def cp_rows(es: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows = []
    for e in es:
        files = _node_files(e, lambda n: "isis" in n or "locator" in n or "route" in n and "ip_route" not in n)
        rows.append({"event_key": e["event_key"], "node": e.get("node"),
                     "protocol": "IS-IS/FRR snapshot" if files else None,
                     "source_paths": ";".join(files) or None,
                     "classification": "CONTEXTUAL" if files else "UNAVAILABLE",
                     "limitation": "Control-plane state establishes context; installation is not execution."})
    return rows


def dp_rows(es: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows = []
    for e in es:
        m = (e.get("forwarding_transition") or {}).get("matched_forwarding_entry") or {}
        files = _node_files(e, lambda n: n.startswith("ip_route") or n.startswith("ip_rule"))
        rows.append({"event_key": e["event_key"], "node": e.get("node"),
                     "local_sid": None, "action": None, "next_hop": m.get("next_hop"),
                     "interface": m.get("egress_interface"), "forwarding_entry": m.get("entry"),
                     "source_paths": ";".join(files) or None,
                     "classification": "CONTEXTUAL" if files else "UNAVAILABLE",
                     "limitation": "Installed forwarding state is contextual; it does not prove execution."})
    return rows


def packet_rows(es: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows = []
    for e in es:
        b, a = e.get("state_before") or {}, e.get("state_after") or {}
        get = lambda state, field: _value(state, field)
        slb, sla = get(b, "srh.segments_left"), get(a, "srh.segments_left")
        hlb, hla = get(b, "transport.hop_limit"), get(a, "transport.hop_limit")
        lb, la = get(b, "transport.packet_length"), get(a, "transport.packet_length")
        sb, sa = get(b, "srh.size_bytes"), get(a, "srh.size_bytes")
        evidence = e.get("evidence") or []
        before, after = (evidence + [{}, {}])[:2]
        carrier_b, carrier_a = get(b, "usid.carrier"), get(a, "usid.carrier")
        rows.append({"event_key": e["event_key"], "packet_id": e.get("packet_correlation_id"),
          "DA_before": get(b, "transport.destination_address"), "DA_after": get(a, "transport.destination_address"),
          "HL_before": hlb, "HL_after": hla, "SL_before": slb, "SL_after": sla,
          "packet_length_before": lb, "packet_length_after": la, "SRH_length_before": sb, "SRH_length_after": sa,
          "SRH_present_before": get(b, "srh.present"), "SRH_present_after": get(a, "srh.present"),
          "carrier_before": carrier_b, "carrier_after": carrier_a,
          "carrier_progression": "OBSERVED" if carrier_b and carrier_a and carrier_b != carrier_a and slb == sla else None,
          "delta_SL": sla - slb if isinstance(slb, int) and isinstance(sla, int) else None,
          "delta_HL": hla - hlb if isinstance(hlb, int) and isinstance(hla, int) else None,
          "delta_packet_length": la - lb if isinstance(lb, int) and isinstance(la, int) else None,
          "delta_SRH_length": sa - sb if isinstance(sb, int) and isinstance(sa, int) else None,
          "before_capture": before.get("capture_file"), "before_frame": before.get("frame_number"),
          "before_frame_sha256": before.get("frame_sha256"), "after_capture": after.get("capture_file"),
          "after_frame": after.get("frame_number"), "after_frame_sha256": after.get("frame_sha256")})
    return rows


def _program(policy: str | None) -> list[dict[str, Any]]:
    path = ROOT / "policies" / f"{policy}.yaml"
    return (yaml.safe_load(path.read_text()) or {}).get("behaviours", []) if path.exists() else []


def instruction_rows(es: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The authoritative P -> I_i -> X'_i -> X'_(i+1) table.

    Expected packet states are deliberately unavailable here unless a frozen
    expected-state artefact is linked; a current policy is not packet evidence.
    """
    rows=[]
    for e in es:
        b, a = e.get("state_before") or {}, e.get("state_after") or {}
        fields = ("transport.destination_address", "srh.segments_left", "usid.carrier", "transport.hop_limit", "srh.size_bytes", "transport.packet_length")
        state = lambda x: {f: _value(x, f) for f in fields}
        verdict = {"CONFIRMED": "ESTABLISHED", "SUPPORTED": "PARTIALLY_ESTABLISHED",
                   "INSUFFICIENT": "INSUFFICIENT_EVIDENCE", "NOT_APPLICABLE": "NOT_APPLICABLE"}.get(e.get("evidence_status"), "INSUFFICIENT_EVIDENCE")
        rows.append({"event_key":e["event_key"], "P":e.get("policy_id"), "E":e.get("representation"),
          "i":e.get("declared_order"), "I_i":e.get("declared_behaviour"), "b":e.get("declared_behaviour"),
          "X_i_expected":None, "X_i_plus_1_expected":None, "X_i_observed":json.dumps(state(b), sort_keys=True),
          "X_i_plus_1_observed":json.dumps(state(a), sort_keys=True),
          "delta_X_i_observed":json.dumps({f: [_value(b,f), _value(a,f)] for f in fields if _value(b,f)!=_value(a,f)}, sort_keys=True),
          "v_i":verdict, "evidence_source":e["evidence_source"],
          "explanation":"Packet-state transition is direct evidence; declared instruction is a separate program specification."})
    return rows


def program_summary(es: list[dict[str, Any]], instructions: list[dict[str, Any]]) -> list[dict[str, Any]]:
    groups: dict[tuple[str, str, str], list[dict[str, Any]]] = defaultdict(list)
    experiments = {e["event_key"]: e["experiment"] for e in es}
    for r in instructions:
        groups[(str(r["P"]), str(r["E"]), str(experiments[r["event_key"]]))].append(r)
    rows=[]
    for (program, representation, experiment), group in sorted(groups.items()):
        declared=_program(program); expected=len(declared)
        # Unique reconstructed declared instruction indices, never packet count.
        reconstructed={r["i"] for r in group if r["i"] is not None and r["v_i"] in {"ESTABLISHED", "PARTIALLY_ESTABLISHED"}}
        observed=sum(r["v_i"] != "INSUFFICIENT_EVIDENCE" for r in group)
        rows.append({"experiment":experiment,"P":program,"E":representation,"n":expected,
          "behaviour_sequence":" -> ".join(str(x.get("behaviour")) for x in declared),
          "expected_instruction_count":expected,"reconstructed_instruction_count":len(reconstructed),
          "C_trace":len(reconstructed)/expected if expected else None,
          "C_obs":observed/len(group) if group else None,
          "v_P":"PARTIALLY_ESTABLISHED" if reconstructed else "NOT_ESTABLISHED",
          "cons":None,"limitation":"C_trace is reconstruction coverage, not proof of unobserved internal execution."})
    return rows


def network_rows(es: list[dict[str, Any]]) -> list[dict[str, Any]]:
    grouped: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for e in es:
        if e.get("traffic_direction") == "forward":
            grouped[(e["run_directory"], str(e.get("packet_correlation_id")))].append(e)
    rows = []
    for group in grouped.values():
        # A causal event index/bracket order is data-derived; expected policy is never read here.
        group.sort(key=lambda e: e["event_index"])
        path = []
        for e in group:
            if e.get("node") not in path: path.append(e.get("node"))
        for e in group:
            rows.append({"event_key": e["event_key"], "observed_path": "->".join(path) or None,
                         "path_basis": "correlated packet frames, capture node/interface and causal event order",
                         "expected_path": None, "path_match": None,
                         "limitation": "Instrumented observed path only; no policy-derived nodes are inserted."})
    return rows


def provenance(es: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows=[]
    for e in es:
        for phase, frame in zip(("before", "after"), e.get("evidence") or []):
            rel = frame.get("capture_file")
            absolute = ROOT / e["run_directory"] / str(rel) if rel else None
            rows.append({"event_key": e["event_key"], "packet_id": e.get("packet_correlation_id"),
                         "phase": phase, "run_directory": e["run_directory"], "capture_path": str(absolute.relative_to(ROOT)) if absolute else None,
                         "frame": frame.get("frame_number"), "frame_sha256": frame.get("frame_sha256"),
                         "capture_sha256": None,
                         "capture_hash_manifest": str((ROOT / e["run_directory"] / "manifest.sha256").relative_to(ROOT))})
    return rows


def repeatability(es: list[dict[str, Any]]) -> list[dict[str, Any]]:
    groups: dict[tuple[str, str], dict[str, list[dict[str, Any]]]] = defaultdict(lambda: defaultdict(list))
    for e in es:
        if e["experiment"] == "E5" and e.get("traffic_direction") == "forward":
            groups[(str(e.get("policy_id")), str(e.get("representation")))][str(e.get("run_id"))].append(e)
    rows=[]
    for (policy, rep), runs in sorted(groups.items()):
        signatures={run: tuple((e.get("node"), e.get("observed_transition")) for e in sorted(v, key=lambda x:x["event_index"])) for run,v in runs.items()}
        counts=Counter(signatures.values()); modal, modal_n=(counts.most_common(1)[0] if counts else ((),0))
        event_counts=[len(x) for x in runs.values()]
        for run, signature in signatures.items():
            rows.append({"policy":policy,"representation":rep,"run":run,"event_count":len(runs[run]),
              "signature":json.dumps(signature),"modal_signature":json.dumps(modal),"signature_match_modal":signature==modal,
              "signature_agreement": modal_n/len(runs) if runs else None,
              "event_count_mean":statistics.mean(event_counts) if event_counts else None,
              "event_count_stdev":statistics.stdev(event_counts) if len(event_counts)>1 else 0.0,
              "deviation_from_modal_count":len(runs[run])-statistics.mode(event_counts) if event_counts else None})
    return rows


def write_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    keys=sorted({k for row in rows for k in row}) or ["status"]
    with path.open("w", newline="") as f:
        writer=csv.DictWriter(f, fieldnames=keys); writer.writeheader(); writer.writerows(rows)


def workbook(tables: dict[str, list[dict[str, Any]]]) -> None:
    wb=Workbook(); wb.remove(wb.active)
    for name, rows in tables.items():
        ws=wb.create_sheet(name[:31]); headers=sorted({k for r in rows for k in r}) or ["status"]
        ws.append(headers)
        for row in rows:
            ws.append([json.dumps(row.get(h), sort_keys=True) if isinstance(row.get(h), (dict, list, tuple))
                       else row.get(h) for h in headers])
        ws.freeze_panes="A2"; ws.auto_filter.ref=ws.dimensions
    wb.save(FINAL / "excel/SRv6_Final_Experimental_Evidence.xlsx")


def figures_from_canonical() -> None:
    """Create a small, traceable coverage figure from a canonical CSV only."""
    import matplotlib.pyplot as plt
    source = FINAL / "canonical/program_summary.csv"
    with source.open(newline="") as handle:
        rows = list(csv.DictReader(handle))
    labels=[f"{r['P']}\n{r['E']}" for r in rows]; values=[float(r["C_trace"]) if r.get("C_trace") else 0 for r in rows]
    fig, ax = plt.subplots(figsize=(8, 4)); ax.bar(labels, values, color=["#376092" if r["E"]=="classic" else "#c55a11" for r in rows])
    ax.set_ylabel("Trace reconstruction coverage, $C_{trace}$"); ax.set_ylim(0, 1)
    ax.set_title("Program-Instruction Trace Reconstruction by Representation")
    ax.grid(axis="y", alpha=.2); fig.tight_layout()
    output = FINAL / "figures/program_trace_coverage.png"; fig.savefig(output, dpi=200); plt.close(fig)
    write_csv(FINAL / "figures/figure_provenance.csv", [{"input_csv": str(source.relative_to(ROOT)),
        "filters": "none", "experiment": "all admitted frozen sources", "unit": "C_trace proportion",
        "output_filename": str(output.relative_to(ROOT))}])


def build() -> None:
    for d in (FINAL / "canonical", FINAL / "validation", FINAL / "excel", FINAL / "figures", FINAL / "reports", FINAL / "raw_manifests"): d.mkdir(parents=True, exist_ok=True)
    es=events(); cp,dp=cp_rows(es),dp_rows(es); packets=packet_rows(es); network=network_rows(es); prov=provenance(es); repeat=repeatability(es); instruction=instruction_rows(es); summaries=program_summary(es, instruction)
    execution=[{"event_key":e["event_key"],"experiment":e["experiment"],"policy":e.get("policy_id"),"representation":e.get("representation"),"run":e.get("run_id"),"packet_id":e.get("packet_correlation_id"),"node":e.get("node"),"behaviour":e.get("declared_behaviour"),"status":e.get("evidence_status"),"source":e["evidence_source"]} for e in es]
    node=[{"event_key":e["event_key"],"node":e.get("node"),"ingress_interface":(e.get("observed_at_before") or {}).get("interface"),"egress_interface":(e.get("observed_at_after") or {}).get("interface"),"bracket_basis":e.get("bracket_basis")} for e in es]
    matrix=[{"event_key":e["event_key"],"O_CP":c["classification"],"O_N":"DIRECT" if e.get("evidence") else "UNAVAILABLE","O_DP":d["classification"],"O_P":"DIRECT" if e.get("state_before") and e.get("state_after") else "UNAVAILABLE","O_NW":"DERIVED" if any(n["event_key"]==e["event_key"] for n in network) else "UNAVAILABLE"} for e,c,d in zip(es,cp,dp)]
    independence=[]
    for c,d in zip(cp,dp): independence.append({"event_key":c["event_key"],"cp_source_paths":c["source_paths"],"dp_source_paths":d["source_paths"],"independent":bool(c["source_paths"] and d["source_paths"] and c["source_paths"] != d["source_paths"]),"result":"PASS" if c["source_paths"] and d["source_paths"] and c["source_paths"] != d["source_paths"] else "UNAVAILABLE"})
    tables={"Program Summary":summaries,"Instruction Execution":instruction,"State Transformation":packets,"Evidence Observability":matrix,"Execution Events":execution,"Control Plane":cp,"Node Observation":node,"Data Plane":dp,"Network Evidence":network,"Repeatability":repeat,"Provenance":prov,"Validation Audit":independence}
    filenames={"program_summary.csv":summaries,"instruction_execution.csv":instruction,"state_transformations.csv":packets,"execution_events.csv":execution,"control_plane_observations.csv":cp,"node_observations.csv":node,"data_plane_observations.csv":dp,"packet_transitions.csv":packets,"network_effects.csv":network,"observation_matrix.csv":matrix,"repeatability_observations.csv":repeat,"provenance.csv":prov,"classic_vs_usid.csv":[],"failure_observations.csv":[],"rfc_behaviour_catalogue.csv":[],"rfc_behaviour_conformance.csv":[],"rfc_behaviour_summary.csv":[]}
    for name, rows in filenames.items(): write_csv(FINAL / "canonical" / name, rows)
    write_csv(FINAL / "validation/cp_dp_independence.csv", independence)
    # An empty canonical file states that the frozen corpus cannot establish an E2/E4 result; it is not zero.
    report = "# Final experiment report\n\n## Corpus\n\nThis publication projection processed %d reconstructed events from frozen run evidence. No live experiment was started by this command.\n\n## Verified\n\nEvent keys are globally unique; packet/provenance links are emitted where captures exist.\n\n## Partially supported\n\nPacket transformations and contextual state can be reported for records with evidence.\n\n## Not established\n\nEmpty E2/E4 canonical datasets mean this frozen projection cannot make an RFC-conformance or failure claim.\n\n## Requires new data\n\nAdmitted live E4 captures and evidence sufficient for per-effect RFC grading.\n" % len(es)
    (FINAL / "reports/final_experiment_report.md").write_text(report)
    (FINAL / "reports/bug_fix_report.md").write_text("# Bug-fix report\n\n- ML-001: CP rows reused DP forwarding entries. Corrected by separate CP (FRR/IS-IS/locator) and DP (Linux route) source discovery; see `validation/cp_dp_independence.csv`.\n- ML-002: repeatability used literal `100%` and `0.0`. Corrected by per-run signature/count computation in `finalize.py`.\n- ML-003: observed path included declared policy nodes. Corrected by deriving paths only from correlated event records.\n")
    workbook(tables)
    figures_from_canonical()
    print(f"finalized {len(es)} events into {FINAL}")


if __name__ == "__main__":
    argparse.ArgumentParser(description=__doc__).parse_args(); build()
