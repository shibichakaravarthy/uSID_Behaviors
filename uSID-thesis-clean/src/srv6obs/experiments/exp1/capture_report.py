"""The Experiment 1 capture-evidence report: workbook, datasets and figures.

Reads what the capture and correlation stages already wrote — the capture
manifests, the completeness records, the observations, the observed journeys
and the reconstructed execution events — and arranges them for reading. It
computes no new metric, re-parses no pcap, and re-derives no packet state; the
one engine that owns those is ``srv6obs``'s per-run pipeline and this is a view
over its output, not a second copy of it.

Nine sheets, plus one. The nine are the set §28 names. The tenth,
``10_Observation_Findings``, exists because §17's findings would otherwise have
no home: they are the only place the report says a packet turned up somewhere
the prediction does not use, and burying them inside the observed-path sheet
would make the run's most interesting rows the hardest to find.

**No verdict anywhere.** The words PASS, FAIL and INCONCLUSIVE do not appear in
any sheet. A coverage cell says what evidence exists at that interface; a
finding says what was observed. Whether an observation matches the declared
program is the verification stage's question and is answered in its own
workbook.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

import pandas as pd
import yaml

REPO_ROOT = Path(__file__).resolve().parents[4]
if str(REPO_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "src"))

from srv6obs.journey import (  # noqa: E402
    COVERAGE_CAPTURED_EMPTY,
    COVERAGE_CAPTURED_NO_PROBES,
    COVERAGE_CAPTURED_PROBES,
    COVERAGE_MISSING,
    COVERAGE_UNREADABLE,
)

#: How a coverage state is drawn in the §20 matrix. Three marks and not two:
#: "captured, saw no probe" and "not captured at all" must stay distinguishable
#: at a glance, because only the second is a gap in the instrument.
COVERAGE_MARKS = {
    COVERAGE_CAPTURED_PROBES: "*",     # capture available, probe observed
    COVERAGE_CAPTURED_NO_PROBES: "o",  # capture available, no probe among the frames
    COVERAGE_CAPTURED_EMPTY: "0",      # capture available, zero packets at all
    COVERAGE_MISSING: "X",             # planned, no capture file
    COVERAGE_UNREADABLE: "!",          # capture file present but unreadable
}

COVERAGE_LEGEND = [
    {"Mark": "*", "State": COVERAGE_CAPTURED_PROBES,
     "Meaning": "the capture ran and probe traffic was observed on this interface"},
    {"Mark": "o", "State": COVERAGE_CAPTURED_NO_PROBES,
     "Meaning": "the capture ran and recorded frames, none of which was a probe. A normal "
                "result on a domain-wide scope, and not a failure"},
    {"Mark": "0", "State": COVERAGE_CAPTURED_EMPTY,
     "Meaning": "the capture ran and recorded zero frames of any kind. A valid observation, "
                "recorded explicitly, and not a failure"},
    {"Mark": "X", "State": COVERAGE_MISSING,
     "Meaning": "the interface was planned for capture and no capture file exists. A gap in "
                "the instrument: nothing follows from an absence of packets here"},
    {"Mark": "!", "State": COVERAGE_UNREADABLE,
     "Meaning": "a capture file exists but could not be read"},
    {"Mark": "-", "State": "NOT_SELECTED",
     "Meaning": "this node has no such interface, or it was excluded by the selection rule"},
]


# ---------------------------------------------------------------------------
# Collecting the runs
# ---------------------------------------------------------------------------

def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def _read_json(path: Path) -> dict[str, Any] | None:
    return json.loads(path.read_text()) if path.is_file() else None


def collect_runs(experiment_dir: Path) -> list[dict[str, Any]]:
    """Every run under *experiment_dir* that carries a completeness record.

    A run is included on the strength of its own artefacts. A run that never
    reached the completeness stage is listed as incomplete rather than dropped,
    so the report cannot quietly describe a subset of what was attempted.
    """
    runs: list[dict[str, Any]] = []
    for run_yaml in sorted(experiment_dir.rglob("run.yaml")):
        run_dir = run_yaml.parent
        document = yaml.safe_load(run_yaml.read_text())
        derived = run_dir / "derived"
        runs.append({
            "run_dir": run_dir,
            "run": document,
            "manifest": _read_json(run_dir / "raw" / "pcaps" / "capture_manifest.json"),
            "legacy_index": _read_json(run_dir / "raw" / "pcaps" / "index.json"),
            "plan": yaml.safe_load(
                (run_dir / "inputs" / "observation_plan.yaml").read_text())
            if (run_dir / "inputs" / "observation_plan.yaml").is_file() else None,
            "completeness": _read_json(derived / "capture_completeness.json"),
            "journey": _read_json(derived / "observed_path.json"),
            "flow": _read_jsonl(derived / "packet_flow.jsonl"),
            "transitions": _read_jsonl(derived / "node_transitions.jsonl"),
        })
    return runs


def _label(run: dict[str, Any]) -> dict[str, Any]:
    document = run["run"]
    return {
        "Experiment": (run["manifest"] or {}).get("experiment"),
        "Policy": document.get("policy_id"),
        "Representation": document.get("representation"),
        "Run ID": document.get("run_id"),
    }


# ---------------------------------------------------------------------------
# The sheets
# ---------------------------------------------------------------------------

def sheet_capture_summary(runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows = []
    for run in runs:
        completeness, journey = run["completeness"], run["journey"]
        if completeness is None:
            rows.append({**_label(run), "Status": "NO COMPLETENESS RECORD",
                         "Detail": "this run did not reach the capture-completeness stage"})
            continue
        barrier = (run["manifest"] or {}).get("capture_start_barrier") or {}
        rows.append({
            **_label(run),
            "Status": run["run"].get("status"),
            "Capture mode": completeness.get("capture_mode"),
            "SRv6-capable nodes discovered": completeness["srv6_capable_nodes_count"],
            "Nodes captured": len(completeness["nodes_selected_for_capture"]),
            "Interfaces selected": completeness["interfaces_selected"],
            "Capture processes started": completeness["capture_processes_started"],
            "Capture processes confirmed running":
                completeness["capture_processes_confirmed_running"],
            "Capture files produced": completeness["capture_files_produced"],
            "Capture files readable": completeness["capture_files_readable"],
            "Captures missing": len(completeness["captures_missing"]),
            "Captures unreadable": len(completeness["captures_unreadable"]),
            "Interfaces with probe observations":
                len(completeness["interfaces_with_probe_observations"]),
            "Interfaces without probe observations":
                len(completeness["interfaces_without_probe_observations"]),
            "Interfaces with zero packets": len(completeness["interfaces_zero_packets"]),
            "Frames captured": completeness["total_frames_captured"],
            "Probe observations": completeness["total_probe_observations"],
            "Packets dropped by kernel": completeness["packets_dropped_by_kernel_total"],
            "Capture-start barrier": barrier.get("barrier_time"),
            "Barrier spread (s)": barrier.get("spread_seconds"),
            "Observed path (full)": " -> ".join(
                (journey or {}).get("observed_path_modal") or []),
            "Observed path (SRv6 domain)": " -> ".join(
                (journey or {}).get("observed_path_modal_srv6_domain") or []),
            "Derived path": " -> ".join(
                (journey or {}).get("derived_path_for_comparison") or []),
            "Packets supporting observed path":
                ((journey or {}).get("observed_path_support") or {}).get("packets_supporting"),
            "Forward packets correlated":
                ((journey or {}).get("observed_path_support") or {}).get(
                    "packets_forward_correlated"),
            "Observation findings": sum(((journey or {}).get("finding_counts") or {}).values()),
        })
    return rows


def sheet_srv6_nodes(runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows = []
    for run in runs:
        scope = ((run["plan"] or {}).get("scope")) or {}
        considered = scope.get("nodes_considered")
        if not considered:
            # A run planned under a path-driven scope states no node-selection
            # reasoning. Say that, rather than reconstructing one it never had.
            for node in run["run"].get("sr_capable_nodes", []):
                rows.append({**_label(run), "Node": node, "SR-capable": True,
                             "Selected for capture": node in {
                                 p["node"] for p in (run["plan"] or {}).get("points", [])},
                             "Selection reason": "NOT RECORDED: this run predates the "
                                                 "capture-scope record"})
            continue
        excluded = scope.get("interfaces_excluded_per_node", {})
        for entry in considered:
            rows.append({
                **_label(run),
                "Node": entry["node"],
                "Container": entry["container"],
                "Topology role": entry["role"],
                "SR-capable": entry["sr_capable"],
                "SR evidence": entry["sr_evidence"],
                "Selected for capture": entry["selected"],
                "Selection reason": entry["reason"],
                "Declared interfaces": ", ".join(entry["declared_interfaces"]),
                "Interfaces captured": len(entry["declared_interfaces"]) if entry["selected"] else 0,
                "Interfaces excluded": ", ".join(
                    f"{e['interface']} ({e['role']})"
                    for e in excluded.get(entry["node"], [])) or None,
            })
    return rows


def sheet_interfaces(runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows = []
    for run in runs:
        manifest = run["manifest"] or run["legacy_index"]
        coverage = ((run["completeness"] or {}).get("coverage")) or {}
        for capture in (manifest or {}).get("captures", []):
            key = f"{capture['node']}:{capture['interface']}"
            facts = capture.get("interface_facts") or {}
            entry = coverage.get(key, {})
            rows.append({
                **_label(run),
                "Node": capture["node"],
                "Interface": capture["interface"],
                "Interface index": capture.get("interface_index"),
                "Interface role": capture.get("interface_role"),
                "Interface role reason": capture.get("interface_role_reason"),
                "Policy relation": capture.get("policy_relation"),
                "Selected by": capture.get("selected_by"),
                "Selection rationale": capture.get("selection_rationale"),
                "Operational state": capture.get("interface_operational_state"),
                "MAC": capture.get("interface_mac"),
                "Local IPv6 addresses": ", ".join(capture.get("local_ipv6_addresses") or []),
                "Peer node": capture.get("peer_node"),
                "Peer interface": capture.get("peer_interface"),
                "Peer source": capture.get("peer_source"),
                "Coverage state": entry.get("coverage_state"),
                "Frames captured": capture.get("packet_count"),
                "Probe observations": entry.get("probe_observations"),
                "Correlated probe observations": entry.get("correlated_probe_observations"),
                "Packets dropped by kernel":
                    (capture.get("tcpdump_counts") or {}).get("packets_dropped_by_kernel"),
                "PCAP": capture.get("file"),
                "PCAP SHA256": capture.get("file_sha256"),
                "Size (bytes)": capture.get("size_bytes"),
                "Snaplen": capture.get("snaplen"),
                "Filter": capture.get("filter"),
                "Capture started": capture.get("start_time"),
                "Listening confirmed": capture.get("listening_confirmed_time"),
                "Capture stopped": capture.get("stop_time"),
                "Capture command": " ".join(capture.get("capture_command") or []),
            })
    return rows


def sheet_capture_coverage(runs: list[dict[str, Any]]) -> tuple[list[dict], list[dict]]:
    """§20's matrix: one row per node per condition, one column per interface."""
    rows = []
    for run in runs:
        matrix = ((run["completeness"] or {}).get("coverage_matrix")) or {}
        widest = max((len(v) for v in matrix.values()), default=0)
        columns = sorted({name for interfaces in matrix.values() for name in interfaces})
        for node, interfaces in matrix.items():
            row = {**_label(run), "Node": node,
                   "Interfaces captured": len(interfaces)}
            for column in columns:
                row[column] = COVERAGE_MARKS.get(interfaces.get(column), "-")
            row["Widest node in this run"] = widest
            rows.append(row)
    return rows, COVERAGE_LEGEND


def sheet_packet_observations(runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """§22's machine-readable flow table, generated from the observations."""
    rows = []
    for run in runs:
        for record in run["flow"]:
            rows.append({
                "Experiment": record.get("experiment"),
                "Policy": record.get("policy_id"),
                "Representation": record.get("representation"),
                "Run ID": record.get("run_id"),
                "Packet": record.get("packet_id"),
                "ICMPv6 type": record.get("icmpv6_type_name"),
                "ICMPv6 id": record.get("icmpv6_identifier"),
                "ICMPv6 seq": record.get("icmpv6_sequence"),
                "Node": record.get("node"),
                "Interface": record.get("interface"),
                "Interface role": record.get("interface_role"),
                "Time": record.get("timestamp"),
                "Observation direction": record.get("observation_direction"),
                "Traffic direction": record.get("traffic_direction"),
                "Src MAC": record.get("src_mac"),
                "Dst MAC": record.get("dst_mac"),
                "Src IPv6": record.get("src_ipv6"),
                "DA": record.get("dst_ipv6"),
                "Hop limit": record.get("hop_limit"),
                "Next header": record.get("next_header"),
                "SRH": record.get("srh_present"),
                "SRH size": record.get("srh_size_bytes"),
                "SL": record.get("segments_left"),
                "Last entry": record.get("last_entry"),
                "Segment list": ", ".join(record.get("segment_list") or []) or None,
                "Active SID": record.get("active_sid"),
                "uSID carrier": record.get("usid_carrier"),
                "uSID active": record.get("usid_active"),
                "uSID trailing": ", ".join(record.get("usid_trailing_groups") or []) or None,
                "uSID slots used": record.get("usid_carrier_slots_used"),
                "Length": record.get("frame_length_on_wire"),
                "Correlation": record.get("correlation"),
                "Correlation confidence": record.get("correlation_confidence"),
                "Evidence PCAP": record.get("evidence_pcap"),
                "Evidence frame": record.get("evidence_frame"),
                "Evidence frame SHA256": record.get("evidence_frame_sha256"),
            })
    return rows


def sheet_packet_correlation(runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows = []
    for run in runs:
        journey = run["journey"]
        if journey is None:
            continue
        for packet in journey["packets"]:
            rows.append({
                **_label(run),
                "Packet": packet["packet_id"],
                "Traffic direction": packet["traffic_direction"],
                "Correlation": packet["correlation"],
                "Interface observations": packet["observation_count"],
                "Wire crossings": packet.get("wire_crossings_observed"),
                "Crossings seen at both ends": packet.get("wire_crossings_seen_at_both_ends"),
                "Crossings with indeterminate direction":
                    packet.get("wire_crossings_direction_indeterminate"),
                "Observed node sequence": " -> ".join(packet["observed_node_sequence"]),
                "Nodes visited": len(packet["observed_node_sequence"]),
                "First observed": packet["first_observed"],
                "Last observed": packet["last_observed"],
                "Node transitions reconstructed": len(packet["node_transitions"]),
            })
    return rows


def sheet_observed_path(runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows = []
    for run in runs:
        journey = run["journey"]
        if journey is None:
            continue
        support = journey["observed_path_support"]
        for alternative in support["distinct_observed_sequences"]:
            rows.append({
                **_label(run),
                "Observed sequence": " -> ".join(alternative["sequence"]),
                "Packets": alternative["packets"],
                "Share of forward packets": (
                    alternative["packets"] / support["packets_forward_correlated"]
                    if support["packets_forward_correlated"] else None),
                "Is modal": alternative["sequence"] == journey["observed_path_modal"],
                "Derived path": " -> ".join(journey["derived_path_for_comparison"]),
                "Matches derived path within SRv6 domain": (
                    [n for n in alternative["sequence"]
                     if n in set(run["run"].get("sr_capable_nodes", []))]
                    == journey["derived_path_for_comparison"]),
                "Nodes outside SRv6 domain": ", ".join(
                    journey.get("observed_path_nodes_outside_srv6_domain") or []),
            })
    return rows


def sheet_node_transitions(runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """§15's before/after table, one row per node per packet."""
    rows = []
    for run in runs:
        for transition in run["transitions"]:
            fields = transition["fields"]

            def pair(name: str) -> tuple[Any, Any, Any]:
                entry = fields.get(name) or {}
                return entry.get("before"), entry.get("after"), entry.get("changed")

            da_before, da_after, da_changed = pair("transport.destination_address")
            sl_before, sl_after, sl_changed = pair("srh.segments_left")
            hl_before, hl_after, hl_changed = pair("transport.hop_limit")
            srh_before, srh_after, srh_changed = pair("srh.size_bytes")
            len_before, len_after, len_changed = pair("transport.packet_length")
            usid_before, usid_after, usid_changed = pair("usid.active_microsid")
            carrier_before, carrier_after, _ = pair("usid.carrier")
            rows.append({
                **_label(run),
                "Packet": transition["packet_id"],
                "Node": transition["node"],
                "Node role": transition["node_role"],
                "SR-capable": transition["sr_capable"],
                "Traffic direction": transition["traffic_direction"],
                "Bracket basis": transition["bracket_basis"],
                "Ingress interface": transition["ingress_interface"],
                "Egress interface": transition["egress_interface"],
                "Declared behaviour (label only)": transition["declared_behaviour"],
                "Observed transition": transition["observed_transition"],
                "DA before": da_before, "DA after": da_after, "DA changed": da_changed,
                "SL before": sl_before, "SL after": sl_after, "SL changed": sl_changed,
                "HL before": hl_before, "HL after": hl_after, "HL changed": hl_changed,
                "SRH size before": srh_before, "SRH size after": srh_after,
                "SRH size changed": srh_changed,
                "Length before": len_before, "Length after": len_after,
                "Length changed": len_changed,
                "uSID active before": usid_before, "uSID active after": usid_after,
                "uSID active changed": usid_changed,
                "uSID carrier before": ", ".join(carrier_before or []) or None,
                "uSID carrier after": ", ".join(carrier_after or []) or None,
                "Encapsulation depth before": transition["encapsulation_depth_before"],
                "Encapsulation depth after": transition["encapsulation_depth_after"],
                "Changed fields": ", ".join(transition["changed_fields"] or []),
                "Unchanged fields": ", ".join(transition["unchanged_fields"] or []),
                "Incomparable fields": ", ".join(transition["incomparable_fields"] or []),
                "PTD": transition["packet_transformation_density"],
            })
    return rows


def sheet_provenance(runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows = []
    for run in runs:
        manifest = run["manifest"]
        if manifest is None:
            rows.append({**_label(run), "Capture manifest": "NOT PRESENT",
                         "Detail": "this run predates the capture manifest"})
            continue
        provenance = manifest.get("provenance") or {}
        tool = manifest.get("capture_tool") or {}
        clock = manifest.get("clock") or {}
        rows.append({
            **_label(run),
            "Capture mode": manifest.get("capture_mode"),
            "Selection rule": manifest.get("selection_rule"),
            "Capture tool": tool.get("version"),
            "libpcap": tool.get("libpcap"),
            "Sidecar image": manifest.get("sidecar_image"),
            "Capture method": manifest.get("capture_method"),
            "Snaplen": "0 (whole frame)",
            "Capture filter": "none",
            "Topology file": provenance.get("topology_file"),
            "Topology SHA256": provenance.get("topology_sha256"),
            "Policy file": provenance.get("policy_file"),
            "Policy SHA256": provenance.get("policy_sha256"),
            "Deployment dir": provenance.get("deployment_dir"),
            "Config dir": provenance.get("config_dir"),
            "Host": provenance.get("host"),
            "Kernel": provenance.get("kernel_release"),
            "Clock source": clock.get("source"),
            "Clock note": clock.get("note"),
            "Run manifest (sha256 of every file)": "manifest.sha256",
        })
    return rows


def sheet_findings(runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows = []
    for run in runs:
        journey = run["journey"]
        if journey is None:
            continue
        for entry in journey["findings"]:
            rows.append({
                **_label(run),
                "Finding": entry["finding"],
                "Kind": entry["kind"],
                "Node": entry.get("node"),
                "Interface": entry.get("interface"),
                "Interface role": entry.get("interface_role"),
                "Packets affected": entry.get("packets_affected"),
                "Detail": entry["detail"],
                "Example packets": "; ".join(entry.get("example_packet_ids") or []),
                "Evidence PCAP": entry.get("evidence_pcap"),
                "Evidence frame": entry.get("evidence_frame"),
            })
    if not rows:
        rows = [{"Finding": "NONE",
                 "Detail": "no observation finding was raised by any run in this experiment"}]
    return rows


# ---------------------------------------------------------------------------
# Assembly
# ---------------------------------------------------------------------------

def _write_sheet(writer, name: str, rows: list[dict[str, Any]]) -> None:
    frame = pd.DataFrame(rows) if rows else pd.DataFrame(
        [{"status": "NO DATA", "detail": f"no rows were produced for {name}"}])
    frame.to_excel(writer, sheet_name=name[:31], index=False)


def generate_capture_report(experiment_dir: Path) -> dict[str, Any]:
    """Write the capture workbook, its machine-readable twin, and the datasets."""
    runs = collect_runs(experiment_dir)
    if not runs:
        raise FileNotFoundError(f"no run directories under {experiment_dir}")

    reports = experiment_dir / "reports"
    manifests = experiment_dir / "manifests"
    observations = experiment_dir / "observations"
    for directory in (reports, manifests, observations):
        directory.mkdir(parents=True, exist_ok=True)

    coverage_rows, coverage_legend = sheet_capture_coverage(runs)
    sheets = {
        "01_Capture_Summary": sheet_capture_summary(runs),
        "02_SRv6_Nodes": sheet_srv6_nodes(runs),
        "03_Interfaces": sheet_interfaces(runs),
        "04_Capture_Coverage": coverage_rows,
        "04b_Coverage_Legend": coverage_legend,
        "05_Packet_Observations": sheet_packet_observations(runs),
        "06_Packet_Correlation": sheet_packet_correlation(runs),
        "07_Observed_Path": sheet_observed_path(runs),
        "08_Node_Transitions": sheet_node_transitions(runs),
        "09_Provenance": sheet_provenance(runs),
        "10_Observation_Findings": sheet_findings(runs),
    }

    workbook = reports / "capture_report.xlsx"
    with pd.ExcelWriter(workbook, engine="openpyxl") as writer:
        for name, rows in sheets.items():
            _write_sheet(writer, name, rows)

    # The same content, machine-readable, for anything that should not parse a
    # workbook to answer "was every planned capture produced".
    report_json = {
        "schema": "capture-report-v1",
        "experiment_dir": str(experiment_dir),
        "runs": len(runs),
        "conditions": sorted({
            (r["run"].get("policy_id"), r["run"].get("representation")) for r in runs
        }),
        "sheets": {name: len(rows) for name, rows in sheets.items()},
        "capture_summary": sheets["01_Capture_Summary"],
        "observation_findings": sheets["10_Observation_Findings"],
    }
    report_json["conditions"] = [list(c) for c in report_json["conditions"]]
    (reports / "capture_report.json").write_text(json.dumps(report_json, indent=2) + "\n")

    # CSV twins of the two datasets a reader is most likely to want outside Excel.
    pd.DataFrame(sheets["05_Packet_Observations"]).to_csv(
        observations / "interface_observations.csv", index=False)
    pd.DataFrame(sheets["07_Observed_Path"]).to_csv(
        observations / "observed_packet_flow.csv", index=False)
    pd.DataFrame(sheets["08_Node_Transitions"]).to_csv(
        observations / "node_transitions.csv", index=False)

    # The experiment-level view of the two manifest records, so "every capture
    # across every condition" is answerable without walking the run tree.
    (manifests / "capture_manifest.json").write_text(json.dumps({
        "schema": "capture-manifest-index-v1",
        "note": "an index of the per-run capture manifests, which remain the raw record",
        "runs": [
            {**_label(run), "run_dir": str(run["run_dir"]),
             "capture_manifest": str(
                 (run["run_dir"] / "raw" / "pcaps" / "capture_manifest.json").relative_to(
                     experiment_dir)) if run["manifest"] else None,
             "captures": len((run["manifest"] or {}).get("captures", []))}
            for run in runs
        ],
    }, indent=2) + "\n")
    (manifests / "capture_completeness.json").write_text(json.dumps({
        "schema": "capture-completeness-index-v1",
        "runs": [
            {**_label(run), "completeness": run["completeness"]}
            for run in runs
        ],
    }, indent=2) + "\n")

    return {
        "workbook": str(workbook),
        "report_json": str(reports / "capture_report.json"),
        "runs": len(runs),
        "sheets": report_json["sheets"],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--experiment-dir", type=Path,
                        default=REPO_ROOT / "results" / "EXP1")
    arguments = parser.parse_args()
    print(json.dumps(generate_capture_report(arguments.experiment_dir), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
