"""Excel report generation for SRv6 Observation results."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List
import openpyxl

def _ensure_dir(filepath: Path) -> None:
    filepath.parent.mkdir(parents=True, exist_ok=True)

def _condition(run_summary: Dict[str, Any]) -> tuple[Any, Any]:
    """The run's policy and representation.

    ``run_summary`` carries them inside its ``events`` block, not at the top
    level. Reading them from the top level returned ``None`` for every run, so
    every workbook row said the condition was unknown -- which is the one thing
    a comparison table has to get right.
    """
    nested = run_summary.get("events") or {}
    return (run_summary.get("policy_id") or nested.get("policy_id"),
            run_summary.get("representation") or nested.get("representation"))


def _reconstructed(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """The events that were reconstructed from a uniquely correlated packet.

    ``execution_events.jsonl`` records carry no ``correlation_status`` field --
    that name belongs to the flat ``execution_event_rows.jsonl`` dataset -- so
    filtering on it excluded every event, and the workbooks reported 0 events
    over runs holding more than a thousand each. ``events.py`` only emits an
    event for a packet whose correlation is unique (an ambiguous group is
    skipped before any pair is formed), so the correct count is the number of
    records, and the field is accepted where a rows-dataset record supplies it.
    """
    return [e for e in events
            if e.get("correlation_status") in (None, "unique")]


def write_run_report(run_summary: Dict[str, Any], events: List[Dict[str, Any]], out_path: Path) -> None:
    """Generate a per-run workbook with performance and execution events."""
    _ensure_dir(out_path)
    wb = openpyxl.Workbook()
    
    # Overview Sheet
    ws_overview = wb.active
    ws_overview.title = "Overview"
    ws_overview.append(["Metric", "Value"])
    ws_overview.append(["Run ID", run_summary.get("run_id")])
    policy_id, representation = _condition(run_summary)
    ws_overview.append(["Policy", policy_id])
    ws_overview.append(["Representation", representation])
    
    perf = run_summary.get("performance", {})
    delivery = run_summary.get("delivery", {})
    
    ws_overview.append([""])
    ws_overview.append(["Performance"])
    ws_overview.append(["Mean RTT (ms)", perf.get("mean_rtt")])
    ws_overview.append(["RTT StdDev (ms)", perf.get("sample_stddev")])
    ws_overview.append(["Jitter (IPDV Mean ms)", perf.get("ipdv_mean")])
    
    # There is no throughput measurement in this workbook, and there was never
    # one here. The cell that used to sit in this place computed
    # (transmitted * 832 bits) / (transmitted * 0.1 s), whose transmitted terms
    # cancel: it returned 0.00832 Mbps for every run of every policy and every
    # representation, because it is the declared payload size divided by the
    # declared send interval and nothing else. It also modelled the packet as
    # 40 + 8 + 56 bytes, which is the probe BEFORE any SRv6 header, so it did
    # not describe what was on the wire in either arm. A number that cannot
    # vary with the evidence is not a measurement of the evidence, so the
    # declared parameters are stated as declared parameters instead.
    ws_overview.append([""])
    ws_overview.append(["Offered load (declared parameters, NOT a measurement)"])
    ws_overview.append(["Probes declared", delivery.get("transmitted")])
    ws_overview.append([
        "Basis",
        "the probe count, payload size and send interval the policy declares. The "
        "observed on-wire packet length differs by representation and is reported "
        "per observation in the E3 dataset; no throughput was measured in this run.",
    ])
    
    ws_overview.append([""])
    ws_overview.append(["Delivery (Ratio components retained)"])
    ws_overview.append(["Packets Transmitted", delivery.get("transmitted")])
    ws_overview.append(["Packets Received", delivery.get("received")])
    
    tx = delivery.get("transmitted")
    rx = delivery.get("received")
    if tx is not None and rx is not None and tx > 0:
        plr = (tx - rx) / tx
        pdr = rx / tx
        ws_overview.append(["Packet Loss Ratio (PLR)", f"{tx - rx}/{tx} = {plr:.4f}"])
        ws_overview.append(["Packet Delivery Ratio (PDR)", f"{rx}/{tx} = {pdr:.4f}"])
        
    # Events Sheet
    ws_events = wb.create_sheet("Execution Events")
    headers = [
        "Event ID", "Node", "Role", "Declared Behaviour", "Observed Transition",
        "Evidence Status", "Traffic Direction", "Bracket Basis",
        "Ingress", "Egress", "Delta SL", "Delta Hop Limit", "Delta Pkt Len",
        "DA Changed", "SA Changed", "Segment List Changed", "PTD",
    ]
    ws_events.append(headers)
    for event in _reconstructed(events):
        before = event.get("state_before") or {}
        after = event.get("state_after") or {}

        def delta(section: str, field: str):
            left = (before.get(section) or {}).get(field)
            right = (after.get(section) or {}).get(field)
            if left is None or right is None:
                return None
            if (before.get("encapsulation_depth") != after.get("encapsulation_depth")
                    and section in ("transport", "srh")):
                # Across an encapsulation boundary the two readings are different
                # headers. Not a delta; left blank rather than subtracted.
                return None
            return right - left

        changed = set(event.get("changed_fields") or [])
        ws_events.append([
            event.get("event_id"),
            event.get("node"),
            event.get("node_role"),
            # The DECLARED instruction, which is a label from the program and
            # never evidence that it ran; observed_transition beside it is what
            # the packets showed.
            event.get("declared_behaviour"),
            event.get("observed_transition"),
            event.get("evidence_status"),
            event.get("traffic_direction"),
            event.get("bracket_basis"),
            (event.get("observed_at_before") or {}).get("interface"),
            (event.get("observed_at_after") or {}).get("interface"),
            delta("srh", "segments_left"),
            delta("transport", "hop_limit"),
            delta("transport", "packet_length"),
            "transport.destination_address" in changed,
            "transport.source_address" in changed,
            "srh.segment_list" in changed,
            event.get("packet_transformation_density"),
        ])
            
    wb.save(out_path)

def update_master_report(run_summary: Dict[str, Any], events: List[Dict[str, Any]], master_path: Path) -> None:
    """Update or create the master workbook with aggregate metrics."""
    _ensure_dir(master_path)
    
    if master_path.exists():
        wb = openpyxl.load_workbook(master_path)
    else:
        wb = openpyxl.Workbook()
        ws = wb.active
        ws.title = "Master Database"
        ws.append([
            "Run ID", "Policy", "Representation", "Status",
            "Mean RTT (ms)", "RTT StdDev", "Jitter (ms)",
            "Transmitted", "Received", "PLR", "PDR",
            "Reconstructed Events", "Forward Events", "CONFIRMED", "CONTRADICTED",
        ])

    ws = wb["Master Database"]
    
    perf = run_summary.get("performance", {})
    delivery = run_summary.get("delivery", {})
    tx = delivery.get("transmitted", 0)
    rx = delivery.get("received", 0)
    plr = f"{tx - rx}/{tx} = {(tx - rx) / tx:.4f}" if tx else "N/A"
    pdr = f"{rx}/{tx} = {rx / tx:.4f}" if tx else "N/A"
    
    reconstructed = _reconstructed(events)
    forward = [e for e in reconstructed if e.get("traffic_direction") == "forward"]
    confirmed = sum(1 for e in reconstructed if e.get("evidence_status") == "CONFIRMED")
    contradicted = sum(1 for e in reconstructed if e.get("evidence_status") == "CONTRADICTED")

    # The throughput column is gone. It computed (tx * 832) / (tx * 0.1), whose
    # tx terms cancel, so it printed 0.00832 Mbps on every row of every run and
    # could not have varied with the evidence. See write_run_report.
    policy_id, representation = _condition(run_summary)
    ws.append([
        run_summary.get("run_id"),
        policy_id,
        representation,
        run_summary.get("status"),
        perf.get("mean_rtt"),
        perf.get("sample_stddev"),
        perf.get("ipdv_mean"),
        tx, rx, plr, pdr,
        len(reconstructed), len(forward), confirmed, contradicted,
    ])
    
    wb.save(master_path)
