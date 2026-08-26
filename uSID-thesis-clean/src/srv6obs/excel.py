"""Excel report generation for SRv6 Observation results."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List
import openpyxl

def _ensure_dir(filepath: Path) -> None:
    filepath.parent.mkdir(parents=True, exist_ok=True)

def write_run_report(run_summary: Dict[str, Any], events: List[Dict[str, Any]], out_path: Path) -> None:
    """Generate a per-run workbook with performance and execution events."""
    _ensure_dir(out_path)
    wb = openpyxl.Workbook()
    
    # Overview Sheet
    ws_overview = wb.active
    ws_overview.title = "Overview"
    ws_overview.append(["Metric", "Value"])
    ws_overview.append(["Run ID", run_summary.get("run_id")])
    ws_overview.append(["Policy", run_summary.get("policy_id")])
    ws_overview.append(["Representation", run_summary.get("representation")])
    
    perf = run_summary.get("performance", {})
    delivery = run_summary.get("delivery", {})
    
    ws_overview.append([""])
    ws_overview.append(["Performance"])
    ws_overview.append(["Mean RTT (ms)", perf.get("mean_rtt")])
    ws_overview.append(["RTT StdDev (ms)", perf.get("sample_stddev")])
    ws_overview.append(["IPDV Mean", perf.get("ipdv_mean")])
    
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
        "Event ID", "Node", "Role", "Expected Behaviour", "Execution Order",
        "Ingress", "Egress", "Delta SL", "Delta Hop Limit", "Delta Pkt Len",
        "DA Changed", "SA Changed", "SL Changed"
    ]
    ws_events.append(headers)
    for event in events:
        if event.get("correlation_status") == "unique":
            ws_events.append([
                event.get("event_id"),
                event.get("node"),
                event.get("node_role"),
                event.get("expected_behavior"),
                event.get("execution_order"),
                event.get("ingress_interface"),
                event.get("egress_interface"),
                event.get("delta_sl"),
                event.get("delta_hop_limit"),
                event.get("delta_packet_length"),
                event.get("da_changed"),
                event.get("sa_changed"),
                event.get("segment_list_changed"),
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
            "Mean RTT (ms)", "RTT StdDev", "IPDV Mean",
            "Transmitted", "Received", "PLR", "PDR",
            "Valid Events"
        ])

    ws = wb["Master Database"]
    
    perf = run_summary.get("performance", {})
    delivery = run_summary.get("delivery", {})
    tx = delivery.get("transmitted", 0)
    rx = delivery.get("received", 0)
    plr = f"{tx - rx}/{tx} = {(tx - rx) / tx:.4f}" if tx else "N/A"
    pdr = f"{rx}/{tx} = {rx / tx:.4f}" if tx else "N/A"
    
    valid_events = sum(1 for e in events if e.get("correlation_status") == "unique")
    
    ws.append([
        run_summary.get("run_id"),
        run_summary.get("policy_id"),
        run_summary.get("representation"),
        run_summary.get("status"),
        perf.get("mean_rtt"),
        perf.get("sample_stddev"),
        perf.get("ipdv_mean"),
        tx, rx, plr, pdr,
        valid_events
    ])
    
    wb.save(master_path)
