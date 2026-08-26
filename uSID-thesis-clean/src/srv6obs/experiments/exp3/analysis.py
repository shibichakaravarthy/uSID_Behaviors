from __future__ import annotations

import json
from pathlib import Path
from typing import Any

def _compute_ptd(event: dict) -> float | None:
    changed = event.get("changed_fields", [])
    unchanged = event.get("unchanged_fields", [])
    total = len(changed) + len(unchanged)
    if total == 0:
        return None
    return len(changed) / total

def process_run(run_dir: Path) -> dict[str, Any]:
    run_dir = Path(run_dir)
    data: dict[str, Any] = {"run_dir": str(run_dir), "valid": False}
    
    meta_path = run_dir / "processed" / "run_metadata.json"
    if not meta_path.exists():
        meta_path = run_dir / "run_summary.json"
        
    if not meta_path.exists():
        return data
        
    summary = json.loads(meta_path.read_text())
    data["summary"] = summary
    data["run_id"] = summary.get("run_id", "")
    data["representation"] = summary.get("representation", "unknown")
    
    events_path = run_dir / "processed" / "execution_events.jsonl"
    if not events_path.exists():
        events_path = run_dir / "derived" / "execution_events.jsonl"
        
    if events_path.exists():
        events = [json.loads(line) for line in events_path.read_text().splitlines() if line.strip()]
    else:
        events = []
        
    data["events"] = events
    
    stc_total = 0
    ptd_data = []
    packet_lengths = []
    srh_lengths = []
    
    for e in events:
        ptd = _compute_ptd(e)
        if ptd is not None:
            ptd_data.append(ptd)
            
        stc_event = len(e.get("changed_fields", []))
        stc_total += stc_event
        
        before = e.get("state_before", {})
        pl = before.get("packet_length")
        if pl is not None:
            packet_lengths.append(pl)
            
        srh = before.get("srh_length")
        if srh is not None:
            srh_lengths.append(srh)

    data["stc"] = stc_total
    data["ptd_mean"] = sum(ptd_data) / len(ptd_data) if ptd_data else 0.0
    data["packet_length_mean"] = sum(packet_lengths) / len(packet_lengths) if packet_lengths else 0.0
    data["srh_length_mean"] = sum(srh_lengths) / len(srh_lengths) if srh_lengths else 0.0
    
    data["valid"] = True
    return data

def analyse_exp3_data(classic_runs: list[Path], usid_runs: list[Path]) -> dict[str, Any]:
    classic_data = [process_run(r) for r in classic_runs if process_run(r)["valid"]]
    usid_data = [process_run(r) for r in usid_runs if process_run(r)["valid"]]
    
    # Calculate overarching metrics
    def avg(lst, key):
        vals = [d.get(key, 0) for d in lst]
        return sum(vals)/len(vals) if vals else 0
        
    result = {
        "classic": classic_data,
        "usid": usid_data,
        "metrics": {
            "classic": {
                "count": len(classic_data),
                "ptd_mean": avg(classic_data, "ptd_mean"),
                "stc_mean": avg(classic_data, "stc"),
                "packet_length": avg(classic_data, "packet_length_mean"),
                "srh_length": avg(classic_data, "srh_length_mean")
            },
            "usid": {
                "count": len(usid_data),
                "ptd_mean": avg(usid_data, "ptd_mean"),
                "stc_mean": avg(usid_data, "stc"),
                "packet_length": avg(usid_data, "packet_length_mean"),
                "srh_length": avg(usid_data, "srh_length_mean")
            }
        }
    }
    
    # Overhead reduction
    c_pkt = result["metrics"]["classic"]["packet_length"]
    u_pkt = result["metrics"]["usid"]["packet_length"]
    # Assuming baseline (no SRv6) would be around 114 bytes for ICMP echo + Eth + IPv6 base
    # (Without baseline recorded, we use differential packet length as O_reduction)
    overhead_diff = c_pkt - u_pkt
    result["metrics"]["overhead_reduction"] = overhead_diff
    
    if c_pkt > 0:
        result["metrics"]["overhead_reduction_pct"] = (overhead_diff / c_pkt) * 100
    else:
        result["metrics"]["overhead_reduction_pct"] = 0.0
        
    return result
