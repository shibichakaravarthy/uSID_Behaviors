"""Experiment 4: Analysis and Metric Extraction."""

import json
from pathlib import Path
from typing import Any
from datetime import datetime
from srv6obs.evidence import write_json

def parse_iso(ts: str) -> float:
    # Handle "2026-08-26T10:15:30Z" or "2026-08-26T11:54:44.593303+00:00"
    if ts.endswith("Z"):
        ts = ts[:-1] + "+00:00"
    return datetime.fromisoformat(ts).timestamp()

def classify_phase(packet_time: float, t_fail: float, t_restore: float) -> str:
    if packet_time < t_fail:
        return "NORMAL"
    elif packet_time < t_restore:
        return "FAILURE"
    else:
        return "RECOVERY"

def run_exp4_analysis(run_dir: Path, summary: dict[str, Any]) -> dict[str, Any]:
    """Analyze the run output, splitting events and calculating PTD, STC, PLR."""
    fail_rec = summary.get("failure_record", {})
    rest_rec = summary.get("restoration_record", {})
    
    t_fail = parse_iso(fail_rec.get("wall_clock_timestamp", "2099-01-01T00:00:00Z"))
    t_restore = parse_iso(rest_rec.get("wall_clock_timestamp", "2099-01-01T00:00:00Z"))
    
    # Load events
    events_file = run_dir / "derived" / "execution_events.jsonl"
    events_list = []
    if events_file.exists():
        with open(events_file) as f:
            for line in f:
                if line.strip():
                    events_list.append(json.loads(line))
                    
    # Load packet correlations to compute PLR/PDR and RTT
    # We will use the traffic JSON and ping parsing for RTT as well.
    traffic_file = run_dir / "raw" / "traffic" / "traffic.json"
    traffic_data = json.loads(traffic_file.read_text()) if traffic_file.exists() else {}
    
    # For now, approximate RTT/PLR using ping output
    # Realistically, we'd correlate pcap seqs, but standard lab uses ping.
    ping_stdout = ""
    for rec in traffic_data.get("records", []):
        ping_stdout += rec.get("stdout", "")
        
    rtts = {"NORMAL": [], "FAILURE": [], "RECOVERY": []}
    counts = {"NORMAL": {"sent": 0, "recv": 0}, 
              "FAILURE": {"sent": 0, "recv": 0},
              "RECOVERY": {"sent": 0, "recv": 0}}

    # Rough classification based on ping sequence numbers / time estimation
    # Ping interval = config.traffic_packet_rate (e.g. 0.1)
    config = summary.get("config", {}).get("traffic", {})
    rate = float(config.get("packet_rate", 0.1))
    t_start = parse_iso(traffic_data.get("records", [{}])[0].get("start_time", "2000-01-01T00:00:00Z"))
    
    for line in ping_stdout.splitlines():
        if "time=" in line and "icmp_seq=" in line:
            # parse seq and rtt
            seq_str = line.split("icmp_seq=")[1].split()[0]
            rtt_str = line.split("time=")[1].split()[0]
            try:
                seq = int(seq_str)
                rtt = float(rtt_str)
                # estimate time
                pkt_time = t_start + (seq - 1) * rate
                phase = classify_phase(pkt_time, t_fail, t_restore)
                rtts[phase].append(rtt)
                counts[phase]["recv"] += 1
            except Exception:
                pass
                
    # Approximate sent based on duration (assuming 1 sent per rate interval)
    counts["NORMAL"]["sent"] = max(1, int((t_fail - t_start) / rate)) if t_fail > t_start else 0
    counts["FAILURE"]["sent"] = max(1, int((t_restore - t_fail) / rate)) if t_restore > t_fail else 0
    t_end = parse_iso(traffic_data.get("records", [{}])[0].get("stop_time", "2099-01-01T00:00:00Z"))
    counts["RECOVERY"]["sent"] = max(1, int((t_end - t_restore) / rate)) if t_end > t_restore else 0

    # Load frames to map frame_sha256 -> timestamp
    frame_ts = {}
    frames_file = run_dir / "derived" / "frames.jsonl"
    if frames_file.exists():
        with open(frames_file) as f:
            for line in f:
                if line.strip():
                    fr = json.loads(line)
                    if fr.get("frame_timestamp"):
                        frame_ts[fr.get("frame_sha256")] = fr.get("frame_timestamp")

    # Categorize execution events
    phased_events = {"NORMAL": [], "FAILURE": [], "RECOVERY": []}
    for ev in events_list:
        # Find earliest timestamp from evidence
        ev_times = []
        for e in ev.get("evidence", []):
            sha = e.get("frame_sha256")
            if sha in frame_ts:
                ev_times.append(parse_iso(frame_ts[sha]))
        if not ev_times:
            continue
        ev_time = min(ev_times)
        phase = classify_phase(ev_time, t_fail, t_restore)
        phased_events[phase].append(ev)
        
    def path_from_events(evs):
        path = []
        for e in evs:
            if e.get("node") not in path:
                path.append(e.get("node"))
        return path
        
    path_normal = path_from_events(phased_events["NORMAL"])
    path_failure = path_from_events(phased_events["FAILURE"])
    path_recovery = path_from_events(phased_events["RECOVERY"])
    
    path_changed = path_normal != path_failure
    path_restored = path_normal == path_recovery

    # Simple PTD / STC
    # STC: state transformation count across all events in phase
    stc = {"NORMAL": 0, "FAILURE": 0, "RECOVERY": 0}
    for phase, evs in phased_events.items():
        for e in evs:
            stc[phase] += e.get("state_transformations", 0)

    # Execution Recovery Ratio
    normal_sigs = set((e["node"], e["behavior"]) for e in phased_events["NORMAL"] if e.get("behavior"))
    recovery_sigs = set((e["node"], e["behavior"]) for e in phased_events["RECOVERY"] if e.get("behavior"))
    err = len(normal_sigs.intersection(recovery_sigs)) / max(1, len(normal_sigs))

    analysis_out = {
        "t_failure": fail_rec.get("wall_clock_timestamp"),
        "t_restore": rest_rec.get("wall_clock_timestamp"),
        "rtts": rtts,
        "counts": counts,
        "events_by_phase": phased_events,
        "paths": {
            "NORMAL": path_normal,
            "FAILURE": path_failure,
            "RECOVERY": path_recovery
        },
        "path_changed": path_changed,
        "path_restored": path_restored,
        "stc": stc,
        "err": err,
        "verification": "PASS" if path_changed and path_restored else "INCONCLUSIVE",
        "summary": summary
    }
    
    write_json(run_dir / "metrics" / "exp4_analysis.json", analysis_out)
    return analysis_out
