"""Experiment coordinator.

Execution order (SRv6 policy):
  1. lab up?        verify_environment  -- docker ps
  2. behavior in FIB? verify_behavior   -- ip -6 route show on the behavior node
  3. send traffic   run_traffic         -- ping from source container
  4. decide verdict _evaluate           -- both verifications + all pings must pass
  5. write outputs  _finish

Output files (all under results/<EXP_ID>/):
  result.json       -- full record of this run (overwritten each time)
  verification.json -- environment + behavior check detail (overwritten each time)
  metrics.csv       -- one appended row per run; accumulates across 10-30+ runs
  experiment.log    -- human-readable trace, one block per run, appended
  packets.pcap      -- live capture from source node (overwritten each time)

Stopping rule: stop_on_failure=true (default) means stage 1 failure never
reaches stage 2, and stage 2 failure never reaches stage 3.  That makes a
failure diagnostic: you know exactly which stage broke.
"""

import csv
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import verify
import traffic


PROJECT_ROOT = Path(__file__).resolve().parent.parent
BEHAVIOR_DB = PROJECT_ROOT / "behaviors" / "behaviors.json"


def load_json(path):
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def load_behavior(behavior_id):
    kb = load_json(BEHAVIOR_DB)
    for entry in kb["behaviors"]:
        if entry["behavior_id"] == behavior_id:
            return entry
    raise KeyError(f"behavior_id {behavior_id!r} not found in {BEHAVIOR_DB}")


def run(exp_path):
    exp = load_json(exp_path)
    eid = exp["experiment_id"]

    if exp.get("status") == "disabled":
        print(f"{eid}: SKIPPED (status=disabled)")
        return None

    behavior = load_behavior(exp["behavior_id"])

    out_cfg = exp.get("output", {})
    out_dir = Path(out_cfg.get("directory", f"results/{eid}"))
    out_dir.mkdir(parents=True, exist_ok=True)

    run_ts = datetime.now(timezone.utc)
    log = []

    def _log(msg):
        log.append(msg)
        print(msg)

    result = {
        "experiment_id": eid,
        "behavior_id": exp["behavior_id"],
        "behavior": behavior["behavior"],
        "behavior_name": behavior["full_name"],
        "topology": exp["topology"],
        "lab_name": exp["lab_name"],
        "timestamp_utc": run_ts.isoformat(),
        "verdict": "FAIL",
        "verification": {},
        "traffic": None,
        "expected": exp.get("expected", {}),
    }

    stop_on_failure = exp.get("execution", {}).get("stop_on_failure", True)

    # ---- Stage 1: environment -----------------------------------------------
    _log("Stage 1  Environment")
    env = verify.verify_environment(exp["environment_checks"]["required_containers"])
    for chk in env["checks"]:
        _log(f"  {chk['check']} ... {'OK' if chk['ok'] else 'FAIL'}")
    _log(f"Stage 1  {env['status']}")

    result["verification"]["environment"] = env
    if env["status"] != "PASS" and stop_on_failure:
        return _finish(exp, result, out_dir, log, run_ts)

    # ---- Stage 2: behavior FIB check ----------------------------------------
    _log(f"Stage 2  Behavior {exp['behavior_id']} {behavior['full_name']}"
         f"  node={exp['nodes']['target_behavior_node']}")
    beh = verify.verify_behavior(exp["nodes"]["target_behavior_node"], behavior)
    for chk in beh["checks"]:
        if chk.get("ok") is None:
            _log(f"  {chk['check']} ... SKIPPED")
        elif chk["ok"]:
            extras = "  ".join(
                f"{k}={v}" for k, v in chk.items()
                if k not in ("check", "ok") and v is not None
            )
            _log(f"  {chk['check']}  {extras} ... OK")
        else:
            _log(f"  {chk['check']} ... FAIL  {chk.get('detail', '')}")
    _log(f"Stage 2  {beh['status']}")

    result["verification"]["behavior"] = beh
    if beh["status"] != "PASS" and stop_on_failure:
        return _finish(exp, result, out_dir, log, run_ts)

    # ---- Stage 3: traffic ---------------------------------------------------
    _log("Stage 3  Traffic")
    result["traffic"] = traffic.run_traffic(exp["traffic"], out_dir)
    for item in result["traffic"]:
        rtt  = item.get("rtt_avg_ms")
        loss = item.get("packet_loss_pct")
        rtt_str  = f"  rtt={rtt}ms"  if rtt  is not None else ""
        loss_str = f"  loss={loss}%" if loss is not None else ""
        _log(f"  {item['type']}  target={item.get('target')}"
             f"  count={item.get('count')} ... {item['status']}{rtt_str}{loss_str}")

    result["verdict"] = _evaluate(exp.get("expected", {}), env, beh, result["traffic"])
    _log(f"Verdict  {result['verdict']}")

    return _finish(exp, result, out_dir, log, run_ts)


def _evaluate(expected, env, beh, traffic_results):
    ok = True
    if expected.get("behavior_verification"):
        ok = ok and env["status"] == "PASS" and beh["status"] == "PASS"
    if expected.get("connectivity"):
        ok = ok and all(t.get("status") == "PASS" for t in (traffic_results or []))
    return "PASS" if ok else "FAIL"


def _finish(exp, result, out_dir, log, run_ts):
    out_cfg = exp.get("output", {})
    out_file = out_dir / out_cfg.get("result", "result.json")

    with open(out_file, "w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=2)

    with open(out_dir / "verification.json", "w", encoding="utf-8") as fh:
        json.dump(result["verification"], fh, indent=2)

    _append_metrics_csv(out_dir / "metrics.csv", result)
    _append_experiment_log(out_dir / "experiment.log", result["experiment_id"], run_ts, log)

    print(f"{result['experiment_id']}: {result['verdict']}  ->  {out_file}")
    return result


def _append_metrics_csv(path, result):
    """Append one row per run so the CSV accumulates across 10-30+ runs."""
    rows = []
    for item in (result.get("traffic") or []):
        rows.append({
            "experiment_id":   result["experiment_id"],
            "timestamp_utc":   result["timestamp_utc"],
            "behavior":        result["behavior"],
            "type":            item.get("type"),
            "target":          item.get("target"),
            "count":           item.get("count"),
            "status":          item.get("status"),
            "rtt_avg_ms":      item.get("rtt_avg_ms"),
            "packet_loss_pct": item.get("packet_loss_pct"),
        })
    if not rows:
        return
    fieldnames = list(rows[0].keys())
    file_exists = path.exists()
    with open(path, "a", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        if not file_exists:
            writer.writeheader()
        writer.writerows(rows)


def _append_experiment_log(path, experiment_id, run_ts, log_lines):
    """Append one run block to experiment.log."""
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(f"{'=' * 60}\n")
        fh.write(f"{run_ts.strftime('%Y-%m-%dT%H:%M:%SZ')}  {experiment_id}\n")
        for line in log_lines:
            fh.write(f"  {line}\n")
        fh.write("\n")


if __name__ == "__main__":
    exp_arg = sys.argv[1] if len(sys.argv) > 1 else str(
        PROJECT_ROOT / "experiments" / "EXP001.json")
    run(exp_arg)
