"""
synthesizer_bridge.py — Connects telemetry.py → usid_synthesizer.py → policy_updater.py

Reads data/latest.json (written by telemetry.py every LOOP_INTERVAL_SEC),
converts per-node RTT/loss/jitter/utilization measurements into per-link
telemetry estimates, runs the autonomous uSID synthesis engine for each
ingress edge node, and writes the decision to data/policy.json in exactly
the format that policy_updater.py expects.

This replaces selector.py as the policy-generation stage. Instead of
choosing among three hardcoded chains (A/B/C), the synthesizer computes
the optimal path autonomously using intent-weighted Dijkstra + uSID
compression. The output is the same JSON shape, so policy_updater.py
requires no changes.

HOW LINK TELEMETRY IS ESTIMATED FROM NODE PINGS:
  telemetry.py pings each node's loopback from the monitoring host.
  The RTT to node X therefore represents the round-trip cost from the
  host to X through the fabric. For a link (A, B), we approximate:
    - delay  = node_B.rtt_ms          (B's RTT dominates the hop cost)
    - loss   = node_B.loss_pct
    - util   = node_B.utilization_pct (0 if B has no interface monitored)
    - jitter = node_B.jitter_ms
  This is a one-hop approximation, but it correctly ranks links: a
  congested path to B will show up as higher RTT/loss to B than an
  uncongested path through a different spine, which is exactly what
  Dijkstra needs to steer traffic onto the better route.

RUN ALONGSIDE telemetry.py AND policy_updater.py:
    python3 telemetry.py           (terminal 1 — measures, writes latest.json)
    python3 synthesizer_bridge.py  (terminal 2 — synthesizes, writes policy.json)
    python3 policy_updater.py      (terminal 3 — applies policy to containers)
"""

import json
import logging
import subprocess
import time
from pathlib import Path

# Import the synthesis engine
import sys
sys.path.insert(0, str(Path(__file__).parent))
from usid_synthesizer import (
    run_synthesis, TelemetryHistory, PathStabilityTracker, ReconfigurationTracker,
    METRIC_BOUNDS, DeploymentPolicyEngine, PathHysteresisFilter, ReactionTimeTracker,
    DEPLOYMENT_POLICY,
)
try:
    from link_telemetry import collect_link_telemetry, compute_locator_budget
    _LINK_TEL_AVAILABLE = True
except ImportError:
    _LINK_TEL_AVAILABLE = False
    log = logging.getLogger(__name__)  # early ref needed
    log.warning("link_telemetry.py not available — using node-proxy fallback")

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# CONFIG
# ---------------------------------------------------------------------------

SCRIPTS_DIR   = Path(__file__).parent
DATA_DIR      = SCRIPTS_DIR / "data"
LATEST_FILE   = DATA_DIR / "latest.json"
POLICY_FILE   = DATA_DIR / "policy.json"
TOPOLOGY_FILE = DATA_DIR / "topology.json"

# How often to re-run synthesis (should match telemetry.py's LOOP_INTERVAL_SEC)
LOOP_INTERVAL_SEC = 5
REACTION_LOG_FILE    = DATA_DIR / "reaction_times.json"
POLICY_HISTORY_FILE  = DATA_DIR / "policy_history.json"
OBSERVABILITY_FILE   = DATA_DIR / "observability.json"

# Use real per-link telemetry from link_telemetry.py when containers are up.
# Falls back to node-proxy (telemetry.py's latest.json) if collection fails.
USE_REAL_LINK_TEL = True

# Traffic intent to use for path selection. Options: DEFAULT / VOICE / VIDEO / BULK
# Can be changed at runtime by writing {"intent": "BULK"} to data/intent.json
DEFAULT_INTENT = "DEFAULT"
INTENT_FILE = DATA_DIR / "intent.json"

# Ingress nodes for which we synthesize a policy (must match telemetry TARGETS)
# Maps logical name → (source, target, dest_prefix, egress_dev)
INGRESS_CONFIG = {
    "edge1": {
        "source": "edge1",
        "target": "edge4",
        "dest_prefix": "fc00:1000:1213::/64",   # webserver/backup/cloudserver subnet
        "egress_dev": "eth2",                    # edge1:eth2 → ids1:eth1
        "container": "clab-uSID-lab-edge1",
    },
    "edge2": {
        "source": "edge2",
        "target": "edge4",
        "dest_prefix": "fc00:1000:1213::/64",
        "egress_dev": "eth2",                    # edge2:eth2 → ids2:eth1
        "container": "clab-uSID-lab-edge2",
    },
    "edge3": {
        "source": "edge3",
        "target": "edge4",
        "dest_prefix": "fc00:1000:1213::/64",
        "egress_dev": "eth2",                    # edge3:eth2 → ids3:eth1
        "container": "clab-uSID-lab-edge3",
    },
}

# Set to True to print synthesized commands without executing them
DRY_RUN = False

# ---------------------------------------------------------------------------
# Per-node telemetry → per-link telemetry conversion
# ---------------------------------------------------------------------------

def build_link_telemetry(snapshots: list) -> dict:
    """
    Convert telemetry.py's per-node snapshot list into the per-link dict
    that usid_synthesizer.run_synthesis() expects.

    Strategy: for each undirected link (A, B) in the topology, use node B's
    RTT/loss/jitter/util as the link metrics.  This approximates the
    incremental cost of traversing that hop: a congested route to B will
    show higher RTT/loss than an uncongested route, steering Dijkstra
    away from it.  Links missing from both telemetry directions get a
    worst-case fallback so they're avoided rather than silently ignored.
    """
    # Index snapshots by node name
    by_name = {s["target"]: s for s in snapshots}

    WORST = {"delay": 9999.0, "loss": 100.0, "util": 100.0, "jitter": 9999.0}

    def metrics_for_node(name: str) -> dict:
        s = by_name.get(name)
        if s is None:
            return dict(WORST)
        return {
            "delay":  s.get("rtt_ms",          9999.0),
            "loss":   s.get("loss_pct",         100.0),
            "util":   s.get("utilization_pct",    0.0),
            "jitter": s.get("jitter_ms",         9999.0),
        }

    # Load topology links
    try:
        with open(TOPOLOGY_FILE) as f:
            topo = json.load(f)
        links = [tuple(lk) for lk in topo["links"]]
    except (FileNotFoundError, KeyError, json.JSONDecodeError) as e:
        log.error("Cannot read topology file %s: %s", TOPOLOGY_FILE, e)
        return {}

    link_telemetry = {}
    for a, b in links:
        # Use the "further" node (b) as the link quality indicator
        link_telemetry[(a, b)] = metrics_for_node(b)
    return link_telemetry


# ---------------------------------------------------------------------------
# Policy file writing
# ---------------------------------------------------------------------------

def load_intent() -> str:
    """Read current intent from data/intent.json, fall back to DEFAULT_INTENT."""
    if INTENT_FILE.exists():
        try:
            with open(INTENT_FILE) as f:
                data = json.load(f)
            intent = data.get("intent", DEFAULT_INTENT).upper()
            return intent
        except (json.JSONDecodeError, OSError):
            pass
    return DEFAULT_INTENT


def write_policy(policies: dict):
    """Write policies to data/policy.json safely (temp + rename)."""
    tmp = POLICY_FILE.with_suffix(".tmp")
    with open(tmp, "w") as f:
        json.dump(policies, f, indent=2)
    tmp.replace(POLICY_FILE)


def append_policy_history(old_usid: str | None, new_usid: str, node: str,
                          path: str, intent: str):
    """Append a policy change record to data/policy_history.json."""
    if old_usid == new_usid:
        return
    record = {
        "timestamp": __import__('datetime').datetime.now(
            __import__('datetime').timezone.utc).isoformat(),
        "node":    node,
        "intent":  intent,
        "old_usid": old_usid or "(none)",
        "new_usid": new_usid,
        "path":    path,
    }
    existing = []
    if POLICY_HISTORY_FILE.exists():
        try:
            existing = json.loads(POLICY_HISTORY_FILE.read_text())
        except (json.JSONDecodeError, OSError):
            pass
    POLICY_HISTORY_FILE.write_text(json.dumps(existing + [record], indent=2))
    log.info("Policy change recorded: %s %s → %s", node, old_usid, new_usid)


def write_observability(policies: dict, intent: str,
                        locator_budget: dict | None = None):
    """Write data/observability.json — consumed by Grafana / Flask dashboard."""
    import datetime
    active = policies.get("edge1") or next(iter(policies.values()), {})
    obs = {
        "timestamp":        datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "intent":           intent,
        "active_usid":      active.get("usid"),
        "active_path":      active.get("path"),
        "encoding_type":    active.get("encoding_type", "usid"),
        "confidence_pct":   active.get("confidence", 0),
        "network_cost":     active.get("network_cost", 0),
        "combined_score":   active.get("score", 0),
        "avg_reaction_ms":  active.get("avg_reaction_ms", 0),
        "total_reconfigs":  active.get("total_reconfigurations", 0),
        "stability_index":  active.get("stability_index", 1.0),
        "hysteresis_suppressed": active.get("hysteresis_suppressed", False),
        "srh_stats":        active.get("srh_stats"),
        "path_explanation": active.get("path_explanation"),
        "locator_budget":   locator_budget,
        "per_ingress":      {k: v for k, v in policies.items() if k != "default"},
    }
    tmp = OBSERVABILITY_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(obs, indent=2))
    tmp.replace(OBSERVABILITY_FILE)


def apply_usid_to_container(container: str, usid: str, dest: str, dev: str) -> bool:
    """
    Directly apply the synthesized uSID policy to a container via docker exec.
    Returns True on success. policy_updater.py also does this, but the bridge
    can apply it directly when policy_updater.py isn't running separately.
    """
    cmd = ["docker", "exec", container,
           "ip", "-6", "route", "replace", dest,
           "encap", "seg6", "mode", "encap", "segs", usid, "dev", dev]
    if DRY_RUN:
        log.info("[DRY RUN] %s", " ".join(cmd))
        return True
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        if result.returncode != 0:
            log.error("Route apply failed on %s: %s", container, result.stderr.strip())
            return False
        return True
    except (subprocess.TimeoutExpired, FileNotFoundError) as e:
        log.error("Failed to exec on %s: %s", container, e)
        return False


# ---------------------------------------------------------------------------
# Per-ingress synthesis run
# ---------------------------------------------------------------------------

# Module-level state: one tracker/history/stability per ingress node so that
# reconfiguration counts and adaptive bounds accumulate correctly across rounds.
_trackers   = {name: ReconfigurationTracker()            for name in INGRESS_CONFIG}
_histories  = {name: TelemetryHistory(window_size=20, min_samples=5) for name in INGRESS_CONFIG}
_stability  = {name: PathStabilityTracker()               for name in INGRESS_CONFIG}
_hysteresis = {name: PathHysteresisFilter(threshold_pct=15.0, reconfig_penalty=0.10)
               for name in INGRESS_CONFIG}
_reaction   = {name: ReactionTimeTracker()                for name in INGRESS_CONFIG}
_dp_engine  = DeploymentPolicyEngine(DEPLOYMENT_POLICY)


def synthesize_for_ingress(node_name: str, link_telemetry: dict, intent: str) -> dict | None:
    """
    Run one synthesis round for one ingress node. Returns the policy dict
    entry for policy.json, or None on failure.
    """
    cfg = INGRESS_CONFIG[node_name]

    # Save the current uSID BEFORE run_synthesis() updates the tracker's last_usid.
    # Without this, old_usid == new_usid in append_policy_history and changes go unlogged.
    prev_usid = _trackers[node_name].last_usid

    result = run_synthesis(
        topology_path=str(TOPOLOGY_FILE),
        telemetry=link_telemetry,
        source=cfg["source"],
        target=cfg["target"],
        intent=intent,
        label=f"Bridge:{node_name}",
        tracker=_trackers[node_name],
        history=_histories[node_name],
        stability_tracker=_stability[node_name],
        k_candidates=2,
        dp_engine=_dp_engine,
        hysteresis=_hysteresis[node_name],
        reaction_tracker=_reaction[node_name],
    )
    if result is None or result.get("usid") is None:
        log.warning("No uSID synthesized for %s — skipping policy update", node_name)
        return None

    usid = result["usid"]

    # Override generate_policy's defaults with this node's actual interface/dest
    policy_cmd = (
        f"ip -6 route replace {cfg['dest_prefix']} "
        f"encap seg6 mode encap segs {usid} dev {cfg['egress_dev']}"
    )

    # Prefer mixed_policy (hybrid encoding) over pure-uSID policy when available
    active_policy = result.get("mixed_policy") or result.get("policy_command")
    usid   = result["usid"]
    path   = result.get("compressed_path", [])

    # Apply directly to container only when path actually changed
    if not result.get("hysteresis_suppressed", False):
        ok = apply_usid_to_container(
            cfg["container"], usid,
            cfg["dest_prefix"], cfg["egress_dev"]
        )
        rt = _reaction[node_name].mark_installed(usid=usid, path=path)
        if rt:
            log.info("%s reaction: decision=%.1fms install=%.1fms total=%.1fms",
                     node_name,
                     rt["decision_latency_ms"],
                     rt["install_latency_ms"],
                     rt["total_reaction_ms"])
        # Log policy history for every actual path change, using prev_usid saved before synthesis
        if result.get("reconfigured"):
            append_policy_history(
                old_usid=prev_usid,
                new_usid=usid,
                node=node_name,
                path=" -> ".join(result.get("compressed_path", [])),
                intent=intent,
            )
    else:
        log.debug("%s: hysteresis suppressed path change", node_name)


    return {
        "chain_id":   result.get("usid"),
        "usid":       result["usid"],
        "path":       " -> ".join(result.get("compressed_path", [])),
        "usid_count": result.get("usid_length", 0),
        "score":      result.get("combined_score", 0.0),
        "confidence": result.get("confidence_percent", 0.0),
        "intent":     intent,
        "encoding_type":   result.get("encoding_type", "usid"),
        "mixed_segments":  result.get("mixed_segments", []),
        "policy_command":  active_policy,
        "network_cost":    result.get("network_cost", 0.0),
        "reconfigured":    result.get("reconfigured", False),
        "hysteresis_suppressed": result.get("hysteresis_suppressed", False),
        "total_reconfigurations": result.get("total_reconfigurations", 0),
        "stability_index": result.get("path_stability_index", 1.0),
        "avg_reaction_ms": _reaction[node_name].avg_total_ms,
        # Thesis-critical: SRH overhead stats and path explanation
        "srh_stats":       result.get("srh_stats"),
        "path_explanation": result.get("path_explanation"),
    }


# ---------------------------------------------------------------------------
# Main loop
# ---------------------------------------------------------------------------

def run_forever():
    DATA_DIR.mkdir(exist_ok=True)
    log.info("Synthesizer bridge started.")
    log.info("  Topology:  %s", TOPOLOGY_FILE)
    log.info("  Telemetry: %s", LATEST_FILE)
    log.info("  Policy:    %s", POLICY_FILE)
    log.info("  Ingress:   %s", list(INGRESS_CONFIG.keys()))
    if DRY_RUN:
        log.info("  DRY_RUN enabled — no docker exec calls")

    try:
        while True:
            if not LATEST_FILE.exists():
                log.info("Waiting for telemetry.py to produce %s …", LATEST_FILE)
                time.sleep(LOOP_INTERVAL_SEC)
                continue

            try:
                with open(LATEST_FILE) as f:
                    snapshots = json.load(f)
            except (json.JSONDecodeError, OSError) as e:
                log.warning("Could not read %s: %s — retrying", LATEST_FILE, e)
                time.sleep(LOOP_INTERVAL_SEC)
                continue

            link_telemetry = None

            # Try real per-link telemetry first (from interface counters + ping6)
            if USE_REAL_LINK_TEL and _LINK_TEL_AVAILABLE:
                try:
                    link_telemetry = collect_link_telemetry()
                    log.debug("Using real per-link telemetry (%d links)", len(link_telemetry))
                except Exception as e:
                    log.warning("Real link telemetry failed (%s) — falling back to node proxy", e)
                    link_telemetry = None

            # Fallback: node-proxy from latest.json
            if not link_telemetry:
                link_telemetry = build_link_telemetry(snapshots)
                if not link_telemetry:
                    log.warning("Empty link telemetry — skipping this round")
                    time.sleep(LOOP_INTERVAL_SEC)
                    continue

            intent = load_intent()
            # Mark telemetry timestamp for reaction-time measurement
            for name in INGRESS_CONFIG:
                _reaction[name].mark_telemetry()

            policies = {}
            for node_name in INGRESS_CONFIG:
                policy = synthesize_for_ingress(node_name, link_telemetry, intent)
                if policy:
                    policies[node_name] = policy

            # Write default fallback so policy_updater.py always has something
            if policies:
                policies["default"] = policies.get("edge1", next(iter(policies.values())))
                write_policy(policies)
                log.info("Policy written for %d ingress nodes (intent=%s)", len(INGRESS_CONFIG), intent)
                # Write observability JSON for Grafana/dashboard
                locator_budget = None
                if _LINK_TEL_AVAILABLE:
                    try:
                        locator_budget = compute_locator_budget(DEPLOYMENT_POLICY)
                    except Exception:
                        pass
                write_observability(policies, intent, locator_budget)
                # Append reaction time records for thesis plots
                all_rt = [r for name in INGRESS_CONFIG for r in _reaction[name].records[-1:]]
                if all_rt:
                    existing = []
                    if REACTION_LOG_FILE.exists():
                        try:
                            existing = json.loads(REACTION_LOG_FILE.read_text())
                        except (json.JSONDecodeError, OSError):
                            pass
                    REACTION_LOG_FILE.write_text(json.dumps(existing + all_rt, indent=2))
            else:
                log.warning("No policies synthesized this round")

            time.sleep(LOOP_INTERVAL_SEC)

    except KeyboardInterrupt:
        log.info("Stopped by user.")


if __name__ == "__main__":
    run_forever()
