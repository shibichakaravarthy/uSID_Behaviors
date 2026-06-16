"""
selector_example.py — Minimal example showing what selector.py should do.

This is a STARTING POINT, not a finished decision engine. Its only job
right now is to demonstrate the contract: it reads telemetry's latest
measurements, makes a simple threshold-based decision, and WRITES the
policy file that telemetry.py reads on its next round.

THE LOOP THIS CREATES:
    telemetry.py measures -> writes data/latest.json
    selector.py reads data/latest.json -> decides mode -> writes data/policy.json
    telemetry.py reads data/policy.json on its NEXT round -> labels its metrics with it

Run this in a second terminal, alongside telemetry.py, like:
    python3 telemetry.py        (terminal 1)
    python3 selector_example.py (terminal 2)
"""

import json
import time
from pathlib import Path

DATA_DIR = Path(__file__).parent / "data"
DATA_DIR.mkdir(exist_ok=True)

LATEST_FILE = DATA_DIR / "latest.json"
POLICY_FILE = DATA_DIR / "policy.json"

LOOP_INTERVAL_SEC = 5

# -----------------------------------------------------------------------
# CONFIG: define your uSID chains here. Each policy says how many uSIDs
# that chain needs — this is the number selector.py reports as
# usid_count, NOT something telemetry.py invents.
# -----------------------------------------------------------------------
POLICIES = {
    "compressed": {"mode": "compressed", "path_id": "compressed", "usid_count": 2},
    "explicit":   {"mode": "explicit",  "path_id": "fw-ids-mon",  "usid_count": 5},
}

# Simple thresholds — replace with your real decision logic later.
LOSS_THRESHOLD_PCT = 2.0
JITTER_THRESHOLD_MS = 20.0


def decide_mode(snapshot: dict) -> dict:
    """Pick a policy dict based on one node's latest measured numbers."""
    if snapshot["loss_pct"] > LOSS_THRESHOLD_PCT:
        return POLICIES["explicit"]
    if snapshot["jitter_ms"] > JITTER_THRESHOLD_MS:
        return POLICIES["explicit"]
    return POLICIES["compressed"]


def write_policy(all_policies: dict):
    tmp = POLICY_FILE.with_suffix(".tmp")
    with open(tmp, "w") as f:
        json.dump(all_policies, f, indent=2)
    tmp.replace(POLICY_FILE)


def run_forever():
    print(f"Reading telemetry from: {LATEST_FILE}")
    print(f"Writing policy to:      {POLICY_FILE}")
    while True:
        if LATEST_FILE.exists():
            with open(LATEST_FILE) as f:
                snapshots = json.load(f)

            new_policies = {}
            for snap in snapshots:
                new_policies[snap["target"]] = decide_mode(snap)

            # "default" covers any node selector.py hasn't explicitly decided for
            new_policies["default"] = POLICIES["compressed"]

            write_policy(new_policies)
            print(f"Updated policy for {len(snapshots)} node(s) -> {POLICY_FILE}")
        else:
            print("No telemetry data yet — waiting for telemetry.py to produce latest.json")

        time.sleep(LOOP_INTERVAL_SEC)


if __name__ == "__main__":
    run_forever()