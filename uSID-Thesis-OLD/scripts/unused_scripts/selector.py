"""
selector.py — uSID chain selector using a weighted telemetry score.

WHAT THIS FILE DOES (in plain words):
  1. Reads telemetry's latest measurements (data/latest.json).
  2. For each node, computes ONE numeric "score" out of RTT, jitter, and
     loss, using fixed weights.
  3. Buckets that score into one of three chains (CHAIN_A/B/C).
  4. Writes the decision into data/policy.json, including chain_id,
     usid_count, AND the human-readable path string — the shape
     policy_updater.py and telemetry.py both expect.

WHY A SCORE INSTEAD OF NESTED IF/ELIF:
  A single weighted number is easier to defend in a thesis than several
  independent threshold checks, because you can say in one sentence:
  "the network health score crossed a fixed boundary, so the controller
  reprogrammed the uSID path" — and you can show the score itself as a
  time series in Grafana, not just the chain that resulted from it.

THE SCORE:
      score = RTT_WEIGHT   * rtt_ms
            + JITTER_WEIGHT * jitter_ms
            + LOSS_WEIGHT   * loss_pct

  (See CONFIG below for the actual weight values — they're deliberately
  simple round numbers so the score is easy to compute by hand in a
  thesis defense, e.g. "RTT contributes 1x, loss contributes 2x".)

THE BUCKETS:
      score < 10        -> CHAIN_A (performance path: R4-R7-R6)
      10 <= score < 20  -> CHAIN_B (balanced path:   R4-R2-R6)
      score >= 20       -> CHAIN_C (security path:   R4-R3-R8)

THE THREE CHAINS (must match policy_updater.py's CHAIN_USID_SEGMENTS,
or the path that gets selected here won't match what actually gets
programmed into the kernel):

  All chains originate at edge1 (ingress for clients) and terminate at
  edge4 (egress toward servers). The compressed uSID is programmed as
  a single IPv6 address using the fcbb:3000:<node-ids> format, with
  each 16-bit field encoding one hop's node-id.

  CHAIN_A — Performance Mode (lowest latency, spine via R7)
      edge1 → ids1 → R4(uN) → R7(uN) → R6(uN) → firewall(uN) → edge4(End.DX6)
      Compressed uSID: fcbb:3000:82:4:7:6:77:10:100::  (8 hops minus edge1)
      usid_count = 5  (R4, R7, R6, firewall=77, edge4=10)

  CHAIN_B — Balanced Mode (spine via R2)
      edge1 → ids1 → R4(uN) → R2(uN) → R6(uN) → firewall(uN) → edge4(End.DX6)
      Compressed uSID: fcbb:3000:82:4:2:6:77:10:100::
      usid_count = 5  (R4, R2, R6, firewall=77, edge4=10)

  CHAIN_C — Security Mode (spine via R3, exits via R8 for inspection)
      edge1 → ids1 → R4(uN) → R3(uN) → R8(uN) → firewall(uN) → edge4(End.DX6)
      Compressed uSID: fcbb:3000:82:4:3:8:77:10:100::
      usid_count = 5  (R4, R3, R8, firewall=77, edge4=10)

  NOTE on ids1 (fcbb:3000:82::):
    ids1 is always the first SFC waypoint after edge1. Including it in
    the usid_count because it is explicitly encoded in the SID list and
    the packet must traverse it for SFC inspection purposes.

THE LOOP THIS CREATES:
    telemetry.py measures   -> writes data/latest.json
    selector.py reads it    -> computes score -> writes data/policy.json
    telemetry.py reads it on its NEXT round  -> labels metrics with it
    policy_updater.py reads it on ITS next round -> reprograms SRv6/uSID

Run this in a second terminal, alongside telemetry.py:
    python3 telemetry.py   (terminal 1)
    python3 selector.py    (terminal 2)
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
# CONFIG: define your uSID chains here. EDIT THIS to match your topology.
# These three keys must stay in sync with policy_updater.py's
# CHAIN_USID_SEGMENTS — that's the dict with the real compressed uSID
# values for each hop, which is what actually gets programmed.
#
#   "chain_id"   -> Name of this chain. Must also exist in telemetry.py's
#                   CHAIN_ID_TO_NUMBER dict, or Grafana will show it as 0.
#   "path"       -> Human-readable hop sequence, just for logging/Grafana
#                   labels — NOT used to build the real uSID list (that
#                   lives in policy_updater.py, derived from real
#                   locators, not from this string).
#   "usid_count" -> How many uSID node hops are encoded in the compressed
#                   SID. Counts: ids1(82) + spine + exit-leaf + fw(77) + edge4(10)
#                   Must match the actual segment count in policy_updater.py.
# -----------------------------------------------------------------------
CHAINS = {
    # Performance path: traverses spine R7 (lowest latency spine in lab)
    # Compressed SID: fcbb:3000:82:4:7:6:77:10:100::
    # Hops encoded: ids1(82), R4(4), R7(7), R6(6), firewall(77), edge4(10)
    "CHAIN_A": {"chain_id": "CHAIN_A", "path": "ids1-R4-R7-R6-fw-edge4", "usid_count": 6},

    # Balanced path: traverses spine R2 (medium-latency, primary spine)
    # Compressed SID: fcbb:3000:82:4:2:6:77:10:100::
    # Hops encoded: ids1(82), R4(4), R2(2), R6(6), firewall(77), edge4(10)
    "CHAIN_B": {"chain_id": "CHAIN_B", "path": "ids1-R4-R2-R6-fw-edge4", "usid_count": 6},

    # Security path: traverses spine R3, exits via R8 (max inspection)
    # Compressed SID: fcbb:3000:82:4:3:8:77:10:100::
    # Hops encoded: ids1(82), R4(4), R3(3), R8(8), firewall(77), edge4(10)
    "CHAIN_C": {"chain_id": "CHAIN_C", "path": "ids1-R4-R3-R8-fw-edge4", "usid_count": 6},
}

# Weights for the score formula. Deliberately simple numbers so the
# arithmetic is easy to walk through in a thesis defense.
RTT_WEIGHT = 1.0
JITTER_WEIGHT = 1.0
LOSS_WEIGHT = 2.0

# Score boundaries. Tune these against your own lab's baseline
# RTT/jitter/loss once you've run a few clean rounds — they're currently
# round numbers, not measured from your specific topology.
SCORE_BOUNDARY_A_B = 10.0   # score < this  -> CHAIN_A
SCORE_BOUNDARY_B_C = 20.0   # score < this  -> CHAIN_B, else CHAIN_C


def compute_score(snapshot: dict) -> float:
    """
    Combines RTT, jitter, and loss into one number. Higher score means a
    worse-performing path. NOTE: this sums raw units directly (ms + ms +
    %) without normalizing them to a common scale — that's fine as long
    as your weights are tuned against YOUR lab's typical RTT/jitter/loss
    ranges, but if one metric's raw magnitude dwarfs the others in your
    environment, the score will be dominated by that metric regardless
    of the weight you assign it. Worth sanity-checking with real numbers
    from a few clean measurement rounds before trusting the boundaries.
    """
    rtt = snapshot["rtt_ms"]
    jitter = snapshot["jitter_ms"]
    loss = snapshot["loss_pct"]
    return (RTT_WEIGHT * rtt) + (JITTER_WEIGHT * jitter) + (LOSS_WEIGHT * loss)


def select_chain(snapshot: dict) -> dict:
    """
    Computes the weighted score for one node's latest measurement and
    buckets it into CHAIN_A / CHAIN_B / CHAIN_C.
    """
    score = compute_score(snapshot)

    if score < SCORE_BOUNDARY_A_B:
        chosen = CHAINS["CHAIN_A"]
    elif score < SCORE_BOUNDARY_B_C:
        chosen = CHAINS["CHAIN_B"]
    else:
        chosen = CHAINS["CHAIN_C"]

    # Keep the score itself alongside the decision — handy for logging
    # and for proving in the thesis exactly why this chain was picked.
    return {**chosen, "score": round(score, 2)}


def write_policy(all_policies: dict):
    """Writes policy.json safely (temp file + rename, same pattern as telemetry.py)."""
    tmp = POLICY_FILE.with_suffix(".tmp")
    with open(tmp, "w") as f:
        json.dump(all_policies, f, indent=2)
    tmp.replace(POLICY_FILE)


def run_forever():
    print(f"Reading telemetry from: {LATEST_FILE}")
    print(f"Writing policy to:      {POLICY_FILE}")

    # The selector only drives the chain for the ingress nodes (edge1/2/3).
    # We evaluate the score from edge1's telemetry snapshot because it is
    # the node whose RTT/jitter/loss best represents the client-to-fabric
    # path quality.  edge2/edge3 inherit the same chain decision for now;
    # split them out if you want per-ingress autonomous selection.
    INGRESS_NODES = {"edge1", "edge2", "edge3"}

    while True:
        if LATEST_FILE.exists():
            with open(LATEST_FILE) as f:
                snapshots = json.load(f)

            new_policies = {}
            for snap in snapshots:
                node_name = snap["target"]
                if node_name in INGRESS_NODES:
                    new_policies[node_name] = select_chain(snap)

            # "default" covers any node selector.py hasn't explicitly decided for
            new_policies["default"] = {**CHAINS["CHAIN_A"], "score": 0.0}

            write_policy(new_policies)
            chosen = {name: (pol["chain_id"], pol["score"])
                      for name, pol in new_policies.items() if name != "default"}
            print(f"Updated policy for {len(chosen)} ingress node(s): {chosen}")
        else:
            print("No telemetry data yet — waiting for telemetry.py to produce latest.json")

        time.sleep(LOOP_INTERVAL_SEC)


if __name__ == "__main__":
    run_forever()