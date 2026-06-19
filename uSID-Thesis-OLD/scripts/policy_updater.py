"""
policy_updater.py — Applies selector.py's chain decisions to real SRv6/uSID
paths on the ingress PE nodes (edge1, edge2, edge3) in the uSID-lab
Containerlab topology.

WHAT THIS FILE DOES (in plain words):
  1. Reads selector.py's decision file (data/policy.json) — the same file
     telemetry.py also reads, but this script uses it for a different
     purpose: turning a chain_id into an actual kernel-level SRv6 policy
     change on the ingress edge node.
  2. For each ingress node whose chain_id changed since the last check,
     builds the REAL compressed uSID address for that chain (matching
     the format already used in bash/usid/edge1.sh, i.e.
     fcbb:3000:<node1>:<node2>:...::) and runs the route-replace command
     inside that node's container.
  3. Remembers what it last applied per node, so it only reprograms the
     kernel when the requested chain actually changed — not every cycle.

WHY COMPRESSED uSID FORMAT:
  The lab's bash scripts (edge1.sh, edge4.sh) use a single compressed
  IPv6 address to encode all uSID hops, e.g.
      fcbb:3000:4:7:6:10:100::
  rather than a comma-separated list of /48 prefixes.  This is the
  Linux kernel seg6 "segs" format for uSID / next-csid compression: the
  individual 16-bit node-ids (0004, 0007, 0006, 0010, 0100) are packed
  into a single 128-bit address.  policy_updater.py produces exactly the
  same style so the routes it writes are indistinguishable from the ones
  the startup scripts write — the difference is just WHICH compressed
  address is installed, which changes when the chain switches.

WHERE THIS FITS IN THE FULL LOOP:
    telemetry.py       measures the network          -> data/latest.json
    selector.py        decides which chain to use     -> data/policy.json
    policy_updater.py (THIS FILE) applies it           -> real
                       `ip -6 route replace ... encap seg6 ...` inside
                       the edge container
    FRR / Linux kernel on edge1/edge2/edge3 forwards traffic accordingly
    Wireshark / Grafana show the change

WHAT THIS FILE DOES *NOT* DO:
  It does not measure anything (that's telemetry.py) and it does not
  decide which chain is best (that's selector.py). It only takes a
  chain_id it's given and converts it into a real command. This keeps
  the three files independently testable: you can fake a policy.json by
  hand and prove policy_updater.py works before selector.py exists.

HOW TO ADAPT THIS TO YOUR OWN TOPOLOGY:
  You only ever need to edit the CONFIG section below:
    - LAB_NAME / INGRESS_NODES: your Containerlab lab name and the real
      container names for your ingress PE nodes.
    - CHAIN_USID_SEGS: for each chain_id, the compressed uSID IPv6
      address (as a string) to install per ingress node.
    - DESTINATIONS: which destination prefix each ingress node is
      steering via uSID encapsulation.
  Nothing below "DO NOT NEED TO EDIT" needs to change for a new topology.
"""

import json
import logging
import subprocess
import time
from pathlib import Path

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger(__name__)


# =============================================================================
#  CONFIG  —  THIS IS THE ONLY SECTION YOU SHOULD NEED TO EDIT
# =============================================================================

# Your real Containerlab lab name, as used when you ran `clab deploy`.
# Container names follow the pattern clab-<LAB_NAME>-<node-name>.
LAB_NAME = "uSID-lab"

# Map each ingress PE's logical name (used in policy.json / telemetry.py's
# TARGETS) to its real Containerlab container name.
INGRESS_NODES = {
    "edge1": f"clab-{LAB_NAME}-edge1",
    "edge2": f"clab-{LAB_NAME}-edge2",
    "edge3": f"clab-{LAB_NAME}-edge3",
}

# How to reach each ingress node's shell. "docker" runs `docker exec` on
# this container name. Switch a node to "ssh" or "local" if it isn't a
# Containerlab container.
EXEC_MODE = "docker"

# The destination prefix each ingress node steers via uSID encapsulation.
# edge1/edge2/edge3 all steer toward the server subnet behind edge4.
#   fc00:1000:1213::/64 = webserver(::10) + backup-server(::20) + cloudserver(::30)
#
# Using the /64 subnet so ONE route covers all three servers, matching
# how edge4.sh currently installs the return path (fc00:1000:1101::/64).
# If you later need per-server steering, split into /128 routes here.
DESTINATIONS = {
    "edge1": "fc00:1000:1213::/64",
    "edge2": "fc00:1000:1213::/64",
    "edge3": "fc00:1000:1213::/64",
}

# The egress interface each ingress node should encapsulate out of.
# From uSID.yml:
#   edge1:eth2 <-> ids1:eth1   (client-side SFC uplink)
#   edge2:eth2 <-> ids2:eth1   (IT-side SFC uplink)
#   edge3:eth2 <-> ids3:eth1   (R&D-side SFC uplink)
EGRESS_INTERFACES = {
    "edge1": "eth2",
    "edge2": "eth2",
    "edge3": "eth2",
}

# -----------------------------------------------------------------------
# CHAIN_USID_SEGS: the REAL compressed uSID IPv6 address for each chain,
# per ingress node.
#
# The address format matches bash/usid/edge1.sh exactly:
#   fcbb:3000 | <16-bit node-ids packed sequentially> | ::
#
# Each 16-bit field (4 hex digits) is one hop's node-id from its locator.
# The FULL locator is fcbb:3000:<node-id>::/48, but in the compressed
# container only the node-id portion is encoded (next-csid / uSID).
#
# Node-id → locator mapping (from FRR configs under configs/uSID/):
#   ids1     = 0082  (fcbb:3000:82::/48)
#   R1       = 0001  (fcbb:3000:1::/48)   — leaf, not used in chains below
#   R2       = 0002  (fcbb:3000:2::/48)   — spine (balanced path)
#   R3       = 0003  (fcbb:3000:3::/48)   — spine (security path)
#   R4       = 0004  (fcbb:3000:4::/48)   — leaf (preferred egress leaf)
#   R5       = 0005  (fcbb:3000:5::/48)   — leaf (R&D side)
#   R6       = 0006  (fcbb:3000:6::/48)   — exit leaf (toward firewall)
#   R7       = 0007  (fcbb:3000:7::/48)   — spine (performance path)
#   R8       = 0008  (fcbb:3000:8::/48)   — exit leaf (toward firewall, alt)
#   R9       = 0009  (fcbb:3000:9::/48)   — leaf (IT side)
#   edge4    = 0010  (fcbb:3000:10::/48)
#   edge4DX6 = 0100  (End.DX6 function on edge4, decap → server subnet)
#   firewall = 0077  (fcbb:3000:77::/48)
#   ids2     = 0081  (fcbb:3000:81::/48)
#   ids3     = 0083  (fcbb:3000:83::/48)
#   edge1    = 0011  (fcbb:3000:11::/48)
#   edge2    = 0012  (fcbb:3000:12::/48)
#   edge3    = 0013  (fcbb:3000:13::/48)
#
# Path explanation (matching selector.py CHAINS):
#
#   CHAIN_A — Performance (spine via R7):
#     edge1 → ids1(82) → R4(4) → R7(7) → R6(6) → firewall(77) → edge4(10:100)
#     Compressed: fcbb:3000:82:4:7:6:77:10:100::
#     Why this matches edge1.sh's existing route:  edge1.sh installs
#       fcbb:3000:4:7:6:10:100::  (skipping ids1 — that's what the selector adds).
#
#   CHAIN_B — Balanced (spine via R2):
#     edge1 → ids1(82) → R4(4) → R2(2) → R6(6) → firewall(77) → edge4(10:100)
#     Compressed: fcbb:3000:82:4:2:6:77:10:100::
#     Only the spine slot changes vs CHAIN_A: 7 → 2.
#
#   CHAIN_C — Security (spine via R3, exit via R8):
#     edge1 → ids1(82) → R4(4) → R3(3) → R8(8) → firewall(77) → edge4(10:100)
#     Compressed: fcbb:3000:82:4:3:8:77:10:100::
#     Spine slot changes to R3, exit leaf changes to R8 — two slots differ vs CHAIN_A.
#
# edge2 paths (IT side): same spine/exit logic, but first SFC hop = ids2(81)
#   instead of ids1(82), and the return End.DX6 function targets edge2(12:100).
#   edge2 connects via R9(9) → spines → R6/R8 → firewall → edge4.
#
# edge3 paths (R&D side): same pattern, first SFC hop = ids3(83), goes via R5(5).
# -----------------------------------------------------------------------
CHAIN_USID_SEGS = {
    # ------------------------------------------------------------------
    # CHAIN_A — Performance: spine R7
    # ------------------------------------------------------------------
    "CHAIN_A": {
        # edge1 → ids1(82) → R4(4) → R7(7) → R6(6) → firewall(77) → edge4(10:100)
        "edge1": "fcbb:3000:82:4:7:6:77:10:100::",

        # edge2 → ids2(81) → R9(9) → R7(7) → R6(6) → firewall(77) → edge4(10:100)
        "edge2": "fcbb:3000:81:9:7:6:77:10:100::",

        # edge3 → ids3(83) → R5(5) → R7(7) → R6(6) → firewall(77) → edge4(10:100)
        "edge3": "fcbb:3000:83:5:7:6:77:10:100::",
    },
    # ------------------------------------------------------------------
    # CHAIN_B — Balanced: spine R2  (only spine slot differs from CHAIN_A)
    # ------------------------------------------------------------------
    "CHAIN_B": {
        # edge1 → ids1(82) → R4(4) → R2(2) → R6(6) → firewall(77) → edge4(10:100)
        "edge1": "fcbb:3000:82:4:2:6:77:10:100::",

        # edge2 → ids2(81) → R9(9) → R2(2) → R6(6) → firewall(77) → edge4(10:100)
        "edge2": "fcbb:3000:81:9:2:6:77:10:100::",

        # edge3 → ids3(83) → R5(5) → R2(2) → R6(6) → firewall(77) → edge4(10:100)
        "edge3": "fcbb:3000:83:5:2:6:77:10:100::",
    },
    # ------------------------------------------------------------------
    # CHAIN_C — Security: spine R3, exit via R8 (two slots differ from CHAIN_A)
    # ------------------------------------------------------------------
    "CHAIN_C": {
        # edge1 → ids1(82) → R4(4) → R3(3) → R8(8) → firewall(77) → edge4(10:100)
        "edge1": "fcbb:3000:82:4:3:8:77:10:100::",

        # edge2 → ids2(81) → R9(9) → R3(3) → R8(8) → firewall(77) → edge4(10:100)
        "edge2": "fcbb:3000:81:9:3:8:77:10:100::",

        # edge3 → ids3(83) → R5(5) → R3(3) → R8(8) → firewall(77) → edge4(10:100)
        "edge3": "fcbb:3000:83:5:3:8:77:10:100::",
    },
}

# Where to read the policy file FROM (written by selector.py).
DATA_DIR = Path(__file__).parent / "data"
POLICY_FILE = DATA_DIR / "policy.json"

# Where to remember what was last applied, so we don't reprogram routes
# that haven't actually changed.
STATE_FILE = DATA_DIR / "policy_updater_state.json"

# How often to check policy.json for changes.
LOOP_INTERVAL_SEC = 5

# Set this to True to print commands without actually running them —
# useful for a first dry run before you trust this against a real lab.
DRY_RUN = False

# =============================================================================
#  DO NOT NEED TO EDIT BELOW THIS LINE
#  (Generic engine — reads CONFIG above and does the work for any topology)
# =============================================================================

DATA_DIR.mkdir(exist_ok=True)


def load_policy() -> dict:
    """Reads policy.json. Returns {} if missing or broken (never crashes)."""
    if not POLICY_FILE.exists():
        return {}
    try:
        with open(POLICY_FILE) as f:
            return json.load(f)
    except (json.JSONDecodeError, OSError) as e:
        log.warning("could not read policy file %s: %s", POLICY_FILE, e)
        return {}


def load_last_applied() -> dict:
    """Reads which chain_id was last applied to each node, from STATE_FILE."""
    if not STATE_FILE.exists():
        return {}
    try:
        with open(STATE_FILE) as f:
            return json.load(f)
    except (json.JSONDecodeError, OSError):
        return {}


def save_last_applied(state: dict):
    """Saves the last-applied chain_id per node, safely (temp + rename)."""
    tmp = STATE_FILE.with_suffix(".tmp")
    with open(tmp, "w") as f:
        json.dump(state, f, indent=2)
    tmp.replace(STATE_FILE)


def build_command(node_name: str, chain_id: str) -> list | None:
    """
    Builds the real Linux command that installs an SRv6 encapsulation
    route on this ingress node using the compressed uSID format.

    Uses `route replace` (not `add`) so re-running it for a chain switch
    overwrites the previous route instead of erroring on a duplicate —
    this single command IS the network programmability action: it's
    exactly what changes when the selector switches chains.

    Returns None if the node+chain combination has no SID defined
    (a CONFIG gap, not a transient failure).
    """
    chain_segs = CHAIN_USID_SEGS.get(chain_id)
    if chain_segs is None:
        log.error("unknown chain_id '%s' — check CHAIN_USID_SEGS in CONFIG", chain_id)
        return None

    compressed_sid = chain_segs.get(node_name)
    if not compressed_sid:
        log.error("no compressed uSID defined for node '%s' under chain '%s' — check CONFIG",
                  node_name, chain_id)
        return None

    destination = DESTINATIONS.get(node_name)
    if not destination:
        log.error("missing DESTINATIONS entry for node '%s' — check CONFIG", node_name)
        return None

    interface = EGRESS_INTERFACES.get(node_name)
    if not interface:
        log.error("missing EGRESS_INTERFACES entry for node '%s' — check CONFIG", node_name)
        return None

    return [
        "ip", "-6", "route", "replace", destination,
        "encap", "seg6", "mode", "encap", "segs", compressed_sid,
        "dev", interface,
    ]


def run_on_node(node_name: str, command: list) -> bool:
    """
    Runs `command` inside the given ingress node's container (or via SSH
    / locally, depending on EXEC_MODE). Returns True on success, False
    on failure — never raises, so one bad node doesn't stop the others.
    """
    if EXEC_MODE == "docker":
        container = INGRESS_NODES.get(node_name)
        if container is None:
            log.error("no container mapping for node '%s' — check INGRESS_NODES", node_name)
            return False
        full_cmd = ["docker", "exec", container] + command
    elif EXEC_MODE == "local":
        full_cmd = command
    elif EXEC_MODE == "ssh":
        log.error("EXEC_MODE 'ssh' selected but no ssh_target configured for %s", node_name)
        return False
    else:
        log.error("unknown EXEC_MODE '%s'", EXEC_MODE)
        return False

    if DRY_RUN:
        log.info("[DRY RUN] would run: %s", " ".join(full_cmd))
        return True

    try:
        result = subprocess.run(full_cmd, capture_output=True, text=True, timeout=15)
        if result.returncode != 0:
            log.error("command failed on %s: %s\nstderr: %s",
                       node_name, " ".join(full_cmd), result.stderr.strip())
            return False
        log.info("applied on %s: %s", node_name, " ".join(command))
        return True
    except subprocess.TimeoutExpired:
        log.error("command timed out on %s: %s", node_name, " ".join(full_cmd))
        return False
    except FileNotFoundError as e:
        log.error("exec tool not found for node %s (%s): %s", node_name, EXEC_MODE, e)
        return False


def apply_policy_to_node(node_name: str, chain_id: str) -> bool:
    """
    Looks up the compressed uSID for this node+chain combination and
    applies it via the appropriate command. Returns False (and logs
    clearly) if this node has no SID defined for the requested chain.
    """
    command = build_command(node_name, chain_id)
    if command is None:
        return False
    return run_on_node(node_name, command)


def apply_changed_policies():
    """
    One full cycle: reads policy.json, compares each ingress node's
    requested chain_id against what was last applied, and only runs a
    command for nodes whose chain_id actually changed. Updates
    STATE_FILE afterward.
    """
    all_policies = load_policy()
    last_applied = load_last_applied()
    new_state = dict(last_applied)  # carry forward unchanged entries

    for node_name in INGRESS_NODES:
        policy = all_policies.get(node_name) or all_policies.get("default")
        if policy is None:
            log.warning("no policy entry (and no default) for node %s — skipping", node_name)
            continue

        requested_chain = policy.get("chain_id")
        if requested_chain is None:
            log.warning("policy entry for %s has no chain_id — skipping", node_name)
            continue

        previous_chain = last_applied.get(node_name)
        if requested_chain == previous_chain:
            continue  # nothing to do, already applied

        log.info("node %s: chain change detected (%s -> %s)", node_name, previous_chain, requested_chain)
        success = apply_policy_to_node(node_name, requested_chain)
        if success:
            new_state[node_name] = requested_chain
        # on failure we deliberately do NOT update new_state[node_name], so
        # the next cycle retries the same change instead of silently giving up

    save_last_applied(new_state)


def run_forever():
    log.info("Watching policy file: %s", POLICY_FILE)
    log.info("Managing ingress node(s): %s", list(INGRESS_NODES.keys()))
    if DRY_RUN:
        log.info("DRY_RUN is enabled — no real commands will be executed")

    try:
        while True:
            apply_changed_policies()
            time.sleep(LOOP_INTERVAL_SEC)
    except KeyboardInterrupt:
        log.info("Stopped by user.")


if __name__ == "__main__":
    run_forever()