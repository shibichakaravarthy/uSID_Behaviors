"""
link_telemetry.py — Real per-link telemetry from container interfaces.

Problem this solves:
  The previous approach assigned node_B.rtt_ms to every link (A,B), so
  links ids1→R1 and R1→R7 received identical metrics (both use R7's RTT).
  An examiner may ask: "How do you know R1-R7 is congested rather than R7-R6?"

This module answers that by:
  1. Reading per-interface TX/RX byte counters via `ip -s link show <iface>`
     from each container, then differencing over time to get per-interface
     utilization rates (bytes/sec → % of link capacity).
  2. Pinging the directly connected neighbor's link address for RTT/loss,
     so each (A,B) link gets the RTT of the A→B hop specifically.

The INTERFACE_MAP below maps each undirected topology link to:
  (container_name, interface_on_A, link_capacity_bps, neighbor_link_ipv6)

Adjust interface names and link addresses to match your actual topology if
containerlab allocates them differently. Run:
  docker exec clab-uSID-lab-R1 ip -6 addr
to find the actual link addresses.

Collection method is printed in the output as "per_link" or "node_proxy"
so the thesis clearly states which method was used for each link.
"""

import json
import logging
import re
import subprocess
import time
from pathlib import Path
from typing import Dict, Tuple

log = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Interface Map — maps (node_a, node_b) to collection parameters
# ---------------------------------------------------------------------------
# Format: (node_a, node_b) → {
#   "container":     clab container name of node_a
#   "iface":         interface on node_a that connects to node_b
#   "capacity_bps":  nominal link capacity (1 Gbps default for containerlab)
#   "neighbor_ip6":  link-local or assigned IPv6 of node_b on this link
#                    (used for per-hop RTT ping from node_a)
# }
#
# Note: containerlab assigns interfaces in the order links appear in the YAML.
# eth0 is always the management interface; data interfaces start at eth1.
# Verify with: docker exec clab-uSID-lab-<node> ip addr show

CONTAINER_PREFIX = "clab-uSID-lab"

INTERFACE_MAP: Dict[Tuple[str, str], dict] = {
    # ── edge1 ──────────────────────────────────────────────────────────────
    # edge1:eth2 ↔ ids1:eth1  (link subnet fc00:1000:f2a1::/64)
    ("edge1", "ids1"):    {"container": f"{CONTAINER_PREFIX}-edge1",
                           "iface": "eth2", "capacity_bps": 1_000_000_000,
                           "neighbor_ip6": "fc00:1000:f2a1::2"},
    # ── ids1 ───────────────────────────────────────────────────────────────
    # ids1:eth2 ↔ R1:eth1  (link subnet fc00:1000:f2a2::/64)
    ("ids1", "R1"):       {"container": f"{CONTAINER_PREFIX}-ids1",
                           "iface": "eth2", "capacity_bps": 1_000_000_000,
                           "neighbor_ip6": "fc00:1000:f2a2::2"},
    # ids1:eth3 ↔ R4:eth1  (link subnet fc00:1000:f2a3::/64)
    ("ids1", "R4"):       {"container": f"{CONTAINER_PREFIX}-ids1",
                           "iface": "eth3", "capacity_bps": 1_000_000_000,
                           "neighbor_ip6": "fc00:1000:f2a3::2"},
    # ── R1 ─────────────────────────────────────────────────────────────────
    # R1:eth4 ↔ R7:eth1  (link subnet fc00:1000:208::/64)
    ("R1", "R7"):         {"container": f"{CONTAINER_PREFIX}-R1",
                           "iface": "eth4", "capacity_bps": 1_000_000_000,
                           "neighbor_ip6": "fc00:1000:208::2"},
    # R1:eth2 ↔ R2:eth1  (link subnet fc00:1000:203::/64)
    ("R1", "R2"):         {"container": f"{CONTAINER_PREFIX}-R1",
                           "iface": "eth2", "capacity_bps": 1_000_000_000,
                           "neighbor_ip6": "fc00:1000:203::2"},
    # R1:eth3 ↔ R3:eth1  (link subnet fc00:1000:204::/64)
    ("R1", "R3"):         {"container": f"{CONTAINER_PREFIX}-R1",
                           "iface": "eth3", "capacity_bps": 1_000_000_000,
                           "neighbor_ip6": "fc00:1000:204::2"},
    # ── R4 ─────────────────────────────────────────────────────────────────
    # R4:eth4 ↔ R7:eth2  (link subnet fc00:1000:508::/64)
    ("R4", "R7"):         {"container": f"{CONTAINER_PREFIX}-R4",
                           "iface": "eth4", "capacity_bps": 1_000_000_000,
                           "neighbor_ip6": "fc00:1000:508::2"},
    # R4:eth2 ↔ R2:eth2  (link subnet fc00:1000:503::/64)
    ("R4", "R2"):         {"container": f"{CONTAINER_PREFIX}-R4",
                           "iface": "eth2", "capacity_bps": 1_000_000_000,
                           "neighbor_ip6": "fc00:1000:503::2"},
    # R4:eth3 ↔ R3:eth2  (link subnet fc00:1000:504::/64)
    ("R4", "R3"):         {"container": f"{CONTAINER_PREFIX}-R4",
                           "iface": "eth3", "capacity_bps": 1_000_000_000,
                           "neighbor_ip6": "fc00:1000:504::2"},
    # ── R7 (spine) ─────────────────────────────────────────────────────────
    # R7:eth4 ↔ R6:eth3  (link subnet fc00:1000:807::/64)
    ("R7", "R6"):         {"container": f"{CONTAINER_PREFIX}-R7",
                           "iface": "eth4", "capacity_bps": 1_000_000_000,
                           "neighbor_ip6": "fc00:1000:807::2"},
    # R7:eth5 ↔ R8:eth3  (link subnet fc00:1000:809::/64)
    ("R7", "R8"):         {"container": f"{CONTAINER_PREFIX}-R7",
                           "iface": "eth5", "capacity_bps": 1_000_000_000,
                           "neighbor_ip6": "fc00:1000:809::2"},
    # ── R2 (spine, normal SID) ─────────────────────────────────────────────
    # R2:eth4 ↔ R6:eth1  (link subnet fc00:1000:307::/64)
    ("R2", "R6"):         {"container": f"{CONTAINER_PREFIX}-R2",
                           "iface": "eth4", "capacity_bps": 1_000_000_000,
                           "neighbor_ip6": "fc00:1000:307::2"},
    # R2:eth5 ↔ R8:eth1  (link subnet fc00:1000:309::/64)
    ("R2", "R8"):         {"container": f"{CONTAINER_PREFIX}-R2",
                           "iface": "eth5", "capacity_bps": 1_000_000_000,
                           "neighbor_ip6": "fc00:1000:309::2"},
    # ── R3 (spine, normal SID) ─────────────────────────────────────────────
    # R3:eth4 ↔ R6:eth2  (link subnet fc00:1000:407::/64)
    ("R3", "R6"):         {"container": f"{CONTAINER_PREFIX}-R3",
                           "iface": "eth4", "capacity_bps": 1_000_000_000,
                           "neighbor_ip6": "fc00:1000:407::2"},
    # R3:eth5 ↔ R8:eth2  (link subnet fc00:1000:409::/64)
    ("R3", "R8"):         {"container": f"{CONTAINER_PREFIX}-R3",
                           "iface": "eth5", "capacity_bps": 1_000_000_000,
                           "neighbor_ip6": "fc00:1000:409::2"},
    # ── R6 → firewall ──────────────────────────────────────────────────────
    # R6:eth4 ↔ firewall:eth1  (link subnet fc00:1000:f1a1::/64)
    ("R6", "firewall"):   {"container": f"{CONTAINER_PREFIX}-R6",
                           "iface": "eth4", "capacity_bps": 1_000_000_000,
                           "neighbor_ip6": "fc00:1000:f1a1::1"},
    # R8:eth4 ↔ firewall:eth2  (link subnet fc00:1000:f1a2::/64)
    ("R8", "firewall"):   {"container": f"{CONTAINER_PREFIX}-R8",
                           "iface": "eth4", "capacity_bps": 1_000_000_000,
                           "neighbor_ip6": "fc00:1000:f1a2::1"},
    # ── firewall → edge4 ───────────────────────────────────────────────────
    # firewall:eth3 ↔ edge4:eth1
    # NOTE: FW:eth3 is configured as fc00:1000:f1a3::1/64, but edge4:eth1
    # is configured as fc00:1000:1d51::2/64 — different subnets.
    # IS-IS adjacency uses link-local (fe80); per-link ping uses edge4's
    # assigned address. Direct /64 reachability requires this FRR mismatch
    # to be resolved. In the meantime, edge4's loopback (fc00:1000:10::1)
    # is reachable via IS-IS routing for connectivity validation.
    ("firewall", "edge4"):{"container": f"{CONTAINER_PREFIX}-firewall",
                           "iface": "eth3", "capacity_bps": 1_000_000_000,
                           "neighbor_ip6": "fc00:1000:1d51::2"},
    # ── edge2 / ids2 / R9 ──────────────────────────────────────────────────
    # edge2:eth2 ↔ ids2:eth1  (link subnet fc00:1000:2d81::/64)
    ("edge2", "ids2"):    {"container": f"{CONTAINER_PREFIX}-edge2",
                           "iface": "eth2", "capacity_bps": 1_000_000_000,
                           "neighbor_ip6": "fc00:1000:2d81::2"},
    # ids2:eth2 ↔ R9:eth4  (link subnet fc00:1000:9d81::/64)
    ("ids2", "R9"):       {"container": f"{CONTAINER_PREFIX}-ids2",
                           "iface": "eth2", "capacity_bps": 1_000_000_000,
                           "neighbor_ip6": "fc00:1000:9d81::1"},
    # R9:eth3 ↔ R7:eth6  (link subnet fc00:1000:810::/64)
    ("R9", "R7"):         {"container": f"{CONTAINER_PREFIX}-R9",
                           "iface": "eth3", "capacity_bps": 1_000_000_000,
                           "neighbor_ip6": "fc00:1000:810::1"},
    # R9:eth1 ↔ R2:eth6  (link subnet fc00:1000:310::/64)
    ("R9", "R2"):         {"container": f"{CONTAINER_PREFIX}-R9",
                           "iface": "eth1", "capacity_bps": 1_000_000_000,
                           "neighbor_ip6": "fc00:1000:310::1"},
    # R9:eth2 ↔ R3:eth6  (link subnet fc00:1000:410::/64)
    ("R9", "R3"):         {"container": f"{CONTAINER_PREFIX}-R9",
                           "iface": "eth2", "capacity_bps": 1_000_000_000,
                           "neighbor_ip6": "fc00:1000:410::1"},
    # ── edge3 / ids3 / R5 ──────────────────────────────────────────────────
    # edge3:eth2 ↔ ids3:eth1  (link subnet fc00:1000:3d83::/64)
    ("edge3", "ids3"):    {"container": f"{CONTAINER_PREFIX}-edge3",
                           "iface": "eth2", "capacity_bps": 1_000_000_000,
                           "neighbor_ip6": "fc00:1000:3d83::2"},
    # ids3:eth2 ↔ R5:eth4  (link subnet fc00:1000:5d83::/64)
    ("ids3", "R5"):       {"container": f"{CONTAINER_PREFIX}-ids3",
                           "iface": "eth2", "capacity_bps": 1_000_000_000,
                           "neighbor_ip6": "fc00:1000:5d83::1"},
    # R5:eth3 ↔ R7:eth3  (link subnet fc00:1000:806::/64)
    ("R5", "R7"):         {"container": f"{CONTAINER_PREFIX}-R5",
                           "iface": "eth3", "capacity_bps": 1_000_000_000,
                           "neighbor_ip6": "fc00:1000:806::1"},
    # R5:eth1 ↔ R2:eth3  (link subnet fc00:1000:306::/64)
    ("R5", "R2"):         {"container": f"{CONTAINER_PREFIX}-R5",
                           "iface": "eth1", "capacity_bps": 1_000_000_000,
                           "neighbor_ip6": "fc00:1000:306::1"},
    # R5:eth2 ↔ R3:eth3  (link subnet fc00:1000:406::/64)
    ("R5", "R3"):         {"container": f"{CONTAINER_PREFIX}-R5",
                           "iface": "eth2", "capacity_bps": 1_000_000_000,
                           "neighbor_ip6": "fc00:1000:406::1"},
}

# ---------------------------------------------------------------------------
# State for byte-rate computation (requires two readings)
# ---------------------------------------------------------------------------
_last_bytes: Dict[Tuple[str, str], Tuple[int, float]] = {}   # (bytes, timestamp)


# ---------------------------------------------------------------------------
# Per-interface byte counter collection
# ---------------------------------------------------------------------------

def _get_interface_bytes(container: str, iface: str) -> int | None:
    """
    Read TX bytes for `iface` from `container` using ip -s link.
    Returns None if docker exec fails or output cannot be parsed.
    """
    try:
        result = subprocess.run(
            ["docker", "exec", container, "ip", "-s", "link", "show", iface],
            capture_output=True, text=True, timeout=5
        )
        if result.returncode != 0:
            return None
        # ip -s link output: "TX: bytes  packets  errors  dropped ..."
        # The TX line follows "    TX:" header on the next line.
        lines = result.stdout.splitlines()
        for i, line in enumerate(lines):
            if "TX:" in line and i + 1 < len(lines):
                parts = lines[i + 1].split()
                if parts:
                    return int(parts[0])
    except (subprocess.TimeoutExpired, FileNotFoundError, ValueError):
        pass
    return None


def _compute_utilization(link_key: tuple, current_bytes: int,
                         capacity_bps: int) -> float:
    """
    Compute utilization % from byte-counter delta over elapsed time.
    First call returns 0.0 (no previous reading to diff against).
    """
    now = time.monotonic()
    if link_key in _last_bytes:
        prev_bytes, prev_time = _last_bytes[link_key]
        elapsed = now - prev_time
        if elapsed > 0 and current_bytes >= prev_bytes:
            bps = (current_bytes - prev_bytes) * 8 / elapsed
            util = min(100.0, bps / capacity_bps * 100)
            _last_bytes[link_key] = (current_bytes, now)
            return round(util, 2)
    _last_bytes[link_key] = (current_bytes, now)
    return 0.0


# ---------------------------------------------------------------------------
# Per-neighbor RTT/loss via ping6
# ---------------------------------------------------------------------------

def _ping6_neighbor(container: str, neighbor_ip6: str,
                    count: int = 5) -> dict:
    """
    Ping neighbor_ip6 from inside container with `count` packets.
    Returns {'rtt_ms': float, 'loss_pct': float, 'jitter_ms': float}.
    Falls back to worst-case on failure.
    """
    worst = {"rtt_ms": 9999.0, "loss_pct": 100.0, "jitter_ms": 9999.0}
    try:
        result = subprocess.run(
            ["docker", "exec", container,
             "ping6", "-c", str(count), "-W", "1", neighbor_ip6],
            capture_output=True, text=True, timeout=count + 5
        )
        output = result.stdout + result.stderr
        # Parse loss
        loss_m = re.search(r"(\d+(?:\.\d+)?)% packet loss", output)
        loss = float(loss_m.group(1)) if loss_m else 100.0

        # Parse RTT: rtt min/avg/max/mdev = a/b/c/d ms
        rtt_m = re.search(r"rtt min/avg/max/mdev = [\d.]+/([\d.]+)/[\d.]+/([\d.]+)", output)
        if rtt_m:
            return {
                "rtt_ms":   float(rtt_m.group(1)),
                "loss_pct": loss,
                "jitter_ms": float(rtt_m.group(2)),
            }
        return {**worst, "loss_pct": loss}
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return worst


# ---------------------------------------------------------------------------
# Public API: collect_link_telemetry()
# ---------------------------------------------------------------------------

def collect_link_telemetry(timeout_sec: int = 8) -> dict:
    """
    Collect per-link telemetry from all links in INTERFACE_MAP.

    For each link (A, B):
      - utilization: from ip -s link TX bytes on the A-side interface
      - delay / loss / jitter: from ping6 A→B_link_address

    Returns a dict keyed by (a, b) tuples, same format expected by
    usid_synthesizer.run_synthesis().

    Links where collection fails fall back to a "node proxy" warning.
    The 'collection_method' field in each entry documents provenance.
    """
    link_tel = {}

    for (a, b), cfg in INTERFACE_MAP.items():
        container = cfg["container"]
        iface     = cfg["iface"]
        cap       = cfg.get("capacity_bps", 1_000_000_000)
        neighbor  = cfg.get("neighbor_ip6", "")

        # Utilization from interface byte rate
        tx_bytes = _get_interface_bytes(container, iface)
        util = _compute_utilization((a, b), tx_bytes, cap) if tx_bytes is not None else 0.0

        # RTT/loss from ping6 to directly-connected neighbor
        if neighbor:
            ping_result = _ping6_neighbor(container, neighbor, count=3)
            rtt    = ping_result["rtt_ms"]
            loss   = ping_result["loss_pct"]
            jitter = ping_result["jitter_ms"]
            method = "per_link"
        else:
            rtt    = 9999.0
            loss   = 0.0
            jitter = 0.0
            method = "node_proxy_fallback"

        # Failure detection: treat loss=100% as link-down (infinite cost)
        if loss >= 99.9:
            rtt    = 9999.0
            jitter = 9999.0
            method = "link_down"
            log.warning("Link %s→%s appears DOWN (100%% packet loss)", a, b)

        link_tel[(a, b)] = {
            "delay":             rtt,
            "loss":              loss,
            "util":              util,
            "jitter":            jitter,
            "collection_method": method,
        }

    log.debug("Collected %d link telemetry entries (%d per_link, %d fallback)",
              len(link_tel),
              sum(1 for v in link_tel.values() if v["collection_method"] == "per_link"),
              sum(1 for v in link_tel.values() if "fallback" in v["collection_method"]))

    return link_tel


# ---------------------------------------------------------------------------
# Locator budget statistics
# ---------------------------------------------------------------------------

def compute_locator_budget(deployment_policy: dict) -> dict:
    """
    Compute locator budget statistics from the deployment policy.

    In SRv6 networks, IS-IS can advertise a limited number of locator prefixes
    per router (protocol/vendor dependent, typically 8-16 per node in FRR).
    Using uSID (which shares a single /32 block) consumes only one locator
    entry regardless of how many node-IDs are packed into containers, while
    each normal-SID node requires its own distinct locator advertisement.

    This is the locator_budget argument that the thesis can cite:
      DP optimization → fewer normal-SID locators → more IS-IS headroom.
    """
    usid_nodes   = [n for n, dp in deployment_policy.items() if dp.get("sid_type") == "usid"]
    normal_nodes = [n for n, dp in deployment_policy.items() if dp.get("sid_type") == "normal"]

    # uSID: all node-IDs share one /32 block → 1 locator in IS-IS
    # Normal SID: each requires its own /48 locator advertisement
    usid_locators   = 1 if usid_nodes else 0
    normal_locators = len(normal_nodes)
    total_locators  = usid_locators + normal_locators

    # Compare against an all-normal-SID baseline
    all_normal_locators = len(usid_nodes) + len(normal_nodes)
    locator_saving = all_normal_locators - total_locators
    saving_pct = round(locator_saving / all_normal_locators * 100, 1) if all_normal_locators > 0 else 0.0

    return {
        "usid_nodes":          usid_nodes,
        "normal_sid_nodes":    normal_nodes,
        "usid_locator_count":  usid_locators,
        "normal_locator_count":normal_locators,
        "total_locators_used": total_locators,
        "all_normal_baseline": all_normal_locators,
        "locator_saving":      locator_saving,
        "locator_saving_pct":  saving_pct,
        "note": (
            f"DP optimization: {len(usid_nodes)} nodes share 1 uSID /32 locator; "
            f"{len(normal_nodes)} normal-SID nodes each need their own /48. "
            f"Saves {locator_saving} IS-IS locator advertisements vs. all-normal-SID baseline."
        ),
    }


if __name__ == "__main__":
    logging.basicConfig(level=logging.DEBUG,
                        format="%(asctime)s %(levelname)s %(message)s")
    import sys
    sys.path.insert(0, str(Path(__file__).parent))
    from usid_synthesizer import DEPLOYMENT_POLICY

    print("=== Locator Budget ===")
    budget = compute_locator_budget(DEPLOYMENT_POLICY)
    print(json.dumps(budget, indent=2))
    print()
    print("=== Collecting per-link telemetry (requires running containers) ===")
    tel = collect_link_telemetry()
    for link, m in tel.items():
        print(f"  {link[0]}→{link[1]}: delay={m['delay']:.1f}ms "
              f"loss={m['loss']:.1f}% util={m['util']:.1f}% [{m['collection_method']}]")
