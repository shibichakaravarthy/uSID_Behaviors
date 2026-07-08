#!/usr/bin/env python3
"""
apply_fiber_model.py — Compute and apply fiber-optic link impairments
=====================================================================

Reads the `fiber_model` section from uSID.yml and applies physically-
derived tc impairments to every data-plane link in the running
containerlab topology.

tc qdisc stack (per interface), egress only:

    netem (root)  — propagation delay, jitter, packet loss

Bandwidth rate-limiting (tbf) is intentionally omitted so that
containerlab's virtual links run at wire speed and only fiber impairments
(delay, jitter, loss) are modeled.

Modeling decisions
------------------
* L2 switches (sw1–sw2) are pure Linux bridges with no IP and no
  meaningful egress qdisc. They are never shaped; every switch port's
  peer is a host or CE router we can shape directly.
* Access links that traverse a bridge are modeled UNIDIRECTIONALLY on
  the non-switch endpoint's egress. The sub-0.1 ms directional
  asymmetry this introduces is negligible relative to the 2–40 ms core
  path differentiation under study.
* Router-to-router transit links are shaped on BOTH ends' egress, so
  each direction is covered by the sending router's outbound qdisc.

Usage:
    python3 apply_fiber_model.py              # apply to running lab
    python3 apply_fiber_model.py --dry-run    # preview computed values
    python3 apply_fiber_model.py --reset      # remove all qdiscs
    python3 apply_fiber_model.py --verify     # show installed qdiscs
"""

import argparse
import logging
import subprocess
import sys
from pathlib import Path

import yaml

# ── Paths ──────────────────────────────────────────────────────────────────
SCRIPT_DIR = Path(__file__).resolve().parent
TOPOLOGY_FILE = SCRIPT_DIR / "uSID.yml"

LAB_NAME = "uSID-lab"

# Pure L2 bridge nodes (alpine + br0). Never shaped — their peer endpoint
# is always a host or CE router with a shapeable egress interface.
SWITCH_NODES = {"sw1", "sw2", "sw3", "sw4"}

# ── Logging ────────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
)
log = logging.getLogger("fiber_model")

# ── Colors ─────────────────────────────────────────────────────────────────
GREEN = "\033[0;32m"
YELLOW = "\033[1;33m"
RED = "\033[0;31m"
CYAN = "\033[0;36m"
BOLD = "\033[1m"
NC = "\033[0m"


def is_switch(node):
    """True if the node is a pure L2 bridge that must never be shaped."""
    return node in SWITCH_NODES


# ============================================================================
# Fiber model loader (from uSID.yml → fiber_model section)
# ============================================================================

def load_fiber_model(path=TOPOLOGY_FILE):
    """Load the fiber_model section from the topology YAML (any document)."""
    with open(path, encoding="utf-8") as f:
        docs = [d for d in yaml.safe_load_all(f) if d]

    full = next((d for d in docs if "fiber_model" in d), {})
    db = full.get("fiber_model", {})
    if not db:
        log.error("No 'fiber_model' section found in %s", path)
        sys.exit(1)

    defaults = db.get("defaults", {})
    profiles = db.get("quality_profiles", {})
    links = db.get("links", [])

    if not links:
        log.error("No links found in %s", path)
        sys.exit(1)

    return defaults, profiles, links


# ============================================================================
# Impairment calculator — physics-based
# ============================================================================

def compute_impairments(link, defaults, profiles):
    """
    Compute tc parameters for a single link from its physical properties.

    Returns dict:
        {
            "delay_ms":   float,    # one-way propagation delay
            "jitter_ms":  float,    # standard deviation of delay
            "loss_pct":   float,    # packet loss percentage
            "limit_pkts": int,      # netem backlog limit
            "quality":    str,
        }
    """
    distance_km = link["distance_km"]
    tier = link["tier"]
    quality = link.get("quality", "normal")

    us_per_km = defaults.get("propagation_us_per_km", 4.9)
    profile = profiles.get(quality, profiles["normal"])

    # ── Propagation delay ──
    delay_us = distance_km * us_per_km          # one-way delay in µs
    delay_ms = delay_us / 1000.0                # convert to ms

    # ── Jitter ──
    jitter_factor = profile.get("jitter_factor", 0.05)
    jitter_ms = delay_ms * jitter_factor

    # ── Packet loss ──
    loss_multiplier = profile.get("loss_multiplier", 1.0)
    base_loss = 0.01 * distance_km / 50.0       # user-approved formula
    loss_pct = base_loss * loss_multiplier

    # ── netem backlog limit ──
    # Fixed at 10 000 packets — large enough to avoid silent drops in the
    # absence of rate limiting while keeping memory usage bounded.
    limit_pkts = 10000

    return {
        "delay_ms":   round(delay_ms, 4),
        "jitter_ms":  round(jitter_ms, 4),
        "loss_pct":   round(loss_pct, 6),
        "limit_pkts": limit_pkts,
        "quality":    quality,
    }


# ============================================================================
# Docker helpers
# ============================================================================

def container_name(node):
    return f"clab-{LAB_NAME}-{node}"


def is_container_running(node):
    """Check if a containerlab node is running."""
    try:
        r = subprocess.run(
            ["docker", "ps", "--filter", f"name=^/{container_name(node)}$", "-q"],
            capture_output=True, text=True, timeout=5,
        )
        return bool(r.stdout.strip())
    except Exception:
        return False


def exec_in(node, cmd):
    """Execute a shell command inside a container."""
    return subprocess.run(
        ["docker", "exec", "-u", "root", container_name(node), "sh", "-c", cmd],
        capture_output=True, text=True, timeout=10,
    )


def exec_tc(node, cmd):
    """Run a tc command inside the container.

    Every node we ever shape — netshoot hosts and FRR routers/CEs —
    ships iproute2. Switches are excluded by the callers, so there is no
    namespace-entry fallback to maintain.
    """
    return exec_in(node, cmd)


# ============================================================================
# tc application
# ============================================================================

def reset_qdisc(node, iface):
    """Remove all qdiscs from an interface."""
    exec_tc(node, f"tc qdisc del dev {iface} root 2>/dev/null || true")


def apply_tc(node, iface, imp, dry_run=False):
    """Apply netem (delay/jitter/loss) to one interface (egress, root qdisc)."""
    delay_str = f"{imp['delay_ms']}ms"
    jitter_str = f"{imp['jitter_ms']}ms"
    loss_str = f"{imp['loss_pct']}%"
    limit_str = str(imp["limit_pkts"])

    cmds = [
        f"tc qdisc del dev {iface} root 2>/dev/null || true",
        (
            f"tc qdisc add dev {iface} root netem "
            f"delay {delay_str} {jitter_str} distribution normal "
            f"loss {loss_str} limit {limit_str}"
        ),
    ]

    if dry_run:
        for c in cmds:
            print(f"  {CYAN}[dry-run]{NC} docker exec {container_name(node)} sh -c \"{c}\"")
        return True

    for cmd in cmds:
        r = exec_tc(node, cmd)
        if r.returncode != 0:
            log.error("%s::%s failed: %s", node, iface, r.stderr.strip())
            return False

    return True


def show_qdisc(node, iface):
    """Print installed qdiscs for verification."""
    r = exec_tc(node, f"tc qdisc show dev {iface}")
    print(f"  {node}::{iface}: {r.stdout.strip()}")


# ============================================================================
# Main orchestration
# ============================================================================

def parse_endpoint(ep):
    """Split 'node:ethX' → (node, interface)."""
    parts = ep.split(":", 1)
    if len(parts) != 2:
        raise ValueError(f"Malformed endpoint: '{ep}'")
    return parts[0], parts[1]


def shaped_endpoints(link):
    """
    Decide which endpoints of a link actually get a qdisc.

    * Access link through a bridge → shape only the non-switch endpoint
      (egress-only, documented unidirectional simplification).
    * Router ↔ router transit → shape both ends' egress.
    * Two-switch link → none (logged by caller).

    Returns a list of (node, iface) tuples (possibly empty).
    """
    eps = link["endpoints"]
    node_a, iface_a = parse_endpoint(eps[0])
    node_b, iface_b = parse_endpoint(eps[1])

    a_sw, b_sw = is_switch(node_a), is_switch(node_b)

    if a_sw and b_sw:
        return []
    if a_sw:
        return [(node_b, iface_b)]
    if b_sw:
        return [(node_a, iface_a)]
    return [(node_a, iface_a), (node_b, iface_b)]


def run_apply(dry_run=False):
    """Apply fiber model impairments to all links."""
    defaults, profiles, links = load_fiber_model()

    print()
    print(f"{BOLD}{'=' * 60}{NC}")
    print(f"{BOLD}  Fiber-Optic Link Model — {'DRY RUN' if dry_run else 'APPLYING'}{NC}")
    print(f"{BOLD}{'=' * 60}{NC}")
    print()

    # Header for the summary table
    print(f"  {'Link':<35} {'Dist':>6} {'Delay':>8} {'Jitter':>8} {'Loss':>9} {'Quality':<10}")
    print(f"  {'─' * 35} {'─' * 6} {'─' * 8} {'─' * 8} {'─' * 9} {'─' * 10}")

    applied = 0
    skipped = 0

    for link in links:
        eps = link["endpoints"]
        node_a, iface_a = parse_endpoint(eps[0])
        node_b, iface_b = parse_endpoint(eps[1])

        imp = compute_impairments(link, defaults, profiles)

        # Summary line
        link_label = f"{node_a}:{iface_a} ↔ {node_b}:{iface_b}"
        print(
            f"  {link_label:<35} "
            f"{link['distance_km']:>5}km "
            f"{imp['delay_ms']:>6.3f}ms "
            f"{imp['jitter_ms']:>6.4f}ms "
            f"{imp['loss_pct']:>8.5f}% "
            f"{imp['quality']:<10}"
        )

        targets = shaped_endpoints(link)
        if not targets:
            log.warning("link %s has two switch ends — skipping", eps)
            skipped += 1
            continue

        for node, iface in targets:
            if not dry_run and not is_container_running(node):
                log.warning("%s not running — skipping", node)
                skipped += 1
                continue

            if apply_tc(node, iface, imp, dry_run=dry_run):
                applied += 1
            else:
                skipped += 1

    print()
    print(f"{BOLD}{'=' * 60}{NC}")
    action = "Would apply" if dry_run else "Applied"
    print(f"  {GREEN}{action}{NC}: {applied} interface qdiscs")
    if skipped:
        print(f"  {YELLOW}Skipped{NC}: {skipped}")
    print(f"{BOLD}{'=' * 60}{NC}")
    print()


def _shaped_pairs(links):
    """Unique (node, iface) pairs that the apply path would actually shape."""
    seen = set()
    for link in links:
        for node, iface in shaped_endpoints(link):
            seen.add((node, iface))
    return seen


def run_reset():
    """Remove all qdiscs from the interfaces that apply would shape."""
    _, _, links = load_fiber_model()
    seen = _shaped_pairs(links)

    print(f"\n{BOLD}Resetting qdiscs...{NC}")
    for node, iface in sorted(seen):
        if is_container_running(node):
            reset_qdisc(node, iface)
            print(f"  {GREEN}✓{NC} {node}::{iface}")
        else:
            print(f"  {YELLOW}⊘{NC} {node} not running")

    print(f"\n{GREEN}Done.{NC}\n")


def run_verify():
    """Show installed qdiscs on the interfaces that apply would shape."""
    _, _, links = load_fiber_model()
    seen = _shaped_pairs(links)

    print(f"\n{BOLD}Installed qdiscs:{NC}")
    for node, iface in sorted(seen):
        if is_container_running(node):
            show_qdisc(node, iface)
        else:
            print(f"  {YELLOW}{node}::{iface}: container not running{NC}")
    print()


# ============================================================================
# CLI
# ============================================================================

def main():
    parser = argparse.ArgumentParser(
        description="Apply fiber-optic link impairments to the uSID lab",
    )
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "--dry-run", action="store_true",
        help="Preview computed values without applying",
    )
    group.add_argument(
        "--reset", action="store_true",
        help="Remove all qdiscs from link interfaces",
    )
    group.add_argument(
        "--verify", action="store_true",
        help="Show installed qdiscs on all link interfaces",
    )
    args = parser.parse_args()

    if args.reset:
        run_reset()
    elif args.verify:
        run_verify()
    else:
        run_apply(dry_run=args.dry_run)


if __name__ == "__main__":
    main()