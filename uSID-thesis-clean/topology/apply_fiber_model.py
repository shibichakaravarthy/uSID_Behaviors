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

Kernel requirement
------------------
netem must be available in the host kernel (CONFIG_NET_SCH_NETEM=y|m).
Containers inherit the host's qdisc support, so a kernel built without it
makes every `tc ... netem` call fail with "Specified qdisc kind is
unknown". Stock WSL2 5.15 kernels ship without netem; 6.6 kernels ship it
as a module. A preflight probe checks this once and aborts with an
explanatory message rather than failing per-interface.

Modeling decisions
------------------
* L2 switches are pure Linux bridges with no IP and no meaningful egress
  qdisc. They are never shaped; every switch port's peer is a host or CE
  router we can shape directly. Switch nodes are detected from the
  topology (nodes whose `exec` builds a `type bridge`), not hardcoded.
* Access links that traverse a bridge are modeled UNIDIRECTIONALLY on
  the non-switch endpoint's egress. The sub-0.1 ms directional
  asymmetry this introduces is negligible relative to the multi-ms core
  path differentiation under study.
* Router-to-router transit links are shaped on BOTH ends' egress, so
  each direction is covered by the sending router's outbound qdisc.

Distance tiers (one-way propagation at 4.9 µs/km):

    access   2–10 km       0.010–0.049 ms
    metro    20–45 km      0.098–0.221 ms
    core     800–1200 km   3.92–5.88 ms
    wan      1500–2000 km  7.35–9.80 ms

Core spans are continental long-haul so that spine selection is
measurable: R1→R4 RTT is ~16.2 ms via the premium spine (R7), ~18.1 ms
via the normal spine (R2) and ~22.5 ms via the degraded spine (R3).
Those 1.9–6.3 ms separations sit well clear of the ~0.5 ms scheduling
noise floor of the virtual links.

Usage:
    python3 apply_fiber_model.py              # apply to running lab
    python3 apply_fiber_model.py --dry-run    # preview computed values
    python3 apply_fiber_model.py --reset      # remove all qdiscs
    python3 apply_fiber_model.py --verify     # show installed qdiscs

Exit status is non-zero if any interface failed to take its qdisc.
"""

import argparse
import logging
import subprocess
import sys
from collections import namedtuple
from pathlib import Path

import yaml

# ── Paths ──────────────────────────────────────────────────────────────────
SCRIPT_DIR = Path(__file__).resolve().parent
TOPOLOGY_FILE = SCRIPT_DIR / "IPv6 only.yml"
#TOPOLOGY_FILE = SCRIPT_DIR / "uSID.yml"

LAB_NAME = "IPv6-lab"
#LAB_NAME = "uSID-lab"

# Used only if bridge detection finds nothing in the topology (e.g. the
# switch nodes stopped declaring their bridge in `exec`).
SWITCH_FALLBACK = {"sw1", "sw2"}

# ── Logging ────────────────────────────────────────────────────────────────
# Log to stdout, line-buffered, so warnings interleave in order with the
# summary table instead of being reordered across two buffered streams.
sys.stdout.reconfigure(line_buffering=True)
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
    stream=sys.stdout,
)
log = logging.getLogger("fiber_model")

# ── Colors ─────────────────────────────────────────────────────────────────
GREEN = "\033[0;32m"
YELLOW = "\033[1;33m"
RED = "\033[0;31m"
CYAN = "\033[0;36m"
BOLD = "\033[1m"
NC = "\033[0m"

NETEM_MISSING_HINT = f"""
{RED}The kernel does not provide the netem qdisc.{NC}

  Containers inherit the host kernel's traffic-control support, so no
  container-side change can work around this. Check the host with:

      zgrep NETEM /proc/config.gz     # want CONFIG_NET_SCH_NETEM=y or =m
      sudo modprobe sch_netem

  On WSL2, stock 5.15 kernels are built with NET_SCH_NETEM unset. Update
  to a 6.6 kernel (which ships it as a module) from Windows:

      wsl --update && wsl --shutdown

  Then reopen WSL, run `sudo modprobe sch_netem`, redeploy the lab, and
  re-run this script.
"""

# Model bundle: everything parsed out of uSID.yml in one pass.
Model = namedtuple("Model", "defaults profiles links switches endpoints")


# ============================================================================
# Topology / fiber model loader
# ============================================================================

def load_model(path=TOPOLOGY_FILE):
    """Parse uSID.yml once and return the whole model bundle."""
    with open(path, encoding="utf-8") as f:
        docs = [d for d in yaml.safe_load_all(f) if d]

    full = next((d for d in docs if "fiber_model" in d), {})
    db = full.get("fiber_model", {})
    if not db:
        log.error("No 'fiber_model' section found in %s", path)
        sys.exit(1)

    links = db.get("links", [])
    if not links:
        log.error("No links found in %s", path)
        sys.exit(1)

    return Model(
        defaults=db.get("defaults", {}),
        profiles=db.get("quality_profiles", {}),
        links=links,
        switches=detect_switches(docs),
        endpoints=topology_endpoints(docs),
    )


def _topology_sections(docs):
    """Yield every `topology:` mapping across all YAML documents."""
    for d in docs:
        topo = d.get("topology")
        if isinstance(topo, dict):
            yield topo


def detect_switches(docs):
    """Node names that build a Linux bridge — these are never shaped.

    Switches are identified by their `exec` list creating a bridge
    (`ip link add name br0 type bridge`) rather than by a hardcoded name
    list, so adding or renaming a switch needs no change here.
    """
    found = set()
    for topo in _topology_sections(docs):
        nodes = topo.get("nodes")
        if not isinstance(nodes, dict):
            continue
        for name, cfg in nodes.items():
            if not isinstance(cfg, dict):
                continue
            for cmd in cfg.get("exec") or []:
                if isinstance(cmd, str) and "type bridge" in cmd:
                    found.add(name)
                    break

    if not found:
        log.warning(
            "no bridge nodes detected in topology.nodes — falling back to %s",
            sorted(SWITCH_FALLBACK),
        )
        return set(SWITCH_FALLBACK)

    log.info("bridge nodes (never shaped): %s", ", ".join(sorted(found)))
    return found


def topology_endpoints(docs):
    """Every 'node:iface' endpoint declared in the real topology links."""
    eps = set()
    for topo in _topology_sections(docs):
        for link in topo.get("links") or []:
            if isinstance(link, dict):
                for ep in link.get("endpoints") or []:
                    eps.add(ep)
    return eps


def validate_model(model):
    """Fail fast on malformed links before any container is touched."""
    errors = []

    for link in model.links:
        eps = link.get("endpoints") or []
        label = " ↔ ".join(eps) if eps else repr(link)

        if len(eps) != 2:
            errors.append(f"link {label}: expected 2 endpoints, got {len(eps)}")
            continue

        if "distance_km" not in link:
            errors.append(f"link {label}: missing distance_km")
        if "tier" not in link:
            errors.append(f"link {label}: missing tier")

        quality = link.get("quality", "normal")
        if quality not in model.profiles:
            valid = ", ".join(sorted(model.profiles)) or "<none defined>"
            errors.append(
                f"link {label}: unknown quality '{quality}' (valid: {valid})"
            )

        # A typo'd interface silently leaves a real link unshaped, so warn
        # loudly — but don't abort, since the fiber model may legitimately
        # describe links a variant topology omits.
        if model.endpoints:
            for ep in eps:
                if ep not in model.endpoints:
                    log.warning(
                        "link %s: endpoint '%s' is not in topology.links "
                        "— that interface will not be shaped", label, ep,
                    )

    if errors:
        for e in errors:
            log.error("%s", e)
        sys.exit(1)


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
    quality = link.get("quality", "normal")

    us_per_km = defaults.get("propagation_us_per_km", 4.9)
    profile = profiles[quality]          # validated by validate_model()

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
# Preflight
# ============================================================================

def preflight_netem(nodes):
    """Confirm the kernel supports netem before touching any real link.

    netem is a host-kernel feature, so probing loopback inside a single
    running container answers for the whole lab. Without this, a kernel
    lacking sch_netem produces one identical error per interface with no
    indication of the actual cause.
    """
    probe = (
        "tc qdisc add dev lo root netem delay 1ms; rc=$?; "
        "tc qdisc del dev lo root >/dev/null 2>&1; exit $rc"
    )

    for node in nodes:
        if not is_container_running(node):
            continue
        r = exec_tc(node, probe)
        if r.returncode == 0:
            return True
        log.error("netem preflight failed on %s: %s", node, r.stderr.strip())
        print(NETEM_MISSING_HINT)
        return False

    log.error(
        "no lab containers are running — deploy the lab first "
        "(sudo clab deploy -t %s)", TOPOLOGY_FILE.name,
    )
    return False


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


def shaped_endpoints(link, switches):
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

    a_sw, b_sw = node_a in switches, node_b in switches

    if a_sw and b_sw:
        return []
    if a_sw:
        return [(node_b, iface_b)]
    if b_sw:
        return [(node_a, iface_a)]
    return [(node_a, iface_a), (node_b, iface_b)]


def run_apply(dry_run=False):
    """Apply fiber model impairments to all links. Returns an exit status."""
    model = load_model()
    validate_model(model)

    # Probe once against the real kernel before touching 60 interfaces.
    if not dry_run:
        nodes = [n for n, _ in sorted(_shaped_pairs(model))]
        if not preflight_netem(nodes):
            return 1

    print()
    print(f"{BOLD}{'=' * 60}{NC}")
    print(f"{BOLD}  Fiber-Optic Link Model — {'DRY RUN' if dry_run else 'APPLYING'}{NC}")
    print(f"{BOLD}{'=' * 60}{NC}")
    print()

    # Header for the summary table
    print(f"  {'Link':<35} {'Dist':>7} {'Delay':>8} {'Jitter':>8} {'Loss':>9} {'Quality':<10}")
    print(f"  {'─' * 35} {'─' * 7} {'─' * 8} {'─' * 8} {'─' * 9} {'─' * 10}")

    applied = 0
    skipped = 0
    failed = 0

    for link in model.links:
        eps = link["endpoints"]
        node_a, iface_a = parse_endpoint(eps[0])
        node_b, iface_b = parse_endpoint(eps[1])

        imp = compute_impairments(link, model.defaults, model.profiles)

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

        targets = shaped_endpoints(link, model.switches)
        if not targets:
            log.info("link %s is switch-to-switch — nothing to shape", link_label)
            skipped += 1
            continue

        for node, iface in targets:
            if not dry_run and not is_container_running(node):
                log.warning("%s not running — skipping %s::%s", node, node, iface)
                skipped += 1
                continue

            if apply_tc(node, iface, imp, dry_run=dry_run):
                applied += 1
            else:
                failed += 1

    print()
    print(f"{BOLD}{'=' * 60}{NC}")
    action = "Would apply" if dry_run else "Applied"
    print(f"  {GREEN}{action}{NC}: {applied} interface qdiscs")
    if skipped:
        print(f"  {YELLOW}Skipped{NC}: {skipped} (switch-to-switch or container not running)")
    if failed:
        print(f"  {RED}Failed{NC}:  {failed} (see errors above)")
    print(f"{BOLD}{'=' * 60}{NC}")
    print()

    return 1 if failed else 0


def _shaped_pairs(model):
    """Unique (node, iface) pairs that the apply path would actually shape."""
    seen = set()
    for link in model.links:
        for node, iface in shaped_endpoints(link, model.switches):
            seen.add((node, iface))
    return seen


def run_reset():
    """Remove all qdiscs from the interfaces that apply would shape."""
    model = load_model()
    seen = _shaped_pairs(model)

    print(f"\n{BOLD}Resetting qdiscs...{NC}")
    for node, iface in sorted(seen):
        if is_container_running(node):
            reset_qdisc(node, iface)
            print(f"  {GREEN}✓{NC} {node}::{iface}")
        else:
            print(f"  {YELLOW}⊘{NC} {node} not running")

    print(f"\n{GREEN}Done.{NC}\n")
    return 0


def run_verify():
    """Show installed qdiscs on the interfaces that apply would shape."""
    model = load_model()
    seen = _shaped_pairs(model)

    print(f"\n{BOLD}Installed qdiscs:{NC}")
    for node, iface in sorted(seen):
        if is_container_running(node):
            show_qdisc(node, iface)
        else:
            print(f"  {YELLOW}{node}::{iface}: container not running{NC}")
    print()
    return 0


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
        return run_reset()
    if args.verify:
        return run_verify()
    return run_apply(dry_run=args.dry_run)


if __name__ == "__main__":
    sys.exit(main())
