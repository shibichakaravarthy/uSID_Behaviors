#!/usr/bin/env python3
"""
apply_fiber_model.py — Compute and apply fiber-optic link impairments
=====================================================================

Applies physically-derived tc impairments to every data-plane link in the
running containerlab topology.

This file is the single source of truth for the impairment model. Every
tunable — propagation constant, route factor, per-tier jitter and loss,
quality profiles, and the per-link distance/tier/quality table — lives in
the MODEL section below. uSID.yml is read only for the topology itself:
which nodes exist, which of them are Linux bridges, and which endpoints
are actually wired. Nothing about impairments is stored there, so the
model cannot drift out of sync with the code that consumes it.

tc qdisc stack (per interface), egress only:

    netem (root, handle 1:)  — propagation delay, jitter, packet loss
      └── pfifo (parent 1:1) — suppresses jitter-induced reordering

The child pfifo matters. netem's internal queue is a tfifo, which orders
packets by their scheduled send time, so a packet that draws a small
jitter value can overtake one that drew a large value — netem reorders
whenever jitter is non-zero. Reordering triggers spurious TCP fast
retransmits and would be recorded as a property of the modeled link when
it is really an artifact of the emulator. Replacing the internal tfifo
with a plain pfifo keeps packets in transmission order, as documented in
tc-netem(8).

Bandwidth rate-limiting is intentionally omitted so that containerlab's
virtual links run at wire speed and only fiber impairments (delay,
jitter, loss) are modeled. THREAT TO VALIDITY: throughput measured in
this lab characterizes the emulator plus the delay/loss model, not any
modeled optical capacity.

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

Impairment model
----------------
Delay is the only quantity derived from link length. Jitter and loss are
per-link properties of the equipment and the link's condition, not
functions of distance:

    fiber_km = distance_km (geographic) x route_factor
    delay    = fiber_km x propagation_us_per_km
    jitter   = tier_jitter_us[tier] x quality.jitter_multiplier
    loss     = tier_loss_pct[tier]  x quality.loss_multiplier

Propagation delay is deterministic — a longer span does not make transit
time more variable — so scaling jitter by delay had no physical basis.
Real IPDV comes from queueing and scheduling at each router, which is why
carrier SLAs quote jitter as a distance-independent figure (NTT: <=250 us
average backbone jitter; Cogent: <=1 ms). Likewise, post-FEC BER on
SMF-28 is ~1e-12, so fiber contributes essentially no packet loss;
observed IP loss is congestion discards and equipment condition, both
per-link. Each table in the MODEL section carries its own sourcing.

Distance tiers (geographic km; one-way propagation at 4.9 us/km after a
1.30 route factor, i.e. 6.37 us per geographic km):

    access     2-10 km      0.013-0.064 ms
    metro     20-45 km      0.127-0.287 ms
    core     440-750 km     2.80-4.78 ms
    wan      560-700 km     3.57-4.46 ms

Core spans are sized on real continental city pairs so that transit-plane
selection is measurable. A leaf->spine->leaf traversal costs 5.7 ms
(R7, premium), 7.5 ms (R2, normal) or 9.4 ms (R3, degraded) one-way.
End-to-end client->server RTT runs 20.6 ms on the all-premium route to
30.0 ms on the fully degraded one:

    spine   exit    core+wan km     RTT
    R7      R8         1450       20.6 ms
    R7      R6         1610       22.6 ms
    R2      R8         1740       24.3 ms
    R2      R6         1890       26.2 ms
    R3      R8         2035       28.1 ms
    R3      R6         2185       30.0 ms

The six paths are separated by at least 1.66 ms -- over 3x the ~0.5 ms
scheduling noise floor of the virtual links and ~3.4x the 0.38-0.49 ms
accumulated round-trip jitter, so a path is identifiable from a single
probe rather than only in aggregate.

Two sizing properties are worth preserving if the distances are ever
retuned. First, path separation depends only on the DIFFERENCES between
spans, so the whole core/WAN block can be shifted up or down to move the
RTT band without touching the margins; a common SCALE factor would shrink
them proportionally. Second, the ~145 km step between spines and the
140 km delta between the two WAN exits are deliberately near-equal, which
makes the exits interleave the spines and yields six evenly-spaced RTTs
instead of three tight pairs.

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
from typing import NamedTuple

import yaml

# ── Paths ──────────────────────────────────────────────────────────────────
# The LINKS table below is written against the uSID topology. Pointing these
# at another lab needs a matching LINKS table too — otherwise every endpoint
# fails the topology cross-check and nothing gets shaped. ("IPv6 only.yml"
# still carries its own legacy in-YAML fiber_model, which this script no
# longer reads.)
SCRIPT_DIR = Path(__file__).resolve().parent
#TOPOLOGY_FILE = SCRIPT_DIR / "IPv6 only.yml"
TOPOLOGY_FILE = SCRIPT_DIR / "uSID.yml"

#LAB_NAME = "IPv6-lab"
LAB_NAME = "uSID-lab"

# The SRv6 lab is the same wiring under a different SID encoding: identical
# nodes, identical endpoints, so the LINKS table above describes it exactly.
# --lab selects which of the two deployed labs gets shaped, so a comparison
# between them can be made on one impairment model rather than two.
LAB_TARGETS = {
    "usid": ("uSID-lab", SCRIPT_DIR / "uSID.yml"),
    "srv6": ("srv6-lab", SCRIPT_DIR / "SRv6_lab.yml"),
}

# Used only if bridge detection finds nothing in the topology (e.g. the
# switch nodes stopped declaring their bridge in `exec`).
SWITCH_FALLBACK = {"sw1", "sw2"}

# netem's loss RNG is a u32 fraction of 2^32, so any value below ~2.33e-8 %
# quantises to zero. Below this we omit the loss clause entirely rather than
# install a `loss 0.0%` no-op that still reads as "lossy" in `tc qdisc show`.
NETEM_LOSS_RESOLUTION_PCT = 2.4e-8

# Distributions netem can be asked for. `normal` ships with every iproute2
# install; `paretonormal` needs /usr/lib/tc/paretonormal.dist, which some
# slim container images omit — apply_tc falls back automatically.
KNOWN_DISTRIBUTIONS = ("uniform", "normal", "pareto", "paretonormal")
DEFAULT_DISTRIBUTION = "normal"


# ============================================================================
# ██  MODEL — every impairment tunable lives below this line  ███████████████
# ============================================================================

# ── Propagation ─────────────────────────────────────────────────────────────
# Group velocity in the fibre core: c / n = 299792 / 1.468 = 204 218 km/s
# → 4.897 µs/km. Rounded to the figure carriers quote.
FIBER_TYPE = "SMF-28"
REFRACTIVE_INDEX = 1.468
PROPAGATION_US_PER_KM = 4.9

# Installed fibre / geographic distance. Cable follows rights-of-way (rail,
# motorway, power) and carries slack at every splice enclosure, so the glass
# is always longer than the map. Measured inflation over line-of-sight ranges
# from 1.20 (InterTubes median) to 1.57 (ESnet) — arXiv:1811.10737. 1.30 is a
# conservative mid-range value. A LINKS entry may override it per span.
ROUTE_FACTOR = 1.30
# ⇒ effective 6.37 µs per geographic km.

# ── Jitter (IPDV), µs, one-way, per link ────────────────────────────────────
# Distance-independent, per the rationale in the module docstring. The figure
# is the netem delay standard deviation contributed by the equipment at the
# two ends of the span:
#   access — GPON/aggregation scheduling; the most variable segment
#   metro  — aggregation routers, moderate statistical multiplexing
#   core   — high-speed backbone LSRs, deep buffers barely engaged
#   wan    — long-haul, more shared capacity and more transit hops
#   sfc    — service functions (firewall/IDS) do per-packet inspection;
#            processing variance dominates anything the link itself adds
# Sanity: netem draws independently per link, so variances add. The 12-hop
# one-way path accumulates σ ≈ √(4·100² + 5·60² + 150² + 2·30² + 80²)
# ≈ 298 µs, i.e. 0.38–0.49 ms round-trip depending on route — ~1.6 % of RTT,
# in line with NTT's ≤250 µs and Cogent's ≤1 ms backbone commitments.
TIER_JITTER_US = {
    "access": 100,
    "metro":   60,
    "core":    30,
    "wan":     80,
    "sfc":    150,
}

# ── Packet loss, percent, per link ──────────────────────────────────────────
# Also distance-independent. Post-FEC BER on carrier SMF-28 is ~1e-12, so the
# glass loses essentially nothing; measured IP loss is congestion discard,
# reconvergence and marginal optics. These baselines put the full round-trip
# path at 0.014–0.019 % — an order below the 0.1 % monthly ceiling that NTT
# and Cogent commit to and that ITU-T Y.1541 Class 0 sets as its IPLR bound.
#
# THREAT TO VALIDITY: by the Mathis relation, BW ≈ MSS / (RTT·√p), a single
# TCP flow at 25 ms RTT and p = 1.8e-4 tops out near 34 Mbit/s regardless of
# link speed. Loss and delay both move throughput, so a path-selection
# experiment should be run against the delay-only control (--no-loss) and
# sweep loss deliberately with --loss-scale.
TIER_LOSS_PCT = {
    "access": 0.0010,
    "metro":  0.0005,
    "core":   0.0001,
    "wan":    0.0005,
    "sfc":    0.0020,
}

# Real loss is bursty, not Bernoulli. netem's correlation parameter is a cheap
# first-order model of that (25 % ≈ mildly clustered drops); `loss gemodel` is
# the calibrated alternative if the burst structure itself matters.
LOSS_CORRELATION_PCT = 25

# netem backlog, packets. Must exceed the in-flight window of the longest
# span or netem itself becomes the bottleneck: the worst link here is 740 km
# ≈ 4.7 ms, which at ~10 Gbit/s wire speed holds ~4 000 full-size packets.
# 20 000 leaves headroom for parallel iperf streams.
QUEUE_LIMIT_PKTS = 20000

# ── Quality profiles ────────────────────────────────────────────────────────
# Multipliers on the per-tier baselines above. Quality describes the CONDITION
# of a span (optics, splices, how contended it is), which is what moves jitter
# and loss; it deliberately does not touch delay, since a badly spliced fibre
# is not a longer one. Delay differentiation comes from distance alone.
QUALITY_PROFILES = {
    "premium": {
        "jitter_multiplier": 0.5,     # newer optics, lightly loaded
        "loss_multiplier":   0.0,     # modelled as genuinely lossless
        "description": "Premium fiber, well-maintained, low noise",
    },
    "normal": {
        "jitter_multiplier": 1.0,     # tier baseline
        "loss_multiplier":   1.0,
        "description": "Standard fiber, typical conditions",
    },
    "degraded": {
        "jitter_multiplier": 2.5,     # contended, marginal optics
        "loss_multiplier":   4.0,
        # Queue-driven delay is heavy-tailed, not Gaussian: most packets sail
        # through and a tail sits behind a transient queue. paretonormal
        # reproduces that shape; apply_tc falls back to `normal` if the
        # container image ships no paretonormal.dist.
        "delay_distribution": "paretonormal",
        "description": "Aged fiber, sub-optimal splicing, higher attenuation",
    },
}

# ── Modelled optical capacity, Gbit/s, per tier ─────────────────────────────
# Reference only — this script does NOT rate-limit (see the docstring).
TIER_CAPACITY_GBPS = {
    "access":   1,
    "metro":   10,
    "core":   100,
    "wan":     10,
    "sfc":     10,
}


# ── Physical link table ─────────────────────────────────────────────────────
# One entry per data-plane link. Endpoints must match uSID.yml's
# topology.links exactly; validate_model() warns about any that do not.
# `km` is the GEOGRAPHIC (line-of-sight) span — ROUTE_FACTOR turns it into
# installed fibre. `route_factor` overrides the global value for one span.
#
# Both directions of a link share the same physical cable, so impairments are
# applied symmetrically (on both ends' egress, except through a bridge).

class Link(NamedTuple):
    a: str                     # "node:iface"
    b: str                     # "node:iface"
    km: float                  # geographic distance
    tier: str                  # access | metro | core | wan | sfc
    quality: str = "normal"    # premium | normal | degraded
    route_factor: float = None  # per-span override of ROUTE_FACTOR


LINKS = [
    # ── ACCESS: Client/Host ↔ Switch ↔ CE ───────────────────────────────────

    # Site A: clients → sw1 → ce1
    Link("client1:eth1",   "sw1:eth1",           5,  "access"),
    Link("client2:eth1",   "sw1:eth2",           3,  "access"),
    Link("client3:eth1",   "sw1:eth3",           8,  "access"),
    Link("sw1:eth4",       "ce1:eth1",          10,  "access"),

    # Site B: servers → sw2 → ce2
    Link("sw2:eth2",       "webserver:eth1",     2,  "access", "premium"),
    Link("sw2:eth3",       "backup-server:eth1", 4,  "access"),
    Link("sw2:eth4",       "cloudserver:eth1",   6,  "access"),
    Link("ce2:eth1",       "sw2:eth1",          10,  "access"),

    # ── METRO: CE ↔ Edge, Edge ↔ IDS, IDS ↔ Leaf ────────────────────────────

    # Ingress path A: ce1 → edge1 → ids1 → R1/R4
    Link("ce1:eth2",       "edge1:eth1",        30,  "metro"),
    Link("edge1:eth2",     "ids1:eth1",         20,  "metro"),
    Link("ids1:eth2",      "R1:eth1",           40,  "metro", "premium"),
    Link("ids1:eth3",      "R4:eth1",           45,  "metro"),

    # Egress path D: firewall → edge4 → ce2
    Link("firewall:eth3",  "edge4:eth1",        20,  "sfc"),
    Link("edge4:eth2",     "ce2:eth2",          30,  "metro"),

    # ── CORE: Leaf ↔ Spine (Clos fabric) ────────────────────────────────────
    # Path diversity — three spines, three latency classes:
    #   R7 ≈ 450 km/leg, premium  → "fast spine"
    #   R2 ≈ 595 km/leg, normal   → baseline
    #   R3 ≈ 740 km/leg, degraded → "slow spine"
    #
    # These are real continental-scale spans, sized to the RTT budget in the
    # module docstring: a leaf→spine→leaf traversal costs 5.7 ms (R7), 7.5 ms
    # (R2) or 9.4 ms (R3) one-way, giving ~3.7 ms RTT between adjacent spine
    # choices. Comparable real pairs at these lengths:
    #   ~450 km Frankfurt–Paris   ~595 km London–Frankfurt
    #   ~740 km Frankfurt–Milan

    # R1 (leaf) → spines
    Link("R1:eth2",        "R2:eth1",          590,  "core"),
    Link("R1:eth3",        "R3:eth1",          740,  "core", "degraded"),
    Link("R1:eth4",        "R7:eth1",          450,  "core", "premium"),

    # R4 (leaf) → spines
    Link("R4:eth2",        "R2:eth2",          600,  "core"),
    Link("R4:eth3",        "R3:eth2",          750,  "core", "degraded"),
    Link("R4:eth4",        "R7:eth2",          460,  "core", "premium"),

    # R5 (leaf) → spines
    Link("R5:eth1",        "R2:eth3",          580,  "core"),
    # ANOMALY (carried over from the original model, not a typo introduced
    # here): every other R3 leg is `degraded`, this one is `normal`. R5 is
    # not on the measured client→server path, so it does not affect the RTT
    # budget — but if R3 is meant to be uniformly the slow spine, change it.
    Link("R5:eth2",        "R3:eth3",          730,  "core"),
    Link("R5:eth3",        "R7:eth3",          445,  "core", "premium"),

    # R6 (leaf) → spines
    Link("R6:eth1",        "R2:eth4",          600,  "core"),
    Link("R6:eth2",        "R3:eth4",          745,  "core", "degraded"),
    Link("R6:eth3",        "R7:eth4",          460,  "core", "premium"),

    # R8 (leaf) → spines
    Link("R8:eth1",        "R2:eth5",          590,  "core"),
    Link("R8:eth2",        "R3:eth5",          735,  "core", "degraded"),
    Link("R8:eth3",        "R7:eth5",          440,  "core", "premium"),

    # R9 (leaf) → spines
    Link("R9:eth1",        "R2:eth6",          610,  "core"),
    Link("R9:eth2",        "R3:eth6",          750,  "core", "degraded"),
    Link("R9:eth3",        "R7:eth6",          455,  "core", "premium"),

    # ── WAN: Leaf ↔ Firewall (cross-region) ─────────────────────────────────
    # The cross-region hop to the security zone. Longer than a core span and
    # on leased rather than owned capacity, hence the wan tier's higher jitter
    # and loss baselines.
    #   R8→FW = 560 km, normal   → preferred exit (3.57 ms one-way)
    #   R6→FW = 700 km, degraded → backup exit    (4.46 ms one-way)
    # The 140 km delta is the interleaving offset described in the docstring.

    Link("R6:eth4",        "firewall:eth1",    700,  "wan", "degraded"),
    Link("R8:eth4",        "firewall:eth2",    560,  "wan"),
]

# ============================================================================
# ██  END MODEL  ████████████████████████████████████████████████████████████
# ============================================================================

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

# What we need from uSID.yml. The impairment model is not part of it — only
# the facts about the topology that the model cannot know on its own.
Model = namedtuple("Model", "links switches endpoints")


# ============================================================================
# Topology loader
# ============================================================================

def load_model(path=None):
    """Pair the built-in LINKS table with the topology facts from uSID.yml.

    uSID.yml supplies only which nodes are bridges (never shaped) and which
    endpoints are really wired (so a typo in LINKS is caught). If it cannot
    be read, the model is still complete — we just lose those two checks.

    Defaults to whichever topology --lab selected, read at call time rather
    than bound at import, so the override actually reaches here.
    """
    if path is None:
        path = TOPOLOGY_FILE

    if not LINKS:
        log.error("LINKS table is empty — nothing to shape")
        sys.exit(1)

    try:
        with open(path, encoding="utf-8") as f:
            docs = [d for d in yaml.safe_load_all(f) if d]
    except (OSError, yaml.YAMLError) as e:
        log.warning(
            "could not read topology %s (%s) — falling back to switch list %s "
            "and skipping endpoint validation",
            path.name, e, sorted(SWITCH_FALLBACK),
        )
        return Model(links=LINKS, switches=set(SWITCH_FALLBACK), endpoints=set())

    return Model(
        links=LINKS,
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
    """Fail fast on a malformed LINKS table before any container is touched.

    Everything here is a self-check on the MODEL section: a tier with no
    jitter/loss entry, an unknown quality name, a duplicated or unwired
    endpoint. These are edit-time mistakes, so catching them costs nothing
    and beats discovering a silently unshaped link mid-experiment.
    """
    errors = []
    seen_ifaces = {}

    for link in model.links:
        label = f"{link.a} ↔ {link.b}"

        for ep in (link.a, link.b):
            if ep.count(":") != 1 or not all(ep.split(":")):
                errors.append(f"link {label}: malformed endpoint '{ep}'")

        if not isinstance(link.km, (int, float)) or link.km <= 0:
            errors.append(f"link {label}: distance must be positive, got {link.km!r}")

        if link.quality not in QUALITY_PROFILES:
            valid = ", ".join(sorted(QUALITY_PROFILES))
            errors.append(
                f"link {label}: unknown quality '{link.quality}' (valid: {valid})"
            )

        # Jitter and loss come from per-tier baselines, so a tier with no entry
        # has no sane fallback — it would quietly misreport the link.
        if link.tier not in TIER_JITTER_US:
            errors.append(
                f"link {label}: tier '{link.tier}' has no TIER_JITTER_US entry"
            )
        if link.tier not in TIER_LOSS_PCT:
            errors.append(
                f"link {label}: tier '{link.tier}' has no TIER_LOSS_PCT entry"
            )

        # Two entries claiming the same interface means the second `tc qdisc
        # add` silently replaces the first, so one of the two spans is not
        # modelled at all.
        for ep in (link.a, link.b):
            if ep in seen_ifaces:
                errors.append(
                    f"link {label}: endpoint '{ep}' already used by "
                    f"{seen_ifaces[ep]}"
                )
            else:
                seen_ifaces[ep] = label

        # A typo'd interface silently leaves a real link unshaped, so warn
        # loudly — but don't abort, since the model may legitimately describe
        # links a variant topology omits.
        if model.endpoints:
            for ep in (link.a, link.b):
                if ep not in model.endpoints:
                    log.warning(
                        "link %s: endpoint '%s' is not in topology.links "
                        "— that interface will not be shaped", label, ep,
                    )

    # The reverse check: a wired link nobody models runs at zero delay, which
    # is far more misleading than a slightly wrong delay.
    if model.endpoints:
        unmodelled = sorted(model.endpoints - set(seen_ifaces))
        if unmodelled:
            log.warning(
                "%d topology endpoint(s) have no LINKS entry and will run "
                "unimpaired: %s", len(unmodelled), ", ".join(unmodelled),
            )

    if errors:
        for e in errors:
            log.error("%s", e)
        sys.exit(1)


# ============================================================================
# Impairment calculator — physics-based
# ============================================================================

def compute_impairments(link, loss_scale=1.0):
    """
    Compute tc parameters for a single Link from its physical properties.

    Only delay is derived from length. Jitter and loss are per-link
    properties of the tier (what equipment sits at each end) scaled by the
    quality class (what condition the link is in). The MODEL section above
    carries the justification and source figures for every table used here.

    `loss_scale` multiplies the modelled loss so that loss sensitivity can
    be swept without editing the model. 0.0 disables loss entirely, which
    is the right control for a delay-only path-selection experiment.

    Returns dict:
        {
            "distance_km":  float,  # geographic, as declared
            "fiber_km":     float,  # installed fibre after route factor
            "delay_ms":     float,  # one-way propagation delay
            "jitter_ms":    float,  # delay standard deviation
            "loss_pct":     float,  # packet loss percentage
            "loss_corr":    float,  # loss correlation, percent
            "distribution": str,    # netem delay distribution
            "limit_pkts":   int,    # netem backlog limit
            "quality":      str,
            "tier":         str,
        }
    """
    profile = QUALITY_PROFILES[link.quality]   # validated by validate_model()

    # ── Propagation delay ──
    # link.km is geographic; installed fibre is longer (see ROUTE_FACTOR).
    route_factor = (
        ROUTE_FACTOR if link.route_factor is None else link.route_factor
    )
    fiber_km = link.km * route_factor
    delay_ms = (fiber_km * PROPAGATION_US_PER_KM) / 1000.0

    # ── Jitter ──
    # Distance-independent. Propagation through a fixed length of glass is
    # deterministic; delay variation is contributed by the routers and
    # aggregation equipment at each end, so it is a property of the tier.
    jitter_us = TIER_JITTER_US[link.tier] * profile.get("jitter_multiplier", 1.0)
    jitter_ms = jitter_us / 1000.0

    # ── Packet loss ──
    # Also distance-independent, and a premium link is modelled as genuinely
    # lossless. Below netem's u32 RNG resolution we drop the clause entirely.
    loss_pct = (
        TIER_LOSS_PCT[link.tier] * profile.get("loss_multiplier", 1.0) * loss_scale
    )
    if loss_pct < NETEM_LOSS_RESOLUTION_PCT:
        loss_pct = 0.0

    # ── Delay distribution ──
    # Queue-driven delay is heavy-tailed, so a degraded link may ask for
    # paretonormal. apply_tc falls back to normal if the table is missing.
    distribution = profile.get("delay_distribution", DEFAULT_DISTRIBUTION)
    if distribution not in KNOWN_DISTRIBUTIONS:
        log.warning(
            "unknown delay distribution '%s' — using '%s'",
            distribution, DEFAULT_DISTRIBUTION,
        )
        distribution = DEFAULT_DISTRIBUTION

    return {
        "distance_km":  link.km,
        "fiber_km":     round(fiber_km, 1),
        "delay_ms":     round(delay_ms, 4),
        "jitter_ms":    round(jitter_ms, 4),
        "loss_pct":     round(loss_pct, 9),
        "loss_corr":    LOSS_CORRELATION_PCT,
        "distribution": distribution,
        "limit_pkts":   QUEUE_LIMIT_PKTS,
        "quality":      link.quality,
        "tier":         link.tier,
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


def netem_line(iface, imp, distribution):
    """Build the root netem command for one interface."""
    parts = [
        f"tc qdisc add dev {iface} root handle 1: netem",
        f"delay {imp['delay_ms']}ms {imp['jitter_ms']}ms",
        f"distribution {distribution}",
    ]
    # Loss is omitted entirely when zero: a `loss 0.0%` clause still shows up
    # in `tc qdisc show` and would misrepresent a lossless premium span.
    if imp["loss_pct"] > 0:
        parts.append(f"loss {imp['loss_pct']:.9f}% {imp['loss_corr']}%")
    parts.append(f"limit {imp['limit_pkts']}")
    return " ".join(parts)


def apply_tc(node, iface, imp, dry_run=False):
    """Apply netem + pfifo to one interface (egress, root qdisc).

    The child pfifo replaces netem's internal tfifo. tfifo orders packets by
    scheduled send time, so any non-zero jitter lets a packet with a small
    delay draw overtake one with a large draw — netem reorders by design.
    Reordering triggers spurious TCP fast retransmits and would be recorded
    as link behaviour when it is really emulator behaviour. See tc-netem(8).
    """
    distribution = imp["distribution"]
    limit_str = str(imp["limit_pkts"])

    del_cmd = f"tc qdisc del dev {iface} root 2>/dev/null || true"
    add_cmd = netem_line(iface, imp, distribution)
    pfifo_cmd = f"tc qdisc add dev {iface} parent 1:1 handle 10: pfifo limit {limit_str}"

    if dry_run:
        for c in (del_cmd, add_cmd, pfifo_cmd):
            print(f"  {CYAN}[dry-run]{NC} docker exec {container_name(node)} sh -c \"{c}\"")
        return True

    exec_tc(node, del_cmd)

    r = exec_tc(node, add_cmd)
    if r.returncode != 0 and distribution != DEFAULT_DISTRIBUTION:
        # Slim container images sometimes ship only /usr/lib/tc/normal.dist.
        # Fall back rather than leaving the link unshaped, and say so.
        log.warning(
            "%s::%s: distribution '%s' unavailable (%s) — falling back to '%s'",
            node, iface, distribution, r.stderr.strip(), DEFAULT_DISTRIBUTION,
        )
        distribution = DEFAULT_DISTRIBUTION
        imp["distribution"] = DEFAULT_DISTRIBUTION
        r = exec_tc(node, netem_line(iface, imp, distribution))

    if r.returncode != 0:
        log.error("%s::%s failed: %s", node, iface, r.stderr.strip())
        return False

    # Non-fatal: without it the link is still correctly delayed and lossy,
    # it just inherits netem's reordering behaviour. Warn rather than fail
    # so one odd kernel does not abort a 60-interface run.
    rp = exec_tc(node, pfifo_cmd)
    if rp.returncode != 0:
        log.warning(
            "%s::%s: could not attach pfifo child (%s) — jitter may reorder",
            node, iface, rp.stderr.strip(),
        )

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
    node_a, iface_a = parse_endpoint(link.a)
    node_b, iface_b = parse_endpoint(link.b)

    a_sw, b_sw = node_a in switches, node_b in switches

    if a_sw and b_sw:
        return []
    if a_sw:
        return [(node_b, iface_b)]
    if b_sw:
        return [(node_a, iface_a)]
    return [(node_a, iface_a), (node_b, iface_b)]


def run_apply(dry_run=False, loss_scale=1.0):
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

    # Header for the summary table. "Geo" is the declared line-of-sight
    # distance; "Fibre" is what the route factor turns it into and is what
    # the delay is actually computed from.
    print(
        f"  {'Link':<35} {'Geo':>7} {'Fibre':>8} {'Delay':>9} "
        f"{'Jitter':>8} {'Loss':>9} {'Tier':<7} {'Quality':<9}"
    )
    print(
        f"  {'─' * 35} {'─' * 7} {'─' * 8} {'─' * 9} "
        f"{'─' * 8} {'─' * 9} {'─' * 7} {'─' * 9}"
    )

    applied = 0
    skipped = 0
    failed = 0

    for link in model.links:
        imp = compute_impairments(link, loss_scale)

        # Summary line
        link_label = f"{link.a} ↔ {link.b}"
        if imp["loss_pct"] > 0:
            loss_col = f"{imp['loss_pct']:>8.4f}%"
        else:
            loss_col = f"{'none':>9}"
        print(
            f"  {link_label:<35} "
            f"{imp['distance_km']:>5.0f}km "
            f"{imp['fiber_km']:>6.0f}km "
            f"{imp['delay_ms']:>7.3f}ms "
            f"{imp['jitter_ms'] * 1000.0:>5.0f}µs "
            f"{loss_col} "
            f"{imp['tier']:<7} "
            f"{imp['quality']:<9}"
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
    parser.add_argument(
        "--lab", choices=sorted(LAB_TARGETS), default="usid",
        help=(
            "Which deployed lab to shape (default: usid). Both labs have the "
            "same wiring, so the same model applies to either; shaping both "
            "is what makes a uSID-vs-SRv6 measurement a comparison of the "
            "encoding rather than of two different impairment states."
        ),
    )
    parser.add_argument(
        "--loss-scale", type=float, default=1.0, metavar="FACTOR",
        help=(
            "Multiply the modelled packet loss (default: 1.0, the calibrated "
            "carrier values). Raise it to sweep loss sensitivity without "
            "editing the model; note that TCP throughput follows the Mathis "
            "relation BW ~ MSS / (RTT * sqrt(p)), so a factor of 10 costs "
            "roughly 3x in single-flow throughput."
        ),
    )
    parser.add_argument(
        "--no-loss", action="store_true",
        help=(
            "Apply delay and jitter only, no loss (equivalent to "
            "--loss-scale 0). This is the right control for a path-selection "
            "experiment: loss and delay both move throughput, so measuring "
            "them together cannot attribute the effect to either one."
        ),
    )
    args = parser.parse_args()

    if args.loss_scale < 0:
        parser.error("--loss-scale must be non-negative")

    global LAB_NAME, TOPOLOGY_FILE
    LAB_NAME, TOPOLOGY_FILE = LAB_TARGETS[args.lab]
    log.info("target lab: %s (%s)", LAB_NAME, TOPOLOGY_FILE.name)

    if args.no_loss:
        args.loss_scale = 0.0

    if args.reset:
        return run_reset()
    if args.verify:
        return run_verify()
    return run_apply(dry_run=args.dry_run, loss_scale=args.loss_scale)


if __name__ == "__main__":
    sys.exit(main())