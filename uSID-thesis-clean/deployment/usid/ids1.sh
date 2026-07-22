#!/bin/bash
# ════════════════════════════════════════════════════════════════════════════════
# ids1.sh — IDS Service Node Deployment (Site A uplink)
# ════════════════════════════════════════════════════════════════════════════════
# Thesis: Observation of IPv6 SRv6 Network Programming
#
# Node: ids1 (node_id=82, locator fcbb:3000:82::/48)
# Role: SRv6 Service Function — passive IDS via Suricata (no packet dropping)
#
# SFC position (two modes):
#   [Implicit]  edge1 → ids1 → fabric  (ids1 is physically inline, all traffic
#               from Site A flows through even without being in the SID container)
#   [Explicit]  edge1 → ids1(82) → R7 → R6 → FW → edge4
#               SID: fcbb:3000:82:7:6:77:10:300  (ids1 explicitly named)
#
# Architecture layers:
#   [1] SRv6 layer  : End.uN (next-csid) — used only when SID 82 is active
#   [2] Service     : Suricata — passive AF_PACKET capture on all data interfaces
#
# Topology connections:
#   ids1:eth1 ← edge1:eth2  (Site A ingress traffic)
#   ids1:eth2 → R1 fabric   (uplink toward IS-IS fabric)
#   ids1:eth3 → R4 fabric   (uplink toward IS-IS fabric)
# ════════════════════════════════════════════════════════════════════════════════

set -e

# ── Layer 1: SRv6 End.uN ─────────────────────────────────────────────────────
# iproute2 >= 5.19 required for 'End flavors next-csid'; Ubuntu 22.04 has 5.15.0.
# Failure here is non-fatal: ids1 still forwards as a plain IPv6 transit node.
# Explicit SFC paths that include node 82 in the SID list will not work without
# End.uN, but all basic paths (ids1 is inline but not in the SID container)
# continue to function normally.
ip -6 route del fcbb:3000:82::/48 2>/dev/null || true
if ip -6 route add fcbb:3000:82::/48 \
    encap seg6local action End flavors next-csid lblen 32 nflen 16 \
    dev eth0 2>/dev/null; then
    echo "[ids1] End.uN installed via seg6local (iproute2 next-csid)"
else
    echo "[ids1] WARNING: seg6local next-csid unsupported — node acts as plain IPv6 transit"
fi

# IS-IS End.X conflict workaround (also requires next-csid; skip gracefully).
ip -6 route del fcbb:3000:82:1::/64 metric 1 2>/dev/null || true
ip -6 route add fcbb:3000:82:1::/64 \
    encap seg6local action End flavors next-csid lblen 32 nflen 16 \
    dev eth0 metric 1 2>/dev/null || true

# ── Enable IPv6 forwarding ────────────────────────────────────────────────────
sysctl -w net.ipv6.conf.all.forwarding=1 >/dev/null
sysctl -w net.ipv6.conf.all.seg6_enabled=1 >/dev/null
sysctl -w net.ipv6.conf.default.seg6_enabled=1 >/dev/null

# ── Bootstrap: ensure nft is present ──────────────────────────────────────────
# The usid-ids:1.0 image ships Suricata but NOT nftables, so the SID-gating
# dispatch (which enqueues SID-82 packets to NFQUEUE 0) has no engine without
# this. Install it once if missing; harmless/instant when already present.
# (Permanent fix: add `nftables` to deployment/docker/Dockerfile.ids.)
if ! command -v nft >/dev/null 2>&1; then
    echo "[ids1] nft missing — installing nftables via apt..."
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq >/dev/null 2>&1 && apt-get install -y -qq nftables >/dev/null 2>&1 \
        && echo "[ids1] nftables installed" \
        || echo "[ids1] WARNING: nftables install failed — IDS gating will be INACTIVE"
fi

# ── Layer 2a: SRv6 SFC service engine (SID-gated IDS) ─────────────────────────
# The IDS is now an SRv6 service function. The dispatch chain enqueues to
# NFQUEUE 0 ONLY packets whose ACTIVE segment is the IDS uSID
# (fcbb:3000:82::/48); everything else is forwarded untouched and never reaches
# Suricata. SID→service binding: deployment/nftables/sfc/registry.conf.
#
# Superseded: ids_policy.nft (the old passive "count every forwarded packet"
# model). Delete any stale ids_monitor table.
nft delete table ip6 ids_monitor 2>/dev/null || true

SFC_DIR=/deployment/nftables/sfc
if command -v nft >/dev/null 2>&1 && [ -x "$SFC_DIR/sfc_gen.sh" ]; then
    "$SFC_DIR/sfc_gen.sh" ids > /tmp/sfc_ids.nft
    nft -f /tmp/sfc_ids.nft
    echo "[ids1] SRv6 SFC engine loaded (service: ids) — table ip6 srv6_sfc"
else
    echo "[ids1] WARNING: nft or $SFC_DIR/sfc_gen.sh missing — IDS service INACTIVE"
    echo "[ids1] Node still forwards as a plain SRv6 transit node."
fi

# ── Layer 2b: Suricata IDS (NFQUEUE, SID-gated) ───────────────────────────────
# Suricata runs in NFQUEUE mode (-q 0): it receives ONLY the packets the SFC
# dispatch chain enqueued (active SID == IDS SID), inspects/logs them, and
# re-injects with an ACCEPT verdict — SRv6 forwarding is never modified. No
# promiscuous AF_PACKET capture: the IDS no longer sniffs unrelated traffic.
# (Requires a Suricata build with NFQUEUE support: `suricata --build-info | grep -i nfq`.)
if ! command -v suricata >/dev/null 2>&1; then
    echo "[ids1] WARNING: suricata not found — is image usid-ids:1.0 in use?"
    echo "[ids1] Run: apt-get install -y suricata"
    exit 0
fi

mkdir -p /var/log/suricata /var/run/suricata

if [ -f /deployment/suricata/suricata.yaml ]; then
    suricata -c /deployment/suricata/suricata.yaml -T >/dev/null 2>&1 && \
        echo "[ids1] Suricata config OK" || \
        echo "[ids1] WARNING: Suricata config test failed"

    # -q 0: read from NFQUEUE 0 (IDS mode — re-injects with accept verdict)
    suricata \
        -c /deployment/suricata/suricata.yaml \
        -q 0 \
        -D \
        --pidfile /var/run/suricata/suricata.pid \
        -l /var/log/suricata/

    echo "[ids1] Suricata started (IDS mode, NFQUEUE 0 — SID-gated)"
else
    echo "[ids1] WARNING: /deployment/suricata/suricata.yaml not found"
    # Fallback: still NFQUEUE-gated, built-in defaults
    suricata -q 0 -D -l /var/log/suricata/ &
fi

echo "[ids1] Deployment complete."
echo "[ids1] SRv6 End.uN: fcbb:3000:82::/48 (explicit SFC)"
echo "[ids1] IDS service SID: fcbb:3000:82::/48 → NFQUEUE 0 (Suricata, SID-gated)"
echo "[ids1] Counters: nft list table ip6 srv6_sfc"
echo "[ids1] Alerts: /var/log/suricata/fast.log"
echo "[ids1] EVE JSON: /var/log/suricata/eve.json"
echo "[ids1] Control: suricatasc -c /var/run/suricata/suricata-command.socket"
