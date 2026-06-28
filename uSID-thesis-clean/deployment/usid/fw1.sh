#!/bin/bash
# ════════════════════════════════════════════════════════════════════════════════
# fw1.sh — Firewall Service Node Deployment
# ════════════════════════════════════════════════════════════════════════════════
# Thesis: Observation of IPv6 SRv6 Network Programming
#
# Node: fw1 (node_id=77, locator fcbb:3000:77::/48)
# Role: SRv6 Service Function — stateful packet filtering via nftables
#
# Service function chain position:
#   ... → R6(uN) OR R8(uN) → FW(uN) → edge4(End.DX6) → servers
#
# Architecture layers:
#   [1] SRv6 layer : End.uN (next-csid) — shifts uSID container, routes to next SID
#   [2] Service    : nftables — inspects forwarded traffic, enforces policy
#
# Topology connections:
#   fw1:eth1 ← R6:eth4   (WAN exit via R6, degraded 200 km)
#   fw1:eth2 ← R8:eth4   (WAN exit via R8, normal 150 km)
#   fw1:eth3 → edge4:eth1 (toward Site B servers)
# ════════════════════════════════════════════════════════════════════════════════

set -e

# ── Layer 1: SRv6 End.uN (unchanged from base configuration) ─────────────────
# FRR 10.6.0 does NOT auto-install kernel seg6local routes.
# This must be done manually before nftables so forwarding is operational.
ip -6 route del fcbb:3000:77::/48 2>/dev/null || true
ip -6 route add fcbb:3000:77::/48 \
    encap seg6local action End flavors next-csid lblen 32 nflen 16 \
    dev eth0

echo "[fw1] End.uN installed: fcbb:3000:77::/48 → next-csid via eth0"

# ── Enable IPv6 forwarding (required for transit node) ───────────────────────
sysctl -w net.ipv6.conf.all.forwarding=1 >/dev/null
sysctl -w net.ipv6.conf.all.seg6_enabled=1 >/dev/null
sysctl -w net.ipv6.conf.default.seg6_enabled=1 >/dev/null

# ── Layer 2: nftables firewall ────────────────────────────────────────────────
# Load ruleset from the configuration file.
# flush ruleset is included in fw1.nft — safe to reload repeatedly.

if command -v nft >/dev/null 2>&1; then
    nft flush ruleset 2>/dev/null || true

    if [ -f /deployment/nftables/fw1.nft ]; then
        nft -f /deployment/nftables/fw1.nft
        echo "[fw1] nftables ruleset loaded from /deployment/nftables/fw1.nft"
    else
        echo "[fw1] WARNING: /deployment/nftables/fw1.nft not found — firewall INACTIVE"
        # Apply minimal fallback: log all forward traffic
        nft add table ip6 srv6_fw
        nft add chain ip6 srv6_fw forward '{ type filter hook forward priority 0; policy accept; }'
        nft add rule ip6 srv6_fw forward ip6 nexthdr 43 log prefix '"[FW-FALLBACK] "'
    fi

    # ── Verify ruleset is active ──────────────────────────────────────────────
    echo "[fw1] Active nftables rules:"
    nft list table ip6 srv6_fw 2>/dev/null | grep -E "counter|chain|policy" || true
else
    echo "[fw1] WARNING: nft not available — is image usid-fw:1.0 in use?"
    echo "[fw1] Run: apt-get install -y nftables"
fi

# ── Enable kernel packet logging (for nftables log statements) ────────────────
# Redirects kernel log to a file for experiment data collection
mkdir -p /var/log/nftables
if command -v dmesg >/dev/null 2>&1; then
    # Background: continuously capture kernel logs tagged [FW-*]
    ( while true; do
        dmesg -w 2>/dev/null | grep '\[FW-' >> /var/log/nftables/dropped.log 2>/dev/null
        sleep 5
    done ) &
fi

echo "[fw1] Deployment complete."
echo "[fw1] SRv6 End.uN: fcbb:3000:77::/48"
echo "[fw1] nftables: table ip6 srv6_fw (forward chain)"
echo "[fw1] Logs: /var/log/nftables/dropped.log"
echo "[fw1] Counters: nft list table ip6 srv6_fw"
