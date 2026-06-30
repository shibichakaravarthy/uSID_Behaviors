#!/bin/bash
# ════════════════════════════════════════════════════════════════════════════════
# ids3.sh — IDS Service Node Deployment (Site D uplink)
# ════════════════════════════════════════════════════════════════════════════════
# Node: ids3 (node_id=83, locator fcbb:3000:83::/48)
# Role: Passive IDS via Suricata on the Site D (R&D hosts) uplink
#
# Topology connections:
#   ids3:eth1 ← edge3:eth2  (Site D R&D ingress traffic)
#   ids3:eth2 → R5 fabric   (uplink toward IS-IS fabric)
# ════════════════════════════════════════════════════════════════════════════════

set -e

# ── Layer 1: SRv6 End.uN ─────────────────────────────────────────────────────
# iproute2 >= 5.19 required for 'End flavors next-csid'; Ubuntu 22.04 has 5.15.0.
# Failure is non-fatal: ids3 still forwards as a plain IPv6 transit node.
ip -6 route del fcbb:3000:83::/48 2>/dev/null || true
if ip -6 route add fcbb:3000:83::/48 \
    encap seg6local action End flavors next-csid lblen 32 nflen 16 \
    dev eth0 2>/dev/null; then
    echo "[ids3] End.uN installed via seg6local (iproute2 next-csid)"
else
    echo "[ids3] WARNING: seg6local next-csid unsupported — node acts as plain IPv6 transit"
fi

sysctl -w net.ipv6.conf.all.forwarding=1 >/dev/null
sysctl -w net.ipv6.conf.all.seg6_enabled=1 >/dev/null
sysctl -w net.ipv6.conf.default.seg6_enabled=1 >/dev/null

# ── Layer 2a: nftables monitoring counters ────────────────────────────────────
if command -v nft >/dev/null 2>&1 && [ -f /deployment/nftables/ids_policy.nft ]; then
    nft -f /deployment/nftables/ids_policy.nft
    echo "[ids3] nftables monitoring counters loaded from ids_policy.nft"
fi

# ── Layer 2b: Suricata IDS ───────────────────────────────────────────────────
if ! command -v suricata >/dev/null 2>&1; then
    echo "[ids3] WARNING: suricata not found — is image usid-ids:1.0 in use?"
    exit 0
fi

mkdir -p /var/log/suricata /var/run/suricata

for iface in eth1 eth2 eth3; do
    if ip link show "$iface" &>/dev/null; then
        ip link set "$iface" promisc on
        echo "[ids3] Promiscuous mode enabled: $iface"
    fi
done

if [ -f /deployment/suricata/suricata.yaml ]; then
    suricata \
        -c /deployment/suricata/suricata.yaml \
        --af-packet \
        -D \
        --pidfile /var/run/suricata/suricata.pid \
        -l /var/log/suricata/
    echo "[ids3] Suricata started (IDS mode)"
else
    suricata --af-packet=eth1 -D -l /var/log/suricata/ &
fi

echo "[ids3] Deployment complete."
echo "[ids3] SRv6 End.uN: fcbb:3000:83::/48"
echo "[ids3] Alerts: /var/log/suricata/fast.log"
echo "[ids3] EVE JSON: /var/log/suricata/eve.json"
