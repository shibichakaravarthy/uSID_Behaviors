#!/bin/bash
# ════════════════════════════════════════════════════════════════════════════════
# ids2.sh — IDS Service Node Deployment (Site C uplink)
# ════════════════════════════════════════════════════════════════════════════════
# Node: ids2 (node_id=81, locator fcbb:3000:81::/48)
# Role: Passive IDS via Suricata on the Site C (IT hosts) uplink
#
# Topology connections:
#   ids2:eth1 ← edge2:eth2  (Site C IT ingress traffic)
#   ids2:eth2 → R9 fabric   (uplink toward IS-IS fabric)
# ════════════════════════════════════════════════════════════════════════════════

set -e

# ── Layer 1: SRv6 End.uN ─────────────────────────────────────────────────────
# iproute2 >= 5.19 required for 'End flavors next-csid'; Ubuntu 22.04 has 5.15.0.
# Failure is non-fatal: ids2 still forwards as a plain IPv6 transit node.
ip -6 route del fcbb:3000:81::/48 2>/dev/null || true
if ip -6 route add fcbb:3000:81::/48 \
    encap seg6local action End flavors next-csid lblen 32 nflen 16 \
    dev eth0 2>/dev/null; then
    echo "[ids2] End.uN installed via seg6local (iproute2 next-csid)"
else
    echo "[ids2] WARNING: seg6local next-csid unsupported — node acts as plain IPv6 transit"
fi

sysctl -w net.ipv6.conf.all.forwarding=1 >/dev/null
sysctl -w net.ipv6.conf.all.seg6_enabled=1 >/dev/null
sysctl -w net.ipv6.conf.default.seg6_enabled=1 >/dev/null

# ── Layer 2a: nftables monitoring counters ────────────────────────────────────
if command -v nft >/dev/null 2>&1 && [ -f /deployment/nftables/ids_policy.nft ]; then
    nft -f /deployment/nftables/ids_policy.nft
    echo "[ids2] nftables monitoring counters loaded from ids_policy.nft"
fi

# ── Layer 2b: Suricata IDS ───────────────────────────────────────────────────
if ! command -v suricata >/dev/null 2>&1; then
    echo "[ids2] WARNING: suricata not found — is image usid-ids:1.0 in use?"
    exit 0
fi

mkdir -p /var/log/suricata /var/run/suricata

for iface in eth1 eth2 eth3; do
    if ip link show "$iface" &>/dev/null; then
        ip link set "$iface" promisc on
        echo "[ids2] Promiscuous mode enabled: $iface"
    fi
done

if [ -f /deployment/suricata/suricata.yaml ]; then
    suricata \
        -c /deployment/suricata/suricata.yaml \
        --af-packet \
        -D \
        --pidfile /var/run/suricata/suricata.pid \
        -l /var/log/suricata/
    echo "[ids2] Suricata started (IDS mode)"
else
    suricata --af-packet=eth1 -D -l /var/log/suricata/ &
fi

echo "[ids2] Deployment complete."
echo "[ids2] SRv6 End.uN: fcbb:3000:81::/48"
echo "[ids2] Alerts: /var/log/suricata/fast.log"
echo "[ids2] EVE JSON: /var/log/suricata/eve.json"
