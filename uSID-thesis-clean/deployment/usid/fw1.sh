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

# ── Wait for IS-IS convergence ────────────────────────────────────────────────
# The nftables uSID shift rewrites dst to fcbb:3000:10::/48; if IS-IS hasn't
# announced that route yet the rewritten packet is dropped immediately.
_wait_isis() {
    local route="fcbb:3000:10::/48"
    local elapsed=0
    echo "[fw1] Waiting for IS-IS convergence ($route)..."
    while ! ip -6 route show "$route" 2>/dev/null | grep -q "proto isis"; do
        if [ $elapsed -ge 120 ]; then
            echo "[fw1] WARNING: IS-IS timeout after 120s — continuing anyway"
            return
        fi
        sleep 2
        elapsed=$((elapsed + 2))
    done
    echo "[fw1] IS-IS converged after ${elapsed}s"
}
_wait_isis

# ── Layer 1: SRv6 End.uN ─────────────────────────────────────────────────────
# FRR 10.6.0 does NOT auto-install kernel seg6local routes.
# iproute2 >= 5.19 supports 'End flavors next-csid'; Ubuntu 22.04 ships 5.15.0
# which does not — fall back to nftables destination rewrite in that case.
ip -6 route del fcbb:3000:77::/48 2>/dev/null || true
if ip -6 route add fcbb:3000:77::/48 encap seg6local action End flavors next-csid lblen 32 nflen 16 dev eth0 2>/dev/null; then
    echo "[fw1] End.uN installed via seg6local (iproute2 next-csid)"
else
    echo "[fw1] seg6local next-csid unsupported; loading nftables uSID shift"
    nft -f /deployment/nftables/fw1_usid.nft
    echo "[fw1] nftables uSID shift loaded from fw1_usid.nft ($(nft list chain ip6 usid_shift prerouting 2>/dev/null | grep -c 'daddr set') shift rules)"
fi

# ── Enable IPv6 forwarding (required for transit node) ───────────────────────
sysctl -w net.ipv6.conf.all.forwarding=1 >/dev/null
sysctl -w net.ipv6.conf.all.seg6_enabled=1 >/dev/null
sysctl -w net.ipv6.conf.default.seg6_enabled=1 >/dev/null

# ── Layer 2: SRv6 SFC service engine (SID-gated firewall) ─────────────────────
# The firewall is now an SRv6 service function. Its rules run ONLY for packets
# whose ACTIVE segment is the firewall uSID (fcbb:3000:77::/48); all other
# transit traffic is forwarded untouched. The SID→service binding lives in
# deployment/nftables/sfc/registry.conf; sfc_gen.sh emits the classify+dispatch
# engine plus the service chain into its own table (ip6 srv6_sfc), separate from
# the usid_shift forwarding core above.
#
# Superseded: fw1_policy.nft (the old "inspect every forwarded packet" model).
# Delete any stale srv6_fw table so its policy-drop forward chain cannot
# blackhole plain-transit traffic.
nft delete table ip6 srv6_fw 2>/dev/null || true

SFC_DIR=/deployment/nftables/sfc
if command -v nft >/dev/null 2>&1 && [ -x "$SFC_DIR/sfc_gen.sh" ]; then
    "$SFC_DIR/sfc_gen.sh" fw > /tmp/sfc_fw.nft
    nft -f /tmp/sfc_fw.nft
    echo "[fw1] SRv6 SFC engine loaded (service: fw) — table ip6 srv6_sfc"
    echo "[fw1] Dispatch (SID-gated):"
    nft list chain ip6 srv6_sfc dispatch 2>/dev/null | grep -E "mark|accept|counter" || true
else
    echo "[fw1] WARNING: nft or $SFC_DIR/sfc_gen.sh missing — firewall service INACTIVE"
    echo "[fw1] Node still forwards as a plain SRv6 transit node."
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
echo "[fw1] SRv6 End.uN (forwarding core): fcbb:3000:77::/48  (table ip6 usid_shift)"
echo "[fw1] SRv6 firewall service SID  : fcbb:3000:77::/48  (table ip6 srv6_sfc / svc_fw)"
echo "[fw1] Logs    : /var/log/nftables/dropped.log"
echo "[fw1] Counters: nft list table ip6 srv6_sfc"
