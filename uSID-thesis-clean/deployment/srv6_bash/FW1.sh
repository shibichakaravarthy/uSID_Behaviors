#!/bin/bash
# ════════════════════════════════════════════════════════════════════════════════
# fw1.sh — Firewall Service Node Deployment  (CLASSIC SRv6, RFC 8986)
# ════════════════════════════════════════════════════════════════════════════════
# Thesis: Observation of IPv6 SRv6 Network Programming
#
# Node    : fw1 (node_id=77)
# Locator : fcbb:2000:77::/48
# Role    : SRv6 service function — stateful packet filtering via nftables
#
# Architecture layers:
#   [1] SRv6 layer : End (RFC 8986 §4.1) — decrement Segments Left, copy the
#                    next 128-bit SID into the DA, forward. Nothing compressed.
#   [2] Service    : nftables — inspects forwarded traffic, enforces policy
#
# Service function chain position:
#   ... → R6(End) OR R8(End) → fw1(End) → edge4(End.DX6) → servers
#
# Topology connections:
#   fw1:eth1 ← R6:eth4    (WAN exit via R6, degraded 200 km)
#   fw1:eth2 ← R8:eth4    (WAN exit via R8, normal 150 km)
#   fw1:eth3 → edge4:eth1 (toward Site B servers)
#
# ── WHAT CHANGED FROM THE uSID VERSION ──────────────────────────────────────
# 1. Locator block is fcbb:2000::/32, not fcbb:3000::/32.
# 2. 'action End' has no flavors and no lblen/nflen, so classic End needs no
#    iproute2 version check at all. (The uSID side needs iproute2 >= 5.19 for
#    'flavors next-csid'; usid-fw:1.0 is Alpine 3.22 with iproute2 6.15.0, so
#    that requirement is met.)
# 3. The route anchor is eth1, a real data link, not eth0 (management).
#
# ── NO nftables FALLBACK ────────────────────────────────────────────────────
# The nftables uSID-shift fallback (fw1_usid.nft) is gone from this script and
# from deployment/usid/fw1.sh, and both rulesets are archived under
# archive/pre-redesign/unused/deployment/nftables/. A destination rewrite
# performed by nftables produces packet evidence that cannot be distinguished
# from a kernel seg6local endpoint that never ran; under Thesis §4.8 that is
# fabricated execution evidence. Nothing rewrites the destination address by
# hand any more — the kernel does the whole End behaviour, or the node is not
# fit to observe. nftables is used only for the service layer below.
#
# ── ACTION REQUIRED ELSEWHERE ───────────────────────────────────────────────
# deployment/nftables/sfc/registry.conf binds SIDs to services. It still refers
# to fcbb:3000:77::/48, and sfc_gen.sh defaults LOCATOR_BLOCK to fcbb:3000, so
# in this lab the dispatch chain never matches and the firewall service stays
# silent even under Policy 3. Forwarding is unaffected — that is the seg6local
# End route below — but the service does not run, which means the two mandatory
# transit service nodes of §4.3 do not behave alike across the two
# representations. This is an OPEN DECISION, recorded as Q-E in
# ai_workbench/ARCHITECTURE.md §13. Do not change registry.conf or sfc_gen.sh
# to work around it before that decision is made.
# ════════════════════════════════════════════════════════════════════════════════

set -e

# ── Wait for IS-IS convergence ────────────────────────────────────────────────
# Do not install SRv6 state before the egress locator is reachable; a packet
# whose DA has just been set to edge4's SID is dropped if IS-IS has not yet
# announced fcbb:2000:10::/48.
_wait_isis() {
    local route="fcbb:2000:10::/48"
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

# ── Layer 1: SRv6 End ────────────────────────────────────────────────────────
# FRR 10.6.0 advertises the locator but does NOT auto-install kernel seg6local
# routes, so this is done by hand. This is the "advertised vs installed" gap.
ip -6 route del fcbb:2000:77::/48 2>/dev/null || true
ip -6 route add fcbb:2000:77::/48 encap seg6local action End dev eth1
echo "[fw1] End installed (classic SRv6): fcbb:2000:77::/48"

# ── Enable IPv6 forwarding (required for transit node) ───────────────────────
sysctl -w net.ipv6.conf.all.forwarding=1 >/dev/null
sysctl -w net.ipv6.conf.all.seg6_enabled=1 >/dev/null
sysctl -w net.ipv6.conf.default.seg6_enabled=1 >/dev/null

# ── Layer 2: SRv6 SFC service engine (SID-gated firewall) ────────────────────
# The firewall is an SRv6 service function. Its rules run ONLY for packets whose
# ACTIVE segment is the firewall SID (fcbb:2000:77::/48); all other transit
# traffic is forwarded untouched. The SID→service binding lives in
# deployment/nftables/sfc/registry.conf; sfc_gen.sh emits the classify+dispatch
# engine plus the service chain into its own table (ip6 srv6_sfc).
#
# Superseded: fw1_policy.nft (the old "inspect every forwarded packet" model).
# Delete any stale srv6_fw table so its policy-drop forward chain cannot
# blackhole plain-transit traffic. Also drop the uSID shift table if a previous
# uSID run left one behind — in classic SRv6 it would corrupt the DA.
nft delete table ip6 srv6_fw 2>/dev/null || true
nft delete table ip6 usid_shift 2>/dev/null || true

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
mkdir -p /var/log/nftables
if command -v dmesg >/dev/null 2>&1; then
    ( while true; do
        dmesg -w 2>/dev/null | grep '\[FW-' >> /var/log/nftables/dropped.log 2>/dev/null
        sleep 5
    done ) &
fi

echo "[fw1] Deployment complete."
echo "[fw1] SRv6 End (forwarding)   : fcbb:2000:77::/48"
echo "[fw1] Firewall service SID    : fcbb:2000:77::/48  (table ip6 srv6_sfc / svc_fw)"
echo "[fw1] Logs    : /var/log/nftables/dropped.log"
echo "[fw1] Counters: nft list table ip6 srv6_sfc"
echo "[fw1] NOTE: counters stay at zero unless a policy names fcbb:2000:77:: in"
echo "[fw1]       its segment list — see Policy 3 in edge1.sh / edge4.sh."