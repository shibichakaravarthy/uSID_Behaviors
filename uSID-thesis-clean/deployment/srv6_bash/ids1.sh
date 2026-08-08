#!/bin/bash
# ════════════════════════════════════════════════════════════════════════════════
# ids1.sh — IDS Service Node Deployment (Site A uplink)  (CLASSIC SRv6, RFC 8986)
# ════════════════════════════════════════════════════════════════════════════════
# Thesis: Observation of IPv6 SRv6 Network Programming
#
# Node    : ids1 (node_id=82)
# Locator : fcbb:2000:82::/48
# Role    : SRv6 service function — passive IDS via Suricata (no packet dropping)
#
# SFC position (two modes):
#   [Implicit]  edge1 → ids1 → fabric
#               ids1 is physically inline: ALL Site A traffic crosses it whether
#               or not its SID appears in the segment list.
#   [Explicit]  edge1 → ids1 → R7 → R8 → fw1 → edge4
#               SID list names fcbb:2000:82:: — only then does the IDS inspect.
#
# Architecture layers:
#   [1] SRv6 layer : End (RFC 8986 §4.1) — classic, uncompressed
#   [2] Service    : Suricata on NFQUEUE 0, gated on the active SID
#
# Topology connections:
#   ids1:eth1 ← edge1:eth2  (Site A ingress traffic)
#   ids1:eth2 → R1 fabric   (uplink toward IS-IS fabric)
#   ids1:eth3 → R4 fabric   (uplink toward IS-IS fabric)
#
# ── WHAT CHANGED FROM THE uSID VERSION ──────────────────────────────────────
# 1. Locator block is fcbb:2000::/32, not fcbb:3000::/32.
# 2. 'action End' has no flavors and no lblen/nflen. The old iproute2 >= 5.19
#    requirement is GONE — next-csid was the only thing that needed it. Plain
#    seg6local End works on the 5.15 that Ubuntu 22.04 ships, so the "node
#    degrades to plain IPv6 transit" warning path no longer applies and the
#    install is treated as mandatory rather than best-effort.
# 3. The route anchor is eth1, a real data link, not eth0 (management).
#
# ── ACTION REQUIRED ELSEWHERE ───────────────────────────────────────────────
# deployment/nftables/sfc/registry.conf binds SIDs to services. It still refers
# to fcbb:3000:82::/48. Update it to fcbb:2000:82::/48 or the dispatch chain
# will never match and Suricata will receive nothing even under Policy 3.
# ════════════════════════════════════════════════════════════════════════════════

set -e

# ── Layer 1: SRv6 End ────────────────────────────────────────────────────────
# FRR IS-IS advertises the locator but does not install the kernel route.
ip -6 route del fcbb:2000:82::/48 2>/dev/null || true
ip -6 route add fcbb:2000:82::/48 encap seg6local action End dev eth1
echo "[ids1] End installed (classic SRv6): fcbb:2000:82::/48"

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
# The dispatch chain enqueues to NFQUEUE 0 ONLY packets whose ACTIVE segment is
# the IDS SID (fcbb:2000:82::/48); everything else is forwarded untouched and
# never reaches Suricata. SID→service binding: deployment/nftables/sfc/registry.conf.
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
# promiscuous AF_PACKET capture: the IDS does not sniff unrelated traffic.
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
echo "[ids1] SRv6 End       : fcbb:2000:82::/48"
echo "[ids1] IDS service SID: fcbb:2000:82::/48 → NFQUEUE 0 (Suricata, SID-gated)"
echo "[ids1] Counters: nft list table ip6 srv6_sfc"
echo "[ids1] Alerts  : /var/log/suricata/fast.log"
echo "[ids1] EVE JSON: /var/log/suricata/eve.json"
echo "[ids1] Control : suricatasc -c /var/run/suricata/suricata-command.socket"
echo "[ids1] NOTE: nothing reaches Suricata unless a policy names fcbb:2000:82::"
echo "[ids1]       in its segment list — see Policy 3 in edge1.sh / edge4.sh."