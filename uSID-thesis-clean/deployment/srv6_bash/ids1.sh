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
# 2. 'action End' has no flavors and no lblen/nflen, so classic End needs no
#    iproute2 version check at all. (The uSID side needs iproute2 >= 5.19 for
#    'flavors next-csid'; usid-ids:1.0 is Alpine 3.22 with iproute2 6.15.0, so
#    that requirement is met and the destination-rewrite fallback both scripts
#    used to carry was never necessary. It is gone from both — see below.)
# 3. The route anchor is eth1, a real data link, not eth0 (management).
#
# ── NO nftables FALLBACK ────────────────────────────────────────────────────
# A destination rewrite performed by nftables produces packet evidence that
# cannot be distinguished from a kernel seg6local endpoint that never ran. Under
# Thesis §4.8 that is fabricated execution evidence, so there is no fallback
# path here and none in deployment/usid/ids1.sh: the kernel route installs or
# the node is not fit to observe. nftables is used only for SID-gated service
# dispatch, never as a substitute for a forwarding behaviour.
#
# ── ACTION REQUIRED ELSEWHERE ───────────────────────────────────────────────
# deployment/nftables/sfc/registry.conf binds SIDs to services. It still refers
# to fcbb:3000:82::/48, and sfc_gen.sh defaults LOCATOR_BLOCK to fcbb:3000, so
# in this lab the dispatch chain never matches and Suricata receives nothing
# even under Policy 3. Forwarding is unaffected — that is the seg6local End
# route below — but the service does not run, which means the two mandatory
# transit service nodes of §4.3 do not behave alike across the two
# representations. This is an OPEN DECISION, recorded as Q-E in
# ai_workbench/ARCHITECTURE.md §13. Do not change registry.conf or sfc_gen.sh
# to work around it before that decision is made.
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

# nftables is installed in the image (deployment/docker/Dockerfile.ids) and is
# used only for SID-gated service dispatch, never as a substitute for the SRv6
# forwarding behaviour. There is no install-at-deploy-time bootstrap: a node
# that has to fetch its own tooling is not a node whose state was declared.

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
    echo "[ids1] Rebuild the service image with Suricata installed"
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