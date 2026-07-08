#!/bin/bash

# Wait until IS-IS has distributed routes for the server-side locator (edge4).
# Without this the SRv6 encap routes are installed before the fabric knows how
# to forward through R4/R7/R6/R8, so the first pings after a fresh deploy drop.
wait_isis() {
    local route="fcbb:3000:10::/48"
    local elapsed=0
    echo "[edge1] Waiting for IS-IS convergence ($route)..."
    while ! ip -6 route show "$route" 2>/dev/null | grep -q "proto isis"; do
        if [ $elapsed -ge 120 ]; then
            echo "[edge1] WARNING: IS-IS timeout after 120s — installing routes anyway"
            return
        fi
        sleep 2
        elapsed=$((elapsed + 2))
    done
    echo "[edge1] IS-IS converged after ${elapsed}s — installing SRv6 policies"
}
wait_isis

# edge1 — Site A ingress PE (node_id=11, locator fcbb:3000:11::/48)
# Topology: ce1:eth2 ↔ edge1:eth1 (client side)
#           edge1:eth2 ↔ ids1:eth1 (SFC fabric uplink)

#  ── Local End.DX6 SID ────────────────────────────────────────────────────────
# fcbb:3000:11:100:: → decapsulate and forward to Site A client subnet via ce1
ip -6 route del fcbb:3000:11:100:: 2>/dev/null || true
ip -6 route add fcbb:3000:11:100:: encap seg6local action End.DX6 nh6 fc00:1000:c111::2 dev eth1

# ── Site A → Site B (server subnet fc00:1000:1213::/64) ─────────────────────

# [BASIC]  client → Site B servers (catch-all /64 — covers webserver ::10, backup-server ::20, cloudserver ::30)
# Path: edge1 → R7(uN) → R6(uN) → FW(uN) → edge4(End.DX6 func 0300)
# uSID: fcbb:3000 | 0007 | 0006 | 0077 | 0010 | 0300
# WAN leg: R6→FW (200 km, degraded)
ip -6 route del fc00:1000:1213::/64 2>/dev/null || true
ip -6 route add fc00:1000:1213::/64 \
  encap seg6 mode encap \
  segs fcbb:3000:7:6:77:10:300:: \
  dev eth2

