#!/bin/bash

wait_isis() {
    local route="fcbb:3000:10::/48"
    local elapsed=0
    echo "[edge2] Waiting for IS-IS convergence ($route)..."
    while ! ip -6 route show "$route" 2>/dev/null | grep -q "proto isis"; do
        if [ $elapsed -ge 120 ]; then
            echo "[edge2] WARNING: IS-IS timeout after 120s — installing routes anyway"
            return
        fi
        sleep 2
        elapsed=$((elapsed + 2))
    done
    echo "[edge2] IS-IS converged after ${elapsed}s — installing SRv6 policies"
}
wait_isis

# edge2 — Site C (IT) ingress PE (node_id=12, locator fcbb:3000:12::/48)
# Topology: ce4:eth2 ↔ edge2:eth1 (IT client side)
#           edge2:eth2 ↔ ids2:eth1 (SFC fabric uplink)
#
# LOW-LATENCY POLICIES ON edge2
#                                                                         
#  [LL-1]  backup-server  fc00:1000:1213::20/128                         
#          SID: fcbb:3000:9:7:8:77:10:300
#          Path: R9 → R7 → R8 → FW(uN) → edge4                               
#          Reason: R8→FW is 150 km (normal) vs R6→FW 200 km (degraded)   
#                                                                         
#  [LL-2]  Site A clients  fc00:1000:1101::/64                           
#          SID: fcbb:3000:9:7:4:11:100::                                  
#          Path: R9 → R7 → R4 → edge1  (direct, no firewall)             
#          Reason: direct fabric crossing via R7 (premium spine)          
#                                                                         
#  [LL-3]  R&D hosts (Site D)  fc00:1000:2210::/64
#          SID: fcbb:3000:9:7:5:13:100::
#          Path: R9 → R7 → R5 → edge3  (direct, no firewall)
#          Reason: direct fabric crossing via R7 (premium spine)
#
#  BANDWIDTH POLICIES ON edge2                                            
#  [BWP-2]  cloudserver (Server3)  fc00:1000:1213::30/128                
#           SID: fcbb:3000:9:2:6:77:10:300
#           Path: R9 → R2(normal spine) → R6 → FW(uN) → edge4               
#           Reason: offloads R7 which carries all existing LL routes     

# ── Local End.DX6 SID ────────────────────────────────────────────────────────
# fcbb:3000:12:100:: → decapsulate and forward to Site C IT subnet via ce4
ip -6 route del fcbb:3000:12:100:: 2>/dev/null || true
ip -6 route add fcbb:3000:12:100:: encap seg6local action End.DX6 nh6 fc00:1000:c412::2 dev eth1

# ── Site C → Site B (server subnet fc00:1000:1213::/64) ─────────────────────

# [BASIC]  IT clients → webserver + catch-all /64 (fc00:1000:1213::/64)
# Path: edge2 → R9(uN) → R7(uN) → R6(uN) → FW(uN) → edge4(End.DX6 func 0300)
# uSID: fcbb:3000 | 0009 | 0007 | 0006 | 0077 | 0010 | 0300
# WAN leg: R6→FW (200 km, degraded)
ip -6 route del fc00:1000:1213::/64 2>/dev/null || true
ip -6 route add fc00:1000:1213::/64 \
  encap seg6 mode encap \
  segs fcbb:3000:9:7:6:77:10:300 \
  dev eth2

# [LOW-LATENCY][LL-1]  IT clients → backup-server (fc00:1000:1213::20)
# Path: edge2 → R9(uN) → R7(uN) → R8(uN) → FW(uN) → edge4(End.DX6 func 0300)
# uSID: fcbb:3000 | 0009 | 0007 | 0008 | 0077 | 0010 | 0300
# WAN leg: R8→FW (150 km, normal) — 50 km shorter, no degraded quality
ip -6 route del fc00:1000:1213::20/128 2>/dev/null || true
ip -6 route add fc00:1000:1213::20/128 \
  encap seg6 mode encap \
  segs fcbb:3000:9:7:8:77:10:300 \
  dev eth2

# [BWP-2]  IT clients → cloudserver (fc00:1000:1213::30) — MAIN bandwidth path
# Path: edge2 → R9(uN) → R2(uN) → R6(uN) → FW(uN) → edge4(End.DX6 func 0300)
# uSID: fcbb:3000 | 0009 | 0002 | 0006 | 0077 | 0010 | 0300
# Spine: R2 (normal quality) — R7 offloaded; R2 carries only Server3 traffic
ip -6 route del fc00:1000:1213::30/128 2>/dev/null || true
ip -6 route add fc00:1000:1213::30/128 \
  encap seg6 mode encap \
  segs fcbb:3000:9:2:6:77:10:300 \
  dev eth2

# ── Site C → Site A (client hosts fc00:1000:1101::/64) ──────────────────────

# [LOW-LATENCY][LL-2]  IT clients → Site A clients (fc00:1000:1101::/64)
# Path: edge2 → R9(uN) → R7(uN) → R4(uN) → edge1(End.DX6 func 0100) → ce1
# uSID: fcbb:3000 | 0009 | 0007 | 0004 | 0011 | 0100 | ::
# No firewall hop — direct fabric crossing via R7 (premium spine)
ip -6 route del fc00:1000:1101::/64 2>/dev/null || true
ip -6 route add fc00:1000:1101::/64 \
  encap seg6 mode encap \
  segs fcbb:3000:9:7:4:11:100:: \
  dev eth2

# ── Site C → Site D (R&D hosts fc00:1000:2210::/64) ─────────────────────────

# [LOW-LATENCY][LL-3]  IT clients → R&D hosts (fc00:1000:2210::/64)
# Path: edge2 → R9(uN) → R7(uN) → R5(uN) → edge3(End.DX6 func 0100) → ce3
# uSID: fcbb:3000 | 0009 | 0007 | 0005 | 0013 | 0100 | ::
# No firewall hop — direct fabric crossing via R7 (premium spine)
ip -6 route del fc00:1000:2210::/64 2>/dev/null || true
ip -6 route add fc00:1000:2210::/64 \
  encap seg6 mode encap \
  segs fcbb:3000:9:7:5:13:100:: \
  dev eth2
