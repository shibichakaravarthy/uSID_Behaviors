#!/bin/bash

wait_isis() {
    local route="fcbb:3000:10::/48"
    local elapsed=0
    echo "[edge3] Waiting for IS-IS convergence ($route)..."
    while ! ip -6 route show "$route" 2>/dev/null | grep -q "proto isis"; do
        if [ $elapsed -ge 120 ]; then
            echo "[edge3] WARNING: IS-IS timeout after 120s — installing routes anyway"
            return
        fi
        sleep 2
        elapsed=$((elapsed + 2))
    done
    echo "[edge3] IS-IS converged after ${elapsed}s — installing SRv6 policies"
}
wait_isis

# edge3 — Site D (R&D) ingress PE (node_id=13, locator fcbb:3000:13::/48)
# Topology: ce3:eth2 ↔ edge3:eth1 (R&D client side)
#           edge3:eth2 ↔ ids3:eth1 (SFC fabric uplink)
#
#  LOW-LATENCY POLICIES ON edge3                                          
#
#  [LL-1]  backup-server  fc00:1000:1213::20/128                         
#          SID: fcbb:3000:5:7:8:77:10:300
#          Path: R5 → R7 → R8 → FW(uN) → edge4                               
#          Reason: R8→FW is 150 km (normal) vs R6→FW 200 km (degraded)   
#                                                                         
#  [LL-2]  Site A clients  fc00:1000:1101::/64                           
#          SID: fcbb:3000:5:7:4:11:100::                                  
#          Path: R5 → R7 → R4 → edge1  (direct, no firewall)             
#          Reason: direct fabric crossing via R7 (premium spine)          
#                                                                         
#  [LL-3]  IT hosts (Site C)  fc00:1000:2209::/64
#          SID: fcbb:3000:5:7:9:12:100::
#          Path: R5 → R7 → R9 → edge2  (direct, no firewall)
#          Reason: direct fabric crossing via R7 (premium spine)

#  BANDWIDTH POLICIES ON edge3                                            
#  [BWP-2]  cloudserver (Server3)  fc00:1000:1213::30/128                
#           SID: fcbb:3000:5:2:6:77:10:300
#           Path: R5 → R2(normal spine) → R6 → FW(uN) → edge4               
#           Reason: offloads R7 which carries all existing LL routes 

# ── Local End.DX6 SID ────────────────────────────────────────────────────────
# fcbb:3000:13:100:: → decapsulate and forward to Site D R&D subnet via ce3
ip -6 route del fcbb:3000:13:100:: 2>/dev/null || true
ip -6 route add fcbb:3000:13:100:: encap seg6local action End.DX6 nh6 fc00:1000:c313::2 dev eth1

# ── Site D → Site B (server subnet fc00:1000:1213::/64) ─────────────────────

# [BASIC]  R&D clients → webserver + catch-all /64 (fc00:1000:1213::/64)
# Path: edge3 → R5(uN) → R7(uN) → R6(uN) → FW(uN) → edge4(End.DX6 func 0300)
# uSID: fcbb:3000 | 0005 | 0007 | 0006 | 0077 | 0010 | 0300
# WAN leg: R6→FW (200 km, degraded)
ip -6 route del fc00:1000:1213::/64 2>/dev/null || true
ip -6 route add fc00:1000:1213::/64 \
  encap seg6 mode encap \
  segs fcbb:3000:5:7:6:77:10:300 \
  dev eth2

# [LOW-LATENCY][LL-1]  R&D clients → backup-server (fc00:1000:1213::20)
# Path: edge3 → R5(uN) → R7(uN) → R8(uN) → FW(uN) → edge4(End.DX6 func 0300)
# uSID: fcbb:3000 | 0005 | 0007 | 0008 | 0077 | 0010 | 0300
# WAN leg: R8→FW (150 km, normal) — 50 km shorter, no degraded quality
ip -6 route del fc00:1000:1213::20/128 2>/dev/null || true
ip -6 route add fc00:1000:1213::20/128 \
  encap seg6 mode encap \
  segs fcbb:3000:5:7:8:77:10:300 \
  dev eth2

# [BWP-2]  R&D clients → cloudserver (fc00:1000:1213::30) — MAIN bandwidth path
# Path: edge3 → R5(uN) → R2(uN) → R6(uN) → FW(uN) → edge4(End.DX6 func 0300)
# uSID: fcbb:3000 | 0005 | 0002 | 0006 | 0077 | 0010 | 0300
# Spine: R2 (normal quality) — R7 offloaded; R2 carries only Server3 traffic
ip -6 route del fc00:1000:1213::30/128 2>/dev/null || true
ip -6 route add fc00:1000:1213::30/128 \
  encap seg6 mode encap \
  segs fcbb:3000:5:2:6:77:10:300 \
  dev eth2

# ── Site D → Site A (client hosts fc00:1000:1101::/64) ──────────────────────

# [LOW-LATENCY][LL-2]  R&D clients → Site A clients (fc00:1000:1101::/64)
# Path: edge3 → R5(uN) → R7(uN) → R4(uN) → edge1(End.DX6 func 0100) → ce1
# uSID: fcbb:3000 | 0005 | 0007 | 0004 | 0011 | 0100 | ::
# No firewall hop — direct fabric crossing via R7 (premium spine)
ip -6 route del fc00:1000:1101::/64 2>/dev/null || true
ip -6 route add fc00:1000:1101::/64 \
  encap seg6 mode encap \
  segs fcbb:3000:5:7:4:11:100:: \
  dev eth2

# ── Site D → Site C (IT hosts fc00:1000:2209::/64) ──────────────────────────

# [LOW-LATENCY][LL-3]  R&D clients → IT hosts (fc00:1000:2209::/64)
# Path: edge3 → R5(uN) → R7(uN) → R9(uN) → edge2(End.DX6 func 0100) → ce4
# uSID: fcbb:3000 | 0005 | 0007 | 0009 | 0012 | 0100 | ::
# No firewall hop — direct fabric crossing via R7 (premium spine)
ip -6 route del fc00:1000:2209::/64 2>/dev/null || true
ip -6 route add fc00:1000:2209::/64 \
  encap seg6 mode encap \
  segs fcbb:3000:5:7:9:12:100:: \
  dev eth2
