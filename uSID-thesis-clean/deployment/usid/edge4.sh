#!/bin/bash

# edge4 — Site B (server) egress PE (node_id=10, locator fcbb:3000:10::/48)
# Topology: firewall:eth3 ↔ edge4:eth1 (WAN/SFC side)
#           edge4:eth2 ↔ ce2:eth2 (server side)
#
#  LOW-LATENCY POLICIES ON edge4                                         
#                                                                        
#  [LL-1]  client2  fc00:1000:1101::20/128  (Site A)
#          SID: fcbb:3000:77:8:7:4:11:100
#          Path: FW(uN) → R8 → R7 → R4 → edge1                               
#          Reason: FW→R8 is 150 km (normal) vs FW→R6 200 km (degraded)   
#                                                                        
#  [LL-2]  it2  fc00:1000:2209::20/128  (Site C)
#          SID: fcbb:3000:77:8:7:9:12:100
#          Path: FW(uN) → R8 → R7 → R9 → edge2                               
#          Reason: FW→R8 is 150 km (normal) vs FW→R6 200 km (degraded)   
#                                                                        
#  [LL-3]  rd2  fc00:1000:2210::20/128  (Site D)
#          SID: fcbb:3000:77:8:7:5:13:100
#          Path: FW(uN) → R8 → R7 → R5 → edge3                               
#          Reason: FW→R8 is 150 km (normal) vs FW→R6 200 km (degraded)  

# ── Local End.DX6 SID ────────────────────────────────────────────────────────
# fcbb:3000:10:100:: → decapsulate and forward to Site B server subnet via ce2
ip -6 route del fcbb:3000:10:100:: 2>/dev/null || true
ip -6 route add fcbb:3000:10:100:: encap seg6local action End.DX6 nh6 fc00:1000:c210::2 dev eth2

# ── Site B → Site A (client hosts fc00:1000:1101::/64) ──────────────────────

# [BASIC]  server → Site A clients (catch-all /64 — covers client1 ::10, client3 ::30)
# Path: edge4 → FW(uN) → R6(uN) → R7(uN) → R4(uN) → edge1(End.DX6 func 0100) → ce1
# uSID: fcbb:3000 | 0077 | 0006 | 0007 | 0004 | 0011 | 0100
# WAN leg: FW→R6 (200 km, degraded)
ip -6 route del fc00:1000:1101::/64 2>/dev/null || true
ip -6 route add fc00:1000:1101::/64 \
  encap seg6 mode encap \
  segs fcbb:3000:77:6:7:4:11:100 \
  dev eth1

# [LOW-LATENCY][LL-1]  server → client2 (fc00:1000:1101::20)
# Path: edge4 → FW(uN) → R8(uN) → R7(uN) → R4(uN) → edge1(End.DX6 func 0100) → ce1
# uSID: fcbb:3000 | 0077 | 0008 | 0007 | 0004 | 0011 | 0100
# WAN leg: FW→R8 (150 km, normal) — shorter and lower loss than FW→R6
ip -6 route del fc00:1000:1101::20/128 2>/dev/null || true
ip -6 route add fc00:1000:1101::20/128 \
  encap seg6 mode encap \
  segs fcbb:3000:77:8:7:4:11:100 \
  dev eth1

# ── Site B → Site C (IT hosts fc00:1000:2209::/64) ──────────────────────────

# [BASIC]  server → Site C IT clients (catch-all /64 — covers it1 ::10, it3 ::30)
# Path: edge4 → FW(uN) → R6(uN) → R7(uN) → R9(uN) → edge2(End.DX6 func 0100) → ce4
# uSID: fcbb:3000 | 0077 | 0006 | 0007 | 0009 | 0012 | 0100
# WAN leg: FW→R6 (200 km, degraded)
ip -6 route del fc00:1000:2209::/64 2>/dev/null || true
ip -6 route add fc00:1000:2209::/64 \
  encap seg6 mode encap \
  segs fcbb:3000:77:6:7:9:12:100 \
  dev eth1

# [LOW-LATENCY][LL-2]  server → it2 (fc00:1000:2209::20)
# Path: edge4 → FW(uN) → R8(uN) → R7(uN) → R9(uN) → edge2(End.DX6 func 0100) → ce4
# uSID: fcbb:3000 | 0077 | 0008 | 0007 | 0009 | 0012 | 0100
# WAN leg: FW→R8 (150 km, normal) — shorter and lower loss than FW→R6
ip -6 route del fc00:1000:2209::20/128 2>/dev/null || true
ip -6 route add fc00:1000:2209::20/128 \
  encap seg6 mode encap \
  segs fcbb:3000:77:8:7:9:12:100 \
  dev eth1

# ── Site B → Site D (R&D hosts fc00:1000:2210::/64) ─────────────────────────

# [BASIC]  server → Site D R&D clients (catch-all /64 — covers rd1 ::10, rd3 ::30)
# Path: edge4 → FW(uN) → R6(uN) → R7(uN) → R5(uN) → edge3(End.DX6 func 0100) → ce3
# uSID: fcbb:3000 | 0077 | 0006 | 0007 | 0005 | 0013 | 0100
# WAN leg: FW→R6 (200 km, degraded)
ip -6 route del fc00:1000:2210::/64 2>/dev/null || true
ip -6 route add fc00:1000:2210::/64 \
  encap seg6 mode encap \
  segs fcbb:3000:77:6:7:5:13:100 \
  dev eth1

# [LOW-LATENCY][LL-3]  server → rd2 (fc00:1000:2210::20)
# Path: edge4 → FW(uN) → R8(uN) → R7(uN) → R5(uN) → edge3(End.DX6 func 0100) → ce3
# uSID: fcbb:3000 | 0077 | 0008 | 0007 | 0005 | 0013 | 0100
# WAN leg: FW→R8 (150 km, normal) — shorter and lower loss than FW→R6
ip -6 route del fc00:1000:2210::20/128 2>/dev/null || true
ip -6 route add fc00:1000:2210::20/128 \
  encap seg6 mode encap \
  segs fcbb:3000:77:8:7:5:13:100 \
  dev eth1
