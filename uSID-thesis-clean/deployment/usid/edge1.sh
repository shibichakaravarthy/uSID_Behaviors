# edge1 — Site A ingress PE (node_id=11, locator fcbb:3000:11::/48)
# Topology: ce1:eth2 ↔ edge1:eth1 (client side)
#           edge1:eth2 ↔ ids1:eth1 (SFC fabric uplink)

#  ── Local End.DX6 SID ────────────────────────────────────────────────────────
# fcbb:3000:11:100:: → decapsulate and forward to Site A client subnet via ce1
ip -6 route del fcbb:3000:11:100:: 2>/dev/null || true
ip -6 route add fcbb:3000:11:100:: encap seg6local action End.DX6 nh6 fc00:1000:c111::2 dev eth1

# ── Site A → Site B (server subnet fc00:1000:1213::/64) ─────────────────────

# [BASIC]  client → Site B servers 
# Path: edge1 → R7(uN) → R6(uN) → edge4(End.DX6 func 0100)
# uSID: fcbb:3000 | 0007 | 0006 | 0010 | 0100
# WAN leg: R6→FW (200 km, degraded)
#ip -6 route del fc00:1000:1213::10/128 2>/dev/null || true

#ip -6 route add fc00:1000:1213::10/128 encap seg6 mode encap segs fcbb:3000:7:6:10:300:: dev eth2

# ── Site A → Site B (server subnet fc00:1000:1213::/64) ─────────────────────

# [Explicit]  client → Site B servers
# Path: edge1 → R1(uA) → R7(uA) → R8(uA) → FW → edge4(End.DX6 func 0300)
# uSID: fcbb:3000 | 0001 | 0007 | 0008 | 0010 | 0300
# WAN leg: R8→FW (150 km, normal)
ip -6 route del fc00:1000:1213::10/128 2>/dev/null || true

ip -6 route add fc00:1000:1213::10/128 encap seg6 mode encap segs fcbb:3000:1:7:8:10:100:: dev eth2
