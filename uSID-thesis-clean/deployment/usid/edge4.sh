# ── Local End.DX6 SID ────────────────────────────────────────────────────────
# fcbb:3000:10:100:: → decapsulate and forward to Site B server subnet via ce2
ip -6 route del fcbb:3000:10:100:: 2>/dev/null || true
ip -6 route add fcbb:3000:10:100:: encap seg6local action End.DX6 nh6 fc00:1000:c210::2 dev eth2

# ── Site B → Site A (client hosts fc00:1000:1101::/64) ──────────────────────

# [BASIC]  server → Site A clients
# Path: edge4 → FW(uN) → R6(uN) → R7(uN) → R4(uN) → edge1(End.DX6 func 0100)
# uSID: fcbb:3000 | 0006 | 0007 | 0004 | 0011 | 0100
# WAN leg: FW→R6 (200 km, degraded)
#ip -6 route del fc00:1000:1101::/64 2>/dev/null || true
#ip -6 route add fc00:1000:1101::/64 encap seg6 mode encap segs fcbb:3000:6:7:11:100:: dev eth1

# ── Site B → Site A (client hosts fc00:1000:1101::/64) ──────────────────────

# [Explicit]  server → Site A clients
# Path: edge4 → FW → R8(uA) → R7(uA) → R1(uA) → edge1(End.DX6 func 0100)
# uSID: fcbb:3000 | 0008 | 0007 | 0001 | 0011 | 0100
# WAN leg: FW→R8 (150 km, normal)
ip -6 route del fc00:1000:1101::/64 2>/dev/null || true
ip -6 route add fc00:1000:1101::/64 encap seg6 mode encap segs fcbb:3000:8:7:1:11:100:: dev eth1
