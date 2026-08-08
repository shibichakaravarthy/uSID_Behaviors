#!/bin/bash

# ── Local End.DX6 SID ────────────────────────────────────────────────────────
# fcbb:2000:10:100:: → decapsulate and forward to Site B server subnet via ce2
ip -6 route del fcbb:2000:10:100:: 2>/dev/null || true
ip -6 route add fcbb:2000:10:100:: encap seg6local action End.DX6 nh6 fc00:1000:c210::2 dev eth2

# ── Site B → Site A (client hosts fc00:1000:1101::/64) ──────────────────────

# [BASIC]  server → Site A clients
# Path: edge4 → FW → R6(End.X) → R7(End.X) → R4(End.X) → edge1(End.DX6 func 0100)
# SID list: fcbb:2000:6:: | fcbb:2000:7:: | fcbb:2000:4:: | fcbb:2000:11:100::
# WAN leg: FW→R6 (200 km, degraded)
#ip -6 route del fc00:1000:1101::/64 2>/dev/null || true
#ip -6 route add fc00:1000:1101::/64 encap seg6 mode encap segs fcbb:2000:6::,fcbb:2000:7::,fcbb:2000:4::,fcbb:2000:11:100:: dev eth1

# ── Site B → Site A (client hosts fc00:1000:1101::/64) ──────────────────────

# [Explicit]  server → Site A clients
# Path: edge4 → FW → R8(End.X) → R7(End.X) → R1(End.X) → edge1(End.DX6 func 0100)
# SID list: fcbb:2000:8:: | fcbb:2000:7:: | fcbb:2000:1:: | fcbb:2000:11:100::
# WAN leg: FW→R8 (150 km, normal)
ip -6 route del fc00:1000:1101::/64 2>/dev/null || true
ip -6 route add fc00:1000:1101::/64 encap seg6 mode encap segs fcbb:2000:8::,fcbb:2000:7::,fcbb:2000:1::,fcbb:2000:11:100:: dev eth1