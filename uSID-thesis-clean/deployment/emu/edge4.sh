#!/bin/bash
# edge4 — Site B egress PE (node_id=10, locator fcbb:3000:10::/48)
# Topology: fw1:eth3 ↔ edge4:eth1 (fabric side)
#           edge4:eth2 ↔ ce2:eth2 (server side)
#
# Emulator only: one policy (P1), installed at boot. Not used by experiments.

# ── Local End.DX6 SID ────────────────────────────────────────────────────────
# fcbb:3000:10:100:: → decapsulate and forward to Site B server subnet via ce2
ip -6 route del fcbb:3000:10:100:: 2>/dev/null || true
ip -6 route add fcbb:3000:10:100:: encap seg6local action End.DX6 nh6 fc00:1000:c210::2 dev eth2

# ── [Policy 1 return]  Site B → Site A clients (fc00:1000:1101::/64) ─────────
# Path: edge4 → FW → R6(uN) → R7(uN) → edge1(End.DX6 func 0100)
# uSID: fcbb:3000 | 0006 | 0007 | 0011 | 0100
# R7 → edge1 is not adjacent; IS-IS resolves it via R1/R4 → ids1.
ip -6 route del fc00:1000:1101::/64 2>/dev/null || true
ip -6 route add fc00:1000:1101::/64 encap seg6 mode encap.red segs fcbb:3000:6:7:11:100:: dev eth1

echo "[edge4] P1 return installed: fc00:1000:1101::/64 -> fcbb:3000:6:7:11:100::"
