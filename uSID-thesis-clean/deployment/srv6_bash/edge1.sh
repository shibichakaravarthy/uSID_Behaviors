#!/bin/bash
# edge1 — Site A ingress PE (node_id=11, locator fcbb:2000:11::/48)
# Topology: ce1:eth2 ↔ edge1:eth1 (client side)
#           edge1:eth2 ↔ ids1:eth1 (SFC fabric uplink)

#  ── Local End.DX6 SID ────────────────────────────────────────────────────────
# fcbb:2000:11:100:: → decapsulate and forward to Site A client subnet via ce1
ip -6 route del fcbb:2000:11:100:: 2>/dev/null || true
ip -6 route add fcbb:2000:11:100:: encap seg6local action End.DX6 nh6 fc00:1000:c111::2 dev eth1

# ── Site A → Site B (server subnet fc00:1000:1213::/64) ─────────────────────

# [BASIC]  client → Site B servers
# Path: edge1 → R7(End.X) → R6(End.X) → edge4(End.DX6 func 0100)
# SID list: fcbb:2000:7:: | fcbb:2000:6:: | fcbb:2000:10:100::
# WAN leg: R6→FW (200 km, degraded)
#ip -6 route del fc00:1000:1213::10/128 2>/dev/null || true
#ip -6 route add fc00:1000:1213::10/128 encap seg6 mode encap segs fcbb:2000:7::,fcbb:2000:6::,fcbb:2000:10:100:: dev eth2

# ── Site A → Site B (server subnet fc00:1000:1213::/64) ─────────────────────

# [Explicit]  client → Site B servers
# Path: edge1 → R1(End.X) → R7(End.X) → R8(End.X) → edge4(End.DX6 func 0100)
# SID list: fcbb:2000:1:: | fcbb:2000:7:: | fcbb:2000:8:: | fcbb:2000:10:100::
# WAN leg: R8→FW (150 km, normal)
#
# NOTE: the original uSID comment for this path said "func 0300", but the
# actual configured compressed address ended in ...10:100::, i.e. it really
# decapsulates via edge4's func 0100 (End.DX6). This conversion preserves
# what was actually configured (func 0100) rather than the stale comment —
# worth double-checking which one is the intended behavior for your topology.
ip -6 route del fc00:1000:1213::10/128 2>/dev/null || true
ip -6 route add fc00:1000:1213::10/128 encap seg6 mode encap segs fcbb:2000:1::,fcbb:2000:7::,fcbb:2000:8::,fcbb:2000:10:100:: dev eth2