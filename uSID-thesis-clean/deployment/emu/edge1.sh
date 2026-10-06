#!/bin/bash
# edge1 — Site A ingress PE (node_id=11, locator fcbb:3000:11::/48)
# Topology: ce1:eth2 ↔ edge1:eth1 (client side)
#           edge1:eth2 ↔ ids1:eth1 (SFC fabric uplink)
#
# Emulator only: one policy (P1), installed at boot. Not used by experiments.
#
# ── uSID node identifiers ─────────────────────────────────────────────────────
#     0006 = R6     0007 = R7     0010 = edge4  0011 = edge1
#     0100 = End.DX6 function

# ── Local End.DX6 SID (return traffic) ──────────────────────────────────────
# fcbb:3000:11:100:: → decapsulate and forward to Site A client subnet via ce1
ip -6 route del fcbb:3000:11:100:: 2>/dev/null || true
ip -6 route add fcbb:3000:11:100:: encap seg6local action End.DX6 nh6 fc00:1000:c111::2 dev eth1

# ── [Policy 1]  Site A → webserver (fc00:1000:1213::10/128) ───────────────────
# Path: edge1 → R7(uN) → R6(uN) → FW → edge4(End.DX6 func 0100)
# uSID: fcbb:3000 | 0007 | 0006 | 0010 | 0100
# `encap.red`: the single carrier goes in the DA, not also in an SRH.
# ::20 (backup) and ::30 (cloud) stay on plain IS-IS as the native-IPv6 control.
ip -6 route del fc00:1000:1213::10/128 2>/dev/null || true
ip -6 route add fc00:1000:1213::10/128 encap seg6 mode encap.red segs fcbb:3000:7:6:10:100:: dev eth2

echo "[edge1] P1 installed: fc00:1000:1213::10 -> fcbb:3000:7:6:10:100::"
