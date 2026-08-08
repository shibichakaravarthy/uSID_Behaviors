#!/bin/bash

# R8 is the preferred WAN exit node: R8→FW is shorter (150 km, normal)
# than R6→FW (200 km, degraded), making R8 the low-latency path to edge4.

# ── Local End SID (classic, uncompressed) ───────────────────────────────────
#ip -6 route del fcbb:2000:8:: 2>/dev/null || true
#ip -6 route add fcbb:2000:8:: encap seg6local action End dev eth0

# ── Local End.X SID (classic, uncompressed) ─────────────────────────────────
# fcbb:2000:8:: → cross-connect toward firewall/edge4 (eth4)
ip -6 route del fcbb:2000:8:: 2>/dev/null || true
ip -6 route add fcbb:2000:8:: encap seg6local action End.X nh6 fc00:1000:f1a2::1 dev eth4