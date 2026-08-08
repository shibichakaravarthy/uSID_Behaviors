#!/bin/bash


# R8 is the preferred WAN exit node: R8→FW is shorter (150 km, normal)
# than R6→FW (200 km, degraded), making R8 the low-latency path to edge4.
ip -6 route del fcbb:3000:8::/48 2>/dev/null || true
ip -6 route add fcbb:3000:8::/48 encap seg6local action End flavors next-csid lblen 32 nflen 16 dev eth0


# ── Local End.X micro-SID (uA: End.X with next-csid) ────────────────────────
# fcbb:3000:8:: → shift uSID container and cross-connect toward firewall/edge4 (eth4)
#ip -6 route del fcbb:3000:8::/48 2>/dev/null || true
#ip -6 route add fcbb:3000:8::/48 encap seg6local action End.X nh6 fc00:1000:f1a2::1 flavors next-csid lblen 32 nflen 16 dev eth4
