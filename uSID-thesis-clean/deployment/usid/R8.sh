#!/bin/bash


# R8 is the preferred WAN exit node: R8→FW is shorter (150 km, normal)
# than R6→FW (200 km, degraded), making R8 the low-latency path to edge4.
#
# ── Local End (uN) micro-SID ────────────────────────────────────────────────
# 0008 is R8's NODE uSID; the next uSID in the container picks the next hop.
# See the long note in R1.sh — End.X on a node uSID forces one nexthop and
# breaks any program that asks for a different one. Here it pinned R8→firewall,
# which broke the Policy 5 / C5 return path: carrier 1 is
# 0077 0008 0007 0004 0002 0001, so after fw1 the packet reaches R8 wanting
# R8→R7, and End.X bounced it straight back to the firewall.
# The forward direction is unchanged: R8 exhausts carrier 1, moves to carrier 2
# whose first uSID is 0077, and IS-IS resolves that over R8:eth4↔firewall:eth2 —
# the same link End.X used to force.
ip -6 route del fcbb:3000:8::/48 2>/dev/null || true
ip -6 route add fcbb:3000:8::/48 encap seg6local action End flavors next-csid lblen 32 nflen 16 dev eth0

# Superseded — uA (End.X with next-csid) pinned to firewall (eth4):
#ip -6 route add fcbb:3000:8::/48 encap seg6local action End.X nh6 fc00:1000:f1a2::1 flavors next-csid lblen 32 nflen 16 dev eth4
