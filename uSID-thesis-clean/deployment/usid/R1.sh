#!/bin/bash

# ── Local End (uN) micro-SID ────────────────────────────────────────────────
# FRR IS-IS SRv6 does NOT auto-install the kernel End route — must be done manually.
#
# 0001 is R1's NODE uSID, and every policy in deployment/usid/edge1.sh and
# edge4.sh uses it that way — as "go to R1", not "go to R1 and leave via a named
# adjacency". Per RFC 9800 a node uSID is End (uN); the next uSID in the
# container decides the next hop, resolved by IS-IS.
#
# WHY THIS IS NOT End.X ANY MORE (was: uA cross-connect pinned to R7 via eth4)
# ---------------------------------------------------------------------------
# End.X ignores the next uSID and forces its configured nexthop. That is fine
# while every policy happens to want R1→R7, but it silently breaks any program
# that names a different next hop after 0001:
#   • Policy 5 / C5 forward  : ...0001 0002... wants R1→R2, End.X sent it to R7,
#     which then had to route back down to R2 — two extra hops that were never
#     in the program and that pollute every C5 latency figure.
#   • Policy 5 / C5 return   : carrier 1 ends at R1, so R1 must exhaust it and
#     forward to carrier 2's first uSID 0082 (ids1, directly adjacent). End.X
#     sent that to R7 instead.
# With End (uN) both cases follow the programmed path, and the R1→R7 policies
# (Policy 2, C2/C3/C4) are unaffected — R1:eth4↔R7:eth1 is a direct adjacency,
# so IS-IS picks exactly the same next hop End.X used to force.
#
# To demonstrate End.X (uA) properly, allocate a SEPARATE adjacency uSID for the
# R1→R7 link rather than overloading the node uSID 0001; the old line is kept
# below for reference.
ip -6 route del fcbb:3000:1::/48 2>/dev/null || true
ip -6 route add fcbb:3000:1::/48 encap seg6local action End flavors next-csid lblen 32 nflen 16 dev eth0

# Superseded — uA (End.X with next-csid) pinned to R7 (eth4):
#ip -6 route add fcbb:3000:1::/48 encap seg6local action End.X nh6 fc00:1000:208::2 flavors next-csid lblen 32 nflen 16 dev eth4
