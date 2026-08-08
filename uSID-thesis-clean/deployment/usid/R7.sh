#!/bin/bash

# ── Local End (uN) micro-SID ────────────────────────────────────────────────
# 0007 is R7's NODE uSID; the next uSID in the container picks the next hop.
# See the long note in R1.sh — End.X on a node uSID forces one nexthop and
# breaks any program that asks for a different one. Here it pinned R7→R8, which
# silently rerouted:
#   • Policy 1               : ...0007 0006... wants R7→R6, went to R8 first.
#   • Policy 5 / C5 return   : ...0007 0004... wants R7→R4, went to R8 first.
# All the R7→R8 policies still take R7:eth5↔R8:eth3, chosen by IS-IS.
ip -6 route del fcbb:3000:7::/48 2>/dev/null || true
ip -6 route add fcbb:3000:7::/48 encap seg6local action End flavors next-csid lblen 32 nflen 16 dev eth4

# Superseded — uA (End.X with next-csid) pinned to R8 (eth5):
#ip -6 route add fcbb:3000:7::/48 encap seg6local action End.X nh6 fc00:1000:0809::2 flavors next-csid lblen 32 nflen 16 dev eth5