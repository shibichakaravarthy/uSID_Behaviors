#!/bin/bash

# Install End (uN) behavior for ids1's uSID locator block (fcbb:3000:82::/48).
# FRR 10.6.0 does not auto-install the kernel End route — must be done manually.
#
# Topology: edge1:eth2 → ids1:eth1 → {R1:eth1 via eth2, R4:eth1 via eth3}
# Traffic from edge1 arrives on eth1; after next-csid shift, kernel routes
# toward the next SID (R1 or R4 depending on the active uSID list).
ip -6 route del fcbb:3000:82::/48 2>/dev/null || true
ip -6 route add fcbb:3000:82::/48 encap seg6local action End flavors next-csid lblen 32 nflen 16 dev eth1

# FRR IS-IS installs End.X at fcbb:3000:82:1::/64 (metric 20) with the adjacency to
# edge1 (function index 1 = first adj = back toward edge1).  R1's node-ID is also 1,
# so a uSID using R1 as next hop encodes function=1 in the DA — which IS-IS End.X
# incorrectly forwards BACK to edge1.  Override it with End.uN at lower metric so
# the kernel routing table (not the adjacency table) selects the correct next hop.
ip -6 route del fcbb:3000:82:1::/64 metric 1 2>/dev/null || true
ip -6 route add fcbb:3000:82:1::/64 encap seg6local action End flavors next-csid lblen 32 nflen 16 dev eth1 metric 1
