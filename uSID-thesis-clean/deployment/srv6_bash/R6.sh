#!/bin/bash

# R6 — locator fcbb:2000:6::/48 (classic SRv6, uncompressed)
#
# R6 is the degraded WAN leg (R6->FW, 200 km) used by the [BASIC] paths in
# edge1.sh and edge4.sh, both currently commented out. The active [Explicit]
# program takes the shorter R8->FW leg (150 km) and does not traverse R6.
#
# An End SID serves both cases. On the [Explicit] path R6 is not visited. If
# [BASIC] is re-enabled, End writes the next segment into the destination address
# and lets the FIB pick the link, which is what that path needs.
#
# FRR IS-IS SRv6 does NOT auto-install the kernel End route - it must be done here.

ip -6 route del fcbb:2000:6:: 2>/dev/null || true
ip -6 route add fcbb:2000:6:: encap seg6local action End dev eth0
