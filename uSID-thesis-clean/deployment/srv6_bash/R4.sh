#!/bin/bash

# R4 — locator fcbb:2000:4::/48 (classic SRv6, uncompressed)
#
# R4 carries the [BASIC] return path (edge4 -> FW -> R6 -> R7 -> R4 -> edge1),
# which is currently commented out in edge4.sh; the active program is [Explicit],
# and that path does not traverse R4.
#
# An End SID serves both cases. On the [Explicit] path R4 is simply not visited.
# If [BASIC] is re-enabled, End still forwards correctly: it writes the next
# segment into the destination address and lets the FIB choose the link toward
# edge1, which is what that path needs. Only pin an End.X here if the experiment
# is specifically about forcing one adjacency.
#
# FRR IS-IS SRv6 does NOT auto-install the kernel End route - it must be done here.

ip -6 route del fcbb:2000:4:: 2>/dev/null || true
ip -6 route add fcbb:2000:4:: encap seg6local action End dev eth0
