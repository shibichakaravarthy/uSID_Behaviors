#!/bin/bash

# R9 — locator fcbb:2000:9::/48 (classic SRv6, uncompressed)
#
# R9 is not on the [Explicit] path, so it needs no End.X cross-connect. It does
# need an End SID: the IGP advertises loc9, and without a kernel seg6local route
# the node cannot act on the locator it announces.
#
# End decrements Segments Left, writes the next segment into the destination
# address, and submits the packet to the normal FIB lookup - correct wherever the
# fabric routes it, where an End.X would pin one link.
#
# FRR IS-IS SRv6 does NOT auto-install the kernel End route - it must be done here.

ip -6 route del fcbb:2000:9:: 2>/dev/null || true
ip -6 route add fcbb:2000:9:: encap seg6local action End dev eth0
