#!/bin/bash

# R2 — locator fcbb:2000:2::/48 (classic SRv6, uncompressed)
#
# R2 is not on the [Explicit] path, so it needs no End.X cross-connect. It does
# need an End SID: the IGP advertises loc2, and without a kernel seg6local route
# the node cannot act on the locator it announces.
#
# End is the right behaviour here precisely because R2 is off-path: it decrements
# Segments Left, writes the next segment into the destination address, and hands
# the packet to the normal FIB lookup - so it stays correct whichever way the
# topology routes around it, where an End.X would pin one link.
#
# FRR IS-IS SRv6 does NOT auto-install the kernel End route - it must be done here.

ip -6 route del fcbb:2000:2:: 2>/dev/null || true
ip -6 route add fcbb:2000:2:: encap seg6local action End dev eth0
