#!/bin/bash

# R3 — locator fcbb:2000:3::/48 (classic SRv6, uncompressed)
#
# This file was previously empty. The topology bind-mounted it and ran it, so it
# mounted cleanly and programmed nothing: R3 advertised loc3 over IS-IS while its
# kernel had no seg6local route to act on it.
#
# R3 is not on the [Explicit] path, so it takes a plain End rather than an End.X:
# End decrements Segments Left, writes the next segment into the destination
# address, and submits the packet to the normal FIB lookup, which stays correct
# regardless of how the fabric routes around R3.
#
# FRR IS-IS SRv6 does NOT auto-install the kernel End route - it must be done here.

ip -6 route del fcbb:2000:3:: 2>/dev/null || true
ip -6 route add fcbb:2000:3:: encap seg6local action End dev eth0
