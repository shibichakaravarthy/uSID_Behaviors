#!/bin/bash

# Install End behavior for R1's SRv6 locator (classic, uncompressed).
# FRR IS-IS SRv6 does NOT auto-install the kernel End route — must be done manually.
#ip -6 route del fcbb:2000:1:: 2>/dev/null || true
#ip -6 route add fcbb:2000:1:: encap seg6local action End dev eth0

# ── Local End.X SID (classic, uncompressed) ─────────────────────────────────
# fcbb:2000:1:: → cross-connect toward R7 (eth4)
ip -6 route del fcbb:2000:1:: 2>/dev/null || true
ip -6 route add fcbb:2000:1:: encap seg6local action End.X nh6 fc00:1000:208::2 dev eth4