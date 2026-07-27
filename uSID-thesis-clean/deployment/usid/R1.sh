#!/bin/bash

# Install End (uN) behavior for R1's uSID locator block.
# FRR IS-IS SRv6 does NOT auto-install the kernel End route — must be done manually.
#ip -6 route del fcbb:3000:1::/48 2>/dev/null || true
#ip -6 route add fcbb:3000:1::/48 encap seg6local action End flavors next-csid lblen 32 nflen 16 dev eth0


# ── Local End.X micro-SID (uA: End.X with next-csid) ────────────────────────
# fcbb:3000:1:: → shift uSID container and cross-connect toward R7 (eth4)
ip -6 route del fcbb:3000:1::/48 2>/dev/null || true
ip -6 route add fcbb:3000:1::/48 encap seg6local action End.X nh6 fc00:1000:208::2 flavors next-csid lblen 32 nflen 16 dev eth4
