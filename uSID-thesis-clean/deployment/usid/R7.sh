#!/bin/bash

# Install End (uN) behavior for R7's uSID locator block.
ip -6 route del fcbb:3000:7::/48 2>/dev/null || true
ip -6 route add fcbb:3000:7::/48 encap seg6local action End flavors next-csid lblen 32 nflen 16 dev eth4


# ── Local End.X micro-SID (uA: End.X with next-csid) ────────────────────────
# fcbb:3000:7:: → shift uSID container and cross-connect toward R8 (eth5)
#ip -6 route del fcbb:3000:7::/48 2>/dev/null || true
#ip -6 route add fcbb:3000:7::/48 encap seg6local action End.X nh6 fc00:1000:0809::2 flavors next-csid lblen 32 nflen 16 dev eth5