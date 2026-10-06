#!/bin/bash
# R7 — spine (node_id=7, locator fcbb:3000:7::/48)
# Emulator only: End (uN) with NEXT-CSID, needed by Policy 1 in both directions.
# A uN, not End.X: the next uSID picks the next hop (R7→R6 forward, R7→edge1 return).
ip -6 route del fcbb:3000:7::/48 2>/dev/null || true
ip -6 route add fcbb:3000:7::/48 encap seg6local action End flavors next-csid lblen 32 nflen 16 dev eth1

echo "[R7] uN installed: fcbb:3000:7::/48"
