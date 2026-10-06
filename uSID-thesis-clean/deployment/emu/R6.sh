#!/bin/bash
# R6 — leaf (node_id=6, locator fcbb:3000:6::/48)
# Emulator only: End (uN) with NEXT-CSID, needed by Policy 1 in both directions.
ip -6 route del fcbb:3000:6::/48 2>/dev/null || true
ip -6 route add fcbb:3000:6::/48 encap seg6local action End flavors next-csid lblen 32 nflen 16 dev eth1

echo "[R6] uN installed: fcbb:3000:6::/48"
