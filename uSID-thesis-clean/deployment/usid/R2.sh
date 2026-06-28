#!/bin/bash

# R2 — Normal spine (node_id=2, locator fcbb:3000:2::/48)
# Primary spine for BWP-2: cloudserver (Server3) bandwidth policy.
# Offloads R7 which carries all existing basic and LL routes.
#
# R2 fabric links:
#   eth1 ↔ R1   eth2 ↔ R4   eth3 ↔ R5
#   eth4 ↔ R6   eth5 ↔ R8   eth6 ↔ R9

ip -6 route del fcbb:3000:2::/48 2>/dev/null || true
ip -6 route add fcbb:3000:2::/48 encap seg6local action End flavors next-csid lblen 32 nflen 16 dev eth1
