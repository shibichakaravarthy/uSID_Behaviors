#!/bin/bash

# Install End (uN) behavior for ids3's uSID locator block (fcbb:3000:83::/48).
# FRR 10.6.0 does not auto-install the kernel End route — must be done manually.
#
# Topology: edge3:eth2 → ids3:eth1, ids3:eth2 → R5:eth4
# Traffic from edge3 arrives on eth1; after next-csid shift, kernel routes
# toward the next SID (R5).
ip -6 route del fcbb:3000:83::/48 2>/dev/null || true
ip -6 route add fcbb:3000:83::/48 encap seg6local action End flavors next-csid lblen 32 nflen 16 dev eth1
