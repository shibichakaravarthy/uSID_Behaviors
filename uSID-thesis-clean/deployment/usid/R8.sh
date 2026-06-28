#!/bin/bash

# Install End (uN) behavior for R8's uSID locator block.
# FRR 10.6.0 does not auto-install the kernel End route — must be done manually.
#
# Topology connections:
#   R8:eth1 ↔ R2:eth5  (normal spine)
#   R8:eth2 ↔ R3:eth5  (degraded spine)
#   R8:eth3 ↔ R7:eth5  (premium spine)
#   R8:eth4 → firewall:eth2  (WAN exit — 150 km, normal quality)
#
# R8 is the preferred WAN exit node: R8→FW is shorter (150 km, normal)
# than R6→FW (200 km, degraded), making R8 the low-latency path to edge4.
ip -6 route del fcbb:3000:8::/48 2>/dev/null || true
ip -6 route add fcbb:3000:8::/48 encap seg6local action End flavors next-csid lblen 32 nflen 16 dev eth0
