#!/bin/bash

# Install End (uN) behavior for firewall's uSID locator block (fcbb:3000:77::/48).
# FRR 10.6.0 does not auto-install the kernel End route — must be done manually.
#
# Topology connections:
#   firewall:eth1 ← R6:eth4   (primary path: CHAIN_A via R7, CHAIN_B via R2)
#   firewall:eth2 ← R8:eth4   (alternate path: CHAIN_C via R3)
#   firewall:eth3 → edge4:eth1 (egress toward edge4)
#
# After End.uN processes the active SID (shifts next-csid), the packet is
# re-routed by the kernel's IPv6 FIB toward the next SID (edge4's locator).
ip -6 route del fcbb:3000:77::/48 2>/dev/null || true
ip -6 route add fcbb:3000:77::/48 encap seg6local action End flavors next-csid lblen 32 nflen 16 dev eth1
