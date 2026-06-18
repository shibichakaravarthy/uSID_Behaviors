#!/bin/bash

# edge3 — R&D-side ingress PE (node_id=13, locator fcbb:3000:13::/48)
# Topology: ce3:eth2 ↔ edge3:eth1 (R&D client side)
#           edge3:eth2 ↔ ids3:eth1 (SFC fabric uplink)
#
# End.DX6 SID: fcbb:3000:13:100:: → decapsulate and forward to R&D client subnet via ce3
ip -6 route del fcbb:3000:13:100:: 2>/dev/null || true
ip -6 route add fcbb:3000:13:100:: encap seg6local action End.DX6 nh6 fc00:1000:c313::2 dev eth1

# uSID policy: R&D clients (fc00:1000:2210::/64) → server subnet (fc00:1000:1213::/64)
# Baseline path (no SFC nodes): edge3 → R5(5) → R7(7) → R6(6) → edge4(10:100)
# The autonomous controller replaces this with the full SFC chain (including ids3=83, fw=77).
ip -6 route del fc00:1000:1213::/64 2>/dev/null || true
ip -6 route add fc00:1000:1213::/64 \
  encap seg6 mode encap \
  segs fcbb:3000:5:7:6:10:100:: \
  dev eth2
