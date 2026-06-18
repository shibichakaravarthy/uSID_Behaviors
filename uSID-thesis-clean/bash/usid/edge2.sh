#!/bin/bash

# edge2 — IT-side ingress PE (node_id=12, locator fcbb:3000:12::/48)
# Topology: ce4:eth2 ↔ edge2:eth1 (IT client side)
#           edge2:eth2 ↔ ids2:eth1 (SFC fabric uplink)
#
# End.DX6 SID: fcbb:3000:12:100:: → decapsulate and forward to IT client subnet via ce4
ip -6 route del fcbb:3000:12:100:: 2>/dev/null || true
ip -6 route add fcbb:3000:12:100:: encap seg6local action End.DX6 nh6 fc00:1000:c412::2 dev eth1

# uSID policy: IT clients (fc00:1000:2209::/64) → server subnet (fc00:1000:1213::/64)
# Baseline path (no SFC nodes): edge2 → R9(9) → R7(7) → R6(6) → edge4(10:100)
# The autonomous controller replaces this with the full SFC chain (including ids2=81, fw=77).
ip -6 route del fc00:1000:1213::/64 2>/dev/null || true
ip -6 route add fc00:1000:1213::/64 \
  encap seg6 mode encap \
  segs fcbb:3000:9:7:6:10:100:: \
  dev eth2
