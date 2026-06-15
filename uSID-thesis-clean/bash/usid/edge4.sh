#!/bin/bash

# End.DX6 SID: decapsulate the final SRv6 packet and forward to webserver subnet.
# SID = fcbb:3000:10:0100:: (block=fcbb:3000, node=0010, function=0100)
# Next-hop fc00:1000:c210::2 is ce2 which connects to sw2 → webserver/backup-server.
ip -6 route del fcbb:3000:10:100:: 2>/dev/null || true
ip -6 route add fcbb:3000:10:100:: encap seg6local action End.DX6 nh6 fc00:1000:c210::2 dev eth2


# uSID policy: server → clients (fc00:1000:1101::/64)
# Path: edge4(ingress) → R6(uN) → R7(uN) → R4(uN) → edge1(End.DX6 func 0100) → ce1 → sw1 → clients
# uSID container: fcbb:3000 | 0006 | 0007 | 0004 | 0011 | 0100 | ::
ip -6 route del fc00:1000:1101::/64 2>/dev/null || true
ip -6 route add fc00:1000:1101::/64 \
  encap seg6 mode encap \
  segs fcbb:3000:6:7:4:11:100:: \
  dev eth1
