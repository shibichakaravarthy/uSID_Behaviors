#!/bin/bash

# uSID policy: client → backup-server (fc00:1000:1213::20)
# Path: edge1 → R4(uN) → R7(uN) → R6(uN) → edge4(End.DX6 func 0100)
# uSID container: fcbb:3000 | 0004 | 0007 | 0006 | 0010 | 0100 | ::
ip -6 route del fc00:1000:1213::20/128 2>/dev/null || true
ip -6 route add fc00:1000:1213::20/128 \
  encap seg6 mode encap \
  segs fcbb:3000:4:7:6:10:100:: \
  dev eth2

# uSID policy: client → webserver (fc00:1000:1213::10)
# Same path — all traffic to the server subnet goes via edge4
ip -6 route del fc00:1000:1213::10/128 2>/dev/null || true
ip -6 route add fc00:1000:1213::10/128 \
  encap seg6 mode encap \
  segs fcbb:3000:4:7:6:10:100:: \
  dev eth2


ip -6 route del fcbb:3000:11:100:: 2>/dev/null || true
ip -6 route add fcbb:3000:11:100:: encap seg6local action End.DX6 nh6 fc00:1000:c111::2 dev eth1