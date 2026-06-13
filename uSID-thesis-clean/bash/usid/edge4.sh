#!/bin/bash

# End.DX6 SID: decapsulate the final SRv6 packet and forward to webserver subnet.
# SID = fcbb:3000:10:0100:: (block=fcbb:3000, node=0010, function=0100)
# Next-hop fc00:1000:c210::2 is ce2 which connects to sw2 → webserver/backup-server.
ip -6 route del fcbb:3000:10:100:: 2>/dev/null || true
ip -6 route add fcbb:3000:10:100:: encap seg6local action End.DX6 nh6 fc00:1000:c210::2 dev eth2
