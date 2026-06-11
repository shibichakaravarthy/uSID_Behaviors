#!/bin/bash

# Decapsulate the final SRv6 SID and forward to the web server.
ip -6 route del fc00:2000:10::/128 2>/dev/null || true
ip -6 route replace fc00:2000:10::200/128 \
  encap seg6local action End.DX6 \
  nh6 fc00:1000:c210::2 \
  dev eth2

# Add uSID local SID behavior
ip -6 route del fcbb:3000:10::/128 2>/dev/null || true
ip -6 route add fcbb:3000:10::/128 \
  encap seg6local action End.DX6 \
  nh6 fc00:1000:c210::2 \
  dev eth2
  
