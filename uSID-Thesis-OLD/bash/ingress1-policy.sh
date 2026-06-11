#!/bin/bash

# Remove any existing route for this destination
ip -6 route del fc00:1000:1213::10/128 2>/dev/null || true
ip -6 route del fc00:2000:11::/128 2>/dev/null || true

# Add the new SRv6 policy route
ip -6 route add fc00:1000:1213::10/128 \
  encap seg6 mode encap \
  segs fc00:2000:82::100,fc00:2000:1::100,fc00:2000:3::100,fc00:2000:8::100,fc00:2000:10::200 \
  dev eth2


# Add uSID policy route 

ip -6 route del fc00:1000:1213::20/128 2>/dev/null || true

ip -6 route add fc00:1000:1213::20/128 \
  encap seg6 mode encap \
  segs fcbb:3000:4::,fcbb:3000:7::,fcbb:3000:6::,fcbb:3000:10:: \
  dev eth2
