#!/bin/bash

# Remove any existing route for this destination
ip -6 route del fc00:1000:1213::10/128 2>/dev/null || true
ip -6 route del fc00:2000:11::/128 2>/dev/null || true

# Add the new SRv6 policy route
ip -6 route add fc00:1000:1213::10/128 \
  encap seg6 mode encap \
  segs fcbb:3000:82::,fcbb:3000:1::,fcbb:3000:3::,fcbb:3000:8::,fcbb:3000:10:: \
  dev eth2


# Add uSID policy route 

ip -6 route del fc00:1000:1213::20/128 2>/dev/null || true

ip -6 route add fc00:1000:1213::20/128 \
  encap seg6 mode encap \
  segs fcbb:3000:4::,fcbb:3000:7::,fcbb:3000:6::,fcbb:3000:10:: \
  dev eth2
