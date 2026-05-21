#!/bin/bash

# Load kernel module
modprobe seg6_loc

# Add SRv6 policy for webserver
ip -6 route add fc00:1000:1213::10/128 \
 encap seg6 mode encap \
 segs fc00:1000:1::,fc00:1000:3::,fc00:1000:8::,fc00:1000:10::200 \
 dev eth2

# Add SRv6 micro-SID for backup server
ip -6 route add fc00:1000:1213::20/128 \
