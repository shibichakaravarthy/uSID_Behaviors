#!/bin/bash

# Load kernel module
modprobe seg6_loc

# Add SRv6 policy
ip -6 route add fc00:1000:1213::10/128 \
 encap seg6 mode encap \
 segs fc00:1000:1::,fc00:1000:3::,fc00:1000:8::,fc00:1000:10::200 \
 dev eth2
