#!/bin/bash

# Load kernel module
modprobe seg6_loc

# Add SRv6 policy

ip -6 route add fc00:1000:10::200/128 \
 encap seg6local action End.DX6 \
 nh6 fc00:1000:1213::10 \
 dev eth3
