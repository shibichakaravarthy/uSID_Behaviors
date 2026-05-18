#!/bin/bash

# Load kernel module
modprobe seg6_loc

# Add SRv6 policy
ip -6 route add fc00:1000:8::100/128 \
 encap seg6local action End \
 dev lo

 