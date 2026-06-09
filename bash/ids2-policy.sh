#!/bin/bash

# Add SRv6 endpoint SID used by the ingress policy.
ip -6 route del fc00:2000:82::/128 2>/dev/null || true

ip -6 route add fc00:2000:82::100/128 \
  encap seg6local action End \
  dev eth2
