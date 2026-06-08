#!/bin/bash

# Decapsulate the final SRv6 SID and forward to the web server.
ip -6 route replace fc00:2000:10::200/128 \
  encap seg6local action End.DX6 \
  nh6 fc00:1000:1213::10 \
  dev eth2
