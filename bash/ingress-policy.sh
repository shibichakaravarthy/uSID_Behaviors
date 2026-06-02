#!/bin/bash
ip -6 route replace fc00:1000:1213::10/128 \
  encap seg6 mode encap \
  segs fc00:2000:1::,fc00:2000:3::,fc00:2000:8::,fc00:2000:10::200 \
  dev eth2
