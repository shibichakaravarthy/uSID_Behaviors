#!/bin/sh
set -eu
ip -6 route replace 2001:db8:102::2/128 encap seg6 mode encap segs fcbb:3000:1:2:: dev eth2
