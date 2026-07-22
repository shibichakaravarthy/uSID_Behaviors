#!/bin/sh
set -eu
ip -6 route replace fcbb:3000:3::/48 encap seg6local action End.X nh6 2001:db8:101::2 flavors next-csid lblen 32 nflen 16 dev eth2
