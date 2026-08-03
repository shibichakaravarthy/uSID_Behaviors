#!/bin/sh
set -eu
ip -6 route replace fcbb:3000:4::/48 encap seg6local action End.T table 254 flavors next-csid lblen 32 nflen 16 dev eth1
