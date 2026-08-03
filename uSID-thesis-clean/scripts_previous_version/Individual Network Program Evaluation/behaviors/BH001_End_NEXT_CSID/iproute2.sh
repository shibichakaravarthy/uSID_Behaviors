#!/bin/sh
set -eu
ip -6 route replace fcbb:3000:1::/48 encap seg6local action End flavors next-csid lblen 32 nflen 16 dev eth1
