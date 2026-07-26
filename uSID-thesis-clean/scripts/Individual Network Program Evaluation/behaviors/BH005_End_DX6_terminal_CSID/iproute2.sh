#!/bin/sh
set -eu
ip -6 route replace fcbb:3000:6::/48 encap seg6local action End.DX6 nh6 2001:db8:101::2 dev eth2
