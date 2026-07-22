#!/bin/sh
set -eu
ip -6 route replace fcbb:3000:5::/48 encap seg6local action End.DT6 vrftable 100 dev eth1
