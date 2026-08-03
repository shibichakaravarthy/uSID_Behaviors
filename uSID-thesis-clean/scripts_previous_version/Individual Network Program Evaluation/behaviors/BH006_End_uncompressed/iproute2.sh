#!/bin/sh
set -eu
ip -6 route replace fcbb:3000:7::/48 encap seg6local action End dev eth1
