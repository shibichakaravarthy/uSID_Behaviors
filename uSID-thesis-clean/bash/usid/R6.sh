#!/bin/bash

# Install End (uN) behavior for R6's uSID locator block.
ip -6 route del fcbb:3000:6::/48 2>/dev/null || true
ip -6 route add fcbb:3000:6::/48 encap seg6local action End flavors next-csid lblen 32 nflen 16 dev eth4