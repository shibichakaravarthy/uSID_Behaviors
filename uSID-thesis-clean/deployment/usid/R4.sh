#!/bin/bash

# Install End (uN) behavior for R4's uSID locator block.
# FRR IS-IS SRv6 does NOT auto-install the kernel End route — must be done manually.
# eth1 = link toward ids1 (ingress side) — use it as the "incoming" dev for the SID.
ip -6 route del fcbb:3000:4::/48 2>/dev/null || true
ip -6 route add fcbb:3000:4::/48 encap seg6local action End flavors next-csid lblen 32 nflen 16 dev eth0


# ── Local End.X SID ────────────────────────────────────────────────────────
# fcbb:3000:4:: → decapsulate and forward to Site A server subnet via ce1
#ip -6 route del fcbb:3000:4::/48 2>/dev/null || true
ip -6 route add fcbb:3000:4::/48 encap seg6local action End.X nh6 fc00:1000:508::2 flavors next-csid dev eth4



