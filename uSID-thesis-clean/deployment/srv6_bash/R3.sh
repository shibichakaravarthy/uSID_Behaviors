#!/bin/bash
# ════════════════════════════════════════════════════════════════════════════════
# R3.sh — Spine router — spare spine, unused by P1-P5
# ════════════════════════════════════════════════════════════════════════════════
# Thesis: Observation of IPv6 SRv6 Network Programming
#
# Node      : R3  (node_id=3)
# Locator   : fcbb:2000:3::/48
# Behaviour : End  (RFC 8986 §4.1) — classic SRv6, NOT compressed
#
# CLASSIC SRv6, NOT uSID
# ----------------------
# There is no 'flavors next-csid', no lblen/nflen. Each segment in the SRH is a
# full 128-bit SID. On arrival this node decrements Segments Left, copies the
# next segment into the IPv6 Destination Address, and forwards. The SRH is not
# rewritten and no uSID container is shifted.
#
# Interfaces (from uSID.yml):
#   eth1 ↔ R1   eth2 ↔ R4   eth3 ↔ R5
#   eth4 ↔ R6   eth5 ↔ R8   eth6 ↔ R9
# ════════════════════════════════════════════════════════════════════════════════

# FRR IS-IS advertises the locator but does NOT install the kernel End route.
# It must be installed manually. This gap between "advertised" and "installed"
# is the first of the three levels of truth.
#
# NOTE ON 'dev': for 'action End' the packet is re-forwarded by a fresh FIB
# lookup after the DA is rewritten, so this device is not the actual egress
# port — it only anchors the route. It is set to eth1, a real data link,
# rather than eth0 which is the Containerlab management interface.
ip -6 route del fcbb:2000:3::/48 2>/dev/null || true
ip -6 route add fcbb:2000:3::/48 encap seg6local action End dev eth1

echo "[R3] End installed (classic SRv6): fcbb:2000:3::/48"
echo "[R3] Verify: ip -6 route show fcbb:2000:3::/48"