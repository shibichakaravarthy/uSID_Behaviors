#!/bin/bash
# ════════════════════════════════════════════════════════════════════════════════
# R5.sh — Leaf router — spare, unused by P1-P5
# ════════════════════════════════════════════════════════════════════════════════
# Thesis: Observation of IPv6 SRv6 Network Programming
#
# Node      : R5  (node_id=5)
# Locator   : fcbb:2000:5::/48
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
#   eth1 → R2 (spine)   eth2 → R3 (spine)   eth3 → R7 (spine)
#
# R5 has no link to the firewall, so it cannot be an exit leaf. Available as an
# extra hop for lengthening a segment list in the P5 ladder.
# ════════════════════════════════════════════════════════════════════════════════

# FRR IS-IS advertises the locator but does NOT install the kernel End route.
# It must be installed manually. This gap between "advertised" and "installed"
# is the first of the three levels of truth.
#
# NOTE ON 'dev': for 'action End' the packet is re-forwarded by a fresh FIB
# lookup after the DA is rewritten, so this device is not the actual egress
# port — it only anchors the route. It is set to eth1, a real data link,
# rather than eth0 which is the Containerlab management interface.
ip -6 route del fcbb:2000:5::/48 2>/dev/null || true
ip -6 route add fcbb:2000:5::/48 encap seg6local action End dev eth1

echo "[R5] End installed (classic SRv6): fcbb:2000:5::/48"
echo "[R5] Verify: ip -6 route show fcbb:2000:5::/48"