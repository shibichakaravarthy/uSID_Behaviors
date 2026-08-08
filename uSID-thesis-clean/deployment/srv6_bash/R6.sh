#!/bin/bash
# ════════════════════════════════════════════════════════════════════════════════
# R6.sh — Leaf router — WAN exit via firewall (DEGRADED leg)
# ════════════════════════════════════════════════════════════════════════════════
# Thesis: Observation of IPv6 SRv6 Network Programming
#
# Node      : R6  (node_id=6)
# Locator   : fcbb:2000:6::/48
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
#   eth4 → firewall:eth1   (WAN exit, 200 km, DEGRADED)
# ════════════════════════════════════════════════════════════════════════════════

# FRR IS-IS advertises the locator but does NOT install the kernel End route.
# It must be installed manually. This gap between "advertised" and "installed"
# is the first of the three levels of truth.
#
# NOTE ON 'dev': for 'action End' the packet is re-forwarded by a fresh FIB
# lookup after the DA is rewritten, so this device is not the actual egress
# port — it only anchors the route. It is set to eth1, a real data link,
# rather than eth0 which is the Containerlab management interface.
ip -6 route del fcbb:2000:6::/48 2>/dev/null || true
ip -6 route add fcbb:2000:6::/48 encap seg6local action End dev eth1

echo "[R6] End installed (classic SRv6): fcbb:2000:6::/48"
echo "[R6] Verify: ip -6 route show fcbb:2000:6::/48"

# ═══════════════════════════════════════════════════════════════════════════════
# OPTIONAL: End.X adjacency SIDs (RFC 8986 §4.2) — DISABLED
# ═══════════════════════════════════════════════════════════════════════════════
#
# End forwards by a normal FIB lookup toward the next SID. End.X skips the
# lookup and forces the packet out ONE bound Layer-3 adjacency. That is the
# difference between "go to this node" and "execute this programmed
# cross-connect", and it is what makes explicit path programming observable
# rather than inferred.
#
# READ THIS BEFORE ENABLING
# -------------------------
# The segment lists currently in edge1.sh / edge4.sh use the NODE SID
# (fcbb:2000:6::), so this node executes End, not End.X — regardless of what
# the path comments in those files claim. To actually execute End.X you must put
# the adjacency SID below into the segment list instead.
#
# The adjacency SIDs are /128s under the same locator, so longest-prefix match
# picks End.X for the exact address and End for everything else in the /48.
# The two therefore coexist; installing End.X does NOT disable End.
#
# NEXT-HOP ADDRESSES ARE UNVERIFIED. Find the real link-local or global address
# of the neighbour on that interface before enabling:
#     ip -6 neigh show dev ethN
#     vtysh -c "show ipv6 route" | grep <neighbour locator>
#
# fcbb:2000:6:4:: → cross-connect out eth4 toward the firewall (WAN exit, degraded)
#ip -6 route del fcbb:2000:6:4:: 2>/dev/null || true
#ip -6 route add fcbb:2000:6:4:: encap seg6local action End.X nh6 <fw1-address-on-R6-eth4> dev eth4