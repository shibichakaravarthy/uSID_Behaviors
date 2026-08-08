#!/bin/bash
# ════════════════════════════════════════════════════════════════════════════════
# R7.sh — Spine router — primary spine, carries P1/P2/P4-primary and C1-C5
# ════════════════════════════════════════════════════════════════════════════════
# Thesis: Observation of IPv6 SRv6 Network Programming
#
# Node      : R7  (node_id=7)
# Locator   : fcbb:2000:7::/48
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
ip -6 route del fcbb:2000:7::/48 2>/dev/null || true
ip -6 route add fcbb:2000:7::/48 encap seg6local action End dev eth1

echo "[R7] End installed (classic SRv6): fcbb:2000:7::/48"
echo "[R7] Verify: ip -6 route show fcbb:2000:7::/48"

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
# (fcbb:2000:7::), so this node executes End, not End.X — regardless of what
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
# fcbb:2000:7:5:: → cross-connect out eth5 toward R8  (P2 / P4-primary leg)
#ip -6 route del fcbb:2000:7:5:: 2>/dev/null || true
#ip -6 route add fcbb:2000:7:5:: encap seg6local action End.X nh6 fc00:1000:0809::2 dev eth5
#
# fcbb:2000:7:4:: → cross-connect out eth4 toward R6  (P1 leg)
#ip -6 route del fcbb:2000:7:4:: 2>/dev/null || true
#ip -6 route add fcbb:2000:7:4:: encap seg6local action End.X nh6 <R6-address-on-R7-eth4> dev eth4
#
# R7 is the busiest node in the policy set. P1 leaves via eth4 (R6) and P2 /
# P4-primary leave via eth5 (R8). Two separate adjacency SIDs are therefore
# required — a single End.X on the locator would pin every policy to one exit
# and break the other.