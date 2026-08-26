# edge1 — Site A ingress PE (node_id=11, locator fcbb:3000:11::/48)
# Topology: ce1:eth2 ↔ edge1:eth1 (client side)
#           edge1:eth2 ↔ ids1:eth1 (SFC fabric uplink)

#  ── Local End.DX6 SID ────────────────────────────────────────────────────────
# fcbb:3000:11:100:: → decapsulate and forward to Site A client subnet via ce1
ip -6 route del fcbb:3000:11:100:: 2>/dev/null || true
ip -6 route add fcbb:3000:11:100:: encap seg6local action End.DX6 nh6 fc00:1000:c111::2 dev eth1


# ── Site A → Site B (server subnet fc00:1000:1213::/64) ─────────────────────

# [Policy 1]  client → Site B servers 
# Path: edge1 → R7(uN) → R6(uN) → edge4(End.DX6 func 0100)
# uSID: fcbb:3000 | 0007 | 0006 | 0010 | 0100
# WAN leg: R6→FW (200 km, degraded)
ip -6 route del fc00:1000:1213::10/128 2>/dev/null || true

# `encap.red` (reduced), not `encap`: the active carrier belongs in the
# Destination Address and must NOT also occupy the SRH, which is what
# Eq. 4.6 (L_srh = 0 for m = 1) measures. Non-reduced encapsulation emits a
# 24-byte SRH holding a copy of the active carrier and contradicts Eq. 4.6 at
# every m. Author decision D1 (ai_workbench/AUDIT_AND_REPAIR_PLAN.md §9).
# Stage 4 (src/srv6obs/install.py) replaces this line per run from rep(P, E);
# what is written here is the bring-up default for P1.
ip -6 route add fc00:1000:1213::10/128 encap seg6 mode encap.red segs fcbb:3000:7:6:10:100:: dev eth2

# ── Site A → Site B (server subnet fc00:1000:1213::/64) ─────────────────────

# [Policy 2]  client → Site B servers
# Path: edge1 → R1(uA) → R7(uA) → R8(uA) → FW → edge4(End.DX6 func 0300)
# uSID: fcbb:3000 | 0001 | 0007 | 0008 | 0010 | 0300
# WAN leg: R8→FW (150 km, normal)


#ip -6 route del fc00:1000:1213::10/128 2>/dev/null || true

#ip -6 route add fc00:1000:1213::10/128 encap seg6 mode encap segs fcbb:3000:1:7:8:10:100:: dev eth2


#
# All policies below deliberately target the SAME destination
# (fc00:1000:1213::10/128, the web server) so that P1..P5 form a controlled
# comparison: one destination, one traffic profile, five different network
# programs. Do NOT widen any of them to the /64 — ::20 (backup) and ::30
# (cloud) must stay on the plain IS-IS route as the native-IPv6 control group.
#
# ── uSID node identifiers used below ───────────────────────────────────────────
#     0001 = R1     0002 = R2     0003 = R3     0004 = R4
#     0005 = R5     0006 = R6     0007 = R7     0008 = R8     0009 = R9
#     0010 = edge4  0011 = edge1  0077 = fw1    0082 = ids1
#     0100 = End.DX6 function (installed at edge4 as fcbb:3000:10:100::)
#
# ── Container geometry (RFC 9800 NEXT-CSID, LBL=32 / LNFL=16) ─────────────────
#     128-bit carrier = 32-bit block (fcbb:3000) + 6 × 16-bit uSID slots
#     Two of those six slots are always consumed by the egress pair
#     (0010 = edge4 node, 0100 = End.DX6 function), so ONE carrier can hold at
#     most FOUR explicitly programmed transit uSIDs. Programs longer than that
#     need a second carrier, which adds another 16 bytes of SRH. That boundary
#     is the whole point of the P5 ladder below.
#
# ═══════════════════════════════════════════════════════════════════════════════


# ═══════════════════════════════════════════════════════════════════════════════
# [Policy 3]  SERVICE POLICY — explicitly steer through IDS and Firewall
# ═══════════════════════════════════════════════════════════════════════════════
#
# Path : edge1 → ids1(82) → R7(0007) → R8(0008) → fw1(0077) → edge4(End.DX6)
# uSID : fcbb:3000 | 0082 | 0007 | 0008 | 0077 | 0010 | 0100
# Carrier: exactly FULL (6 of 6 slots used, no trailing zero slots)
# WAN leg: R8→FW (150 km, normal)


# WHAT TO OBSERVE
# ---------------
#   ids1 : nft list table ip6 srv6_sfc          (counters must increment)
#          /var/log/suricata/eve.json           (packets must appear)
#   fw1  : nft list table ip6 srv6_sfc          (counters must increment)
#   Compare the same counters under P1/P2 — they should stay at zero.


#ip -6 route del fc00:1000:1213::10/128 2>/dev/null || true
#ip -6 route add fc00:1000:1213::10/128 encap seg6 mode encap segs fcbb:3000:82:7:8:77:10:100 dev eth2


# ═══════════════════════════════════════════════════════════════════════════════
# [Policy 4] 
# ═══════════════════════════════════════════════════════════════════════════════
#
# Two link-disjoint programs across the Clos fabric, both encoded with
# NEXT-CSID. Enable P4-PRIMARY, run traffic, break the R7–R8 link, then enable
# P4-BACKUP and measure convergence / packet loss / path change.
#
# NOTE ON WORDING FOR THE THESIS
# ------------------------------
# RFC 9800 does not provide failure recovery. It provides the compressed
# representation of the primary and the backup program. The recovery mechanism
# (manual re-programming here, or IS-IS reconvergence) is separate. Phrase it as
# "RFC 9800-based compressed representation of primary and recovery paths".
#
# TOPOLOGICAL LIMIT — READ BEFORE DESIGNING THE FAILURE
# ----------------------------------------------------
# fw1:eth3 → edge4:eth1 is the ONLY link into edge4, and edge4 is the only way
# to Site B. That link is a single point of failure with no alternative. The
# failure you can actually exercise is inside the fabric (spine↔leaf), not at
# the exit. Cutting R6–fw or R8–fw is survivable (the other leaf still reaches
# fw); cutting fw–edge4 kills every policy and proves nothing.
#
# ── [P4-PRIMARY] via spine R7, exit leaf R8 ───────────────────────────────────
# Path : edge1 → R7(0007) → R8(0008) → FW → edge4(End.DX6 func 0100)
# uSID : fcbb:3000 | 0007 | 0008 | 0010 | 0100 | ---- | ----
# WAN leg: R8→FW (150 km, normal)
#
#ip -6 route del fc00:1000:1213::10/128 2>/dev/null || true
#ip -6 route add fc00:1000:1213::10/128 encap seg6 mode encap segs fcbb:3000:7:8:10:100:: dev eth2
#
# ── [P4-BACKUP] via spine R2, exit leaf R6 ────────────────────────────────────
# Path : edge1 → R2(0002) → R6(0006) → FW → edge4(End.DX6 func 0100)
# uSID : fcbb:3000 | 0002 | 0006 | 0010 | 0100 | ---- | ----
# WAN leg: R6→FW (200 km, degraded)

#ip -6 route del fc00:1000:1213::10/128 2>/dev/null || true
#ip -6 route add fc00:1000:1213::10/128 encap seg6 mode encap segs fcbb:3000:2:6:10:100:: dev eth2


# ═══════════════════════════════════════════════════════════════════════════════
# [Policy 5]  
# ═══════════════════════════════════════════════════════════════════════════════

# 9 uSIDs — 2 carriers, SRH grows by one 128-bit segment ───────────────
# Path : edge1 → ids1(0082) → R1(0001) → R2(0002) → R4(0004) → R7(0007)
#              → R8(0008) → fw1(0077) → edge4(End.DX6)
# Carrier 1: fcbb:3000 | 0082 | 0001 | 0002 | 0004 | 0007 | 0008
# Carrier 2: fcbb:3000 | 0077 | 0010 | 0100 | ---- | ---- | ----
#
# Carrier 1 is full, so when R8 becomes the active uSID its remaining Argument
# is all zero. End with NEXT-CSID then falls through to plain End semantics:
# Segments Left is decremented and the DA is taken from the next SRH entry,
# i.e. carrier 2. That transition is the single most important packet to
# capture in the whole ladder — filter for it explicitly at R8.
#
# The fabric walk R1→R2→R4→R7→R8 is a deliberate leaf-spine-leaf-spine-leaf
# zigzag. Every hop is a real adjacency in uSID.yml; it is not the shortest
# path, which is exactly why it demonstrates programmability.
#
#ip -6 route del fc00:1000:1213::10/128 2>/dev/null || true
#ip -6 route add fc00:1000:1213::10/128 encap seg6 mode encap segs fcbb:3000:82:1:2:4:7:8,fcbb:3000:77:10:100:: dev eth2
