# ── Local End.DX6 SID ────────────────────────────────────────────────────────
# fcbb:3000:10:100:: → decapsulate and forward to Site B server subnet via ce2
ip -6 route del fcbb:3000:10:100:: 2>/dev/null || true
ip -6 route add fcbb:3000:10:100:: encap seg6local action End.DX6 nh6 fc00:1000:c210::2 dev eth2

# ── Site B → Site A (client hosts fc00:1000:1101::/64) ──────────────────────

# [Policy 1]  server → Site A clients
# Path: edge4 → FW(uN) → R6(uN) → R7(uN) → R4(uN) → edge1(End.DX6 func 0100)
# uSID: fcbb:3000 | 0006 | 0007 | 0004 | 0011 | 0100
# WAN leg: FW→R6 (200 km, degraded)
ip -6 route del fc00:1000:1101::/64 2>/dev/null || true
ip -6 route add fc00:1000:1101::/64 encap seg6 mode encap segs fcbb:3000:6:7:11:100:: dev eth1

# ── Site B → Site A (client hosts fc00:1000:1101::/64) ──────────────────────

# [Policy 2]  server → Site A clients
# Path: edge4 → FW → R8(uA) → R7(uA) → R1(uA) → edge1(End.DX6 func 0100)
# uSID: fcbb:3000 | 0008 | 0007 | 0001 | 0011 | 0100
# WAN leg: FW→R8 (150 km, normal)
#ip -6 route del fc00:1000:1101::/64 2>/dev/null || true
#ip -6 route add fc00:1000:1101::/64 encap seg6 mode encap segs fcbb:3000:8:7:1:11:100:: dev eth1


# ═══════════════════════════════════════════════════════════════════════════════
# RETURN-PATH POLICIES (P3 / P4 / P5) — ALL DISABLED
# ═══════════════════════════════════════════════════════════════════════════════
#
# These mirror the forward policies in edge1.sh. Enable the edge4 block whose
# number matches the edge1 block you enabled, so the forward and return programs
# are the same shape. Re-run after uncommenting:
#
#     docker exec clab-uSID-lab-edge4 bash /deployment/usid/edge4.sh
#
# ── KNOWN ASYMMETRY — carried over from Policy 1/2, read before measuring ─────
# edge1 installs its SR policy on fc00:1000:1213::10/128 (web server only), but
# edge4 installs on the whole fc00:1000:1101::/64. So the return leg is
# SRv6-encapsulated for ALL Site B → Site A traffic, including traffic from the
# backup (::20) and cloud (::30) servers that the forward direction deliberately
# leaves on native IS-IS.
#
# Consequence: those two hosts are a HALF-native control group, not a native
# one. Native forward + SRv6 return. That is defensible as a controlled
# comparison only if you state it explicitly. If you want a clean native
# control, narrow these to fc00:1000:1101::10/128 style /128s and give ::20/::30
# no SR policy in either direction.
#
# ── Discrepancy in Policy 1 above (not changed, flagged only) ────────────────
# The Policy 1 comment lists five transit uSIDs (0006 0007 0004 0011 0100) but
# the segs actually encode four (0006 0007 0011 0100) — R4 is absent from the
# real program. Either the comment or the segs is wrong. Fix before the viva:
# an examiner reading the script will spot it.
#
# ── uSID identifiers (same allocation as edge1.sh) ────────────────────────────
#     0001 = R1     0002 = R2     0003 = R3     0004 = R4
#     0005 = R5     0006 = R6     0007 = R7     0008 = R8     0009 = R9
#     0010 = edge4  0011 = edge1  0077 = fw1    0082 = ids1
#     0100 = End.DX6 function (installed at edge1 as fcbb:3000:11:100::)
#
# A 128-bit carrier holds six uSIDs. The pair 0011:0100 (edge1 + End.DX6) always
# consumes the last two, leaving four programmable transit uSIDs per carrier.
#
# ═══════════════════════════════════════════════════════════════════════════════


# ═══════════════════════════════════════════════════════════════════════════════
# [Policy 3 — RETURN]  SERVICE POLICY — explicitly name firewall and IDS
# ═══════════════════════════════════════════════════════════════════════════════
#
# Path : edge4 → fw1(0077) → R8(0008) → R7(0007) → ids1(0082) → edge1(End.DX6)
# uSID : fcbb:3000 | 0077 | 0008 | 0007 | 0082 | 0011 | 0100
# Carrier: exactly FULL (6 of 6 slots), mirroring the forward P3.
#
# R7 → ids1 is not a direct adjacency; IS-IS resolves it via R1 or R4. uSIDs do
# not have to be adjacent — that is the point of a routed uN.
#
# With this enabled, the return packet also arrives at fw1 with active uSID 0077
# and at ids1 with active uSID 0082, so both SID-gated service engines fire in
# BOTH directions. Under Policy 1/2 they fire in neither.
#
#ip -6 route del fc00:1000:1101::/64 2>/dev/null || true
#ip -6 route add fc00:1000:1101::/64 encap seg6 mode encap segs fcbb:3000:77:8:7:82:11:100 dev eth1


# ═══════════════════════════════════════════════════════════════════════════════
# [Policy 4 — RETURN]  RESILIENCE — primary and backup programs
# ═══════════════════════════════════════════════════════════════════════════════
#
# ── [P4-RETURN-PRIMARY] via exit leaf R8, spine R7 ───────────────────────────
# Path : edge4 → FW → R8(0008) → R7(0007) → edge1(End.DX6 func 0100)
# uSID : fcbb:3000 | 0008 | 0007 | 0011 | 0100 | ---- | ----
# WAN leg: FW→R8 (150 km, normal)
#
#ip -6 route del fc00:1000:1101::/64 2>/dev/null || true
#ip -6 route add fc00:1000:1101::/64 encap seg6 mode encap segs fcbb:3000:8:7:11:100:: dev eth1
#
# ── [P4-RETURN-BACKUP] via exit leaf R6, spine R2 ────────────────────────────
# Path : edge4 → FW → R6(0006) → R2(0002) → edge1(End.DX6 func 0100)
# uSID : fcbb:3000 | 0006 | 0002 | 0011 | 0100 | ---- | ----
# WAN leg: FW→R6 (200 km, degraded)
#
# Link-disjoint from the primary inside the fabric: different exit leaf (R6 vs
# R8) and different spine (R2 vs R7). Pair this with P4-BACKUP in edge1.sh so
# both directions fail over together — otherwise you are measuring a hybrid.
#
#ip -6 route del fc00:1000:1101::/64 2>/dev/null || true
#ip -6 route add fc00:1000:1101::/64 encap seg6 mode encap segs fcbb:3000:6:2:11:100:: dev eth1


# ═══════════════════════════════════════════════════════════════════════════════
# [Policy 5 — RETURN]  COMPLEXITY LADDER C1-C5
# ═══════════════════════════════════════════════════════════════════════════════
#
# Mirrors the forward ladder in edge1.sh. Enable the matching rung on both ends
# so RTT reflects a symmetric program; if you only lengthen one direction, half
# the added latency and overhead is invisible in a ping measurement.
#
# ── [C1-RETURN] 3 uSIDs — 1 carrier ──────────────────────────────────────────
# Path : edge4 → R7(0007) → edge1(End.DX6)
#ip -6 route del fc00:1000:1101::/64 2>/dev/null || true
#ip -6 route add fc00:1000:1101::/64 encap seg6 mode encap segs fcbb:3000:7:11:100:: dev eth1
#
# ── [C2-RETURN] 4 uSIDs — 1 carrier ──────────────────────────────────────────
# Path : edge4 → R8(0008) → R7(0007) → edge1(End.DX6)
#ip -6 route del fc00:1000:1101::/64 2>/dev/null || true
#ip -6 route add fc00:1000:1101::/64 encap seg6 mode encap segs fcbb:3000:8:7:11:100:: dev eth1
#
# ── [C3-RETURN] 5 uSIDs — 1 carrier ──────────────────────────────────────────
# Path : edge4 → R8(0008) → R7(0007) → R1(0001) → edge1(End.DX6)
# (This is the Policy 2 return path — shared calibration point.)
#ip -6 route del fc00:1000:1101::/64 2>/dev/null || true
#ip -6 route add fc00:1000:1101::/64 encap seg6 mode encap segs fcbb:3000:8:7:1:11:100:: dev eth1
#
# ── [C4-RETURN] 6 uSIDs — 1 carrier, EXACTLY FULL ────────────────────────────
# Path : edge4 → fw1(0077) → R8(0008) → R7(0007) → R1(0001) → edge1(End.DX6)
# uSID : fcbb:3000 | 0077 | 0008 | 0007 | 0001 | 0011 | 0100
# Longest program that still fits one 128-bit carrier. Last data point before
# the SRH has to grow.
#ip -6 route del fc00:1000:1101::/64 2>/dev/null || true
#ip -6 route add fc00:1000:1101::/64 encap seg6 mode encap segs fcbb:3000:77:8:7:1:11:100 dev eth1
#
# ── [C5-RETURN] 9 uSIDs — 2 carriers, SRH grows by 16 bytes ──────────────────
# Path : edge4 → fw1(0077) → R8(0008) → R7(0007) → R4(0004) → R2(0002)
#              → R1(0001) → ids1(0082) → edge1(End.DX6)
# Carrier 1: fcbb:3000 | 0077 | 0008 | 0007 | 0004 | 0002 | 0001
# Carrier 2: fcbb:3000 | 0082 | 0011 | 0100 | ---- | ---- | ----
#
# Carrier 1 is full, so at R1 the remaining Argument is all zero and End with
# NEXT-CSID falls through to plain End: Segments Left decrements and the DA is
# taken from carrier 2. Capture that packet at R1 on the return leg, exactly as
# you capture the R8 transition on the forward leg.
#
# Every hop is a real adjacency: fw→R8, R8→R7, R7→R4, R4→R2, R2→R1, R1→ids1,
# ids1→edge1. The leaf-spine zigzag is deliberate and is not the shortest path.
#
#ip -6 route del fc00:1000:1101::/64 2>/dev/null || true
#ip -6 route add fc00:1000:1101::/64 encap seg6 mode encap segs fcbb:3000:77:8:7:4:2:1,fcbb:3000:82:11:100:: dev eth1


# ═══════════════════════════════════════════════════════════════════════════════
# QUICK VERIFICATION
# ═══════════════════════════════════════════════════════════════════════════════
#
#   ip -6 route show fc00:1000:1101::/64
#   docker exec clab-uSID-lab-webserver ping6 -c 5 fc00:1000:1101::10
#   docker exec clab-uSID-lab-R7 tcpdump -ni any -vv 'ip6 and dst net fcbb:3000::/32'
#
# Only ONE return policy for fc00:1000:1101::/64 may be active at a time.