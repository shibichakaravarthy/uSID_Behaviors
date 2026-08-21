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



# ── uSID identifiers (same allocation as edge1.sh) ────────────────────────────
#     0001 = R1     0002 = R2     0003 = R3     0004 = R4
#     0005 = R5     0006 = R6     0007 = R7     0008 = R8     0009 = R9
#     0010 = edge4  0011 = edge1  0077 = fw1    0082 = ids1
#     0100 = End.DX6 function (installed at edge1 as fcbb:3000:11:100::)
#
# A 128-bit carrier holds six uSIDs. The pair 0011:0100 (edge1 + End.DX6) always
# consumes the last two, leaving four programmable transit uSIDs per carrier.



# ═══════════════════════════════════════════════════════════════════════════════
# [Policy 3 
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
# [Policy 4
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

#ip -6 route del fc00:1000:1101::/64 2>/dev/null || true
#ip -6 route add fc00:1000:1101::/64 encap seg6 mode encap segs fcbb:3000:6:2:11:100:: dev eth1


# ═══════════════════════════════════════════════════════════════════════════════
# [Policy 5 — 
# ═══════════════════════════════════════════════════════════════════════════════
#
#9 uSIDs — 2 carriers, SRH grows by 16 bytes ──────────────────
# Path : edge4 → fw1(0077) → R8(0008) → R7(0007) → R4(0004) → R2(0002)
#              → R1(0001) → ids1(0082) → edge1(End.DX6)
# Carrier 1: fcbb:3000 | 0077 | 0008 | 0007 | 0004 | 0002 | 0001
# Carrier 2: fcbb:3000 | 0082 | 0011 | 0100 | ---- | ---- | ----

# Every hop is a real adjacency: fw→R8, R8→R7, R7→R4, R4→R2, R2→R1, R1→ids1,
# ids1→edge1. The leaf-spine zigzag is deliberate and is not the shortest path.
#
#ip -6 route del fc00:1000:1101::/64 2>/dev/null || true
#ip -6 route add fc00:1000:1101::/64 encap seg6 mode encap segs fcbb:3000:77:8:7:4:2:1,fcbb:3000:82:11:100:: dev eth1
