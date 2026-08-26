#!/bin/bash

# ── Local End.DX6 SID ────────────────────────────────────────────────────────
# fcbb:2000:10:100:: → decapsulate and forward to Site B server subnet via ce2
ip -6 route del fcbb:2000:10:100:: 2>/dev/null || true
ip -6 route add fcbb:2000:10:100:: encap seg6local action End.DX6 nh6 fc00:1000:c210::2 dev eth2

# ── Local End.DT6 SID — VRF-aware egress (thesis policy P03) ─────────────────
#
# fcbb:2000:10:200:: → decapsulate and look the INNER destination up in VRF
# table 100, instead of cross-connecting to a fixed nexthop the way End.DX6
# does. That difference is the whole point of P03: End.DX6 ignores the inner
# destination when it forwards, End.DT6 forwards *by* it. Three servers sit
# behind ce2 (webserver ::10, backup-server ::20, cloudserver ::30), so a table
# lookup can separate them and a cross-connect cannot.
#
# This is the Classic (RFC 8986) encoding of exactly the same logical
# instruction the uSID lab installs as uDT6 at fcbb:3000:10:200::. Function
# 0200 is the End.DT6 allocation in catalogue/sid_allocation.yaml. Both labs
# must install it, or the paired Classic/uSID comparison of Experiment 3 would
# be comparing a program that exists in one lab and not the other.
#
# WHY THE `unreachable default` LINE IS NOT OPTIONAL
# --------------------------------------------------
# Verified on this lab, 2026-08-26, kernel 7.1.8, iproute2-6.15.0: without it,
# a VRF-table lookup that finds nothing FALLS THROUGH to the main table and the
# packet is delivered anyway. End.DT6 then looks like it is working while doing
# no VRF isolation at all. The guard is what makes the VRF table authoritative.
# This kernel does not install it automatically when the VRF device is created.
sysctl -w net.vrf.strict_mode=1 >/dev/null

ip link del vrf10 2>/dev/null || true
ip link add vrf10 type vrf table 100
ip link set vrf10 up

ip -6 route add table 100 unreachable default metric 4278198272 2>/dev/null || true
ip -6 route replace table 100 fc00:1000:1213::/64 via fc00:1000:c210::2 dev eth2

ip -6 route del fcbb:2000:10:200:: 2>/dev/null || true
ip -6 route add fcbb:2000:10:200:: encap seg6local action End.DT6 vrftable 100 dev vrf10

echo "[edge4] End.DT6 installed: fcbb:2000:10:200:: -> VRF table 100"

# ── Site B → Site A (client hosts fc00:1000:1101::/64) ──────────────────────

# [BASIC]  server → Site A clients
# Path: edge4 → FW → R6(End.X) → R7(End.X) → R4(End.X) → edge1(End.DX6 func 0100)
# SID list: fcbb:2000:6:: | fcbb:2000:7:: | fcbb:2000:4:: | fcbb:2000:11:100::
# WAN leg: FW→R6 (200 km, degraded)
#ip -6 route del fc00:1000:1101::/64 2>/dev/null || true
#ip -6 route add fc00:1000:1101::/64 encap seg6 mode encap segs fcbb:2000:6::,fcbb:2000:7::,fcbb:2000:4::,fcbb:2000:11:100:: dev eth1

# ── Site B → Site A (client hosts fc00:1000:1101::/64) ──────────────────────

# [Explicit]  server → Site A clients
# Path: edge4 → FW → R8(End.X) → R7(End.X) → R1(End.X) → edge1(End.DX6 func 0100)
# SID list: fcbb:2000:8:: | fcbb:2000:7:: | fcbb:2000:1:: | fcbb:2000:11:100::
# WAN leg: FW→R8 (150 km, normal)
ip -6 route del fc00:1000:1101::/64 2>/dev/null || true
ip -6 route add fc00:1000:1101::/64 encap seg6 mode encap segs fcbb:2000:8::,fcbb:2000:7::,fcbb:2000:1::,fcbb:2000:11:100:: dev eth1


# ═══════════════════════════════════════════════════════════════════════════════
# RETURN-PATH POLICIES (P3 / P4 / P5) — ALL DISABLED
# ═══════════════════════════════════════════════════════════════════════════════
#
# Classic SRv6 (RFC 8986). Each entry is a full 128-bit SID carried in the SRH.
# These mirror the forward policies in edge1.sh — enable the edge4 block whose
# number matches the edge1 block you enabled, so both directions run the same
# shape of program. Re-run after uncommenting:
#
#     docker exec clab-uSID-lab-edge4 bash /deployment/usid/edge4.sh
#
# ── KNOWN ASYMMETRY — read before measuring anything ─────────────────────────
# edge1 installs its SR policy on fc00:1000:1213::10/128 (web server only), but
# edge4 installs on the whole fc00:1000:1101::/64. So the return leg is
# SRv6-encapsulated for ALL Site B → Site A traffic, including traffic from the
# backup (::20) and cloud (::30) servers that the forward direction deliberately
# leaves on native IS-IS.
#
# Consequence: those two hosts are a HALF-native control group — native forward,
# SRv6 return. That is defensible as a controlled comparison only if stated
# explicitly. For a clean native baseline, narrow these to a /128 for the
# client actually under test and give ::20 / ::30 no SR policy in either
# direction.
#
# ── PATH COMMENTS vs ACTUAL BEHAVIOUR ────────────────────────────────────────
# The BASIC and Explicit comments say "R6(End.X)", "R7(End.X)" and so on. They
# carry NODE SIDs, so those routers execute End (routed lookup), not End.X. The
# same applies to every policy below. Adjacency SIDs exist but are disabled in
# the router scripts — see the End.X block in R1.sh / R7.sh / R8.sh.
#
# ── ENCAPSULATION OVERHEAD ───────────────────────────────────────────────────
#   overhead = 40 (outer IPv6) + 8 (SRH fixed) + 16 × N   bytes
#   N=2  80 B   N=3  96 B   N=4 112 B   N=5 128 B   N=8 176 B
#
# ── SID allocation ───────────────────────────────────────────────────────────
#   Node SIDs (End) : fcbb:2000:fc00:1000:0000::1::
#     R1 :1  R2 :2  R3 :3  R4 :4  R5 :5  R6 :6  R7 :7  R8 :8  R9 :9
#     ids1 :82   fw1 :77
#   End.DX6         : fcbb:2000:11:100::  at edge1 (toward ce1)
#                     fcbb:2000:10:100::  at edge4 (toward ce2)
#
# ═══════════════════════════════════════════════════════════════════════════════


# ═══════════════════════════════════════════════════════════════════════════════
# [Policy 3 — RETURN]  SERVICE POLICY — explicitly name firewall and IDS
# ═══════════════════════════════════════════════════════════════════════════════
#
# Path : edge4 → fw1 → R8 → R7 → ids1 → edge1(End.DX6)
# SIDs : fcbb:2000:77:: | fcbb:2000:8:: | fcbb:2000:7:: | fcbb:2000:82::
#        | fcbb:2000:11:100::
# N = 5 segments → 128 B overhead. Mirrors the forward P3 exactly.
#
# R7 → ids1 is not a direct adjacency; IS-IS resolves it via R1 or R4. Segments
# do not have to be adjacent — that is the whole point of a routed End.
#
# With this enabled the return packet also arrives at fw1 with active segment
# fcbb:2000:77:: and at ids1 with fcbb:2000:82::, so both SID-gated service
# engines fire in BOTH directions. Under BASIC/Explicit they fire in neither.
#
#ip -6 route del fc00:1000:1101::/64 2>/dev/null || true
#ip -6 route add fc00:1000:1101::/64 encap seg6 mode encap segs fcbb:2000:77::,fcbb:2000:8::,fcbb:2000:7::,fcbb:2000:82::,fcbb:2000:11:100:: dev eth1


# ═══════════════════════════════════════════════════════════════════════════════
# [Policy 4 — RETURN]  RESILIENCE — primary and backup programs
# ═══════════════════════════════════════════════════════════════════════════════
#
# ── [P4-RETURN-PRIMARY] via exit leaf R8, spine R7 ───────────────────────────
# Path : edge4 → FW → R8 → R7 → edge1(End.DX6)
# SIDs : fcbb:2000:8:: | fcbb:2000:7:: | fcbb:2000:11:100::
# N = 3 → 96 B.  WAN leg: FW→R8 (150 km, normal)
#
#ip -6 route del fc00:1000:1101::/64 2>/dev/null || true
#ip -6 route add fc00:1000:1101::/64 encap seg6 mode encap segs fcbb:2000:8::,fcbb:2000:7::,fcbb:2000:11:100:: dev eth1
#
# ── [P4-RETURN-BACKUP] via exit leaf R6, spine R2 ────────────────────────────
# Path : edge4 → FW → R6 → R2 → edge1(End.DX6)
# SIDs : fcbb:2000:6:: | fcbb:2000:2:: | fcbb:2000:11:100::
# N = 3 → 96 B.  WAN leg: FW→R6 (200 km, degraded)
#
# Link-disjoint from the primary inside the fabric: different exit leaf (R6 vs
# R8) and different spine (R2 vs R7). Pair this with P4-BACKUP in edge1.sh so
# both directions fail over together — otherwise you are measuring a hybrid and
# the RTT belongs to neither path.
#
#ip -6 route del fc00:1000:1101::/64 2>/dev/null || true
#ip -6 route add fc00:1000:1101::/64 encap seg6 mode encap segs fcbb:2000:6::,fcbb:2000:2::,fcbb:2000:11:100:: dev eth1


# ═══════════════════════════════════════════════════════════════════════════════
# [Policy 5 — RETURN]  COMPLEXITY LADDER C1-C5
# ═══════════════════════════════════════════════════════════════════════════════
#
# Mirrors the forward ladder in edge1.sh. Enable the matching rung on BOTH ends
# so RTT reflects a symmetric program; lengthening only one direction hides half
# the added overhead from any ping-based measurement.
#
# ── [C1-RETURN] N=2 ──────────────────────────────────────────────────────────
# Path : edge4 → R7 → edge1(End.DX6)
#ip -6 route del fc00:1000:1101::/64 2>/dev/null || true
#ip -6 route add fc00:1000:1101::/64 encap seg6 mode encap segs fcbb:2000:7::,fcbb:2000:11:100:: dev eth1
#
# ── [C2-RETURN] N=3 ──────────────────────────────────────────────────────────
# Path : edge4 → R8 → R7 → edge1(End.DX6)
#ip -6 route del fc00:1000:1101::/64 2>/dev/null || true
#ip -6 route add fc00:1000:1101::/64 encap seg6 mode encap segs fcbb:2000:8::,fcbb:2000:7::,fcbb:2000:11:100:: dev eth1
#
# ── [C3-RETURN] N=4 ──────────────────────────────────────────────────────────
# Path : edge4 → R8 → R7 → R1 → edge1(End.DX6)
# (This is the Explicit return path — shared calibration point.)
#ip -6 route del fc00:1000:1101::/64 2>/dev/null || true
#ip -6 route add fc00:1000:1101::/64 encap seg6 mode encap segs fcbb:2000:8::,fcbb:2000:7::,fcbb:2000:1::,fcbb:2000:11:100:: dev eth1
#
# ── [C4-RETURN] N=5 ──────────────────────────────────────────────────────────
# Path : edge4 → fw1 → R8 → R7 → R1 → edge1(End.DX6)
#ip -6 route del fc00:1000:1101::/64 2>/dev/null || true
#ip -6 route add fc00:1000:1101::/64 encap seg6 mode encap segs fcbb:2000:77::,fcbb:2000:8::,fcbb:2000:7::,fcbb:2000:1::,fcbb:2000:11:100:: dev eth1
#
# ── [C5-RETURN] N=8 ──────────────────────────────────────────────────────────
# Path : edge4 → fw1 → R8 → R7 → R4 → R2 → R1 → ids1 → edge1(End.DX6)
#
# Every hop is a real adjacency: fw→R8, R8→R7, R7→R4, R4→R2, R2→R1, R1→ids1,
# ids1→edge1. The leaf-spine zigzag is deliberate and is not the shortest path.
# SRH alone is 136 bytes at this rung — check MTU before any TCP test.
#
#ip -6 route del fc00:1000:1101::/64 2>/dev/null || true
#ip -6 route add fc00:1000:1101::/64 encap seg6 mode encap segs fcbb:2000:77::,fcbb:2000:8::,fcbb:2000:7::,fcbb:2000:4::,fcbb:2000:2::,fcbb:2000:1::,fcbb:2000:82::,fcbb:2000:11:100:: dev eth1


# ═══════════════════════════════════════════════════════════════════════════════
# QUICK VERIFICATION
# ═══════════════════════════════════════════════════════════════════════════════
#
#   ip -6 route show fc00:1000:1101::/64
#   docker exec clab-uSID-lab-webserver ping6 -c 5 fc00:1000:1101::10
#   docker exec clab-uSID-lab-R7 tcpdump -ni any -vvv -X 'ip6 proto 43'
#
# Only ONE return policy for fc00:1000:1101::/64 may be active at a time.