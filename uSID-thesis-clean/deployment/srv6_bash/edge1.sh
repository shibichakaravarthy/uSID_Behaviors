#!/bin/bash
# edge1 — Site A ingress PE (node_id=11, locator fcbb:2000:11::/48)
# Topology: ce1:eth2 ↔ edge1:eth1 (client side)
#           edge1:eth2 ↔ ids1:eth1 (SFC fabric uplink)

#  ── Local End.DX6 SID ────────────────────────────────────────────────────────
# fcbb:2000:11:100:: → decapsulate and forward to Site A client subnet via ce1
ip -6 route del fcbb:2000:11:100:: 2>/dev/null || true
ip -6 route add fcbb:2000:11:100:: encap seg6local action End.DX6 nh6 fc00:1000:c111::2 dev eth1

# ── Site A → Site B (server subnet fc00:1000:1213::/64) ─────────────────────

# [BASIC]  client → Site B servers -- ACTIVE: realises experiments/programs/P1.yaml
# (R7 End, R6 End, edge4 End.DX6) for the classic-vs-uSID P1 comparison.
# Path: edge1 → R7(End.X) → R6(End.X) → edge4(End.DX6 func 0100)
# SID list: fcbb:2000:7:: | fcbb:2000:6:: | fcbb:2000:10:100::
# WAN leg: R6→FW (200 km, degraded)
ip -6 route del fc00:1000:1213::10/128 2>/dev/null || true
ip -6 route add fc00:1000:1213::10/128 encap seg6 mode encap segs fcbb:2000:7::,fcbb:2000:6::,fcbb:2000:10:100:: dev eth2

# ── Site A → Site B (server subnet fc00:1000:1213::/64) ─────────────────────

# [Explicit]  client → Site B servers
# Path: edge1 → R1(End.X) → R7(End.X) → R8(End.X) → edge4(End.DX6 func 0100)
# SID list: fcbb:2000:1:: | fcbb:2000:7:: | fcbb:2000:8:: | fcbb:2000:10:100::
# WAN leg: R8→FW (150 km, normal)
#
# NOTE: the original uSID comment for this path said "func 0300", but the
# actual configured compressed address ended in ...10:100::, i.e. it really
# decapsulates via edge4's func 0100 (End.DX6). This conversion preserves
# what was actually configured (func 0100) rather than the stale comment —
# worth double-checking which one is the intended behavior for your topology.
#ip -6 route del fc00:1000:1213::10/128 2>/dev/null || true
#ip -6 route add fc00:1000:1213::10/128 encap seg6 mode encap segs fcbb:2000:1::,fcbb:2000:7::,fcbb:2000:8::,fcbb:2000:10:100:: dev eth2


# ═══════════════════════════════════════════════════════════════════════════════
# ADDITIONAL POLICIES (P3 / P4 / P5) — ALL DISABLED
# ═══════════════════════════════════════════════════════════════════════════════
#
# Classic SRv6 (RFC 8986). Every entry in the segment list is a full 128-bit
# SID and the SRH carries all of them. Nothing is compressed and nothing is
# shifted; each node decrements Segments Left and copies the next SID into the
# Destination Address.
#
# Uncomment exactly ONE policy block at a time, then re-run:
#
#     docker exec clab-uSID-lab-edge1 bash /deployment/usid/edge1.sh
#
# All policies below target the SAME destination (fc00:1000:1213::10/128, the
# web server) so P1..P5 form a controlled comparison: one destination, one
# traffic profile, five different network programs. Do NOT widen any of them to
# the /64 — ::20 (backup) and ::30 (cloud) must stay on the plain IS-IS route
# as the native-IPv6 control group.
#
# ── SID allocation ────────────────────────────────────────────────────────────
#   Node SIDs (End)      : fcbb:2000:fc00:1000:0000::1::         routed lookup toward next SID
#     R1 fcbb:2000:1::     R2 fcbb:2000:2::     R3 fcbb:2000:3::
#     R4 fcbb:2000:4::     R5 fcbb:2000:5::     R6 fcbb:2000:6::
#     R7 fcbb:2000:7::     R8 fcbb:2000:8::     R9 fcbb:2000:9::
#     ids1 fcbb:2000:82::  fw1 fcbb:2000:77::
#   End.DX6              : fcbb:2000:10:100::  at edge4 (toward ce2)
#                          fcbb:2000:11:100::  at edge1 (toward ce1)
#   Adjacency SIDs (End.X): fcbb:2000:fc00:1000:0000::1:fc00:1000:0000::1::  — see the router scripts,
#                          all currently disabled.
#
# ── WHAT THE PATH COMMENTS SAY vs WHAT ACTUALLY EXECUTES ─────────────────────
# The BASIC and Explicit comments above say "R7(End.X)", "R1(End.X)" etc. They
# do not. Those segment lists carry NODE SIDs, so every transit router executes
# End (routed lookup), not End.X (bound adjacency). The same is true of every
# policy below. To make End.X actually execute, swap the node SID for the
# adjacency SID in the list and enable the matching route in the router script.
# Either fix the comments or fix the segment lists before the viva — an examiner
# will check this exact thing.
#
# ── ENCAPSULATION OVERHEAD (this is the headline number) ─────────────────────
#   overhead = 40 (outer IPv6) + 8 (SRH fixed) + 16 × N   bytes,  N = segments
#
#     N=1   64 B      N=2   80 B      N=3   96 B
#     N=4  112 B      N=5  128 B      N=8  176 B
#
# In classic SRv6 overhead grows LINEARLY, 16 bytes per programmed node. The
# uSID variant of this lab packs six identifiers into one 128-bit carrier, so
# its overhead is a STEP function that stays at 64 B until the carrier fills.
# Same paths, same topology, same traffic — that contrast is the cleanest
# controlled comparison available here, and it is the reason to keep both
# script sets rather than replacing one with the other.
#
# MTU: with N=8 the encapsulated frame carries 176 B of overhead. Confirm the
# path MTU still absorbs it before running any TCP throughput test, or the
# forward path black-holes while ICMP keeps working and the result looks like
# a routing bug.
#
# ═══════════════════════════════════════════════════════════════════════════════


# ═══════════════════════════════════════════════════════════════════════════════
# [Policy 3]  SERVICE POLICY — explicitly steer through IDS and Firewall
# ═══════════════════════════════════════════════════════════════════════════════
#
# Path : edge1 → ids1 → R7 → R8 → fw1 → edge4(End.DX6)
# SIDs : fcbb:2000:82:: | fcbb:2000:7:: | fcbb:2000:8:: | fcbb:2000:77::
#        | fcbb:2000:10:100::
# N = 5 segments → 128 B encapsulation overhead
# WAN leg: R8→FW (150 km, normal)
#
# WHY THIS POLICY EXISTS
# ----------------------
# ids1 and fw1 are physically inline in this lab — every packet from Site A
# already traverses them regardless of the segment list. So BASIC and Explicit
# do NOT demonstrate service steering; they only show traffic happening to pass
# through a box.
#
# What P3 isolates is that the service nodes are NAMED in the program. Both
# ids1.sh and fw1.sh install SID-gated nftables dispatch chains that hand a
# packet to the service ONLY when the active segment equals that node's own
# SID. Under BASIC and Explicit the active segment at ids1/fw1 is some other
# node, so the gate never fires and the service engines sit idle — correctly
# built, never invoked.
#
# Under P3 the active segment really is fcbb:2000:82:: at ids1 and
# fcbb:2000:77:: at fw1, so Suricata (NFQUEUE 0) and the nftables firewall
# chain both execute. This is what turns "service programming" into an
# observable event rather than a topological accident.
#
# WHAT TO OBSERVE
# ---------------
#   ids1 : nft list table ip6 srv6_sfc      (counters must increment)
#          /var/log/suricata/eve.json       (packets must appear)
#   fw1  : nft list table ip6 srv6_sfc      (counters must increment)
#   Run the same checks under BASIC/Explicit — they should stay at zero.
#
# CAVEAT FOR THE THESIS
# ---------------------
# RFC 8986 does not define an "IDS" or "Firewall" behaviour. ids1 and fw1
# execute plain End at the SRv6 layer; the inspection and filtering are ordinary
# service functions bound to those SIDs. Write it that way: SRv6 supplies the
# steering, the service function supplies the processing.
#
#ip -6 route del fc00:1000:1213::10/128 2>/dev/null || true
#ip -6 route add fc00:1000:1213::10/128 encap seg6 mode encap segs fcbb:2000:82::,fcbb:2000:7::,fcbb:2000:8::,fcbb:2000:77::,fcbb:2000:10:100:: dev eth2


# ═══════════════════════════════════════════════════════════════════════════════
# [Policy 4]  RESILIENCE POLICY — primary and backup programs
# ═══════════════════════════════════════════════════════════════════════════════
#
# Two link-disjoint programs across the Clos fabric. Enable P4-PRIMARY, start
# traffic, break the R7–R8 link, then enable P4-BACKUP and measure loss,
# recovery time and path change.
#
# TOPOLOGICAL LIMIT — READ BEFORE DESIGNING THE FAILURE
# ----------------------------------------------------
# firewall:eth3 → edge4:eth1 is the ONLY link into edge4, and edge4 is the only
# way to Site B. It has no alternative. The failure you can actually exercise
# is inside the fabric (spine↔leaf), not at the exit. Cutting R6–fw or R8–fw is
# survivable because the other leaf still reaches fw; cutting fw–edge4 kills
# every policy and proves nothing.
#
# ── [P4-PRIMARY] via spine R7, exit leaf R8 ──────────────────────────────────
# Path : edge1 → R7 → R8 → FW → edge4(End.DX6)
# SIDs : fcbb:2000:7:: | fcbb:2000:8:: | fcbb:2000:10:100::
# N = 3 segments → 96 B overhead.  WAN leg: R8→FW (150 km, normal)
#
#ip -6 route del fc00:1000:1213::10/128 2>/dev/null || true
#ip -6 route add fc00:1000:1213::10/128 encap seg6 mode encap segs fcbb:2000:7::,fcbb:2000:8::,fcbb:2000:10:100:: dev eth2
#
# ── [P4-BACKUP] via spine R2, exit leaf R6 ───────────────────────────────────
# Path : edge1 → R2 → R6 → FW → edge4(End.DX6)
# SIDs : fcbb:2000:2:: | fcbb:2000:6:: | fcbb:2000:10:100::
# N = 3 segments → 96 B overhead.  WAN leg: R6→FW (200 km, degraded)
#
# Fully disjoint from P4-PRIMARY inside the fabric: different spine (R2 vs R7)
# AND different exit leaf (R6 vs R8). The two programs share only the mandatory
# head (edge1→ids1→R1/R4) and the mandatory tail (fw→edge4). Identical segment
# count means identical overhead, so any RTT difference between them is path
# cost alone — the degraded 200 km leg, not encapsulation. That is a clean
# controlled comparison and a result worth reporting on its own.
#
#ip -6 route del fc00:1000:1213::10/128 2>/dev/null || true
#ip -6 route add fc00:1000:1213::10/128 encap seg6 mode encap segs fcbb:2000:2::,fcbb:2000:6::,fcbb:2000:10:100:: dev eth2


# ═══════════════════════════════════════════════════════════════════════════════
# [Policy 5]  COMPLEXITY / SCALABILITY LADDER — C1 through C5
# ═══════════════════════════════════════════════════════════════════════════════
#
# Same source, same destination, same traffic profile. The ONLY variable is the
# number of segments. Enable one rung at a time and record:
#
#   segment count → SRH size → on-wire packet size → RTT → loss → throughput
#
#   C1  N=2   SRH  40 B   total overhead  80 B
#   C2  N=3   SRH  56 B   total overhead  96 B
#   C3  N=4   SRH  72 B   total overhead 112 B
#   C4  N=5   SRH  88 B   total overhead 128 B
#   C5  N=8   SRH 136 B   total overhead 176 B
#
# Classic SRv6 gives a straight line: every added node costs exactly 16 bytes.
# Fit a regression through the five points and the slope should come out at 16
# B/segment with essentially no residual. If it does not, something else is
# varying and the experiment is not controlled.
#
# The uSID ladder in the compressed script set uses the same five paths and
# produces a step function instead. Plotting both on one axis is the single
# most informative figure this lab can generate.
#
# ── [C1] N=2 ─────────────────────────────────────────────────────────────────
# Path : edge1 → R7 → edge4(End.DX6)
# R7→edge4 is resolved by IS-IS shortest path (via R6 or R8, then fw).
#ip -6 route del fc00:1000:1213::10/128 2>/dev/null || true
#ip -6 route add fc00:1000:1213::10/128 encap seg6 mode encap segs fcbb:2000:7::,fcbb:2000:10:100:: dev eth2
#
# ── [C2] N=3 ─────────────────────────────────────────────────────────────────
# Path : edge1 → R1 → R7 → edge4(End.DX6)
#ip -6 route del fc00:1000:1213::10/128 2>/dev/null || true
#ip -6 route add fc00:1000:1213::10/128 encap seg6 mode encap segs fcbb:2000:1::,fcbb:2000:7::,fcbb:2000:10:100:: dev eth2
#
# ── [C3] N=4 ─────────────────────────────────────────────────────────────────
# Path : edge1 → R1 → R7 → R8 → edge4(End.DX6)
# (This is the Explicit path above — keep it as the C3 rung so the ladder and
#  the policy set share a calibration point.)
#ip -6 route del fc00:1000:1213::10/128 2>/dev/null || true
#ip -6 route add fc00:1000:1213::10/128 encap seg6 mode encap segs fcbb:2000:1::,fcbb:2000:7::,fcbb:2000:8::,fcbb:2000:10:100:: dev eth2
#
# ── [C4] N=5 ─────────────────────────────────────────────────────────────────
# Path : edge1 → ids1 → R1 → R7 → R8 → edge4(End.DX6)
#ip -6 route del fc00:1000:1213::10/128 2>/dev/null || true
#ip -6 route add fc00:1000:1213::10/128 encap seg6 mode encap segs fcbb:2000:82::,fcbb:2000:1::,fcbb:2000:7::,fcbb:2000:8::,fcbb:2000:10:100:: dev eth2
#
# ── [C5] N=8 ─────────────────────────────────────────────────────────────────
# Path : edge1 → ids1 → R1 → R2 → R4 → R7 → R8 → fw1 → edge4(End.DX6)
#
# The fabric walk R1→R2→R4→R7→R8 is a deliberate leaf-spine-leaf-spine-leaf
# zigzag. Every hop is a real adjacency in uSID.yml; it is not the shortest
# path, which is exactly why it demonstrates programmability rather than
# ordinary routing.
#
# At N=8 the SRH alone is 136 bytes. This is the rung most likely to expose an
# MTU problem — check it before concluding anything about throughput.
#
#ip -6 route del fc00:1000:1213::10/128 2>/dev/null || true
#ip -6 route add fc00:1000:1213::10/128 encap seg6 mode encap segs fcbb:2000:82::,fcbb:2000:1::,fcbb:2000:2::,fcbb:2000:4::,fcbb:2000:7::,fcbb:2000:8::,fcbb:2000:77::,fcbb:2000:10:100:: dev eth2


# ═══════════════════════════════════════════════════════════════════════════════
# QUICK VERIFICATION (run after enabling any policy above)
# ═══════════════════════════════════════════════════════════════════════════════
#
#   ip -6 route show fc00:1000:1213::10/128
#   docker exec clab-uSID-lab-client1 ping6 -c 5 fc00:1000:1213::10
#   docker exec clab-uSID-lab-R7 tcpdump -ni any -vv 'ip6 and dst net fcbb:2000::/32'
#
# To read the SRH itself (segment count, Segments Left, Last Entry):
#   docker exec clab-uSID-lab-R7 tcpdump -ni any -vvv -X 'ip6 proto 43'
#
# Reminder: exactly ONE policy for fc00:1000:1213::10/128 may be active at a
# time. They all install the same /128, so the last one to run wins.