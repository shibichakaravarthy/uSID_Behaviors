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

ip -6 route add fc00:1000:1213::10/128 encap seg6 mode encap segs fcbb:3000:7:6:10:100:: dev eth2

# ── Site A → Site B (server subnet fc00:1000:1213::/64) ─────────────────────

# [Policy 2]  client → Site B servers
# Path: edge1 → R1(uA) → R7(uA) → R8(uA) → FW → edge4(End.DX6 func 0300)
# uSID: fcbb:3000 | 0001 | 0007 | 0008 | 0010 | 0300
# WAN leg: R8→FW (150 km, normal)
#
# Scope: /128 for the web server ONLY, never the whole /64.
# The other hosts in fc00:1000:1213::/64 (backup ::20, cloud ::30) are the
# native-IPv6 control group for the throughput comparison: they must stay on
# the IS-IS route to the /64. Widening this to a /64 static silently steers
# them through the same SR policy, and every "native vs SRv6" measurement
# then compares SRv6 against itself.
#ip -6 route del fc00:1000:1213::10/128 2>/dev/null || true
#ip -6 route del fc00:1000:1213::10/128 2>/dev/null || true

#ip -6 route add fc00:1000:1213::10/128 encap seg6 mode encap segs fcbb:3000:1:7:8:10:100:: dev eth2


# ═══════════════════════════════════════════════════════════════════════════════
# ADDITIONAL POLICIES (P3 / P4 / P5) — ALL DISABLED
# ═══════════════════════════════════════════════════════════════════════════════
#
# Everything below this line is commented out. Uncomment exactly ONE policy
# block at a time, then re-run this script inside the container:
#
#     docker exec clab-uSID-lab-edge1 bash /deployment/usid/edge1.sh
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
#
# WHY THIS POLICY EXISTS
# ----------------------
# ids1 and fw1 are physically inline in this lab — every packet from Site A
# already traverses them regardless of the SID list. So P1 and P2 do NOT prove
# service steering; they only prove that traffic happens to pass through a box.
#
# The difference P3 isolates is that the service nodes are NAMED in the network
# program. Both ids1.sh and fw1.sh install SID-gated nftables dispatch chains
# that enqueue a packet to the service ONLY when the ACTIVE uSID equals that
# node's own locator. Under P1 and P2 the active uSID at ids1/fw1 is some other
# node, so the gate never fires and the service engines sit idle — correctly
# built, never invoked.
#
# Under P3 the active uSID on arrival really is 0082 at ids1 and 0077 at fw1,
# so Suricata (NFQUEUE 0) and the nftables firewall chain both execute. This is
# the policy that makes "service programming" an observable event rather than a
# topological accident.
#
# WHAT TO OBSERVE
# ---------------
#   ids1 : nft list table ip6 srv6_sfc          (counters must increment)
#          /var/log/suricata/eve.json           (packets must appear)
#   fw1  : nft list table ip6 srv6_sfc          (counters must increment)
#   Compare the same counters under P1/P2 — they should stay at zero.
#
# CAVEAT
# ------
# RFC 9800 does NOT define "IDS" or "Firewall" behaviours. ids1 and fw1 execute
# End with NEXT-CSID at the SRv6 layer; the inspection/filtering is an ordinary
# service function bound to that SID. Write it that way in the thesis:
# SRv6 supplies the steering, the service function supplies the processing.
#
#ip -6 route del fc00:1000:1213::10/128 2>/dev/null || true
#ip -6 route add fc00:1000:1213::10/128 encap seg6 mode encap segs fcbb:3000:82:7:8:77:10:100 dev eth2


# ═══════════════════════════════════════════════════════════════════════════════
# [Policy 4]  RESILIENCE POLICY — primary and backup programs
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
#
# Fully disjoint from P4-PRIMARY inside the fabric: different spine (R2 vs R7)
# AND different exit leaf (R6 vs R8). The two programs share only the mandatory
# head (edge1→ids1→R1/R4) and the mandatory tail (fw→edge4). The degraded
# 200 km WAN leg means the backup should measurably cost more RTT — that
# difference is itself a result worth reporting.
#
#ip -6 route del fc00:1000:1213::10/128 2>/dev/null || true
#ip -6 route add fc00:1000:1213::10/128 encap seg6 mode encap segs fcbb:3000:2:6:10:100:: dev eth2


# ═══════════════════════════════════════════════════════════════════════════════
# [Policy 5]  COMPLEXITY / SCALABILITY LADDER — C1 through C5
# ═══════════════════════════════════════════════════════════════════════════════
#
# Same source, same destination, same traffic profile. The ONLY variable is the
# number of explicitly programmed uSIDs. Enable one rung at a time and record:
#
#     uSID count → carrier utilisation → carrier count → SRH size
#                → on-wire packet size → RTT → loss → throughput
#
# The interesting non-linearity is between C4 and C5: C4 fills a single 128-bit
# carrier exactly, C5 needs a second one. The SRH grows by 16 bytes in one step
# while the uSID count grows by three. Encapsulation overhead in this lab is
# therefore a STEP function of program length, not a linear one. That is the
# headline scalability result — it is what the ladder exists to produce.
#
# ── [C1] 3 uSIDs — 1 carrier, 3 of 6 slots ────────────────────────────────────
# Path : edge1 → R7(0007) → edge4(End.DX6)
# uSID : fcbb:3000 | 0007 | 0010 | 0100 | ---- | ---- | ----
# R7→edge4 is resolved by IS-IS shortest path (via R6 or R8, then fw).
#
#ip -6 route del fc00:1000:1213::10/128 2>/dev/null || true
#ip -6 route add fc00:1000:1213::10/128 encap seg6 mode encap segs fcbb:3000:7:10:100:: dev eth2
#
# ── [C2] 4 uSIDs — 1 carrier, 4 of 6 slots ────────────────────────────────────
# Path : edge1 → R1(0001) → R7(0007) → edge4(End.DX6)
# uSID : fcbb:3000 | 0001 | 0007 | 0010 | 0100 | ---- | ----
#
#ip -6 route del fc00:1000:1213::10/128 2>/dev/null || true
#ip -6 route add fc00:1000:1213::10/128 encap seg6 mode encap segs fcbb:3000:1:7:10:100:: dev eth2
#
# ── [C3] 5 uSIDs — 1 carrier, 5 of 6 slots ────────────────────────────────────
# Path : edge1 → R1(0001) → R7(0007) → R8(0008) → edge4(End.DX6)
# uSID : fcbb:3000 | 0001 | 0007 | 0008 | 0010 | 0100 | ----
# (This is your Policy 2 path — keep it in the ladder as the C3 rung so the
#  ladder and the policy set share a calibration point.)
#
#ip -6 route del fc00:1000:1213::10/128 2>/dev/null || true
#ip -6 route add fc00:1000:1213::10/128 encap seg6 mode encap segs fcbb:3000:1:7:8:10:100:: dev eth2
#
# ── [C4] 6 uSIDs — 1 carrier, EXACTLY FULL (6 of 6) ───────────────────────────
# Path : edge1 → ids1(0082) → R1(0001) → R7(0007) → R8(0008) → edge4(End.DX6)
# uSID : fcbb:3000 | 0082 | 0001 | 0007 | 0008 | 0010 | 0100
# No trailing zero slots. This is the maximum program length that still fits in
# a single 128-bit carrier — the last data point before the SRH has to grow.
#
#ip -6 route del fc00:1000:1213::10/128 2>/dev/null || true
#ip -6 route add fc00:1000:1213::10/128 encap seg6 mode encap segs fcbb:3000:82:1:7:8:10:100 dev eth2
#
# ── [C5] 9 uSIDs — 2 carriers, SRH grows by one 128-bit segment ───────────────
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


# ═══════════════════════════════════════════════════════════════════════════════
# QUICK VERIFICATION (run after enabling any policy above)
# ═══════════════════════════════════════════════════════════════════════════════
#
#   ip -6 route show fc00:1000:1213::10/128
#   docker exec clab-uSID-lab-client1 ping6 -c 5 fc00:1000:1213::10
#   docker exec clab-uSID-lab-R7 tcpdump -ni any -vv 'ip6 and dst net fcbb:3000::/32'
#
# Reminder: exactly ONE policy for fc00:1000:1213::10/128 may be active at a
# time. They all install the same /128, so the last one to run wins.