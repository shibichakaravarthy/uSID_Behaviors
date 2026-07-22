# BH002 — End.X with NEXT-CSID

RFC: RFC 9800 §4.1.2 applied to RFC 8986 §4.2  
Environment: kernel `7.0.0-28-generic`, FRR `FRRouting 10.6.0-usid (dut) on Linux(7.0.0-28-generic).`, 2026-07-22

Installed route: `fcbb:3000:3::/48  encap seg6local action End.X nh6 2001:db8:101::2 flavors next-csid lblen 32 nflen 16 dev eth2 metric 1024 pref medium`

## Installation gate

| check | result | detail |
|---|---|---|
| route-present | ✓ | fcbb:3000:3::/48  encap seg6local action End.X nh6 2001:db8:101::2 flavors next-csid lblen 32 nflen 16 dev eth2 metric 1024 pref medium |
| route-get fcbb:3000:3:2:: | ✓ | fcbb:3000:3:2:: from ::  encap seg6local action End.X nh6 2001:db8:101::2 flavors next-csid lblen 32 nflen 16 dev eth2 src 2001:db8:101::1 metric 1024 pref medium |
| sysctl net.ipv6.conf.all.forwarding | ✓ | 1 |
| sysctl net.ipv6.conf.all.seg6_enabled | ✓ | 1 |

## Probe `cross_connect_shift`

### 1. Observed packet evolution

| field | ingress | egress |
|---|---|---|
| outer DA | fcbb:3000:3:2:: | fcbb:3000:2:: |
| outer SA | 2001:db8:100::10 | 2001:db8:100::10 |
| hop limit | 64 | 63 |
| SRH | absent | absent |
| decapsulated | — | no |
| inner payload | — | identical |

Frames: 1 ingress, 1 egress, 1 matched pairs.

Observation status: observed  
Quality: clean  
Anomalies: none

### 2. RFC verification

| check | result | detail |
|---|---|---|
| next_csid_shift | PASS | static validator checked that DA.Argument is non-zero |
| destination_changed_to | PASS | egress DA fcbb:3000:2:: (expected fcbb:3000:2::) |
| hop_limit_decremented | PASS | hop limit delta -1 (expected -1) |
| srh_transition | PASS | SRH absent->absent (expected absent->absent) |
| payload_transition | PASS | inner identical=True, decapsulated=False (mode preserved) |
| forwarded | PASS | egress observed=True (expected True) |
| pair_completeness | PASS | 1/1 packets completed ingress->egress |
| packet_consistency | PASS | identical evolution across 1 packets |

## Verdict

**VERIFIED**
