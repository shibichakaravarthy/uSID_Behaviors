# uN — End.uN (NEXT-C-SID flavor of End)

RFC: RFC 9800 / RFC 8986 §4.1  
Environment: kernel `7.0.0-28-generic`, FRR `FRRouting 10.6.0-usid (dut) on Linux(7.0.0-28-generic).`, 2026-07-21

Installed route: `fcbb:3000:1::/48  encap seg6local action End flavors next-csid lblen 32 nflen 16 dev eth1 metric 1024 pref medium`

## Installation gate

| check | result | detail |
|---|---|---|
| route-present | ✓ | fcbb:3000:1::/48  encap seg6local action End flavors next-csid lblen 32 nflen 16 dev eth1 metric 1024 pref medium |
| route-get fcbb:3000:1:2:: | ✓ | fcbb:3000:1:2:: from ::  encap seg6local action End flavors next-csid lblen 32 nflen 16 dev eth1 src 2001:db8:100::1 metric 1024 pref medium |
| sysctl net.ipv6.conf.all.forwarding | ✓ | 1 |
| sysctl net.ipv6.conf.all.seg6_enabled | ✓ | 1 |

## Probe `shift`

### 1. Observed packet evolution

| field | ingress | egress |
|---|---|---|
| outer DA | fcbb:3000:1:2:: | fcbb:3000:2:: |
| outer SA | 2001:db8:100::10 | 2001:db8:100::10 |
| hop limit | 64 | 63 |
| SRH | absent | absent |
| decapsulated | — | no |
| inner payload | — | identical |

Frames: 5 ingress, 5 egress, 5 matched pairs.

Observation status: observed  
Quality: clean  
Anomalies: none

### 2. RFC verification

| check | result | detail |
|---|---|---|
| destination_changed_to | PASS | egress DA fcbb:3000:2:: (expected fcbb:3000:2::) |
| hop_limit_decremented | PASS | hop limit delta -1 (expected -1) |
| srh_transition | PASS | SRH absent->absent (expected absent->absent) |
| payload_transition | PASS | inner identical=True, decapsulated=False (mode preserved) |
| forwarded | PASS | egress observed=True (expected True) |
| pair_completeness | PASS | 5/5 packets completed ingress->egress |
| packet_consistency | PASS | identical evolution across 5 packets |

## Probe `end_of_container`

### 1. Observed packet evolution

| field | ingress | egress |
|---|---|---|
| outer DA | fcbb:3000:1:: | fcbb:3000:2:: |
| outer SA | 2001:db8:100::10 | 2001:db8:100::10 |
| hop limit | 64 | 63 |
| SRH | present (SL=1, segs=['fcbb:3000:2::']) | present (SL=0, segs=['fcbb:3000:2::']) |
| decapsulated | — | no |
| inner payload | — | identical |

Frames: 5 ingress, 5 egress, 5 matched pairs.

Observation status: observed  
Quality: clean  
Anomalies: none

### 2. RFC verification

| check | result | detail |
|---|---|---|
| destination_changed_to | PASS | egress DA fcbb:3000:2:: (expected fcbb:3000:2::) |
| hop_limit_decremented | PASS | hop limit delta -1 (expected -1) |
| srh_transition | PASS | SRH present->present (expected present->present); SL delta -1 (expected -1) |
| payload_transition | PASS | inner identical=True, decapsulated=False (mode preserved) |
| forwarded | PASS | egress observed=True (expected True) |
| pair_completeness | PASS | 5/5 packets completed ingress->egress |
| packet_consistency | PASS | identical evolution across 5 packets |

## Probe `negative_no_srh`

### 1. Observed packet evolution

| field | ingress | egress |
|---|---|---|
| outer DA | fcbb:3000:1:: | None |
| outer SA | 2001:db8:100::10 | None |
| hop limit | 64 | None |
| SRH | absent | absent |
| decapsulated | — | no |
| inner payload | — | changed / absent |

Frames: 5 ingress, 0 egress, 0 matched pairs.

Observation status: no_egress  
Quality: clean  
Anomalies: none

### 2. RFC verification

| check | result | detail |
|---|---|---|
| forwarded | PASS | egress observed=False (expected False) |

## Verdict

**VERIFIED**
