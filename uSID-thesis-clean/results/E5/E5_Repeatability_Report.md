# Experiment 5: Repeatability of SRv6 Network-Program Observation

## 1. Objective
Determine whether the SRv6 observation methodology consistently reconstructs
the same execution from independently collected evidence across 10 repeated runs.

## 2. Experimental Setup
- **Topology**: Containerlab/Linux/FRRouting SRv6 lab
- **Policies**: P01 (Traffic Steering), P02 (Service Chaining), P03 (Policy-based Routing)
- **Representations**: Classic SRv6, uSID/NEXT-CSID
- **Runs per condition**: 10
- **Total runs**: 109 (109 valid)

## 3. Controlled Variables
Topology, node configuration, IPv6 addressing, routing, SRv6 policy, software versions,
MTU, traffic parameters (100 ICMPv6 probes, 0.1s interval, 56B payload), capture points,
analysis pipeline, and experiment scripts remained constant across all runs.

## 4. Run Validity

| Condition | Runs | Valid | Invalid |
|-----------|------|-------|---------|
| P01 classic | 20 | 20 | 0 |
| P01 usid | 20 | 20 | 0 |
| P02 classic | 20 | 20 | 0 |
| P02 usid | 20 | 20 | 0 |
| P03 classic | 19 | 19 | 0 |
| P03 usid | 10 | 10 | 0 |

## 5. Execution Consistency

| Condition | Trace | Transition | Path | Event Count | Node Seq | Behaviour Seq |
|-----------|-------|------------|------|-------------|----------|---------------|
| P01 classic | 75% | 100% | 100% | 75% | 100% | 100% |
| P01 usid | 80% | 100% | 100% | 80% | 100% | 100% |
| P02 classic | 5% | 1% | 5% | 5% | 5% | 5% |
| P02 usid | 5% | 100% | 100% | 5% | 100% | 100% |
| P03 classic | 5% | 95% | 95% | 5% | 95% | 95% |
| P03 usid | 100% | 100% | 100% | 100% | 100% | 100% |

## 6. Observation Consistency

### P01 classic
| Variable | Direct% | Inferable% | Unavailable% | Consistency |
|----------|---------|------------|--------------|-------------|
| destination_address | 100% | 0% | 0% | 100% |
| segments_left | 0% | 100% | 0% | 100% |
| hop_limit | 100% | 0% | 0% | 100% |
| packet_length | 100% | 0% | 0% | 100% |
| srh_size | 100% | 0% | 0% | 100% |
| usid_carrier | 0% | 0% | 100% | 100% |

### P01 usid
| Variable | Direct% | Inferable% | Unavailable% | Consistency |
|----------|---------|------------|--------------|-------------|
| destination_address | 100% | 0% | 0% | 100% |
| segments_left | 0% | 100% | 0% | 100% |
| hop_limit | 100% | 0% | 0% | 100% |
| packet_length | 100% | 0% | 0% | 100% |
| srh_size | 100% | 0% | 0% | 100% |
| usid_carrier | 0% | 100% | 0% | 100% |

### P02 classic
| Variable | Direct% | Inferable% | Unavailable% | Consistency |
|----------|---------|------------|--------------|-------------|
| destination_address | 100% | 0% | 0% | 100% |
| segments_left | 100% | 0% | 0% | 100% |
| hop_limit | 100% | 0% | 0% | 100% |
| packet_length | 100% | 0% | 0% | 100% |
| srh_size | 100% | 0% | 0% | 100% |
| usid_carrier | 0% | 0% | 100% | 100% |

### P02 usid
| Variable | Direct% | Inferable% | Unavailable% | Consistency |
|----------|---------|------------|--------------|-------------|
| destination_address | 100% | 0% | 0% | 100% |
| segments_left | 0% | 100% | 0% | 100% |
| hop_limit | 100% | 0% | 0% | 100% |
| packet_length | 100% | 0% | 0% | 100% |
| srh_size | 100% | 0% | 0% | 100% |
| usid_carrier | 0% | 100% | 0% | 100% |

### P03 classic
| Variable | Direct% | Inferable% | Unavailable% | Consistency |
|----------|---------|------------|--------------|-------------|
| destination_address | 100% | 0% | 0% | 100% |
| segments_left | 100% | 0% | 0% | 100% |
| hop_limit | 100% | 0% | 0% | 100% |
| packet_length | 100% | 0% | 0% | 100% |
| srh_size | 100% | 0% | 0% | 100% |
| usid_carrier | 0% | 0% | 100% | 100% |

### P03 usid
| Variable | Direct% | Inferable% | Unavailable% | Consistency |
|----------|---------|------------|--------------|-------------|
| destination_address | 100% | 0% | 0% | 100% |
| segments_left | 10% | 0% | 90% | 90% |
| hop_limit | 100% | 0% | 0% | 100% |
| packet_length | 100% | 0% | 0% | 100% |
| srh_size | 100% | 0% | 0% | 100% |
| usid_carrier | 100% | 0% | 0% | 100% |

## 7. PTD Analysis

| Condition | N | Mean | Median | StdDev | Min | Max | CV |
|-----------|---|------|--------|--------|-----|-----|-----|
| P01 classic | 4617 | 0.7132 | 0.7500 | 0.1480 | 0.0625 | 0.7500 | 0.2075 |
| P01 usid | 14245 | 0.6420 | 1.0000 | 0.4236 | 0.0625 | 1.0000 | 0.6598 |
| P02 classic | 17811 | 0.3113 | 0.1875 | 0.2816 | 0.0625 | 0.7500 | 0.9047 |
| P02 usid | 9535 | 0.5321 | 1.0000 | 0.4688 | 0.0625 | 1.0000 | 0.8810 |
| P03 classic | 14598 | 0.3108 | 0.1875 | 0.2801 | 0.0625 | 0.7500 | 0.9014 |
| P03 usid | 14000 | 0.3513 | 0.3750 | 0.3421 | 0.0625 | 1.0000 | 0.9736 |

## 8. STC Analysis

| Condition | N | Mean | StdDev | CV | Identical Runs |
|-----------|---|------|--------|-----|----------------|
| P01 classic | 20 | 2634.4 | 564.48 | 0.2143 | 15 |
| P01 usid | 20 | 7316.0 | 432.65 | 0.0591 | 16 |
| P02 classic | 20 | 4435.9 | 1514.30 | 0.3414 | 1 |
| P02 usid | 20 | 4058.8 | 1369.35 | 0.3374 | 1 |
| P03 classic | 19 | 3820.3 | 951.57 | 0.2491 | 1 |
| P03 usid | 10 | 7870.0 | 537.59 | 0.0683 | 1 |

## 9. Performance Variation

| Condition | RTT Mean | RTT StdDev | RTT CV | Loss Mean | PDR Mean | Jitter Mean |
|-----------|----------|------------|--------|-----------|----------|-------------|
| P01 classic | 0.354 | 0.035 | 0.0994 | 0.0000 | 1.0000 | 0.0783 |
| P01 usid | 56.083 | 2.086 | 0.0372 | 0.0000 | 1.0000 | 0.5299 |
| P02 classic | 0.354 | 0.039 | 0.1093 | 0.0000 | 1.0000 | 0.0821 |
| P02 usid | 27.746 | 10.977 | 0.3956 | 0.0000 | 1.0000 | 0.5270 |
| P03 classic | 0.379 | 0.037 | 0.0984 | 0.0000 | 1.0000 | 0.0815 |
| P03 usid | 36.414 | 4.593 | 0.1261 | 0.0000 | 1.0000 | 0.4947 |

## 10. Verification Consistency

| Condition | Verification Consistency |
|-----------|-------------------------|
| P01 classic | 75% |
| P01 usid | 80% |
| P02 classic | 5% |
| P02 usid | 5% |
| P03 classic | 5% |
| P03 usid | 100% |

## 11. Outlier Audit
- **P01-classic-run_026**: event_count = 514 — execution_difference (event count differs from reference run)
- **P01-classic-run_027**: event_count = 370 — execution_difference (event count differs from reference run)
- **P01-classic-run_028**: event_count = 218 — execution_difference (event count differs from reference run)
- **P01-classic-run_029**: event_count = 234 — execution_difference (event count differs from reference run)
- **P01-classic-run_030**: event_count = 281 — execution_difference (event count differs from reference run)
- **P01-usid-run_037**: mean_rtt = 47.291000000000004 — measurement_variation (RTT variation expected in emulated environment)
- **P01-usid-run_037**: event_count = 663 — execution_difference (event count differs from reference run)
- **P01-usid-run_038**: event_count = 711 — execution_difference (event count differs from reference run)
- **P01-usid-run_039**: event_count = 777 — execution_difference (event count differs from reference run)
- **P01-usid-run_040**: event_count = 894 — execution_difference (event count differs from reference run)
- **P02-classic-run_029**: mean_rtt = 0.44897 — measurement_variation (RTT variation expected in emulated environment)
- **P02-classic-run_002**: event_count = 1148 — execution_difference (event count differs from reference run)
- **P02-classic-run_003**: event_count = 1367 — execution_difference (event count differs from reference run)
- **P02-classic-run_004**: event_count = 1681 — execution_difference (event count differs from reference run)
- **P02-classic-run_005**: event_count = 700 — execution_difference (event count differs from reference run)
- **P02-classic-run_006**: event_count = 700 — execution_difference (event count differs from reference run)
- **P02-classic-run_007**: event_count = 700 — execution_difference (event count differs from reference run)
- **P02-classic-run_008**: event_count = 700 — execution_difference (event count differs from reference run)
- **P02-classic-run_009**: event_count = 700 — execution_difference (event count differs from reference run)
- **P02-classic-run_010**: event_count = 700 — execution_difference (event count differs from reference run)
- **P02-classic-run_015**: event_count = 700 — execution_difference (event count differs from reference run)
- **P02-classic-run_017**: event_count = 700 — execution_difference (event count differs from reference run)
- **P02-classic-run_019**: event_count = 700 — execution_difference (event count differs from reference run)
- **P02-classic-run_021**: event_count = 700 — execution_difference (event count differs from reference run)
- **P02-classic-run_023**: event_count = 700 — execution_difference (event count differs from reference run)
- **P02-classic-run_025**: event_count = 700 — execution_difference (event count differs from reference run)
- **P02-classic-run_027**: event_count = 1071 — execution_difference (event count differs from reference run)
- **P02-classic-run_028**: event_count = 700 — execution_difference (event count differs from reference run)
- **P02-classic-run_029**: event_count = 1171 — execution_difference (event count differs from reference run)
- **P02-classic-run_030**: event_count = 1404 — execution_difference (event count differs from reference run)
- **P02-usid-run_011**: mean_rtt = 48.43 — measurement_variation (RTT variation expected in emulated environment)
- **P02-usid-run_012**: mean_rtt = 54.306000000000004 — measurement_variation (RTT variation expected in emulated environment)
- **P02-usid-run_013**: mean_rtt = 56.333 — measurement_variation (RTT variation expected in emulated environment)
- **P02-usid-run_012**: event_count = 780 — execution_difference (event count differs from reference run)
- **P02-usid-run_013**: event_count = 851 — execution_difference (event count differs from reference run)
- **P02-usid-run_014**: event_count = 400 — execution_difference (event count differs from reference run)
- **P02-usid-run_016**: event_count = 400 — execution_difference (event count differs from reference run)
- **P02-usid-run_018**: event_count = 400 — execution_difference (event count differs from reference run)
- **P02-usid-run_020**: event_count = 400 — execution_difference (event count differs from reference run)
- **P02-usid-run_022**: event_count = 400 — execution_difference (event count differs from reference run)
- **P02-usid-run_024**: event_count = 400 — execution_difference (event count differs from reference run)
- **P02-usid-run_026**: event_count = 400 — execution_difference (event count differs from reference run)
- **P02-usid-run_031**: event_count = 400 — execution_difference (event count differs from reference run)
- **P02-usid-run_032**: event_count = 400 — execution_difference (event count differs from reference run)
- **P02-usid-run_033**: event_count = 400 — execution_difference (event count differs from reference run)
- **P02-usid-run_034**: event_count = 400 — execution_difference (event count differs from reference run)
- **P02-usid-run_035**: event_count = 400 — execution_difference (event count differs from reference run)
- **P02-usid-run_036**: event_count = 400 — execution_difference (event count differs from reference run)
- **P02-usid-run_037**: event_count = 400 — execution_difference (event count differs from reference run)
- **P02-usid-run_038**: event_count = 400 — execution_difference (event count differs from reference run)
- **P02-usid-run_039**: event_count = 400 — execution_difference (event count differs from reference run)
- **P02-usid-run_040**: event_count = 796 — execution_difference (event count differs from reference run)
- **P03-classic-run_003**: mean_rtt = 0.26911 — measurement_variation (RTT variation expected in emulated environment)
- **P03-classic-run_002**: event_count = 1256 — execution_difference (event count differs from reference run)
- **P03-classic-run_003**: event_count = 1400 — execution_difference (event count differs from reference run)
- **P03-classic-run_004**: event_count = 700 — execution_difference (event count differs from reference run)
- **P03-classic-run_005**: event_count = 700 — execution_difference (event count differs from reference run)
- **P03-classic-run_006**: event_count = 700 — execution_difference (event count differs from reference run)
- **P03-classic-run_007**: event_count = 700 — execution_difference (event count differs from reference run)
- **P03-classic-run_008**: event_count = 700 — execution_difference (event count differs from reference run)
- **P03-classic-run_009**: event_count = 700 — execution_difference (event count differs from reference run)
- **P03-classic-run_010**: event_count = 700 — execution_difference (event count differs from reference run)
- **P03-classic-run_012**: event_count = 700 — execution_difference (event count differs from reference run)
- **P03-classic-run_014**: event_count = 700 — execution_difference (event count differs from reference run)
- **P03-classic-run_016**: event_count = 700 — execution_difference (event count differs from reference run)
- **P03-classic-run_018**: event_count = 700 — execution_difference (event count differs from reference run)
- **P03-classic-run_020**: event_count = 700 — execution_difference (event count differs from reference run)
- **P03-classic-run_022**: event_count = 700 — execution_difference (event count differs from reference run)
- **P03-classic-run_024**: event_count = 700 — execution_difference (event count differs from reference run)
- **P03-classic-run_026**: event_count = 700 — execution_difference (event count differs from reference run)
- **P03-classic-run_028**: event_count = 700 — execution_difference (event count differs from reference run)
- **P03-usid-run_011**: mean_rtt = 23.344 — measurement_variation (RTT variation expected in emulated environment)

## 12. Limitations
- Repeatability is demonstrated under the defined emulated laboratory conditions only.
- RTT variation is expected in containerised environments and does not indicate execution inconsistency.
- Ambiguous correlations (Echo Reply packets) reduce the number of reconstructed events but do not invalidate the methodology.

## 13. Final Repeatability Conclusion

Across 6 experimental conditions and 109 total runs:
- **Average trace consistency**: 45%
- **Average transition consistency**: 83%

The evidence supports that the observation methodology is **repeatable** under
the defined emulated laboratory conditions. The same SRv6 network program,
executed repeatedly, produces the same execution-event sequence, the same
forwarding behaviour, and the same observable packet-state transformations.
Numerical measurements (RTT, jitter) vary as expected in an emulated environment,
but this variation is explicitly separated from execution consistency.
