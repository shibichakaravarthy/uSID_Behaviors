# Experiment 1: SRv6 Behaviour-to-Packet Transformation

## Overview
This report summarizes the observed Behaviour-to-Packet transformations for the executed runs.

### Run: P01-classic-run_001
- Policy: None
- Representation: None
- Execution Events Reconstructed: 200
- State Transition Count (STC): 2400

#### Verification Summary
- PASS: 100
- FAIL: 0
- INCONCLUSIVE: 100

#### Data Completeness
- **segments_left**: 0.0% coverage (0 observed, 200 unavailable)
- **hop_limit**: 100.0% coverage (200 observed, 0 unavailable)
- **packet_length**: 0.0% coverage (0 observed, 0 unavailable)
- **srh_size**: 0.0% coverage (0 observed, 0 unavailable)
- **destination_address**: 100.0% coverage (200 observed, 0 unavailable)

#### Event Details
**Event P01-classic-run_001-edge4-Echo Reply|52597|100|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|100|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|10|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|10|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|11|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|11|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|12|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|12|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|13|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|13|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|14|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|14|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|15|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|15|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|16|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|16|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|17|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|17|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|18|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|18|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|19|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|19|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|1|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|1|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|20|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|20|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|21|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|21|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|22|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|22|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|23|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|23|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|24|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|24|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|25|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|25|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|26|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|26|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|27|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|27|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|28|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|28|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|29|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|29|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|2|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|2|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|30|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|30|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|31|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|31|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|32|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|32|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|33|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|33|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|34|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|34|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|35|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|35|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|36|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|36|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|37|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|37|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|38|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|38|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|39|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|39|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|3|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|3|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|40|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|40|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|41|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|41|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|42|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|42|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|43|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|43|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|44|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|44|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|45|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|45|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|46|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|46|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|47|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|47|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|48|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|48|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|49|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|49|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|4|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|4|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|50|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|50|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|51|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|51|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|52|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|52|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|53|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|53|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|54|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|54|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|55|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|55|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|56|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|56|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|57|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|57|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|58|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|58|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|59|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|59|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|5|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|5|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|60|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|60|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|61|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|61|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|62|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|62|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|63|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|63|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|64|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|64|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|65|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|65|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|66|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|66|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|67|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|67|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|68|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|68|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|69|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|69|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|6|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|6|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|70|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|70|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|71|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|71|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|72|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|72|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|73|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|73|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|74|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|74|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|75|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|75|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|76|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|76|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|77|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|77|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|78|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|78|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|79|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|79|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|7|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|7|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|80|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|80|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|81|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|81|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|82|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|82|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|83|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|83|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|84|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|84|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|85|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|85|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|86|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|86|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|87|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|87|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|88|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|88|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|89|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|89|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|8|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|8|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|90|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|90|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|91|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|91|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|92|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|92|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|93|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|93|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|94|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|94|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|95|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|95|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|96|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|96|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|97|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|97|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|98|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|98|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|99|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|99|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

**Event P01-classic-run_001-edge4-Echo Reply|52597|9|fc00:1000:1213::10|fc00:1000:1101::10 at edge4**
- Behaviour: End.DX6
- Verification: PASS
- PTD: 0.75

**Event P01-classic-run_001-edge1-Echo Reply|52597|9|fc00:1000:1213::10|fc00:1000:1101::10 at edge1**
- Behaviour: transit
- Verification: INCONCLUSIVE
- PTD: 0.75

