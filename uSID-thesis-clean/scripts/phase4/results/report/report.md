# Phase 3 — SRv6 Observation & Analysis Report

- **Scenario:** uSID Basic (uSID, ISIS)
- **Locator block:** fcbb:3000::/32
- **Generated:** 2026-07-26T13:44:09.961821Z (results/ always holds the latest execution; previous outputs are overwritten)
- **Knowledge source:** `topology/uSID.yml` @ git `fc057e6228cb` (via Phase 1 collected/ section files)

Pipeline: knowledge → collect → observe → validate → analyze → aggregate → report. Every stage boundary is a JSON artifact in this results directory; every metric below has a JSON artifact, a CSV table, and a 300 DPI figure in its dimension directory (see `README.md` for the full catalog).

## 1. Observation validation (expected vs observed)

| journey | probes | completed | behavior order | path | outer DA |
|---|---|---|---|---|---|
| edge1-BASIC | 180 | 180 | 100.0% | 100.0% | 100.0% |
| edge4-BASIC | 180 | 180 | 100.0% | 100.0% | 100.0% |

No deviations: every probe executed the expected behavior chain on an acceptable path with the arithmetically expected outer destinations (`observations/validation_summary.csv`).

Observed paths (`observations/validation.json`):

- **edge1-BASIC** ×180: edge1 → ids1 → R1 → R7 → R6 → firewall → edge4
- **edge4-BASIC** ×180: edge4 → firewall → R6 → R7 → R4 → ids1 → edge1

## 2. Behavior characteristics (`behavior_characteristics/`)

**edge1-BASIC** — 4 behaviors (expected 4), 3 distinct behavior types, sequence vs expected: PASS, execution order match 100.0%

> edge1 (H.Encaps) → R7 (uN) → R6 (uN) → edge4 (End.DX6)

**edge4-BASIC** — 4 behaviors (expected 4), 3 distinct behavior types, sequence vs expected: PASS, execution order match 100.0%

> edge4 (H.Encaps) → R6 (uN) → R7 (uN) → edge1 (End.DX6)

![behavior_sequence](../behavior_characteristics/graphs/behavior_sequence.png)

![execution_timeline_edge1-BASIC](../behavior_characteristics/graphs/execution_timeline_edge1-BASIC.png)
![execution_timeline_edge4-BASIC](../behavior_characteristics/graphs/execution_timeline_edge4-BASIC.png)

![behavior_count](../behavior_characteristics/graphs/behavior_count.png)

![behavior_diversity](../behavior_characteristics/graphs/behavior_diversity.png)

![execution_order_match](../behavior_characteristics/graphs/execution_order_match.png)

## 3. Packet characteristics (`packet_characteristics/`)

**edge1-BASIC** — SRH lifetime 6 hops (124 µs median); Segments Left constant at 0: True — the uSID program advances in the destination address, not the SRH.

**edge4-BASIC** — SRH lifetime 6 hops (126 µs median); Segments Left constant at 0: True — the uSID program advances in the destination address, not the SRH.

![da_evolution_edge1-BASIC](../packet_characteristics/graphs/da_evolution_edge1-BASIC.png)
![da_evolution_edge4-BASIC](../packet_characteristics/graphs/da_evolution_edge4-BASIC.png)

![sid_evolution_edge1-BASIC](../packet_characteristics/graphs/sid_evolution_edge1-BASIC.png)
![sid_evolution_edge4-BASIC](../packet_characteristics/graphs/sid_evolution_edge4-BASIC.png)

![segments_left_evolution](../packet_characteristics/graphs/segments_left_evolution.png)

![srh_lifetime](../packet_characteristics/graphs/srh_lifetime.png)
![srh_lifetime_presence](../packet_characteristics/graphs/srh_lifetime_presence.png)

## 4. Execution characteristics (`execution_characteristics/`)

| journey | encap added | classic SRv6 equiv. | saved | uN shifts | complexity | SRv6/transit delay ratio |
|---|---|---|---|---|---|---|
| edge1-BASIC | 64 B | 96 B | 32 B | 2 (exp. 2) | 6 | 1.20× |
| edge4-BASIC | 64 B | 96 B | 32 B | 2 (exp. 2) | 6 | 1.34× |

Relative forwarding latency is the inter-hop delay — arrival at the next hop minus arrival at the current hop, attributed to the current router — a **Containerlab approximation** (veth capture-point deltas on a shared host kernel), never router processing time; medians + IQR + sample counts only.

![header_overhead](../execution_characteristics/graphs/header_overhead.png)

![sid_shift_count](../execution_characteristics/graphs/sid_shift_count.png)

![execution_complexity](../execution_characteristics/graphs/execution_complexity.png)

![relative_forwarding_latency](../execution_characteristics/graphs/relative_forwarding_latency.png)

![policy_complexity](../execution_characteristics/graphs/policy_complexity.png)

## 5. Network characteristics (`network_characteristics/`)

| journey | hops (IGP) | determinism | stability | consistency | RTT avg | jitter (mad) | loss | baseline RTT |
|---|---|---|---|---|---|---|---|---|
| edge1-BASIC | 7 (7) | 100.0% | 100.0% | 100.0% | 0.38 ms | 0.03 ms | 0.0% | – ms |
| edge4-BASIC | 7 (7) | 100.0% | 100.0% | 100.0% | 0.37 ms | 0.06 ms | 0.0% | – ms |

![end_to_end_rtt](../network_characteristics/graphs/end_to_end_rtt.png)
![rtt_boxplot](../network_characteristics/graphs/rtt_boxplot.png)

![one_way_delay_histogram](../network_characteristics/graphs/one_way_delay_histogram.png)

![jitter](../network_characteristics/graphs/jitter.png)

![rtt_vs_packet_size](../network_characteristics/graphs/rtt_vs_packet_size.png)

![packet_loss](../network_characteristics/graphs/packet_loss.png)


*Throughput:* figure skipped — no iperf3 data in this run (re-run with --iperf); JSON/CSV record the absence

![hop_count](../network_characteristics/graphs/hop_count.png)

![determinism](../network_characteristics/graphs/determinism.png)

![path_stability](../network_characteristics/graphs/path_stability.png)

![forwarding_consistency](../network_characteristics/graphs/forwarding_consistency.png)

## 6. Composite indicators (`execution_cost/`, `overall_network_performance/`)

> Execution Cost is a composite indicator proposed in this thesis and is computed as the equal-weighted mean of normalized execution metrics (Behavior Count, SID Shift Count, Header Overhead, Relative Forwarding Latency, Execution Complexity — each normalized to [0,1]). Overall Network Performance is likewise a composite indicator proposed in this thesis. Neither is a standard SRv6 metric; read them together with their components, never alone.

| journey | Execution Cost | Overall Network Performance |
|---|---|---|
| edge1-BASIC | 0.510 | 1.000 |
| edge4-BASIC | 0.524 | 1.000 |

![execution_cost](../execution_cost/graphs/execution_cost.png)
![execution_cost_components](../execution_cost/graphs/execution_cost_components.png)

![overall_network_performance](../overall_network_performance/graphs/overall_network_performance.png)
![overall_network_performance_components](../overall_network_performance/graphs/overall_network_performance_components.png)

Component-level values (raw, reference, normalized, weight) are in `execution_cost/tables/` and `overall_network_performance/tables/`; normalization references and weights live in `weights.json`.

## Appendix — artifact map

- `observations/` — expected-vs-observed validation (+ CSV twins)
- `observations/observations_summary.csv` — the master observation table: one row per captured hop of every probe (journey, probe, hop, router, behavior, DA, Segments Left, timestamps, SRH presence, active SID, remaining container) — every metric traces back to these rows
- `evidence/` — the per-event evidence records and their derived per-program summary
- `../phase3/results/observations/` — the Phase 3 evidence this report is derived from: knowledge snapshot and per-probe journey records (read-only input)
- `../phase3/results/raw/<journey>/` — pcaps, ping/traceroute output, router snapshots, collection manifest
- `analysis/` — the four dimension artifacts and merged `metrics.json` (stage boundaries)
- `summary.json` / `metrics.json` — composite indicators / merged metrics (results root)
- `<dimension>/{json,tables,graphs}/` — one JSON, one CSV table, and one 300 DPI figure per metric
- `README.md` — the generated metric catalog for this layout
