# Phase 4 results — latest interpretation

Generated 2026-07-26T13:44:09.962337Z. **This directory always holds the latest framework execution**: every run regenerates and overwrites all JSON artifacts, CSV tables, figures, and the report. Create a manual backup of this directory before re-running if an experiment must be preserved.

Everything here is derived. The evidence it is derived from lives in `scripts/phase3/results/` (`observations/`, `raw/`) and is never written to by Phase 4.

## Layout

```
results/
├── behavior_characteristics/         json/  tables/  graphs/
├── packet_characteristics/           json/  tables/  graphs/
├── execution_characteristics/        json/  tables/  graphs/
├── network_characteristics/          json/  tables/  graphs/
├── execution_cost/                   json/  tables/  graphs/
├── overall_network_performance/      json/  tables/  graphs/
├── observations/                     validation.json + CSV tables, observations_summary.csv (master table)
├── evidence/                         per-event records + derived summary
├── analysis/                         stage artifacts (4 dimensions + metrics.json)
├── report/report.md                  the narrative report
├── metrics.json · summary.json       merged metrics · composite indicators
└── README.md                         this catalog (generated)
```

Input evidence (read-only, produced by `scripts/phase3/run.py`):

```
../phase3/results/
├── observations/                     knowledge.json, observations.json
└── raw/                              pcaps, ping/traceroute, manifests
```

Every metric is published three ways in its dimension directory: `json/<metric>.json` (full values + provenance), `tables/<metric>_summary.csv` (+ series/detail tables), and a 300 DPI white-background figure in `graphs/`. Every figure has a CSV twin — the exact numbers behind each plot are always inspectable.

## Metric catalog

| Metric | Dimension | Figure form | Files |
|---|---|---|---|
| Behavior Count | behavior_characteristics | Grouped bar chart | `behavior_characteristics/json/behavior_count.json`<br>`behavior_characteristics/tables/behavior_count_summary.csv`<br>`behavior_characteristics/tables/behavior_count_by_router.csv`<br>`behavior_characteristics/graphs/behavior_count.png` |
| Behavior Diversity | behavior_characteristics | Frequency bar chart | `behavior_characteristics/json/behavior_diversity.json`<br>`behavior_characteristics/tables/behavior_diversity_summary.csv`<br>`behavior_characteristics/tables/behavior_frequency.csv`<br>`behavior_characteristics/graphs/behavior_diversity.png` |
| Behavior Sequence | behavior_characteristics | Timeline | `behavior_characteristics/json/behavior_sequence.json`<br>`behavior_characteristics/tables/behavior_sequence.csv`<br>`behavior_characteristics/tables/behavior_sequence_summary.csv`<br>`behavior_characteristics/graphs/behavior_sequence.png` |
| Execution Timeline | behavior_characteristics | Timeline (time × router) | `behavior_characteristics/json/execution_timeline.json`<br>`behavior_characteristics/tables/execution_timeline.csv`<br>`behavior_characteristics/graphs/execution_timeline_edge1-BASIC.png`<br>`behavior_characteristics/graphs/execution_timeline_edge4-BASIC.png` |
| Execution Order Match | behavior_characteristics | Percentage bar | `behavior_characteristics/json/execution_order.json`<br>`behavior_characteristics/tables/execution_order_summary.csv`<br>`behavior_characteristics/graphs/execution_order_match.png` |
| Destination Address Evolution | packet_characteristics | Ladder diagram (per journey) | `packet_characteristics/json/da_evolution.json`<br>`packet_characteristics/tables/da_evolution.csv`<br>`packet_characteristics/graphs/da_evolution_edge1-BASIC.png`<br>`packet_characteristics/graphs/da_evolution_edge4-BASIC.png` |
| SID (uSID Container) Evolution | packet_characteristics | Ladder diagram (per journey) | `packet_characteristics/json/sid_evolution.json`<br>`packet_characteristics/tables/sid_evolution.csv`<br>`packet_characteristics/graphs/sid_evolution_edge1-BASIC.png`<br>`packet_characteristics/graphs/sid_evolution_edge4-BASIC.png` |
| Segments Left Evolution | packet_characteristics | Step plot | `packet_characteristics/json/segments_left_evolution.json`<br>`packet_characteristics/tables/segments_left_evolution.csv`<br>`packet_characteristics/graphs/segments_left_evolution.png` |
| SRH Lifetime | packet_characteristics | Binary presence bars + bar (hops) + bar with IQR whiskers (time) | `packet_characteristics/json/srh_lifetime.json`<br>`packet_characteristics/tables/srh_lifetime_summary.csv`<br>`packet_characteristics/tables/srh_lifetime_presence.csv`<br>`packet_characteristics/graphs/srh_lifetime.png`<br>`packet_characteristics/graphs/srh_lifetime_presence.png` |
| Header Overhead | execution_characteristics | Grouped bar chart | `execution_characteristics/json/header_overhead.json`<br>`execution_characteristics/tables/header_overhead_summary.csv`<br>`execution_characteristics/graphs/header_overhead.png` |
| SID Shift Count | execution_characteristics | Grouped bar chart | `execution_characteristics/json/sid_shift_count.json`<br>`execution_characteristics/tables/sid_shift_count_summary.csv`<br>`execution_characteristics/tables/sid_shift_per_hop.csv`<br>`execution_characteristics/graphs/sid_shift_count.png` |
| Execution Complexity | execution_characteristics | Bar chart | `execution_characteristics/json/execution_complexity.json`<br>`execution_characteristics/tables/execution_complexity_summary.csv`<br>`execution_characteristics/graphs/execution_complexity.png` |
| Relative Forwarding Latency | execution_characteristics | Box plot (per router) | `execution_characteristics/json/relative_forwarding_latency.json`<br>`execution_characteristics/tables/relative_forwarding_latency_summary.csv`<br>`execution_characteristics/tables/relative_forwarding_latency_samples.csv`<br>`execution_characteristics/tables/relative_forwarding_latency_ratio.csv`<br>`execution_characteristics/graphs/relative_forwarding_latency.png` |
| Policy Complexity | execution_characteristics | Grouped bar chart | `execution_characteristics/json/policy_complexity.json`<br>`execution_characteristics/tables/policy_complexity_summary.csv`<br>`execution_characteristics/graphs/policy_complexity.png` |
| Round-Trip Time | network_characteristics | Line chart (per-probe series) + box plot | `network_characteristics/json/rtt.json`<br>`network_characteristics/tables/rtt_summary.csv`<br>`network_characteristics/tables/rtt_series.csv`<br>`network_characteristics/graphs/end_to_end_rtt.png`<br>`network_characteristics/graphs/rtt_boxplot.png` |
| One-Way Delay | network_characteristics | Histogram | `network_characteristics/json/one_way_delay.json`<br>`network_characteristics/tables/one_way_delay_summary.csv`<br>`network_characteristics/tables/one_way_delay_samples.csv`<br>`network_characteristics/graphs/one_way_delay_histogram.png` |
| Jitter | network_characteristics | Line chart | `network_characteristics/json/jitter.json`<br>`network_characteristics/tables/jitter_summary.csv`<br>`network_characteristics/tables/jitter_series.csv`<br>`network_characteristics/graphs/jitter.png` |
| Throughput | network_characteristics | Bar chart *(figure skipped — no iperf3 data in this run (re-run with --iperf); JSON/CSV record the absence)* | `network_characteristics/json/throughput.json`<br>`network_characteristics/tables/throughput_summary.csv` |
| Packet Loss | network_characteristics | Bar chart | `network_characteristics/json/packet_loss.json`<br>`network_characteristics/tables/packet_loss_summary.csv`<br>`network_characteristics/graphs/packet_loss.png` |
| Hop Count | network_characteristics | Grouped bar chart | `network_characteristics/json/hop_count.json`<br>`network_characteristics/tables/hop_count_summary.csv`<br>`network_characteristics/graphs/hop_count.png` |
| Determinism | network_characteristics | Percentage bar | `network_characteristics/json/determinism.json`<br>`network_characteristics/tables/determinism_summary.csv`<br>`network_characteristics/graphs/determinism.png` |
| Path Stability | network_characteristics | Percentage bar | `network_characteristics/json/path_stability.json`<br>`network_characteristics/tables/path_stability_summary.csv`<br>`network_characteristics/graphs/path_stability.png` |
| Forwarding Consistency | network_characteristics | Percentage bar | `network_characteristics/json/forwarding_consistency.json`<br>`network_characteristics/tables/forwarding_consistency_summary.csv`<br>`network_characteristics/graphs/forwarding_consistency.png` |
| RTT vs Packet Size | network_characteristics | Line chart | `network_characteristics/graphs/rtt_vs_packet_size.png` |
| Execution Cost (composite) | execution_cost | Horizontal bar + component breakdown | `execution_cost/json/execution_cost.json`<br>`execution_cost/tables/execution_cost_summary.csv`<br>`execution_cost/tables/execution_cost_components_detail.csv`<br>`execution_cost/tables/execution_cost_components.csv`<br>`execution_cost/graphs/execution_cost.png`<br>`execution_cost/graphs/execution_cost_components.png` |
| Overall Network Performance (composite) | overall_network_performance | Horizontal bar + component breakdown | `overall_network_performance/json/overall_network_performance.json`<br>`overall_network_performance/tables/overall_network_performance_summary.csv`<br>`overall_network_performance/tables/overall_network_performance_components_detail.csv`<br>`overall_network_performance/graphs/overall_network_performance.png`<br>`overall_network_performance/graphs/overall_network_performance_components.png` |

## Figure-form rationale

- **Behavior Count** → Grouped bar chart: small count per journey compared against the programmed expectation — paired bars make the observed-vs-expected match immediate.
- **Behavior Diversity** → Frequency bar chart: how often each behavior type appears, bars colored by behavior type — readers recognize End/uN/End.DX6 faster than journey names.
- **Behavior Sequence** → Timeline: ordered execution steps per journey on a common step axis — order is the finding, so position encodes it; PASS/FAIL against the expected chain in the table.
- **Execution Timeline** → Timeline (time × router): when every operation occurred: relative capture time on X, router on Y, behaviors as colored markers — the packet's execution schedule at a glance.
- **Execution Order Match** → Percentage bar: a share of probes in [0,100]% — a filled track bar reads the share at a glance.
- **Destination Address Evolution** → Ladder diagram (per journey): the outer IPv6 DA rewritten hop by hop is the signature uSID mechanism — a top-to-bottom ladder shows the shift in place.
- **SID (uSID Container) Evolution** → Ladder diagram (per journey): the remaining uSID list shrinking one 16-bit ID per uN hop is consumption over hops — a ladder of the container contents.
- **Segments Left Evolution** → Step plot: a per-hop counter that (for one-container uSID) never moves — the flat step line is the evidence.
- **SRH Lifetime** → Binary presence bars + bar (hops) + bar with IQR whiskers (time): where the SRH exists and where it disappears (1/0 per hop), plus encapsulated hops and headend→decap time as median with IQR.
- **Header Overhead** → Grouped bar chart: observed uSID encapsulation bytes vs the classic uncompressed SRv6 equivalent — the compression saving is the gap between paired bars.
- **SID Shift Count** → Grouped bar chart: observed uN shifts per journey against the arithmetic expectation.
- **Execution Complexity** → Bar chart: one weighted score per journey; the weights are stated in the JSON artifact.
- **Relative Forwarding Latency** → Box plot (per router): inter-hop delay distributions per router (min/Q1/median/Q3/max with sample counts), SRv6-executing routers colored vs gray transit routers — a Containerlab approximation, never router processing time.
- **Policy Complexity** → Grouped bar chart: programmed segments / micro-SIDs / behaviors are small counts on one scale; SRH bytes stay in the table (different unit).
- **Round-Trip Time** → Line chart (per-probe series) + box plot: the series shows stability over the probe run; the box plot summarizes the distribution for cross-journey comparison.
- **One-Way Delay** → Histogram: 30 per-probe origin→delivery delays per journey — the distribution shape is the point.
- **Jitter** → Line chart: RFC3550-style |ΔRTT| between consecutive probes over the run.
- **Throughput** → Bar chart: one iperf3 figure per journey (generated when the run used --iperf; otherwise the JSON/CSV record the absence).
- **Packet Loss** → Bar chart: one percentage per journey with direct labels — zero must be visibly zero.
- **Hop Count** → Grouped bar chart: observed router hops vs the unconstrained IGP shortest path; the detour cost is the gap.
- **Determinism** → Percentage bar: share of probes on the modal path.
- **Path Stability** → Percentage bar: share of probe windows whose modal path equals the run modal.
- **Forwarding Consistency** → Percentage bar: share of probes on an acceptable expected path.
- **RTT vs Packet Size** → Line chart: average RTT (ms) plotted against ICMPv6 packet size (bytes).
- **Execution Cost (composite)** → Horizontal bar + component breakdown: the composite alone hides its recipe, so the breakdown of normalized components is always published beside it.
- **Overall Network Performance (composite)** → Horizontal bar + component breakdown: horizontal bars chosen over a radar chart: radar axis order is arbitrary and enclosed area misleads; bars keep every component readable against one scale.

Composite indicators use horizontal bars with a component breakdown instead of a radar chart: radar axis order is arbitrary and the enclosed area misleads; bars keep every component readable against one 0–1 scale.
