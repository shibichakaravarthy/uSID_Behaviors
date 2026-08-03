# Phase 3 — Architecture Data-Flow Audit

**Task 1 deliverable.** Verifies that every module receives data from the
correct source, against the principle:

> Packet captures are the evidence (what *did* happen).
> Configuration (Phase 1 / expected journeys) is only the expectation
> (what *should* happen).
> Validation is the only place the two are compared.

Method: every module was read and every external read traced to its
source. Line references are to files under `scripts/phase3/`.

Legend for "Reads From":
- **Phase 1** — the collected config / synthesized expected journeys (`state`)
- **PCAP** — packet captures (via `pcap_parser`)
- **Observed** — `observations.json` (reconstructed probes)
- **Validation** — `validation.json` (expected-vs-observed match results)
- **Metrics** — `metrics.json` / dimension JSONs
- **Raw manifest** — `raw/<journey>/collection_manifest.json` (ping / traceroute / iperf measurements)
- **Static** — `weights.json` (methodology constants)

---

## 1. Summary audit table

| Module | Reads From | Should Read From | Change Needed? |
|---|---|---|---|
| `knowledge.py` | Phase 1 | Phase 1 | **No** |
| `synthesize.py` | Phase 1 | Phase 1 | **No** |
| `observe.py` | PCAP (+ expected traffic src/dst addr for flow selection) | PCAP | **No** — document the flow-selection input |
| `validate.py` | Phase 1 (expected) + Observed | Expected + Observed | **No** |
| `analysis/behavior.py` | Observed + Validation | Observed + Validation | **Done** — expected chain/count now read from `validation.json`; no longer reads `state` |
| `analysis/packet.py` | Observed | Observed | **No** (`state`/`validation` params unused — leave for uniform signature) |
| `analysis/execution.py` | Observed + Validation + Static | Observed + Validation + Static | **Done** — expected side read from Validation; `policy_complexity` labeled configuration; no longer reads `state` |
| `analysis/network.py` | Observed + Validation + **Phase 1 (IGP hops)** + Raw manifest | Observed + Validation + static topology reference | **Review (minor)** — IGP hops is a legitimate static topology reference; ping stats are read from the raw manifest rather than `observations.json` |
| `aggregate.py` | Metrics + Static | Metrics + Static | **No** |
| `reporting/*` | Metrics + Validation + Summary (+ `state` experiment/sources for the header) | Metrics + Validation + Summary | **No** |

**Bottom line:** 6 of 11 modules are already correct. The 3 `Review`
rows are all in Analysis, and all trace to the same root cause — a few
expected-vs-observed comparisons and one config descriptor live in
Analysis instead of Validation. None is a correctness bug; they are
boundary-cleanliness issues. `packet.py` and `observe.py` are correct as
written.

---

## 2. Exact reads per Analysis module

### `analysis/behavior.py`
- **Observed** — `observations["journeys"][jid]["probes"]` → sequences, counts, diversity, execution timeline (`behavior.py:44-77`).
- **Validation** — `validation[...]["summary"]["behavior_match"]` → `execution_order.match_ratio` (`behavior.py:54,104`).
- **Phase 1 (expected)** — `state["expected_journeys"][jid]["waypoints"]` → `expected_chain` (`behavior.py:40`); `["expected_overhead"]["behaviors_executed"]` → `behavior_count.expected` (`behavior.py:86`).

→ The expected chain is only used to show the "expected" comparison
column. `validate.py:134` **already writes** `expected_behaviors` (the
same `[node, behavior]` list) into `validation.json`. So this is a
duplicate read of Phase 1 that could instead come from Validation.

### `analysis/packet.py`
- **Observed only** — `observations["journeys"][jid]["probes"]` → SRH lifetime, DA/SID/Segments-Left evolution (`packet.py:41-71`). SID evolution is derived from the **observed** DA via `usid_math` — not from the policy.
- `state` and `validation` parameters are **unused** here.

→ Fully compliant. Cleanest module in the analysis layer.

### `analysis/execution.py`
- **Observed** — `probes` → measured header overhead (`len_out - len_in`), observed uN shift count, complexity, inter-hop latency (`execution.py:43-62`). These are the real measurements.
- **Static** — `weights.json["complexity_weights"]` → operation weights (`execution.py:35`).
- **Phase 1 (expected)** — `state["expected_journeys"][jid]["expected_overhead"]` → `expected_added_bytes`, `uncompressed_equivalent_added_bytes`, `usid_shifts` (expected), `srh_segments`, `srh_bytes`, `behaviors_executed`; and `["usids"]` → `micro_sids` (`execution.py:38,80-115`).

→ Two distinct uses of Phase 1 here:
  1. **Comparison references** (`expected_added_bytes`, expected `usid_shifts`, the uncompressed-equivalent reference used for `compression_saving_bytes`). These are expected-vs-observed comparisons — per the desired design they belong in **Validation** (see Task 6). Validation currently does **not** check shift count or overhead at all.
  2. **`policy_complexity`** (`execution.py:110-115`) — segments / micro-SIDs / SRH bytes / behaviours programmed. This is 100% configuration, never scored into composites. It is a **Configuration Summary**, not an analysis metric (see Task 5).

### `analysis/network.py`
- **Observed** — `probes` → path, determinism, path stability, one-way delay, loss last-seen (`network.py:51-75`).
- **Validation** — `validation[...]["summary"]["path_match"]` → `forwarding_consistency` (`network.py:104-106`).
- **Raw manifest** — `read_json(raw/<jid>/collection_manifest.json)` → ping RTT, jitter (mdev), loss, packet-size sweep, IGP baseline; and `raw/<jid>/iperf.json` → throughput (`network.py:48,77-89`).
- **Phase 1 (expected)** — `state["expected_journeys"][jid]["igp_shortest"]["hops"]` → `hop_count.igp_shortest` for `detour_hops` (`network.py:92`).

→ Two notes:
  1. `igp_shortest.hops` is **not** measurable from a packet — it is a property of the topology (a legitimate static reference for the detour comparison). Keep it; it is honestly labeled.
  2. RTT/jitter/loss/throughput are **measurements**, but they are read directly from the raw manifest, bypassing `observations.json`. This is defensible (ping is a separate measurement channel from the packet captures), but it means "every measurable fact lives in `observations.json`" (Task 3) is not literally true today. Low priority — flagged, not urgent.

---

## 3. Inventory of `state["expected_journeys"]` usage in Analysis (Task 2 groundwork)

Applying the decision tree: *measured from capture? → Observed. Only for
comparison? → Validation. Genuinely a static descriptor? → keep.*

| # | File:usage | Value | Measured? | Verdict |
|---|---|---|---|---|
| 1 | `behavior.py:40` `waypoints` → expected_chain | expected (node, behavior) chain | No | **Move to Validation** — identical to `validation.expected_behaviors` |
| 2 | `behavior.py:86` `expected_overhead.behaviors_executed` | expected behaviour count | No | **Derivable from Validation** — `len(expected_behaviors)` |
| 3 | `execution.py:80` `expected_overhead.uncompressed_equivalent_srh_bytes` | classic-SRv6 reference bytes | No (theoretical) | Comparison reference → **Validation** (or keep as labeled reference) |
| 4 | `execution.py:87` `expected_overhead.encap_bytes` | expected added bytes | No | Comparison → **Validation** |
| 5 | `execution.py:96` `expected_overhead.usid_shifts` | expected uN shifts | No | Comparison → **Validation** (Task 6 explicitly lists uSID-shift match) |
| 6 | `execution.py:110-115` `policy_complexity` (segments, usids, srh_bytes, behaviours) | programmed policy descriptor | No | **Configuration Summary**, not analysis (Task 5) |
| 7 | `network.py:92` `igp_shortest.hops` | IGP shortest-path hop count | No (topology property) | **Keep** — genuine static topology reference for `detour_hops` |
| 8 | `packet.py` | — | — | none (compliant) |

Rows 1–6 are the "unnecessary dependency on Expected" the plan targets.
Row 7 is legitimate. This table is the concrete worklist for Task 2.

---

## 4. Where each measurable fact currently lives (Task 3 check)

| Measurable fact | In `observations.json`? | Source today |
|---|---|---|
| Router path, per-hop node/iface | ✅ | `observe.py` (PCAP) |
| Behaviours (H.Encaps/uN/End.DX6) | ✅ | `observe._classify` (PCAP) |
| DA in/out per hop, SRH, Segments Left | ✅ | PCAP |
| Encap / decap flags | ✅ | PCAP |
| Packet & header size (`len_in/out`) | ✅ | PCAP |
| Hop timestamps (`t_in/out`) | ✅ | PCAP |
| Completion / missing packets | ✅ | PCAP |
| RTT, jitter (mdev), loss, packet-size sweep | ❌ | raw manifest (ping) |
| IGP baseline RTT | ❌ | raw manifest (ping) |
| Throughput | ❌ | `raw/<jid>/iperf.json` |

Everything derived from the **packet captures** already lives in
`observations.json`; analysis does not re-dissect pcaps. The only
measurable facts outside `observations.json` are the **ping/iperf
statistics**, which are a separate measurement channel. Folding them into
`observations.json` is optional and low priority.

---

## 5. Validation as the only comparison engine (Task 6 check)

`validate.py` today compares: **behaviour order**, **path**, **outer DA**
(`validate.py:70-99`). It does **not** compare **uSID shift count** or
**header overhead**, yet `execution.py` reports observed-vs-expected for
both (rows 3–5 above). So there is currently a **second, implicit
comparison site** in Analysis.

To make Validation the single comparator (Task 6), the shift-count and
overhead comparisons would move into `validate.py` (producing e.g.
`shift_match`, `overhead_match`), and `execution.py` would read the
expected side from `validation.json`. This is the main substantive change
the plan implies — still small, and it does not alter any measured value.

---

## 6. Reporting (Task 7 check)

Verified: `reporting/report.py`, `exports.py`, `graphs.py` read
precomputed values only. `graphs.py` uses `numpy` for **axis/bar layout**
(`np.arange(...)`) and reads precomputed medians for plotting; it computes
no metrics. `exports.py._stats_row` pulls existing `median/q1/q3/...`
fields. `report.py` does only presentation-level aggregation (counting
deviations, collecting baseline notes) — no new metrics. **Compliant, no
change.**

---

## 7. Verdict and smallest change set

The framework already satisfies the core principle: **captures are the
truth, config is the expectation, validation compares them.** The audit
found no correctness defects and no hardcoded router/service/policy in the
code.

The cleanups (all small, none change a measured value; validation.json
gains additive fields only):

1. **behavior.py** — source `expected_chain` / expected count from
   `validation.json` instead of `state` (rows 1–2). ✅ **Implemented.**
2. **validate.py + execution.py** — added `shift_match` to Validation;
   `execution.py` reads the expected side from Validation (rows 3–5).
   Validation is now the sole comparator (Task 6). ✅ **Implemented.**
3. **execution.py** — `policy_complexity` labeled as configuration
   (`source: "configuration (programmed policy)"`) and sourced via
   Validation (row 6, Task 5). ✅ **Implemented** (kept in the execution
   dimension so the report/catalog/graph wiring is unchanged; a full
   physical move to a separate Configuration Summary section remains
   optional).
4. *(optional, low priority, not done)* fold ping/iperf stats into
   `observations.json` (Task 3); document `observe.py`'s flow-selection
   input.

After items 1–3, only `analysis/network.py` still reads
`state["expected_journeys"]`, and only for `igp_shortest.hops` — a genuine
static topology reference (row 7), kept by design. Aggregation, Graphs,
and Reporting are unchanged, and the composite indicators are byte-identical
to before the change (source of the expected values moved; no value moved).
