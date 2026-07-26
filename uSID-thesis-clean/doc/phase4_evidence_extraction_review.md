# Phase 4 — Evidence Extraction: Architecture Review

Study of the existing `scripts/phase4/` implementation against the revised methodology.
No code has been changed. Every module was read in full.

**Headline finding.** Phase 4 as implemented is not Evidence Extraction. It is Phases 4, 5, 6
and 7 executed as one pipeline — `validate → analyze ×4 → aggregate → report` — 2 903 lines
producing comparison verdicts, interpretation, composite indicators and a narrative report.
Roughly **420 lines are extraction**; the rest belongs to later phases or is a cross-cutting
presentation layer.

This is not a defect. The pipeline was written before the seven-phase model existed and it works.
The redesign is a matter of drawing boundaries through it, and the boundaries fall in awkward
places — inside three of the four analysis modules rather than between them.

---

## 1. Review of the Existing Implementation

### 1.1 Pipeline shape

```text
Phase 3 evidence ─► validate.py ─► analysis/{behavior,packet,execution,network}
                                          │
                                          ▼
                                    aggregate.py ─► reporting/*
```

`run.py` (120 lines) orchestrates: read Phase 3's `knowledge.json` + `observations.json`, compare,
analyse in four dimensions, aggregate two composite indicators, render deliverables. It never
touches the lab — every value traces to Phase 3's stored artefacts. That discipline is sound and
should survive.

### 1.2 `validate.py` (182 lines)

The single expected-versus-observed comparator. Per probe it computes `behavior_match`,
`path_match`, `da_match`, `shift_match` and a human-readable `deviations` list; per journey it
publishes match ratios and the `expected` block that the analysers then read instead of touching
Phase 1.

The module is well built — `acceptable_paths()` correctly treats ECMP alternatives as several
acceptable expected paths rather than as deviations — and it is unambiguously **Phase 5**. Its
docstring already says so in the methodology's own words: *"the framework's single comparison
engine."* Verification is comparison against expectation; that is the definition of Phase 5.

### 1.3 `analysis/packet.py` (90 lines) — the closest thing to real extraction

Produces `srh_lifetime` (hops and microseconds spent encapsulated, plus the per-hop SRH presence
record), `da_evolution` (ordered outer destination per hop), `sid_evolution` (active micro-SID and
remaining container per hop, computed from the *observed* DA via `usid_math`) and `sl_evolution`
(Segments Left per hop, with a `constant_zero` flag).

This is derivation of structured facts from observations, with no expectation involved — the
audit in Phase 3 already noted it as *"the cleanest module in the analysis layer."* It is the
existing module closest to what Phase 4 should be, and it is largely reusable as extraction.

One field is a judgement rather than a fact: `sl_evolution.note` asserts *"the program advances in
the DA, not the SRH"*, which is an interpretation of why Segments Left stays zero. The measurement
is Phase 4; the explanation is Phase 6.

### 1.4 `analysis/behavior.py` (107 lines) — mixed

| Output | Character | Destination |
|---|---|---|
| `behavior_count` (modal, per-probe, per-node breakdown) | Extracted fact | **Phase 4** |
| `behavior_sequence.modal` (ordered node/operation chain) | Extracted fact | **Phase 4** |
| `execution_timeline` (representative probe's hops with relative times) | Extracted fact | **Phase 4** |
| `behavior_sequence.expected` + `sequence_match: PASS/FAIL` | Comparison verdict | **Phase 5** |
| `execution_order.match_ratio` | Comparison ratio | **Phase 5** |
| `behavior_diversity` (unique behaviours, frequency, distinct/total ratio) | Characterisation | **Phase 6** |

Three destinations inside 107 lines. The `PASS`/`FAIL` string is the clearest boundary violation
in the phase: Phase 4 must not classify.

### 1.5 `analysis/execution.py` (129 lines) — mixed

| Output | Character | Destination |
|---|---|---|
| `header_overhead.added_bytes_modal`, `added_pct` (measured `len_out - len_in` at the headend) | Measurement | **Phase 4** |
| `sid_shift_count.modal`, `per_probe`, `per_hop` | Extracted fact | **Phase 4** |
| `relative_forwarding_latency` (inter-hop deltas, median + IQR + per node) | Measurement | **Phase 4** records it; **Phase 7** interprets it |
| `expected_added_bytes`, `expected` shifts, `match_ratio` | Comparison | **Phase 5** |
| `compression_saving_bytes`, `uncompressed_equivalent_added_bytes` | Comparison against a theoretical model | **Phase 7** |
| `execution_complexity` (weighted operation sum from `weights.json`) | Scored construct | **Phase 7** |
| `policy_complexity` (segments, micro-SIDs, SRH bytes) | Configuration descriptor | **Phase 2 already produces this** |

`relative_forwarding_latency` is scrupulously honest — it labels itself a Containerlab
approximation, states its definition, and reports median/IQR/sample count rather than a single
mean. Keep that discipline wherever it lands.

`policy_complexity` duplicates what Phase 2's program definitions already carry (`segment_list`,
`usid_path`, `usid_count`). Another instance of the derivation-duplication pattern found in
Phase 3.

### 1.6 `analysis/network.py` (132 lines) — mostly not Phase 4

| Output | Destination |
|---|---|
| `determinism` (modal-path share, distinct paths), `path_stability` | **Phase 4** — properties of the observed path set |
| `hop_count.observed_modal` | **Phase 4** |
| `one_way_delay_us` (origin capture → delivery capture) | **Phase 4** measurement |
| `hop_count.igp_shortest` / `detour_hops` | **Phase 7** — comparison against a topology reference |
| `forwarding_consistency.match_ratio` | **Phase 5** |
| `rtt_ms`, `rtt_series`, `jitter_ms`, `packet_loss`, `packet_size_rtt`, `baseline`, `throughput` | **Phase 7** — performance |

This module is the destination of the performance data the Phase 3 review flagged. It reads
`raw/<jid>/collection_manifest.json` and `iperf.json` directly — the dependency that made moving
performance measurement out of Phase 3 impossible without touching Phase 4.

### 1.7 `aggregate.py` (166 lines) + `weights.json`

Produces the two composite indicators — **Execution Cost** and **Overall Network Performance** —
by normalising each component to `[0,1]` against a stated reference and taking an equal-weighted
mean.

The construction is exemplary for a thesis: `weights.json` states every reference in one visible
place, `summary.json` stores raw value, reference, normalised value and weight for every
component, and both the module and the weights file state plainly that these are *"composite
indicators proposed in this thesis, not standard SRv6 metrics."* Components are always reported
alongside composites.

It is nonetheless **Phase 7** in its entirety. Scoring how costly a program was, and how well the
network performed, is impact assessment.

### 1.8 `reporting/` (1 769 lines — 61 % of the phase)

`graphs.py` (769), `exports.py` (516), `report.py` (295), `catalog.py` (168), `style.py` (121).
Renders per-metric JSON, CSV tables and 300 DPI figures, `report.md`, and a generated
`README.md` catalog. The layout contract is strong — every metric gets a table, every figure has
a CSV source in the same directory, everything overwrites in place — and the Phase 3 audit
verified that these modules read precomputed values only and compute no metrics.

**This is not a phase responsibility at all.** It is a cross-cutting presentation layer that
already renders content belonging to Phases 4, 5, 6 and 7 — §1 of `report.md` is validation
(Phase 5), §6 is composite indicators (Phase 7).

**Defect found:** `report.py:43` titles the report *"# Phase 3 — SRv6 Observation & Analysis
Report"* and `report.py:226` titles the catalog *"# Phase 3 results"*. Phase 4's own deliverable
calls itself Phase 3. Stale from an earlier numbering; cosmetic but visible in a thesis figure.

---

## 2. Research Question for Phase 4

> **What objective evidence can be extracted from the observations?**

Phase 4 transforms sightings into events. Phase 3 records *that node R7 saw destination `A` on
ingress and destination `B` on egress*; Phase 4 derives *that a SID transition occurred at R7,
advancing the active micro-SID from `0007` to `0006`*.

That transformation is the whole of the phase. Phase 4 does not compare the transition against
what was expected (Phase 5), does not explain why it occurred (Phase 6), and does not score its
cost (Phase 7).

**The test for admission to Phase 4:** an evidence record must be derivable from the observations
alone, by an analyst who has never seen the program definition. If producing it requires knowing
what *should* have happened, it is not extraction.

This is the same discipline `observe.py` already applies one phase earlier, applied one level up.

---

## 3. The Evidence Model

### 3.1 One evidence record

An **evidence record** is one observed event, derived from one or more Phase 3 sightings, stated
as measured field values and traceable back to its source.

```json
{
  "evidence_id": "edge1-BASIC/2:7/R7/sid_transition",
  "program_id": "edge1-BASIC",
  "probe_id": "2:7",
  "sequence": 4,
  "node": "R7",
  "event": "sid_transition",
  "observed": {
    "da_before": "fcbb:3000:7:6:10:300::",
    "da_after":  "fcbb:3000:6:10:300::",
    "active_sid_before": "0007",
    "active_sid_after":  "0006",
    "remaining_usids_after": ["0006", "0010", "0300"],
    "segments_left": 0,
    "hop_limit_before": 63, "hop_limit_after": 62,
    "bytes_before": 158, "bytes_after": 158
  },
  "interfaces": {"in": "eth1", "out": "eth2"},
  "timing": {"t_in": 1761430276.104, "t_out": 1761430276.104},
  "derived_from": {
    "observations": "observations.json#journeys.edge1-BASIC.probes[6].hops[3]",
    "captures": ["raw/edge1-BASIC/pcaps/R7_eth1.pcap",
                 "raw/edge1-BASIC/pcaps/R7_eth2.pcap"]
  }
}
```

Two fields carry the methodological weight. **`event`** names what happened without judging it.
**`derived_from`** makes every record traceable to the capture that produced it, which is what
lets a Phase 5 verdict or a Phase 6 claim cite evidence rather than assert it.

There is no `expected`, no `match`, no `pass`, no score. A record states what was observed to
occur.

### 3.2 Event types

Derivable from Phase 3's hop records without any expectation:

| Event | Derived from | Records |
|---|---|---|
| `encapsulation` | `encap_in=false, encap_out=true` | Outer header added, bytes added, segment list installed, SRH fields |
| `sid_transition` | `encap` throughout, `da_in ≠ da_out`, shift-checked | DA before/after, active SID before/after, remaining container |
| `decapsulation` | `encap_in=true, encap_out=false` | Outer header removed, inner packet exposed, bytes removed |
| `forwarding` | `iface_in`, `iface_out`, hop limit | Ingress/egress interface, hop-limit decrement, no header change |
| `header_state` | `srh_in`/`srh_out` per hop | Segment list, Segments Left, Last Entry, active SID, next header |
| `path_traversal` | Ordered `probe.path` | Node sequence, hop count, per-hop arrival times |
| `delivery` | Terminal hop at destination host | Whether the probe was seen delivered, and where it was last seen if not |

`path_traversal` and `delivery` are per-probe; the rest are per-hop.

### 3.3 Derived aggregates

Per-probe records answer "what happened to this packet". A thesis also needs "what happened
across the run", which is still extraction provided it introduces no expectation:

| Aggregate | Content |
|---|---|
| `path_set` | Distinct observed paths with frequencies; modal path; determinism share; stability across windows |
| `transition_chain` | The ordered event chain per probe; modal chain; distinct chain count |
| `header_evolution` | DA, active SID, Segments Left and SRH presence per hop along the modal chain |
| `measured_overhead` | Bytes added at encapsulation, measured; median + IQR |
| `timing` | Inter-hop deltas and one-way delay, median + IQR + sample count, with the Containerlab caveat carried forward |

These are `packet.py` and the extraction half of `behavior.py`/`execution.py`, restated as
evidence rather than as metrics.

### 3.4 Output artefact

```text
results/evidence/
    evidence.json           canonical — one record per observed event
    evidence_summary.json   derived — per-program aggregates
```

Keyed by `program_id` (Phase 2's identifier, which Phase 3 already carries) so every phase from 2
onward uses one key.

### 3.5 Architectural invariant

> **Every record in `evidence_summary.json` shall be reproducible exclusively from
> `evidence.json`.**

This is a rule about the architecture, not a description of the current implementation. A summary
field that requires the Phase 1 configuration, `observations.json`, a collection manifest or a
capture violates it — and the violation is a design error even when the field itself is correct,
because it silently makes the canonical record incomplete. Whoever adds such a field must instead
add the missing fact as an *event* field, so the canonical record keeps carrying everything.

**Why the rule exists.** The relationship between the two artefacts is asymmetric: aggregates can
always be regenerated from events, but events can never be recovered from aggregates. If a defect
is found downstream — six months later, in a phase that does not yet exist — that asymmetry is
what decides whether the run must be repeated or merely re-derived. Making the events canonical
buys that guarantee; letting a summary field depend on an outside source spends it.

**Enforcement.** By construction: `summarize.py` opens exactly one file.

**Verification.** Regenerate the summary in a directory containing nothing else, and diff:

```bash
mkdir -p /tmp/iso/evidence
cp results/evidence/evidence.json /tmp/iso/evidence/
python3 summarize.py --output-dir /tmp/iso
diff <(jq 'del(.generated_utc)' results/evidence/evidence_summary.json) \
     <(jq 'del(.generated_utc)' /tmp/iso/evidence/evidence_summary.json)
```

An empty diff proves the invariant holds. A missing-file error proves it has been broken, and
names the dependency that broke it. This check was run against the current implementation and
passes.

---

## 4. Module Mapping

| Module | Lines | Keep in 4 | → Phase 5 | → Phase 6 | → Phase 7 | Cross-cutting |
|---|---|---|---|---|---|---|
| `run.py` | 120 | Rewire | | | | |
| `validate.py` | 182 | | **All** | | | |
| `analysis/__init__.py` | 67 | **Keep** (`modal`, `median_iqr`, `router_path`) | | | | |
| `analysis/packet.py` | 90 | **~85** | | `sl_evolution.note` | | |
| `analysis/behavior.py` | 107 | ~60 | `sequence_match`, `execution_order` | `behavior_diversity` | | |
| `analysis/execution.py` | 129 | ~55 | expected/match fields | | `execution_complexity`, `compression_saving` | |
| `analysis/network.py` | 132 | ~35 | `forwarding_consistency` | | RTT, jitter, loss, sweep, baseline, throughput, `detour_hops` | |
| `aggregate.py` | 166 | | | | **All** | |
| `weights.json` | — | | | | **All** | |
| `reporting/*` | 1 769 | | | | | **All** |

**Totals:** ~420 lines of extraction, ~250 verification, ~60 interpretation, ~400 impact
assessment, ~1 769 presentation.

### Reusable without rewriting

`analysis/packet.py` almost entirely; the extraction halves of `behavior.py` and `execution.py`;
`analysis/__init__.py` helpers; `run.py`'s "never touch the lab, read only stored artefacts"
discipline. The algorithms are sound — the work is separating them, not replacing them.

### The three structural problems

**(a) The splits fall inside modules, not between them.** `behavior.py` has three destinations in
107 lines. This cannot be resolved by moving files; the functions must be separated. It is,
however, mechanical: each output field's destination is already determined in §1.

**(b) `reporting/` has no home in a phase model.** 1 769 lines rendering content from four
phases. Three options: leave it in Phase 4 (wrong — it renders Phase 5 and 7 content), move it to
Phase 7 (it is the final deliverable, but Phases 4–6 then cannot render their own artefacts), or
extract it to a shared `scripts/reporting/` consumed by all phases. **Recommendation: the shared
layer, but not yet** — moving 1 769 lines before Phases 5–7 exist would be refactoring against an
unknown interface.

**(c) Phase 4 currently produces the artefacts Phases 5–7 will need.** `validation.json`,
`metrics.json` and `summary.json` are consumed by `reporting/`. Splitting Phase 4 without building
Phases 5–7 breaks the report.

### Recommended sequencing

1. **Build Phase 4's extraction output first, additively.** Emit `evidence.json` alongside the
   existing artefacts. Nothing breaks; the new artefact can be validated against the old metrics.
2. **Then build Phase 5** on the evidence, reusing `validate.py` almost unchanged.
3. **Then Phase 6**, consuming Phase 5's verdicts.
4. **Then Phase 7**, absorbing `aggregate.py`, `weights.json` and the performance analysis.
5. **Only then** retire the legacy pipeline and move `reporting/` to a shared layer.

Additive first, subtractive last. It is the same discipline that kept Phase 3's redesign from
cascading, and it means the framework produces a report at every step.

---

## 5. Defects Found

| # | Defect | Location | Severity |
|---|---|---|---|
| 1 | Report titles itself "Phase 3" | `reporting/report.py:43`, `:226` | Cosmetic, thesis-visible |
| 2 | `policy_complexity` duplicates Phase 2's program definition | `analysis/execution.py:122-127` | Divergence risk |
| 3 | `sl_evolution.note` states an interpretation as an observation field | `analysis/packet.py:86-88` | Boundary |
| 4 | `state["experiment"]["scenario"]` read but never produced by Phase 1 | `reporting/report.py` | Latent; masked by a fabricated default |

None is a correctness bug. All are boundary or provenance issues consistent with a pipeline that
predates the seven-phase model.

---

## 6. What Has Not Been Decided

Held open deliberately, pending your direction:

1. **Does Phase 4 emit per-probe evidence, per-program aggregates, or both?** §3 proposes both,
   because Phase 5 needs per-probe records to verify and Phase 6/7 need aggregates. This multiplies
   artefact size by roughly the probe count.
2. **Where does `reporting/` live?** Recommendation is a shared layer, deferred.
3. **Is `relative_forwarding_latency` extraction or impact?** The measurement is Phase 4; the
   comparison of SRv6 hops against transit hops is Phase 7. The current module does both in one
   structure.
4. **Does the legacy pipeline keep running during the transition?** Recommendation: yes, until
   Phase 7 exists.

No code has been changed. Deliverables 1–4 of the process are complete; implementation awaits your
approval.
