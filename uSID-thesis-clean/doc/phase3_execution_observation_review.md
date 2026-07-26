# Phase 3 — Execution Observation: Architecture Review

An architecture review of the existing `scripts/phase3/` implementation against the revised
methodology, followed by a proposed design. Every module was read in full and every external
read traced to its source.

**Headline finding.** The implementation is sound and largely compliant. Its observation core
— pcap dissection, probe reconstruction, wire-fact classification — is well factored and
should be kept essentially unchanged. Two responsibilities inside it now belong elsewhere:
**traffic generation** (Phase 2) and **performance measurement** (Phase 7). One duplicate
derivation (program discovery) should be removed by consuming Phase 2's output. Nothing needs
rewriting.

---

## 1. Review of the Existing Implementation

`scripts/phase3/` is 1 258 lines across eight modules.

### 1.1 `pcap_parser.py` (83 lines) — **keep unchanged**

Scapy dissector yielding one record per ICMPv6-carrying IPv6 frame, splitting outer header,
SRH and inner header. This is the phase's primary instrument and it is exactly what an
observation phase should contain: it reports field values and nothing else. No expectation
enters it, no verdict leaves it.

### 1.2 `usid_math.py` (94 lines) — **keep unchanged**

Pure uSID address arithmetic (`shift`, `is_shift_of`, `usid_list`, `longest_prefix_match`).
Used by `observe.py` to decide, from two observed addresses, whether one is a single-uSID
shift of the other — a byte-level check, not a semantic judgement. Also used by
`synthesize.py` to *predict* addresses, which is a different use (see §1.6).

### 1.3 `observe.py` (180 lines) — **keep; one boundary question**

Reconstructs per-probe hop records from the captures: per node, ingress and egress state
(`da_in/da_out`, `encap_in/out`, `srh_in/out`, `len_in/out`, `hl_in/out`, `t_in/t_out`,
`iface_in/out`), the observed path, and a `completed` flag. It is explicitly expectation-blind
and consumes the expected model only to select which flow to reconstruct (source and
destination address) — a legitimate aiming input, already documented.

**The one judgement call in this review** is `_classify()`, which labels each hop
`origin | H.Encaps | uN | transit | End.DX6 | delivery | unknown-rewrite`.

- *For keeping it in Phase 3:* the decision is made from wire facts alone — encapsulation
  appeared, encapsulation was removed, the destination advanced by exactly one uSID shift. The
  revised methodology explicitly lists "encapsulation occurrence" and "decapsulation
  occurrence" as Phase 3 observations, so the underlying facts are in scope.
- *Against:* the labels are RFC behaviour names, and naming an observation `H.Encaps` imports
  a vocabulary that arguably belongs to Phase 6.

**Recommendation: keep, and document.** The classification is fact-level and the RFC naming is
cosmetic; renaming it would ripple into Phase 4 for no methodological gain. What it must not
acquire is any comparison against what the behaviour *should* have been.

`completed` (`{"delivery", "End.DX6"} & operations`) is likewise a fact — the packet was seen
to be delivered or decapsulated — not a pass/fail verdict. Keep.

### 1.4 `common.py` (142 lines) — **keep; one defect**

Paths, logging, `docker exec` wrappers, JSON I/O, provenance, pcap-parser loader. Shared
plumbing, correctly placed.

**Defect:** `common.py:40` hardcodes `LAB_NAME = "uSID-lab"`, from which the containerlab
prefix is built. This violates the dynamic requirement and is the only hardcoded topology fact
found in the phase. Phase 2's `lab.py` already derives the same value from
`topology.json["name"]`; Phase 3 should do the same. Two-line fix.

### 1.5 `knowledge.py` (61 lines) — **keep, reduced**

Single gateway to Phase 1's collected state, with a required-sections check and a refusal to
run when a journey is unresolved. Good gatekeeping. Its scope shrinks once program definitions
come from Phase 2 (§3).

**Minor:** it logs `state["experiment"]["scenario"]`, a field Phase 1 does not produce; it
resolves to the literal default `"uSID Basic"` injected by `synthesize.EXPERIMENT_DEFAULTS`.
Harmless but it presents a fabricated constant as experiment metadata. Same latent issue exists
in `scripts/phase4/reporting/report.py`.

### 1.6 `synthesize.py` (279 lines) — **split**

Builds `expected_journeys` from Phase 1's policies. It does four separable things:

| # | What it produces | Verdict |
|---|---|---|
| a | **Capture aiming** — `capture_nodes` from waypoints + ECMP transit legs, via a bridge-transparent topology graph | **Phase 3 — keep.** Deciding where to observe is an observation-planning concern |
| b | **Traffic endpoints** — `_host_for_destination`, `_source_host`, journey id `<headend>-<policy>` | **Duplicate — consume Phase 2 instead** (§2.1) |
| c | **Expected DA evolution** — `waypoints[].da_out` predicted by `usid_math.shift` | **Phase 5** — a prediction of what the packet will become |
| d | **`expected_overhead`** — `encap_bytes`, `srh_bytes`, `usid_shifts`, `behaviors_executed`, `uncompressed_equivalent_srh_bytes` | **Phase 5/7** — a theoretical model, never measured |

(a) is genuinely Phase 3: you cannot capture without deciding where. (c) and (d) are an
expectation model. Phase 3 does not *compare* them — it manufactures them, and Phase 4 reads
them. Under the revised phase boundaries that model belongs to Verification.

### 1.7 `collect.py` (291 lines) — **split; the main finding**

Currently does five things in one module:

| # | What it does | Verdict |
|---|---|---|
| a | **`CaptureSet`** — arms/stops per-interface tcpdump sidecars, collects pcaps | **Phase 3 — keep, unchanged.** This is the observation instrument |
| b | **`_snapshot()`** — per-router `show segment-routing srv6 locator`, seg6 routes, interface counters | **Phase 3 — keep and promote** (§2.3) |
| c | **Probe traffic** — `ping -c count` through the policy | **Phase 2** — this is execution |
| d | **Performance measurement** — 5-size packet sweep (5 × count pings), `traceroute` × 3, optional `iperf3`, IGP baseline ping, RTT/jitter/loss parsing | **Phase 7** (traceroute: optional Phase 3, §2.4) |
| e | **Manifest writing** | **Phase 3 — keep**, reduced to capture provenance |

(c) is the largest boundary violation: the revised methodology states Phase 3 must not
regenerate traffic and must reuse Phase 2's outputs. (d) is explicitly forbidden — Phase 3 must
not calculate performance metrics.

### 1.8 `run.py` (127 lines) — **keep, rewired**

Thin controller: `knowledge → collect → observe → store`, with `--offline` re-observation and
an evidence reset. The structure survives the redesign; only what it orchestrates changes.

---

## 2. The Architectural Problem This Review Must Solve

Removing traffic generation from Phase 3 is not a simple deletion, and this is the crux of the
redesign.

`collect.py`'s own docstring states the constraint:

> *"Traffic and capture are one module because they must be temporally coordinated: the
> captures bracket the probe window."*

This is correct and unavoidable. Captures must be armed **before** traffic and stopped
**after** it. If Phase 2 executes independently and Phase 3 captures independently, Phase 3
observes an empty window: you cannot capture packets for traffic that has already finished.

So the phases can be separated in **responsibility** but not in **time**.

### 2.1 Recommended resolution: Phase 3 owns the window, Phase 2 owns the traffic

```text
Phase 3:  arm captures  ──►  [ Phase 2: execute program ]  ──►  stop captures
          (observation)         (execution, imported)            (observation)
```

Phase 3 imports and calls Phase 2's executor rather than reimplementing it:

```python
from phase2 import execute as phase2_execute      # the only execution code in the project
record = phase2_execute.execute(prefix, program, count=count)
```

This satisfies every constraint at once:

- **No duplication.** Traffic generation exists once, in `scripts/phase2/execute.py`.
- **No re-execution.** Phase 3 does not generate its own traffic; it triggers Phase 2's.
- **Temporal coupling preserved.** The captures bracket the probe window as before.
- **Phase 2 stays independent.** It runs standalone without any capture, as it does today.
- **The dependency direction is correct.** Phase 3 depends on Phase 2, expressing that
  observation is observation *of an execution*. Phase 2 does not depend on Phase 3.

The alternative — Phase 2 writing a "traffic ready" signal for Phase 3 to capture around —
requires inter-process coordination for no methodological benefit.

**Consequence to accept:** Phase 3 can no longer run without Phase 2's module being importable.
That is a true statement about the methodology, not an unwanted coupling.

### 2.2 Program discovery must come from Phase 2, not be re-derived

`synthesize.py` and `scripts/phase2/programs.py` independently derive the same things from the
same input, and — having been written separately — arrive at the *same* journey identifier
scheme `<headend>-<policy name>`:

| Derivation | `synthesize.py` | `phase2/programs.py` |
|---|---|---|
| Program identity | `f"{headend}-{policy['name']}"` | `f"{headend}-{safe_name}"` |
| Destination host | `_host_for_destination()` | `hosts_in()` |
| Source host | `_source_host()` | `resolve_traffic()` |
| Path computation | `_shortest_intermediates()` (bridge-transparent, all ECMP paths) | `shortest_path()` (single path) |

Two implementations of one derivation is a divergence risk: they already differ in their
fallback behaviour (`synthesize._source_host` falls back to "any other host"; Phase 2 records
the program as unexercisable instead) and in ECMP handling.

**Recommendation:** Phase 3 consumes Phase 2's execution records for program identity and
traffic endpoints, and keeps only the derivations Phase 2 does not perform — the
bridge-transparent graph, ECMP transit legs, and `capture_nodes`. Phase 2's identifiers already
match, so Phase 4's journey keys are unaffected.

**Note the ECMP asymmetry:** `synthesize._shortest_intermediates` enumerates *all* equal-cost
paths, which is what makes `capture_nodes` complete; Phase 2 needs only one path to pick a
source host. Both are correct for their purpose. Keep the richer one in Phase 3.

### 2.3 Control-plane observation is under-used, not misplaced

`_snapshot()` already records exactly what the revised methodology asks for — routing tables,
seg6/LocalSID state, locator information, interface counters — but the code labels it *"raw
context for the thesis appendix — NOT consumed by Phase 4"*.

The revised methodology **promotes** this to a first-class Phase 3 responsibility
("Control-plane observation: routing tables, LocalSID tables, SRv6 policies, locator
information, next-hop information"). No new collection code is needed; it should be surfaced as
a named observation artefact rather than an appendix by-product. This is the one place where
the redesign *adds* standing to existing code.

### 2.4 Traceroute is a forwarding observation

Currently collected and labelled "not consumed". It is a legitimate observation of forwarding
(the spec lists "interface transitions", "incoming/outgoing interface"), though the observed
path already comes from the captures. **Recommendation:** keep as a secondary observation,
cheap and already implemented; it costs three runs per program.

---

## 3. Mapping of Existing Modules to the New Methodology

| Module | Current responsibility | Belongs in Phase 3? | Action |
|---|---|---|---|
| `pcap_parser.py` | Packet dissection | ✅ Entirely | **Unchanged** |
| `usid_math.py` | uSID arithmetic | ✅ Entirely | **Unchanged** |
| `observe.py` | Probe reconstruction, wire-fact classification | ✅ Entirely | **Unchanged**; document `_classify` as fact-level |
| `collect.py` → `CaptureSet` | tcpdump sidecars, pcap collection | ✅ Entirely | **Unchanged** |
| `collect.py` → `_snapshot()` | Control-plane state capture | ✅ Entirely | **Keep, promote** to named artefact |
| `collect.py` → probe traffic | ICMPv6 execution | ❌ | **Move to Phase 2** — call `phase2.execute` |
| `collect.py` → sweep/iperf/baseline/RTT | Performance measurement | ❌ | **Move to Phase 7** |
| `collect.py` → traceroute | Path cross-check | ⚠️ Secondary | Keep as observation |
| `synthesize.py` → graph, ECMP legs, `capture_nodes` | Capture aiming | ✅ | **Keep** |
| `synthesize.py` → endpoints, journey id | Program discovery | ❌ Duplicate | **Consume Phase 2** |
| `synthesize.py` → `waypoints[].da_out` | Predicted DA evolution | ❌ | **Move to Phase 5** |
| `synthesize.py` → `expected_overhead` | Theoretical cost model | ❌ | **Move to Phase 5/7** |
| `knowledge.py` | Phase 1 gateway + gatekeeping | ✅ | **Keep, reduced** |
| `common.py` | Plumbing | ✅ | **Keep**; fix hardcoded `LAB_NAME` |
| `run.py` | Controller | ✅ | **Keep, rewired** |

### Reusable without modification

`pcap_parser.py`, `usid_math.py`, `observe.py`, `CaptureSet`, `_snapshot()`, and most of
`common.py` — roughly **560 of 1 258 lines, unchanged**. The observation core survives intact.

### Responsibilities leaving Phase 3

| Responsibility | Destination | Why |
|---|---|---|
| Probe traffic generation | **Phase 2** | Execution, not observation |
| Packet-size sweep, iperf throughput, RTT/jitter/loss, IGP baseline | **Phase 7** | Performance metrics are explicitly forbidden in Phase 3 |
| Predicted per-hop DA evolution | **Phase 5** | An expectation, not an observation |
| `expected_overhead` cost model | **Phase 5/7** | Theoretical, never measured |
| Program identity and traffic endpoints | **Phase 2** (already produced) | Duplicate derivation |

---

## 4. Revised Phase 3 Methodology

### Research question

> **What observable network state and packet behaviour occurred while the network program was executing?**

Phase 3 records evidence. It does not analyse, verify, interpret, score or conclude.

### Workflow

```text
   Phase 2 execution records ──► Observation Planning
   Phase 1 collected/              decide where to observe (capture points)
                                            │
                                            ▼
                                   Arm Observation
                                   tcpdump sidecars + control-plane snapshot
                                            │
                                            ▼
                              [ Phase 2 executes the program ]
                                            │
                                            ▼
                                   Close Observation
                                   stop captures, collect pcaps
                                            │
                                            ▼
                                   Reconstruct Observations
                                   pcaps → per-probe hop records (facts only)
                                            │
                                            ▼
                                   Observation Record
```

### What Phase 3 records

| Class | Facts |
|---|---|
| Packet observation | Per-hop ingress/egress sightings, timestamps, packet lengths, observed path |
| SRv6 header observation | Source/destination address, SRH presence, segment list, Segments Left, active SID, hop limit |
| Forwarding observation | Incoming/outgoing interface, interface transitions, encapsulation and decapsulation occurrence |
| Control-plane observation | Routing tables, seg6/LocalSID tables, SRv6 policies, locator information, interface counters — captured at execution time |

### What Phase 3 does not do

No expected-versus-observed comparison, no pass/fail, no RFC-compliance judgement, no
performance metric, no explanation of why a behaviour occurred, no conclusion. It also does not
generate traffic or produce execution records — those are Phase 2's.

---

## 5. Proposed Directory Structure

```text
scripts/phase3/
    common.py           plumbing; lab prefix derived from topology (fix)
    knowledge.py        Phase 1 gateway (reduced)
    plan.py             observation planning — capture points per program
                        (the surviving half of synthesize.py)
    capture.py          CaptureSet + control-plane snapshot
                        (the surviving half of collect.py)
    session.py          arm → [Phase 2 execute] → close
    pcap_parser.py      unchanged
    usid_math.py        unchanged
    observe.py          unchanged
    run.py              controller
    results/
        observations/observations.json     per-probe reconstructed facts
        observations/control_plane.json    control-plane state at execution time
        observations/plan.json             where observation was aimed, and why
        raw/<program_id>/pcaps/*.pcap      primary evidence
        raw/<program_id>/observation_manifest.json
```

`synthesize.py` and `collect.py` are each split into the half that stays and the half that
leaves; no module is rewritten from scratch.

### Module responsibilities

| Module | Responsibility | Reads | Writes |
|---|---|---|---|
| `knowledge.py` | Load and gate Phase 1 state | `phase1/collected/` | — |
| `plan.py` | Bridge-transparent graph, ECMP legs, capture points per program | Phase 1 topology + Phase 2 records | `plan.json` |
| `capture.py` | Arm/stop tcpdump sidecars; snapshot control-plane state | live lab (read-only) | pcaps, `control_plane.json` |
| `session.py` | Arm → invoke `phase2.execute` → close | Phase 2 executor | manifest |
| `pcap_parser.py` | Dissect frames | pcaps | — |
| `observe.py` | Reconstruct probes into hop records | pcaps | `observations.json` |
| `run.py` | Orchestrate; CLI | all | — |

### Input and output artefacts

**Inputs:** `scripts/phase1/collected/*.json` (topology, routers, hosts, localsids, experiment)
and `scripts/phase2/results/execution/*.json` (program definitions, traffic endpoints,
execution status).

**Outputs:** `observations.json` (shape unchanged, so Phase 4 is unaffected),
`control_plane.json` (newly promoted), `plan.json`, per-program pcaps and an observation
manifest.

---

## 6. Why This Does Not Overlap Other Phases

| Phase | Owns | Phase 3 does not |
|---|---|---|
| **Phase 2** | Program definition, policy configuration, traffic execution, execution records | Generate traffic (it invokes Phase 2's executor), or write execution records |
| **Phase 4** | Extraction — SID transitions, forwarding events, path traversal, derived fields | Extract or transform; it stops at reconstructed per-hop facts |
| **Phase 5** | Expected-versus-observed comparison, verdicts | Compare or judge; it holds no expectation beyond where to aim captures |
| **Phase 6** | Why behaviour occurred | Explain |
| **Phase 7** | Performance and impact | Measure throughput, RTT, jitter or overhead |

The dividing line with Phase 4 is the sharpest and worth stating precisely: Phase 3 records
*that node R7 saw destination `A` on ingress and destination `B` on egress*. Phase 4 derives
*that a SID transition occurred between them*. The former is a sighting; the latter is a
derived event.

---

## 7. Impact on Other Phases

Honest accounting of what this redesign breaks.

| Change | Consequence | Severity |
|---|---|---|
| `observations.json` shape unchanged | Phase 4 analysis modules unaffected | None |
| Journey ids unchanged (`<headend>-<policy>`) | Phase 4 keys unaffected | None |
| Performance measurement leaves Phase 3 | **`phase4/analysis/network.py` reads RTT/jitter/loss/throughput from `raw/<jid>/collection_manifest.json` and would break** | **Decision needed** |
| `expected_overhead` leaves Phase 3 | `phase4/analysis/execution.py` and `validate.py` read it via `knowledge.json` | **Decision needed** |
| Traffic generation leaves Phase 3 | None, if Phase 3 invokes Phase 2's executor | None |

The two flagged rows are the only real cost, and they share one cause: **Phase 4 as
implemented already performs work the revised seven-phase model assigns to Phases 5 and 7.**
Phase 4 contains `validate.py` (comparison → Phase 5), `analysis/` (interpretation → Phase 6)
and performance metrics (→ Phase 7).

**Recommendation:** do not resolve that here. Keep `expected_overhead` and the performance
measurements physically where Phase 4 currently reads them until Phase 4 is itself reviewed,
but mark them in Phase 3's output as *not observations* — carried for downstream compatibility
and slated to move. This keeps the pipeline working while making the boundary honest, and
avoids a cascading refactor of a phase that has not yet been redesigned.

---

## 8. Change Set and Decisions Taken

| # | Change | Effort | Decision |
|---|---|---|---|
| 1 | Derive lab prefix from `topology.json` instead of `LAB_NAME` | 2 lines | **Applied** — see §8.1 |
| 2 | Promote `_snapshot()` output to a named control-plane artefact | ~20 lines | **Accepted; deferred.** Reclassification only — no implementation change required |
| 3 | Split `collect.py`: capture stays / performance measurement leaves | Mechanical | **Accepted; deferred** to the Phase 7 redesign |
| 4 | Phase 3 invokes `phase2.execute` instead of its own ping | ~15 lines | **Accepted; deferred** |
| 5 | Consume Phase 2 records for program identity and endpoints | ~40 lines | **Applied** — reclassified as a correctness defect, see §8.4 |
| 6 | Split `synthesize.py`: planning stays / expectation model leaves | Mechanical | **Accepted; deferred** to the Phase 5 redesign |
| 7 | `observe._classify` stays in Phase 3 | Comment | **Settled** — see §8.2 |

### 8.1 Applied

`common.py` no longer hardcodes the laboratory name. The containerlab prefix is derived from
`topology.json["name"]`, the same source Phase 2 uses. Derived once at import, because
`collect.py` binds `LAB_PREFIX` by value through a `from`-import and a later reassignment would
not reach it. No hardcoded topology fact remains in the phase.

One limitation is inherited rather than introduced: `run.py --state` can point at an alternate
Phase 1 output set, but the prefix is still derived from the default collected directory. This
was equally true of the hardcoded constant, so the change is strictly an improvement; making the
prefix follow `--state` would require changing `node_exec`'s call sites and is not worth doing
inside a frozen phase.

### 8.2 The classification question, settled

`observe._classify()` **stays in Phase 3**. It reports observed wire patterns —
encapsulation appeared, the destination advanced by exactly one uSID shift, encapsulation was
removed — and applies a recognised name to each. Naming an observed pattern is not
interpreting it: writing `H.Encaps` rather than "an outer IPv6 header with an SRH appeared" is
the same move as writing `TCP SYN` rather than "a packet with flags 0x02". The label carries no
verdict, and the module remains expectation-blind.

### 8.3 Item 5, reclassified and applied

Item 5 was deferred as an architectural concern. Building Phase 5 turned it into a
**correctness defect caused by duplicate derivation from a shared input**, and it was fixed under
a narrowly scoped exception to the freeze.

**The evidence.** Phase 5's first verification run reported `Forwarding Path` verified in
**0 of 180 probes** for one program. A systematic zero indicates the instrument, not the subject,
and investigation found two distinct causes. One was a defect in the new verifier (it stripped
traffic endpoints using the declared host names rather than the observed ones; fixed there). The
other was this item: for a policy steering a `/64`, Phase 2 selected `backup-server` while Phase 3
selected `webserver`, from the same Phase 1 inputs.

The two implementations differed only in iteration order — `phase2/programs.py` iterates
`sorted(hosts)`, `synthesize._source_host` iterated `hosts.items()` in file order. Same input,
different answer, and therefore evidence and program definition describing different executions.

**What changed.** `synthesize.py` no longer derives program identity or traffic endpoints. It
reads Phase 2's execution records and maps the traffic block into the key names Phase 3's
consumers already use. `_host_for_destination()` and `_source_host()` are deleted. The journey
identifier is now Phase 2's `program_id`, so the two phases key the same program by construction
rather than by two derivations coinciding.

**The dependency is on the artefact, not the module.** `synthesize.py` reads
`scripts/phase2/results/execution/*.json` as data. It imports nothing from Phase 2, so the phases
share an interface rather than an implementation. A consequence worth stating: Phase 3 now
requires Phase 2 to have run, and fails with a message naming the missing record. That is
methodologically correct — Phase 3 observes an execution — but it is a real change to when Phase 3
can be invoked.

**What did not change.** Everything else. Verified after the fix: the waypoint chain, capture
nodes, transit legs, IGP baseline hop count and `expected_overhead` are all identical, and every
Phase 3 module still imports and loads. Phases 4 and 5 read stored artefacts and are unaffected.

**Standing consequence.** Evidence collected before this fix was produced from `webserver` for
`edge4-BASIC` and no longer matches the definition. Phase 5 reports this as a `traffic_note`
rather than failing, and the mismatch clears on the next Phase 3 collection.

### 8.4 The freeze, and the standard for breaking it

Items 2, 3, 4 and 6 are accepted as methodology and deferred as implementation. They are not
applied because every one of them terminates in Phase 4, which has not yet been redesigned:
moving the performance measurements or the expectation model now would force Phases 4 through 7
to be redesigned simultaneously.

Until those phases are reached, the artefacts that Phase 3 produces for their benefit should be
**marked rather than moved** — labelled as present for downstream compatibility rather than as
observations, for example by status (`observation` / `compatibility` / `deprecated`) or by
segregating them under a `compatibility/` directory. The pipeline keeps working, and the
boundary is honest about which outputs the methodology no longer considers Phase 3's.

**No further changes should be made to Phase 2 or Phase 3 code in the absence of a demonstrated
defect.** Item 5 (§8.3) is the standard that phrase sets: it was deferred while it was an
architectural smell, and applied only once building a later phase produced evidence that two
implementations of one derivation returned different answers from identical inputs. The test is
not whether a change would improve the architecture — items 2, 3, 4 and 6 all would — but whether
leaving it produces a wrong result.

The next methodological work is Phase 6 (Behaviour Interpretation), then Phase 7 (Impact
Assessment), each consuming the artefacts of the one before. That order is what allows the
deferred items above to be completed without a large-scale refactor.
