# Data Flow, Duplication and Ownership

Companion to [`architecture.md`](architecture.md), which maps the modules. This one maps the
**information**: what each stage adds, what is carried forward unchanged, and who owns each
fact.

All field paths below were read out of a real run
(`runs/2026-08-07T08-17-43Z-usid/`), not inferred from the source.

---

## Task 5 — The complete data flow

### 5.1 End to end

```
  LABORATORY (declared)                       LABORATORY (running)
  topology/*.yml                              clab-*-<node> containers
  configs/<mode>/*.conf                       FRR + Linux kernel
  deployment/<mode>/*.sh
  docker/frr-usid/Dockerfile
         │                                              │
         │ read (no lab touched)                        │
         ▼                                              │
  ┌─────────────────────────────────────────┐           │
  │ STAGE 1   info_collector.py             │           │
  │ ADDS: mode classification, locator      │           │
  │       geometry, expected carrier walk,  │           │
  │       shortest path, experiment set,    │           │
  │       observation-point ROLES           │           │
  └───────────────┬─────────────────────────┘           │
                  │ observation_plan.yaml               │
                  │                                     │
                  ├────────────────────────────┐        │
                  ▼                            │        ▼
  ┌─────────────────────────────────────────┐  │  ┌──────────────────┐
  │ PREFLIGHT setup/preflight.py            │──┼─▶│ is the lab worth │
  │ ADDS: declared-vs-installed agreement,  │  │  │ observing?       │
  │       environment identity (kernel,     │  │  └──────────────────┘
  │       image digest, FRR version)        │  │
  └───────────────┬─────────────────────────┘  │
                  │ preflight.yaml              │
                  ▼                             ▼
  ┌───────────────────────────────────────────────────────┐
  │ STAGE 2   observer.py                                 │
  │ ADDS: observation-point roles RESOLVED to node:iface, │
  │       mandatory vs alternative split, captured        │
  │       packets, IPv6+SRH field values, per-node kernel │
  │       forwarding state, traffic counts                │
  │ ADDS NO VERDICT                                       │
  └───────────────┬───────────────────────────────────────┘
                  │ evidence_package.yaml + pcaps/ + 4× *_Evidence.txt
                  ▼
  ┌───────────────────────────────────────────────────────┐
  │ STAGE 3   verifier.py                                 │
  │ ADDS: the comparison itself — 6 rules, per-rule       │
  │       verdict + reason + the evidence it read,        │
  │       worst-first aggregation                         │
  │ THE ONLY PLACE A VERDICT IS FORMED                    │
  └───────────────┬───────────────────────────────────────┘
                  │ verification_report.yaml
                  ▼
  ┌───────────────────────────────────────────────────────┐
  │ STAGE 4   main.py                                     │
  │ ADDS: RFC meaning per behaviour, program category,    │
  │       packet-evolution narrative, network function,   │
  │       research insight                                │
  │ BOUNDED BY STAGE 3's VERDICT; RE-VERIFIES NOTHING     │
  └───────────────────────────────────────────────────────┘
                  │ network_program_profile.yaml + characterization_report.md
                  ▼
        (Phase 8) PERFORMANCE EVALUATION — see performance_evaluation.md
```

### 5.2 Does every transformation add genuinely new information?

| Transformation | New information | Verdict |
|---|---|---|
| lab files → **plan** | mode classification, carrier walk, shortest path, experiment synthesis, behaviour catalogue subset | **yes** — this is derivation, not copying |
| plan → **preflight** | declared vs *installed*; environment identity | **yes** — first contact with the running lab |
| plan → **evidence** | resolved capture points, packets, header fields, kernel state | **yes** — this is the observation |
| plan + evidence → **verification** | the verdicts | **yes** — the only comparison boundary |
| plan + verification → **profile** | RFC semantics, categories, narrative | **yes, but thin** — see Task 16 |
| evidence → **reporting/** CSV+XLSX | *nothing* | **no** — re-derives what Stages 3 and 4 already derive |

**One transformation fails the test:** `scripts/reporting/` (1309 lines) reads the Stage 2
evidence files and rebuilds control-plane, data-plane, observation and characterization
tables. Its "characterization" overlaps Stage 4's; its "observation" overlaps the evidence
package it read. It introduces a *format* (CSV/XLSX for a spreadsheet) but not new
information.

### 5.3 Unnecessary intermediate representations

| Representation | Why it exists | Recommendation |
|---|---|---|
| `Packet_Evidence.txt`, `SRv6_Evidence.txt` | flat JSON Lines projections of the pcaps | **keep** — the pcaps are the raw record but are not greppable; these are the working form, and `reporting/` consumes them |
| `Capture_Metadata.txt` | per-capture provenance | **merge** into `evidence_package.yaml`'s `captures[]`, which already carries most of it |
| `Kernel_Evidence.txt` | per-node kernel state | **keep** — separately re-readable from a live lab without recapturing |
| `evidence_package.yaml → journeys[].planned_execution_path` | Stage 2's own derivation of the expected hops | **rename** — see Task 6, D-E |
| `behaviors/behaviors.json`, `behaviors/observation_methodology.json` | older generation of the catalogue | **delete** — read by nothing (Task 14) |

---

## Task 6 — Repeated information

Read directly out of the run's four artefacts. "Duplicate?" means *the same fact stored again*,
not a legitimate observed-versus-declared pair.

| Information | Owner | Used by | Duplicate? | Action |
|---|---|---|---|---|
| **Behaviour** (declared) | Stage 1 `experiments[].behaviours` | S2 `journeys[].policy.behaviours`, S3 `experiments[].behaviours`, S4 `behaviour_interpretations[]` | **yes — 4 copies** | keep S1 as owner; S2/S3/S4 carry it for readability of a standalone artefact. **Accept**, but never re-derive |
| **Behaviour** (executed) | Stage 3 (inferred from DA transitions) | S4 | no — genuinely different from declared | keep |
| **Headend** | Stage 1 `experiments[].policy.headend` | S2, S3 `experiments[].headend`, S4 `programs[].plan.headend` | **yes — 4 copies** | accept as denormalisation; **owner is Stage 1** |
| **Locator / locator block** | Stage 1 `environment.routing.locator_block` | S1 only (S3 reads geometry per-SID) | no | keep |
| **Policy** (name, intent, steers) | Stage 1 `environment.srv6.policies` + `experiments[].policy` | S2 `journeys[].policy`, S3, S4 `programs[].plan.policy` | **yes — and stored twice inside Stage 1's own plan** | **fix**: `experiments[].policy` should reference `environment.srv6.policies` by name, not copy it |
| **Segment list** (declared) | Stage 1 `experiments[].policy.segment_list` | S2 `journeys[].policy.segments` *(renamed!)*, S4 `programs[].plan.segment_list` | **yes — 3 copies, one renamed** | **fix the rename**: `segments` vs `segment_list` for the same fact is a trap for any joiner |
| **Segment list** (observed) | Stage 2 `captures[].srh.headers[].segment_list` | S3 `srh_evolution` | no — observed | keep |
| **Destination address** (declared) | Stage 1 `experiments[].policy.destination` | S3 | no | keep |
| **Destination address** (observed) | Stage 2 `captures[].destination_addresses` | S3 `destination_address` rule | no — observed | keep |
| **Active uSID** | Stage 2 `journeys[].planned_execution_path.hops[].active_usid_in/out` | *nothing reads it* | **yes — dead** | Stage 3 recomputes it via `common/usid.py`. **Remove or rename** (D-E below) |
| **Observation point** (role) | Stage 1 `experiments[].observation_points` | S2 | no — S1 names roles, not locations | keep |
| **Observation point** (resolved) | Stage 2 `journeys[].observation_points.{all,mandatory,ecmp_alternatives}` | S3 `observation_coverage` | no — resolution is new information | keep |
| **Packet count** | Stage 2 `captures[].packet_count` | S3 `evidence_completeness` | no | keep |
| **Verification status** | Stage 3 `experiments[].status` + per-rule | S4 `verification_status`, `verification_rules[]` | **yes — copied wholesale into S4** | accept: S4's artefact must stand alone. **S4 must never recompute it** |
| **Expected hop chain** | *disputed — see D-E* | S2 and S3 **both derive it** | **yes — derived twice** | **fix** (D-E) |

### D-E: the expected hop chain is derived twice

The most consequential item in the table, and the only one that can produce a wrong verdict.

- `stage2/journey_builder.build_hop_model()` walks the carrier and writes the result into the
  evidence as `journeys[].planned_execution_path`.
- `stage3/plan_loader.derive_expected_hops()` walks the same carrier from the same plan, and
  Stage 3 verifies against **its own** result.

`verifier.verify_path()` then compares the two derivations against each other
(`instrumentation_agrees_with_plan`, line 168) and raises **FAIL** when they differ. So:

> If the two derivations ever diverge, Stage 3 reports the *network* as failing, when in fact
> two of its own modules disagreed.

This is the same hazard `common/usid.py` was created to remove, one level up: there, two
copies of the *arithmetic*; here, two copies of the *walk that uses it*. Both now call the
same `common/usid.py` and the same `common/sids.py`, which makes divergence much less likely
— but nothing structurally prevents it.

**Recommended (not applied — it changes an artefact schema and deserves your decision):**

1. Rename the evidence key `planned_execution_path` → `instrumented_path`. It is not the plan;
   it is what Stage 2 chose to instrument. `verify_path` already calls it
   `instrumented_by_stage2` internally — the evidence should use the honest name too.
2. Drop `active_usid_in` / `active_usid_out` from it: nothing reads them, and Stage 3
   recomputes them from `common/usid.py` anyway.
3. Keep the agreement check, and change its FAIL reason to name the real fault — *the
   instrumentation did not match the plan*, which is a framework fault, not a network fault.

---

## Task 7 — Information ownership (single source of truth)

**Rule:** exactly one stage *creates* a fact. Later stages may carry it for readability, but
must never recompute or modify it.

| Fact | Created by | Owned by | Read-only consumers |
|---|---|---|---|
| Topology, nodes, links | Stage 1 | Stage 1 | preflight, S2 |
| Mode (usid / srv6 / ipv6) | Stage 1 | Stage 1 | preflight, S2, S3, S4, `run.sh` |
| Locator geometry (block/node len) | Stage 1 | Stage 1 | S2, S3 |
| Declared local SIDs | Stage 1 | Stage 1 | preflight, S2, S3 |
| Declared policies + segment lists | Stage 1 | Stage 1 | S2, S3, S4 |
| Declared behaviours | Stage 1 | Stage 1 | S2, S3, S4 |
| Experiment set + ids | Stage 1 | Stage 1 | S2, S3, S4 |
| Observation-point **roles** | Stage 1 | Stage 1 | S2 |
| RFC catalogue facts | `behaviour_catalogue.yaml` | the catalogue | S1, S3, S4 |
| Environment identity | preflight | preflight | (should be S3/S4 — see below) |
| Observation-point **locations** | Stage 2 | Stage 2 | S3 |
| Captured packets + header fields | Stage 2 | Stage 2 | S3, `reporting/`, `overhead.py` |
| Kernel forwarding state | Stage 2 | Stage 2 | S3, `reporting/` |
| Traffic counts | Stage 2 | Stage 2 | S3 |
| **Every verdict** | Stage 3 | Stage 3 | S4, `Execution graph.py` |
| Rule reasons + cited evidence | Stage 3 | Stage 3 | S4 |
| Executed-behaviour inference | Stage 3 | Stage 3 | S4 |
| Behaviour interpretation | Stage 4 (+ registry) | Stage 4 | — |
| Program category, network function | Stage 4 | Stage 4 | — |
| Research insight | Stage 4 | Stage 4 | — |

### The ownership chain, per the brief

```
Behaviour
   ↓ created by   Stage 1   (declared in deployment/<mode>/*.sh, parsed into the plan)
   ↓ read by      Stage 2   (to decide which nodes to instrument)
   ↓ read by      Stage 3   (to decide what should have happened; execution is INFERRED here)
   ↓ read by      Stage 4   (to attach RFC meaning)
```

No later stage recreates it. **Confirmed by inspection** for every row above, with two
exceptions:

1. **The expected hop chain** (D-E) — derived by both Stage 2 and Stage 3.
2. **Environment identity** — created by preflight, but **not carried into the verification
   report or the profile**. A run's kernel version, image digest and FRR version live only in
   `preflight.yaml`, and `--skip-preflight` omits them entirely. Any comparison across two
   runs needs them; today it must reach into a *different* artefact to get them, and may find
   nothing. **Recommend**: Stage 3's report should carry an `environment:` block copied from
   `preflight.yaml`, so a verdict and the conditions that produced it travel together.

### Ownership violations found

| # | Violation | Severity | Status |
|---|---|---|---|
| V1 | Expected hop chain derived by both S2 and S3 | **high** — can produce a spurious FAIL | documented; fix proposed above |
| V2 | Environment identity not carried past preflight | **medium** — blocks comparison | documented; fix proposed above |
| V3 | `segment_list` renamed to `segments` in the evidence | low — a joiner trap | documented |
| V4 | Policy stored twice within Stage 1's own plan | low | documented |
| V5 | `reporting/` re-derives characterization from evidence | medium — a second, unverified opinion | see Task 16 |

None of V1–V5 were introduced by the Phase 1 refactor; all pre-date it.
