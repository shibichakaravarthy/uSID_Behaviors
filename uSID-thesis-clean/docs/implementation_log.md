# Implementation log

What changed, why, and how it was checked. Companion to
[`framework_review.md`](framework_review.md), which holds the analysis and the full plan.

If you want the shortest path through the documentation, read [README.md](README.md) first,
then continue here.

**7 August 2026** — Part F steps 1, 2, 3, 4 and 6.
**7 August 2026 (later)** — the architecture-and-simplification pass; see
[Simplification pass](#simplification-pass-7-august-2026) at the end of this file.
**9 August 2026** — `scripts/tests/` (79 tests) and `scripts/automation/` were removed from
the repository. Entries dated before this describe the suite in the present tense; read those
as a record of how the work was checked at the time, not as a description of the tree today.
No stage module imported either directory, so the four-stage pipeline is unaffected.

## Current project map

The repository now follows a four-stage methodology that keeps declaration, observation,
verification, and interpretation separate:

- Stage 1 declares the intended SRv6/uSID program from the lab definition.
- Stage 2 observes the live lab and records packet and kernel evidence.
- Stage 3 verifies the evidence against the plan and issues the verdict.
- Stage 4 interprets the verified behaviour and writes the characterization report.

The main entrypoint remains [run.sh](../run.sh), and every run is stored under [runs](../runs)
so a later run can be compared with an earlier one without overwriting the previous result.

---

## How to run an experiment now

```bash
./run.sh                                # the uSID lab
./run.sh -t "topology/IPv6 only.yml"    # another variant
./run.sh -n 50                          # 50 probes per journey
```

Everything lands in one directory per run:

```
runs/2026-08-07_001-usid/
  preflight.yaml               is the lab worth observing?   + environment
  observation_plan.yaml        what was declared             (Stage 1)
  evidence/                    what was observed             (Stage 2)
    evidence_package.yaml, 4x *_Evidence.txt, pcaps/ (30 files)
  verification_report.yaml     did they match?               (Stage 3)
  network_program_profile.yaml + characterization_report.md  (Stage 4)
```

Nothing is overwritten between runs, which is what makes two runs comparable. `runs/` is
gitignored; keep a curated copy of any run the thesis cites.

---

## 1. One implementation of the uSID arithmetic

**Was:** four independent NEXT-CSID implementations — `stage1/info_collector.py`,
`stage2/journey_builder.py`, `stage3/plan_loader.py`, `performance/overhead.py`.

**Now:** [`scripts/common/usid.py`](../scripts/common/usid.py). All four import it.

**Why it matters.** Stage 1 uses this arithmetic to declare what a carrier should look like
at each hop; Stage 3 uses it to check what was observed. Two copies could drift, and the
drift would present as a clean PASS — Stage 3 would be confirming its own arithmetic rather
than the router's. `tests/test_usid.py` asserts `walk_carrier` (planning) and `shift_carrier`
(verification) agree across four SID geometries.

**Verified behaviour-preserving:** Stage 1 regenerates a byte-identical plan (modulo the new
`mode` block) and Stage 3 a byte-identical report.

## 2. The `srh_evolution` verification rule

**Was:** Segments Left and the segment list were collected and _summarised_ as counts, never
asserted on.

**Now:** a sixth rule in `stage3/verifier.py`, holding each hop to the contract its own
catalogue entry declares:

| Encoding                         | Contract                                                                                       |
| -------------------------------- | ---------------------------------------------------------------------------------------------- |
| NEXT-CSID (uN, uA)               | Segments Left and the segment list unchanged — the carrier advances in the destination address |
| uncompressed (End, End.X, End.T) | Segments Left decrements by exactly one, and the new destination is the segment it indexes     |
| decapsulation (End.DX*, End.DT*) | no routing header on the exposed inner packet                                                  |
| any                              | routing type 4, Last Entry indexes the list, Segments Left within it                           |

**Why it matters.** This is the observable that distinguishes the two encodings under study,
and the report now records it as evidence:

> `R1: uA — Segments Left held at 0 and the segment list was unchanged, as the compressed
encoding requires`

**Tested to fail, not just to pass.** 16 tests mutate the real evidence: Segments Left moving
on a uSID hop, a rewritten segment list, a header surviving decapsulation, a malformed Last
Entry. One asserts the _same_ observation passes as NEXT-CSID and fails as uncompressed.
Missing evidence yields INCOMPLETE, never FAIL. The uncompressed branch is pinned against
hand-built hops so it is tested before the SRv6 arm first runs, rather than debugged against
its own first result.

## 3. One run, one directory

**Was:** every stage wrote to a fixed path and overwrote the previous run. Two runs could not
coexist, so nothing could be compared.

**Now:** [`run.sh`](../run.sh) chains preflight → Stage 1 → 2 → 3 → 4 into
`runs/<timestamp>-<mode>/`. No stage was refactored: each already accepted the output path it
needed. A Stage 3 FAIL does not stop the pipeline — it is a result, and Stage 4 reports it
and bounds its interpretation accordingly.

## 4. Stage 1 reads all three labs

**Was:** hardcoded to `topology/uSID.yml` and `/deployment/usid/`.

**Two real bugs, not just hardcoded paths:**

- Provisioning scripts were found by a fixed container-side path, so the SRv6 lab's
  `/bash/srv6_bash/` mounts were invisible. Now found by what they are — a `.sh` bind.
- The locator regex _required_ `block-len` and `node-len`, which only uSID configs declare.
  Every uncompressed locator was therefore invisible, and the SRv6 lab classified as plain
  IPv6. Both are now optional; an uncompressed locator is still a locator.

**Now** each variant self-classifies from what its configuration does — never from a filename
or directory — into `environment.mode` of the plan:

```
usid  (NEXT-CSID)    13 of 13 locators declare `behavior usid`, 10 compressed local SIDs
srv6  (uncompressed) 13 locators, no compressed local SID
      ! 13 router(s) declare an SRv6 locator, but no provisioning script installs a
        single local SID; no network program will execute
ipv6                 no locator declared
```

That warning is the empty `deployment/srv6_bash/` problem, now reported automatically.
Where the control plane and data plane disagree, the plan says so rather than resolving it
silently.

## 5. Preflight

**New:** [`scripts/setup/preflight.py`](../scripts/setup/preflight.py) — seven checks in about
30 seconds, before any capture:

| Check            | Question                                                  |
| ---------------- | --------------------------------------------------------- |
| `declared_files` | does every bind exist **and carry content**?              |
| `images`         | are the named images built? (recorded by digest, not tag) |
| `deployment`     | is every declared node running?                           |
| `mode`           | do the control plane and data plane agree?                |
| `adjacencies`    | is IS-IS up on every declared interface?                  |
| `local_sids`     | is every declared SID actually in the kernel?             |
| `policies`       | is every declared steering policy installed?              |

It reads only, and separates a contradiction (FAIL) from a question it could not answer
(WARN). [`scripts/common/environment.py`](../scripts/common/environment.py) records the host
kernel, CPU, image digests, containerlab version, and the FRR version as the _running_ router
reports it — so a reproduction attempt has the boundary conditions stated.

**It found a real problem on its first run** (see below).

---

## Two breaks found while implementing

### The running lab had lost its SRv6 programming

Preflight's first run reported 9 of 12 local SIDs and 1 of 2 policies missing. Confirmed
directly: `R1` held `fcbb:3000:1::/48` only as an IS-IS-learned route, with no `seg6local`
entry on `R1`, `R7`, `R8` or `edge4`. IS-IS was fully converged (52/52 adjacencies), so the
lab looked healthy — any capture taken that day would have produced a broken experiment
silently.

Fixed by re-running the provisioning scripts on all 13 nodes. Preflight now reports all 10
unconditional SIDs and both policies installed. The two remaining absences are `firewall` and
`ids1`, which implement `uN` in nftables rather than as kernel routes; the plan already marked
these `install: conditional`, and preflight now honours that flag and reports them as WARN
with the consequence spelled out — those nodes forward as plain IPv6 transit.

### Stage 2 and Stage 3 were disconnected

Running the pipeline end to end surfaced a pre-existing break in two halves:

1. `evidence_exporter.write_evidence_package()` wrote the four JSON Lines files but **not**
   `evidence_package.yaml` — the only file Stage 3 reads. The committed one under
   `scripts/stage2/evidence/` was a stale artefact from an earlier exporter.
2. `record.srh` carried counts but no `headers` key. The per-destination header grouping had
   been lost in the same refactor, leaving `_srh_signature()` orphaned in the module.

Both restored: `write_package_document()` and `summarise_headers()`. Stage 2 now produces what
Stage 3 consumes, and the SRH rule has the evidence it needs.
`tests/test_evidence_package.py` writes a package the way Stage 2 does and reads it the way
Stage 3 does, so this cannot recur silently.

**A fresh end-to-end run against the live lab now returns PASS on all 12 rules across both
experiments,** including `srh_evolution`.

---

## Known limitation

`stage3/plan_loader.derive_expected_hops()` applies the NEXT-CSID shift to every
carrier-forwarding hop. For uncompressed SRv6 the next destination comes from the SRH segment
list rather than a carrier shift, so this needs an uncompressed branch before the SRv6 arm
produces meaningful _expectations_. The `srh_evolution` rule already handles both encodings.
This is blocked on Part F step 5 (populating `deployment/srv6_bash/`), which needs the segment
lists for the uncompressed policies.

## Next

Part F steps 5, 7–12 stand as written in the review. In order of value:

1. ~~**Step 5** — populate `deployment/srv6_bash/`~~ **done.** `R2/R4/R5/R6/R9.sh` written
   and the empty `R3.sh` filled in, each installing a plain `End` SID for its locator;
   `SRv6_lab.yml` now binds and runs all thirteen. Preflight on the live lab went
   `FAIL → PASS` (13 of 13 locators programmed). `SRv6_lab.yml` was already on
   `frr-usid:10.6.0`. Off-path nodes take `End` rather than `End.X` deliberately: the
   `[Explicit]` segment lists in `edge1.sh`/`edge4.sh` were already decided, and `End`
   leaves the remaining nodes correct under any path rather than pinning one adjacency.
2. ~~**Step 7** — repoint `overhead.py` at the run directory~~ **done.** It now reads
   `runs/<id>/` — the plan for the locator, the evidence package for journeys and
   captures — takes `--run`/`--output-dir`, defaults to the newest run, and writes to
   `<run>/overhead/`. The dead `packet_capture` import is gone.
3. **Step 9** — `configuration_conformance` rule: the declared SIDs against the kernel state
   Stage 2 already collects. Preflight now does this pre-run; this would make it a verdict.
4. **Steps 8, 10–12** — measurement driver, behaviour database, comparison, git hygiene.

---

# Simplification pass, 7 August 2026

An architecture review and de-duplication pass across the whole framework. Five new documents
in `doc/`, one new shared library, and a Stage 1 split. **No behaviour changed**; that is the
central claim of this section and it is checked below.

## New documents

| Document                                                                                               | Covers                                                                                                                                |
| ------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------- |
| [`architecture.md`](architecture.md)                                                                   | every module: inputs, outputs, dependencies, imports; the computed import graph; a 12-item duplication inventory; dead-code inventory |
| [`data_flow.md`](data_flow.md)                                                                         | the end-to-end flow, what each transformation adds, the repeated-information table, and information ownership                         |
| [`stage_audit.md`](archive/stage_audit.md)                                                                     | each stage audited against its one permitted verb                                                                                     |
| [`outputs_review.md`](archive/outputs_review.md)                                                               | every artefact judged on whether it carries new information                                                                           |
| [`research_question_map.md`](research_question_map.md)                                                 | every file mapped to observe / verify / analyze / characterize, plus the methodology figure                                           |
| [`performance_evaluation.md`](archive/performance_evaluation.md)                                               | the Phase 8 framework: seven metrics, the join to the verified program, seven cause-and-effect relationships                          |
| [`why_observation_and_verification_are_separate.md`](why_observation_and_verification_are_separate.md) | promoted out of `scripts/legacy/`; it is one of the better arguments in the repository                                                |

## The shared library

`scripts/common/` grew from two modules to seven. The admission rule is unchanged: a module
belongs here only when two stages must agree on its result.

| Module         | Replaces                                                                   | Why it matters                                                                                                                                                                                           |
| -------------- | -------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `documents.py` | **8** YAML readers, **5** writers, **2** sets of tolerant coercion helpers | a malformed artefact is now reported once, at the boundary that received it, naming the file and the stage that should have produced it                                                                  |
| `sids.py`      | **3** SID-index/longest-prefix implementations                             | **the important one.** Stage 2 uses this to decide which node to instrument; Stage 3 to decide which node _should_ have acted. Disagreement produced an unexplained INCOMPLETE rather than a visible bug |
| `status.py`    | **3** status vocabularies, 2 severity tables, 2 `worst()`                  | Stage 4 no longer re-declares Stage 3's verdict constants — it cannot bound itself by a vocabulary it keeps its own copy of                                                                              |
| `markdown.py`  | 2 hand-built table builders                                                | —                                                                                                                                                                                                        |
| `lab.py`       | **2** container-prefix derivations                                         | preflight's was the better implementation (scans all nodes, survives a truncated state file); it is now the only one                                                                                     |

Each stage keeps its own exception type — `PlanError`, `EvidenceError`, `ReportLoadError` —
because a caller catching "the plan is bad" should not also catch "the evidence is bad". The
shared readers take those types as arguments rather than imposing one.

**Two things deliberately _not_ merged**, because they only look alike:

- `experiment_runner.run_command` raises on failure; `environment._run` returns `None` on any
  failure including a missing binary. Two different error policies, both correct for their
  caller. Merging them would have made environment probing fatal.
- Stage 1's `write_plan` keeps its own dumper: the plan carries zero-padded uSIDs, which the
  shared serialiser would render as integers and a later reader would parse back as the wrong
  address. Only the file writing is shared — which also fixed a latent bug, since it was
  writing without a declared encoding.

## Stage 1 split by responsibility

`info_collector.py` was 1563 lines doing six jobs. Split where the responsibilities actually
divide, not by length:

| Module                     | Lines | Responsibility                      |
| -------------------------- | ----- | ----------------------------------- |
| `stage1/catalogue.py`      | 145   | what the RFC says a behaviour means |
| `stage1/parsers.py`        | 389   | turning declared files into fields  |
| `stage1/info_collector.py` | 1088  | collection, planning, emission      |

The parsers were a clean cut: five of the seven had no internal calls at all, and their only
callers were the five `collect_*` functions. `info_collector` re-exports the moved names, so
`info_collector.parse_frr_config` still resolves for preflight.

**`verifier.py` (1366 L), `journey_builder.py` (806 L) and `resource_monitor.py` (831 L) were
reviewed and deliberately left whole.** Each is long but cohesive — six verification rules,
one journey resolver, one streaming monitor. Splitting them would divide by size, which the
brief explicitly rules out.

## Dead code removed

| What                                        | Disposition                                                                                                                                                                                                                             |
| ------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `scripts/{final,phase1,phase3,legacy}/`     | **deleted** — orphaned bytecode and one stale log; no tracked source in any of them                                                                                                                                                     |
| `scripts/legacy/packet_capture.py` (1060 L) | **moved to `unused/legacy/`** — its only importer was `overhead.py`, whose import path could never resolve it                                                                                                                           |
| `behaviors/*.json`                          | **moved to `unused/behaviors/`** — a stale duplicate catalogue read by nothing. Moved rather than deleted because it still holds `linux_route_type`, `frr_keyword` and verify commands that have not yet been merged into the catalogue |
| unused imports                              | `yaml`, `ipaddress`, `json`, `re` removed from six modules where the refactor orphaned them                                                                                                                                             |

`unused/` is left as the audit trail it was created to be.

## Run identity

`run.sh` now names runs `runs/YYYY-MM-DD_NNN-<mode>` — e.g. `2026-08-07_001-usid`. `NNN` is
the first free number that day, so an interrupted run never silently reuses a directory. The
mode is kept in the name against the brief's bare `YYYY-MM-DD_RunNumber`: choosing two runs to
compare is the commonest reason to read the directory list, and the alternative is opening
each plan to find out which arm it was.

## How this was checked

The claim is that nothing changed except structure. Two independent checks:

1. **The test suite.** 79 tests, no lab required. 78 pass. The one failure is
   `test_the_unprovisioned_srv6_lab_is_reported`, and it is **not** caused by this work — see
   below.
2. **Byte-identical artefacts.** Every stage was re-run against the committed run
   `runs/2026-08-07T08-17-43Z-usid/` and its output compared to the artefact already there:

   | Artefact                       | Result                                    |
   | ------------------------------ | ----------------------------------------- |
   | `observation_plan.yaml`        | byte-identical                            |
   | `verification_report.yaml`     | identical modulo the generation timestamp |
   | `network_program_profile.yaml` | identical modulo the generation timestamp |
   | `characterization_report.md`   | identical modulo the generation timestamp |

   This was re-run after each of the four refactor steps, not only at the end.

## One test now fails, for a reason outside this work

`test_the_unprovisioned_srv6_lab_is_reported` asserts that the SRv6 lab reports
_"no provisioning script installs a single local SID"_. During this session
`deployment/srv6_bash/` was populated — `R1.sh`, `R7.sh`, `R8.sh`, `edge1.sh` and `edge4.sh`
were written at 11:13–11:14, while the refactor was in progress. `R1.sh` now installs
`action End.X` and `edge1.sh` `End.DX6`, so Stage 1 correctly reports two uncompressed local
SIDs and no longer raises the all-or-nothing inconsistency.

**Stage 1's new answer is the right one.** The test encodes a premise that has just stopped
being true. It was left alone rather than rewritten, because the decision belongs to whoever
is populating that directory. Two options:

1. Update the test to assert the lab is now _partially_ provisioned, and
2. consider extending `derive_mode` to flag partial provisioning — `R3.sh`, `ids1.sh` and
   `FW1.sh` are still empty, so the SRv6 arm will deploy with three nodes that cannot act on
   the locators the IGP advertises. That is the same class of silent failure the existing
   inconsistency check was written to catch, and it is currently unreported.

## Findings recorded but not acted on

Each needs a decision rather than a refactor; all are written up in the documents above.

| #   | Finding                                                                                                                                                                                                                                                  | Where                                                    |
| --- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------- |
| V1  | The expected hop chain is derived **twice** — by Stage 2 into the evidence, and again by Stage 3. `verify_path` compares the two and reports **FAIL** when they differ, so a disagreement between two framework modules is reported as a network failure | [`data_flow.md`](data_flow.md)                           |
| V2  | Environment identity (kernel, image digest, FRR version) lives only in `preflight.yaml` and is lost with `--skip-preflight`. A comparison across runs needs it                                                                                           | [`data_flow.md`](data_flow.md)                           |
| V3  | `segment_list` is renamed to `segments` in the evidence package — a trap for anything joining the artefacts                                                                                                                                              | [`data_flow.md`](data_flow.md)                           |
| V5  | `scripts/reporting/` builds a **second characterization** from Stage 2 evidence without reading Stage 3's verdicts. Two artefacts from one run can disagree, and the unverified one looks most like a result                                             | [`outputs_review.md`](archive/outputs_review.md)                 |
| —   | ~~`overhead.py` remains broken~~ **fixed 7 Aug 2026.** It now reads a run directory (`--run`, defaulting to the newest under `runs/`) and writes `<run>/overhead/`. Verified against `runs/2026-08-07_002-usid`: 774 observations, 20 correlated packets, and a 118 → 182 byte encapsulation, i.e. **64 bytes** of uSID header overhead | [`performance_evaluation.md`](archive/performance_evaluation.md) |
| —   | `apply_fiber_model.py` shapes only the uSID lab, so latency and throughput are **not comparable across modes** until it is extended                                                                                                                      | [`performance_evaluation.md`](archive/performance_evaluation.md) |

---

# Roadmap extension: Phases 9 and 10, 7 August 2026

Two phases added between the methodology and the comparison, on the principle:

> **Observe independently, verify independently, analyze independently, characterize
> independently, and only then compare.**

| Document                                             | Covers                                                                |
| ---------------------------------------------------- | --------------------------------------------------------------------- |
| [`case_studies.md`](archive/case_studies.md)                 | Phase 9, Tasks 23–26 — three independent case studies                 |
| [`comparative_analysis.md`](archive/comparative_analysis.md) | Phase 10, Tasks 27–30 — comparison, only after all three are complete |

## One structural consequence

**Phase 8 stops being a serial phase and becomes a capability.** Task 24 places performance
evaluation _inside_ each case study's workflow, which is the right reading: a performance
number belongs to the case study that produced it. So the roadmap is now:

```
Phases 1–7  build the methodology              (one framework)
Phase 8     define how performance is measured (one capability)
Phase 9     run the whole thing three times    (three case studies)
Phase 10    compare the three                  (one analysis)
```

The methodology figure in [`research_question_map.md`](research_question_map.md) was redrawn
accordingly.

## Two blockers found by testing the framework against Phase 9's question

Both were found by running Stage 1 against all three topologies, not by reading the code.

### 1. The artefacts do not carry their technology

Only `observation_plan.yaml` records the mode. `evidence_package.yaml`,
`verification_report.yaml` and `network_program_profile.yaml` carry **no technology
identifier at all** — three verification reports from the three arms are indistinguishable by
content, and can be told apart only by the directory they sit in.

This defeats Task 23's stated goal directly, and Phase 10 cannot tell its inputs apart. The
fix is small and purely additive: copy `run_id` and `mode` from the plan into the Stage 2, 3
and 4 provenance headers. Stage 1 owns the fact; the later stages copy it and never re-derive
it.

**Not applied** — it changes three artefact schemas, and that is your call. It is the single
highest-value prerequisite for both new phases.

### 2. The IPv6 case study cannot run the workflow

Stage 1 against each topology:

| Case study | Experiments | Policies | Nodes with local SIDs |
| ---------- | ----------: | -------: | --------------------: |
| uSID       |           2 |        2 |                    12 |
| SRv6       |           2 |        2 |                     6 |
| **IPv6**   |       **0** |    **0** |                 **0** |

The workflow is driven by declared SRv6 policies. IPv6 declares none, so Stage 1 emits no
experiments and Stages 2–4 have nothing to do. **Task 24's "identical workflow" is not
achievable for Case Study 1 as the framework stands.**

Recommended: have Stage 1 synthesise a native-forwarding experiment for `mode: ipv6` from the
hosts and the shortest path. That also requires a fourth verdict — on an IPv6 baseline
`srh_evolution` is **not applicable**, not _undecided_, and reporting it as `INCOMPLETE` would
make a correct baseline look under-observed. Both options are set out in
[`case_studies.md`](archive/case_studies.md).

## One earlier recommendation withdrawn

[`outputs_review.md`](archive/outputs_review.md) recommended demoting `scripts/reporting/`. Task 26
requires each case study report to open with a Control Plane Analysis and a Data Plane
Analysis — which is exactly what `build_control_plane()` and `build_data_plane()` already
produce. **That recommendation is withdrawn for three of the four reports.**

The fourth stands: `build_characterization()` must not supply the report's Behaviour
Characterization section, because it characterizes from Stage 2 evidence without reading
Stage 3's verdicts. That section must come from Stage 4, or a case study report will contain
two characterizations that can disagree.

## Repeat execution — measured cost

From the existing run: **1.5 MB per run**, 30 captures, 2 experiments.

|                                 | Per run  | 20 runs × 3 modes |
| ------------------------------- | -------- | ----------------- |
| Disk                            | 1.5 MB   | ~90 MB            |
| Verification only               | ~1–2 min | ~1–2 h            |
| With the full performance sweep | ~6–8 min | ~6–8 h            |

**Recommend decoupling the two repeat counts**: 20 cheap verification runs to demonstrate
reproducibility, 5–10 expensive performance runs. And keep the two kinds of repeat statistic
apart — verdicts should be _identical_ across runs (any variation is a methodology defect,
not a property of the technology), whereas performance metrics are legitimately variable and
must be reported with their dispersion.
