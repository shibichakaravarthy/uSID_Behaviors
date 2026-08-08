# Alignment with the Research Question

Tasks 18 and 19.

> **RQ.** How can a reproducible experimental methodology be developed to systematically
> **observe**, **verify**, **analyze**, and **compare** the execution of SRv6 and uSID network
> programming behaviours in emulated FRRouting and Containerlab environments?

Five load-bearing words: **reproducible**, **observe**, **verify**, **analyze**, **compare**.
Task 18 maps every file to them. Task 19 draws the methodology.

---

## Task 18 — File-to-RQ map

Columns: **Obs**erve, **Ver**ify, **Ana**lyze, **Cha**racterize. `·` = does not contribute,
`○` = supports indirectly, `●` = directly implements.

### The laboratory (the object of study, not the method)

| File | Obs | Ver | Ana | Cha | Keep? | Action |
|---|:--:|:--:|:--:|:--:|---|---|
| `topology/uSID.yml` | ● | ○ | ○ | · | **keep** | the uSID arm |
| `topology/SRv6_lab.yml` | ● | ○ | ○ | · | **keep** | the uncompressed arm — **being provisioned now** |
| `topology/IPv6 only.yml` | ● | ○ | ○ | · | **keep** | the baseline arm |
| `topology/apply_fiber_model.py` | ○ | · | ● | · | **keep** | makes latency defensible; **extend to all three labs** |
| `topology/*.annotations.json` | · | · | · | · | keep | editor metadata; harmless |
| `topology/clab-*/` | ○ | · | · | · | **keep, untrack** | runtime state; `topology-data.json` is read by `common/lab.py` |
| `configs/{uSID,SRv6,Ipv6}/*.conf` (45) | ● | ○ | · | · | **keep** | the control plane of each arm |
| `deployment/usid/*.sh` (13) | ● | ○ | · | · | **keep** | the uSID data-plane program |
| `deployment/srv6_bash/*.sh` (8) | ● | ○ | · | · | **keep** | the uncompressed program; 3 of 8 still empty |
| `deployment/nftables/`, `suricata/` | ○ | · | · | · | **keep** | the SFC service nodes |
| `docker/frr-usid/Dockerfile` + patch | ○ | ● | · | · | **keep** | the patch is *why* declared SIDs are observable |

### The framework — the spine

| File | Obs | Ver | Ana | Cha | Keep? | Action |
|---|:--:|:--:|:--:|:--:|---|---|
| `run.sh` | ● | ● | ● | ● | **keep** | the reproducibility entry point |
| `scripts/setup/preflight.py` | ● | ● | · | · | **keep** | **propagate its environment block into Stage 3** |
| `scripts/stage1/info_collector.py` | ● | ○ | · | · | **keep** | consider splitting (Task 13) |
| `scripts/stage1/behaviour_catalogue.yaml` | ○ | ● | ○ | ● | **keep** | the best asset in the repository |
| `scripts/stage1/observation_plan.yaml` | · | · | · | · | **keep as fixture** | move to `tests/fixtures/` |
| `scripts/stage1/program_graph.py` | ○ | · | · | ○ | keep (optional) | a picture of the plan |
| `scripts/stage2/observer.py` | ● | · | · | · | **keep** | |
| `scripts/stage2/journey_builder.py` | ● | ○ | · | · | **keep** | rename `planned_execution_path` (V1) |
| `scripts/stage2/experiment_runner.py` | ● | · | · | · | **keep** | |
| `scripts/stage2/evidence_collector.py` | ● | · | · | · | **keep** | |
| `scripts/stage2/kernel_collector.py` | ● | · | · | · | **keep** | break the import cycle with the exporter |
| `scripts/stage2/evidence_exporter.py` | ● | · | · | · | **keep** | merge `Capture_Metadata.txt` in |
| `scripts/stage2/evidence/` | · | · | · | · | **keep as fixture** | move to `tests/fixtures/`; untrack the 30 pcaps |
| `scripts/stage3/verifier.py` | · | ● | · | · | **keep** | add the WARNING tier |
| `scripts/stage3/plan_loader.py` | · | ● | · | · | **keep** | needs the uncompressed branch |
| `scripts/stage3/evidence_loader.py` | · | ● | · | · | **keep** | |
| `scripts/stage3/verification_exporter.py` | · | ● | · | · | **keep** | carry the environment block |
| `scripts/stage4/main.py` | · | · | ● | ● | **keep** | |
| `scripts/stage4/report_loader.py` | · | ○ | ● | ● | **keep** | |
| `scripts/stage4/plan_loader.py` | · | · | ● | ● | **keep** | |
| `scripts/stage4/interpreter.py` | · | · | ● | ● | **keep** | |
| `scripts/stage4/behaviour_registry.{py,yaml}` | · | · | ● | ● | **keep** | enrich with concrete header deltas |
| `scripts/stage4/profile_exporter.py` | · | · | ● | ● | **keep** | |
| `scripts/stage4/samples/` | · | · | · | · | **move** | → `tests/fixtures/` |

### The framework — shared and supporting

| File | Obs | Ver | Ana | Cha | Keep? | Action |
|---|:--:|:--:|:--:|:--:|---|---|
| `scripts/common/usid.py` | ○ | ● | ● | · | **keep** | the single NEXT-CSID implementation |
| `scripts/common/documents.py` | ● | ● | ● | ● | **keep** | new (Task 2) |
| `scripts/common/sids.py` | ● | ● | · | · | **keep** | new (Task 2) — closes the D3 hazard |
| `scripts/common/status.py` | · | ● | · | ● | **keep** | new (Task 2) |
| `scripts/common/markdown.py` | · | · | · | ● | **keep** | new (Task 2) |
| `scripts/common/lab.py` | ● | ● | · | · | **keep** | new (Task 12) |
| `scripts/common/environment.py` | ○ | ● | ● | · | **keep** | reproducibility |
| `scripts/tests/*` (6) | ○ | ● | · | · | **keep** | the safety net; **add Stage 4 coverage** |

### Performance (Phase 8 — parallel, not part of the observation methodology)

| File | Obs | Ver | Ana | Cha | Keep? | Action |
|---|:--:|:--:|:--:|:--:|---|---|
| `scripts/performance/Execution graph.py` | · | ○ | ○ | ● | **keep** | correctly sourced from Stage 3 |
| `scripts/performance/resource_monitor.py` | · | · | ● | · | **keep** | parameterise; join to a run |
| `scripts/performance/Throughput.py` | · | · | ● | · | **keep** | parameterise; join to a run |
| `scripts/performance/Delay.py` | · | · | ● | · | **keep** | parameterise; join to a run |
| `scripts/performance/overhead.py` | · | · | ● | · | **keep — FIX** | **broken**; the headline uSID metric |
| `scripts/performance/Throughput/*.json` (9) | · | · | ○ | · | **move** | results in the source tree → a run directory |

### Contributes to none of the four

| File | Verdict |
|---|---|
| `scripts/reporting/` (3 modules, 1309 L) | reformats; its Characterization Summary is an **unverified second opinion** → retire that report, demote the rest to `scripts/export/` ([`outputs_review.md`](archive/outputs_review.md)) |
| `unused/**` | already quarantined — **leave** as the audit trail |
| `scripts/{final,phase1,phase3,legacy}/` | orphaned bytecode and a stale log — **removed** (Task 14) |
| `behaviors/*.json` | stale duplicate catalogue — **moved to `unused/`** (Task 14) |

**Result: every file in the live tree now contributes to at least one RQ verb, except
`scripts/reporting/`**, whose disposition is a thesis-scope decision left to you.

---

## Task 19 — The complete methodology

```
                        ┌───────────────────────────────┐
                        │  LABORATORY  (three arms)     │
                        │  uSID  ·  SRv6  ·  IPv6       │
                        │  same topology, same configs, │
                        │  differing only in the        │
                        │  network program              │
                        └───────────────┬───────────────┘
                                        │ declared state only
                                        ▼
              ╔═════════════════════════════════════════════════╗
              ║ STAGE 1 — DECLARE THE NETWORK PROGRAM           ║
              ║ classify the mode from what the config *does*   ║
              ║ derive the expected carrier walk and the path   ║
              ║ synthesise experiments and observation roles    ║
              ╚═══════════════════════┬═════════════════════════╝
                                      │ observation_plan.yaml
                                      ▼
              ╔═════════════════════════════════════════════════╗
              ║ PREFLIGHT — QUALIFY THE ENVIRONMENT             ║
              ║ is every declared SID actually installed?       ║
              ║ record kernel, image digest, FRR version        ║
              ║        ── a lab that is not programmed as       ║
              ║           declared is not worth observing ──    ║
              ╚═══════════════════════┬═════════════════════════╝
                                      │ preflight.yaml   (gate)
                                      ▼
              ╔═════════════════════════════════════════════════╗
              ║ STAGE 2 — EXECUTE AND OBSERVE                   ║
              ║ generate ICMPv6 probes along each journey       ║
              ║ capture at BOTH ends of every link              ║
              ║ read each node's own forwarding state           ║
              ║           ── reaches no verdict ──              ║
              ╚═══════════════════════┬═════════════════════════╝
                                      │ evidence_package.yaml + pcaps/
                                      ▼
              ╔═════════════════════════════════════════════════╗
              ║ STAGE 3 — VERIFY EXECUTION                      ║
              ║ path · destination_address · srh_evolution ·    ║
              ║ behaviour_execution · observation_coverage ·    ║
              ║ evidence_completeness                           ║
              ║   PASS  evidence supports the plan              ║
              ║   FAIL  evidence contradicts the plan           ║
              ║   INCOMPLETE  the evidence was never collected  ║
              ║      ── the only comparison boundary ──         ║
              ╚═══════════════════════┬═════════════════════════╝
                                      │ verification_report.yaml
                                      ▼
              ╔═════════════════════════════════════════════════╗
              ║ STAGE 4 — ANALYZE AND CHARACTERIZE              ║
              ║ attach RFC 8986 / RFC 9800 meaning              ║
              ║ describe the packet evolution actually observed ║
              ║ name the network function realised              ║
              ║  ── asserts nothing Stage 3 did not PASS ──     ║
              ╚═══════════════════════┬═════════════════════════╝
                                      │ network_program_profile.yaml
                                      │ characterization_report.md
                                      ▼
              ╔═════════════════════════════════════════════════╗
              ║ EXPERIMENTAL PERFORMANCE EVALUATION  (Phase 8)  ║
              ║ delay · throughput · packet & SRH overhead ·    ║
              ║ CPU · memory · router resource consumption      ║
              ║  joined to the *verified* program that caused   ║
              ║  them, never reported as isolated metrics       ║
              ╚═══════════════════════┬═════════════════════════╝
                                      │ performance/*.csv|json + figures/
                                      ▼
              ╔═════════════════════════════════════════════════╗
              ║ CASE STUDY REPORT                               ║
              ║ six sections — and no comparison                ║
              ╚═════════════════════════════════════════════════╝

   Every arrow is a FILE. Every stage re-runs from the artefacts of the one before it.
   Only PREFLIGHT and STAGE 2 require a running laboratory.
```

### The whole workflow above runs three times (Phase 9)

Everything from *deploy* to *case study report* is **one case study**. It is executed once per
technology, in isolation, and only then are the three brought together:

```
  ┌────────────────┐   ┌────────────────┐   ┌────────────────┐
  │ CASE STUDY 1   │   │ CASE STUDY 2   │   │ CASE STUDY 3   │
  │ IPv6           │   │ SRv6           │   │ SRv6 uSID      │
  │ (baseline)     │   │ (uncompressed) │   │ (NEXT-CSID)    │
  │                │   │                │   │                │
  │ deploy         │   │ deploy         │   │ deploy         │
  │ preflight      │   │ preflight      │   │ preflight      │
  │ Stage 1→4      │   │ Stage 1→4      │   │ Stage 1→4      │
  │ performance    │   │ performance    │   │ performance    │
  │ × n runs       │   │ × n runs       │   │ × n runs       │
  └───────┬────────┘   └───────┬────────┘   └───────┬────────┘
          │                    │                    │
          └────────────────────┼────────────────────┘
                               ▼
              ╔═════════════════════════════════════════════════╗
              ║ PHASE 10 — COMPARATIVE ANALYSIS                 ║
              ║ begins only after all three are complete        ║
              ║ reads finished artefacts; re-verifies nothing   ║
              ║ control plane · data plane · behaviour ·        ║
              ║ packet structure · performance                  ║
              ╚═══════════════════════┬═════════════════════════╝
                                      ▼
              ╔═════════════════════════════════════════════════╗
              ║ DISCUSSION                                      ║
              ║ what compression costs, what it saves, and      ║
              ║ under which conditions the result holds         ║
              ╚═════════════════════════════════════════════════╝
```

> **The guiding principle.** *Observe independently, verify independently, analyze
> independently, characterize independently, and only then compare.*
>
> This is why comparison is last rather than first. Each technology is studied as a
> self-contained experiment, so no observation of one can be shaped by expectations formed
> from another — and the comparison, when it comes, is a join over finished results rather
> than a new experiment.

See [`case_studies.md`](archive/case_studies.md) (Phase 9) and
[`comparative_analysis.md`](archive/comparative_analysis.md) (Phase 10).

### Scorecard

| RQ verb | State | What still blocks it |
|---|---|---|
| **Reproducible** | **strong** | run directory, preflight, environment capture, one entry point all exist. Remaining: carry the environment block past preflight |
| **Observe** | **strong** | complete; nothing missing from the field set |
| **Verify** | **strong** | six rules including `srh_evolution`. Remaining: WARNING tier; uncompressed branch in `derive_expected_hops` |
| **Analyze** | **partial** | qualitative done; quantitative measured but **not joined** to a run — `overhead.py` is broken |
| **Compare** | **partial → improving** | the SRv6 arm is being provisioned now; no module yet reads two runs |

Two of the three gaps the earlier review identified are closed. What remains is **analyze**
(join performance to the run) and **compare** (a reader of two runs) — which is what Phase 8
is for.
