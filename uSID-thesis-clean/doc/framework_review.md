# SRv6 / uSID Observation Framework — Review and Improvement Plan

**Role of this document:** supervisor-level review of the existing framework, followed by a
staged improvement plan. Every proposal names the existing file it reuses and the part of the
research question it serves.

> **Status, 7 August 2026.** Steps 1, 2, 3, 4 and 6 of Part F are implemented; see
> [`doc/implementation_log.md`](implementation_log.md) for what changed and how it was
> verified. Two breaks found while implementing are also fixed there: Stage 2 had stopped
> writing the `evidence_package.yaml` that Stage 3 requires, and had stopped summarising
> routing headers. The rest of Part F stands as written.

**Research question.** *How can a reproducible experimental methodology be developed to
systematically observe, verify, analyze, and compare the execution of SRv6 and uSID network
programming behaviours in emulated FRRouting and Containerlab environments?*

The five load-bearing words are **reproducible**, **observe**, **verify**, **analyze**,
**compare**. The review below scores the framework against each.

**Review coverage.** Every tracked file was inspected. Orchestrators and data files were read
in full; the large modules (`info_collector.py`, `verifier.py`, `journey_builder.py`,
`report_sections.py`, `resource_monitor.py`, `Throughput.py`) were read by header, constant
block and function inventory rather than line by line. Findings marked "confirmed" were
checked directly against the file.

---

## Part A — File-by-file analysis

### A.1 Laboratory definition

| File | Purpose | Inputs | Outputs |
|---|---|---|---|
| `topology/uSID.yml` (801 L) | Containerlab definition of the 23-node uSID lab | — | Running `clab-uSID-lab-*` containers |
| `topology/SRv6_lab.yml` (467 L) | Same topology, uncompressed SRv6 | — | `clab-srv6-lab-*` |
| `topology/IPv6 only.yml` (727 L) | Same topology, native IPv6 baseline | — | `clab-IPv6-lab-*` |
| `topology/apply_fiber_model.py` (595 L) | Applies physically-derived netem delay/jitter/loss per link | `fiber_model:` section of `uSID.yml` | `tc qdisc` state in containers |
| `topology/clab-*/` | Containerlab runtime state (inventories, TLS CA, `topology-data.json`) | generated | read by `experiment_runner.derive_lab_prefix()` |

**Strengths.** Three variants of *the same* topology already exist — the comparison substrate
is there. `apply_fiber_model.py` is unusually good: distance tiers are derived from
4.9 µs/km, bridges are detected from the topology rather than hardcoded, and there is a
kernel netem preflight. That script alone makes latency results defensible.

**Weaknesses / missing (confirmed).**
- `deployment/srv6_bash/*.sh` are **all zero bytes** (`R1.sh`, `R3.sh`, `R8.sh`, `edge1.sh`,
  `edge4.sh`, `ids1.sh` = 0 B; `FW1.sh` = 1 B). The SRv6 variant therefore installs **no
  local SIDs and no steering policy**. `SRv6_lab.yml` deploys, IS-IS converges, and nothing
  SRv6 happens. The uncompressed arm of the comparison does not currently exist.
- `SRv6_lab.yml` uses a different image (`shibi/frr:10.6-thesis`) and binds
  `.../frr.conf` directly, whereas `uSID.yml` and `IPv6 only.yml` use `frr-usid:10.6.0` with
  `frr.conf.src` + `docker-start`. Two variants of a controlled comparison run on different
  router software — a confound.
- `apply_fiber_model.py` reads its model only from `uSID.yml`, so the other two labs run at
  wire speed. Latency and throughput are not comparable across modes today.
- Node sets differ slightly (`SRv6_lab.yml` has no `ce1`/`ce2` block visible at the same
  indices; `IPv6 only.yml` has no provisioning binds). Comparability must be asserted, not
  assumed.

**Relationships.** `uSID.yml` is read by `stage1/info_collector.py`; `topology-data.json` is
read by `stage2/experiment_runner.py`; the other two topologies are read by nothing.

---

### A.2 Control-plane configuration

| Directory | Purpose | Notes |
|---|---|---|
| `configs/uSID/*.conf` (15 nodes + `daemons`) | FRR IS-IS + `segment-routing srv6` with `behavior usid`, `block-len 32 node-len 16` | The uSID arm |
| `configs/SRv6/*.conf` | Same, locator `fc00:2000:x::/48`, **no** `behavior usid`, no block/node-len | The uncompressed arm |
| `configs/Ipv6/*.conf` | IS-IS only, no `segment-routing` stanza | The baseline arm |
| `deployment/usid/*.sh` (13 files) | `ip -6 route ... encap seg6local action End/End.X flavors next-csid` and `encap seg6 mode encap segs ...` | Data-plane program, hand-written |
| `deployment/srv6_bash/*.sh` | *(empty — see A.1)* | |
| `deployment/nftables/`, `deployment/suricata/`, `deployment/docker/` | Firewall and IDS service nodes for the SFC scenario | Not touched by any stage script |

**Strengths.** The three config sets are genuinely parallel — same interfaces, same addresses,
same IS-IS NETs. That is exactly the discipline a controlled comparison needs, and it was
clearly deliberate. The uSID deployment scripts carry structured comments
(`# [Explicit]`, `# Path:`, `# uSID:`) which `info_collector.parse_policy_script()` parses
into policy metadata — a neat, low-tech way to keep intent next to configuration.

**Weaknesses / missing.**
- The provisioning scripts are the *real* network program, yet they are unversioned prose:
  commented-out alternatives (`#[BASIC]` path in `edge1.sh`) sit next to live commands. Which
  program was actually in force during a given capture is recoverable only by reading the
  file at that commit.
- No post-deploy assertion that the kernel accepted what the script asked for. A typo in an
  `ip -6 route add` fails silently at container start; the first symptom is a Stage 3 FAIL
  hundreds of steps later.
- `configs/SRv6/` declares a locator but nothing installs `End`/`End.X` SIDs for it (A.1).

---

### A.3 Router image

| File | Purpose |
|---|---|
| `docker/frr-usid/Dockerfile` | 3-stage Alpine build: libyang 2.1.128 → FRR 10.6.0 (+ thesis patch) → runtime |
| `docker/frr-usid/patches/0001-isisd-no-srv6-sid-kernel-install.patch` | Suppresses FRR's automatic kernel SID install so the SIDs under study are the ones the researcher declared |
| `docker/frr-usid/build.sh`, `docker-start` | Build wrapper, watchfrr entrypoint |

**Strengths.** This is a research-grade contribution in its own right: pinned versions, a
documented patch, and a clear methodological reason for the patch (the framework must observe
*declared* SIDs, not IGP-auto-installed ones). `info_collector.parse_dockerfile()` extracts
the FRR branch, extra-version and patch list into the plan, so the image is part of the
provenance record.

**Missing.** The *built image digest* is never recorded at run time — only the Dockerfile's
declared version. Two runs six weeks apart can differ (Alpine 3.22 package drift, FRR git tag
re-cut) with no trace in the evidence.

---

### A.4 Stage 1 — Information collection

| File | Purpose | Inputs | Outputs |
|---|---|---|---|
| `scripts/stage1/info_collector.py` (1423 L) | Parse declared configuration into one plan; derive experiments | `topology/uSID.yml`, `configs/uSID/*.conf`, `deployment/usid/*.sh`, `docker/frr-usid/Dockerfile`, `behaviour_catalogue.yaml` | `observation_plan.yaml` |
| `scripts/stage1/behaviour_catalogue.yaml` (1560 L) | RFC 8986 + RFC 9800 reference data for every endpoint/headend behaviour and flavor | — | consumed by stages 1–4 |
| `scripts/stage1/observation_plan.yaml` (1008 L) | The declared-state artefact: topology, routing, localsids, policies, hosts, image, catalogue subset, experiments | generated | consumed by stages 2, 3, 4 |
| `scripts/stage1/program_graph.py` (282 L) | Draws the per-experiment node/behaviour program | `observation_plan.yaml` | `output/program_graph.png` |

**Strengths.** The strongest part of the framework. `info_collector.py` reads *only* declared
state and says so in the output header ("no running lab was read"). It computes the expected
uSID carrier walk (`walk_usid_carrier`), matches SIDs to nodes (`match_localsid`), derives the
shortest path (`shortest_path`), and emits experiments with declared behaviours and
observation points. `behaviour_catalogue.yaml` is the single best asset in the repository:
every RFC 8986 behaviour, every RFC 9800 NEXT-CSID and REPLACE-CSID form, IANA codepoints
including flavor combinations, SID-structure fields, and a terminology section — with an
explicit note that section numbers were read from the published RFC texts.

**Weaknesses / missing.**
- **Single-mode lock-in (confirmed):** `info_collector.py:22` hardcodes
  `TOPOLOGY_FILE = .../topology/uSID.yml` and line 27 hardcodes
  `PROVISIONING_MARKER = "/deployment/usid/"`. The config directory is derived from the
  topology's binds, so pointing it at another topology is *almost* free — but the
  provisioning marker and the default path block it. **Stage 1 cannot currently produce a
  plan for the SRv6 or IPv6 lab.** This is the single largest gap against the research
  question.
- The plan has no *identity*: no run id, no git commit, no timestamp of the source tree, no
  mode field. Two plans are indistinguishable except by content.
- 1423 lines in one module mixing parsing, graph search and experiment synthesis. Not urgent,
  but the uSID arithmetic inside it is duplicated elsewhere (see A.9).

---

### A.5 Stage 2 — Observation

| File | Purpose | Inputs | Outputs |
|---|---|---|---|
| `observer.py` (200 L) | Stage controller: plan → journeys → capture → traffic → collect → export | `observation_plan.yaml` | exit code, summary |
| `journey_builder.py` (857 L) | Resolves each experiment into hops, capture points, mandatory vs alternative points, traffic job | plan | `Journey` objects |
| `experiment_runner.py` (210 L) | Container checks, lab-prefix derivation, ICMPv6 traffic generation | `topology-data.json`, docker | `TrafficResult` counts |
| `evidence_collector.py` (590 L) | tcpdump sidecars (`nicolaka/netshoot`), BPF filter, **hand-written PCAP + IPv6 + SRH parser** | live lab | `pcaps/*.pcap`, parsed observations |
| `kernel_collector.py` (652 L) | Asks every SR node for `ip -6 route/rule/nexthop/sr tunsrc/sr hmac` and parses seg6local keywords | live lab | `KernelStateRecord`s |
| `evidence_exporter.py` (354 L) | Writes the evidence package + four JSON Lines files | records | `evidence_package.yaml`, `Packet_Evidence.txt`, `SRv6_Evidence.txt`, `Kernel_Evidence.txt`, `Capture_Metadata.txt` |

**Strengths.** Excellent discipline: Stage 2 *never* reaches a verdict, and the code says so
in three separate places. Both ends of every link are captured, so a transmission is witnessed
twice. The evidence records are self-describing (capture tool, exact BPF filter, PCAP
timestamp resolution, `observation_boundary` strings). The kernel collector's comment
explaining why it uses `ip nexthop show` rather than `ip -6 nexthop show` (nexthop *groups*
carry no family, so `-6` hides exactly the groups routes point at) is the kind of reasoning a
thesis appendix wants. The BPF filter deliberately excludes ND/RA (ICMPv6 133–136) so the
evidence is data-plane only.

**What is already collected — checked against the requested observation list:**

| Requested | Collected? | Where |
|---|---|---|
| Packet path | yes | capture point per packet, both link ends |
| IPv6 header | yes | full: src, dst, hop limit, flow label, traffic class, payload len, next header, raw hex |
| SRH | yes | `srh_present`, `routing_type`, `hdr_ext_len`, `flags`, `tag`, `last_entry`, `sid_list` |
| Active SID | yes | `active_sid` in `SRv6_Evidence.txt` |
| Segments Left | yes | `segments_left` |
| Destination address | yes | per packet |
| Executed behaviour | **inferred, not observed** | derived in Stage 3 from DA transitions |
| Routing decision | yes | kernel FIB / localsid table per node |
| Packet timestamps | yes | `capture_timestamp`, microsecond or nanosecond per PCAP magic |

So the observation layer already meets the brief. That is worth stating plainly: **nothing
needs to be added to Stage 2's field set.**

**Weaknesses / missing.**
- Outputs are written to a **fixed** directory (`scripts/stage2/evidence/`) and overwrite the
  previous run. There is no run identity, so two runs cannot coexist — which is precisely
  what comparison requires.
- Modules import each other bare (`import evidence_collector`), so every stage must be run
  from inside its own directory. Fragile and undocumented.
- 30 `.pcap` files (and the whole `.venv`) are committed to git — see A.10.
- No environment capture at run time: kernel version, `uname -r`, FRR version as *reported by
  the running container*, containerlab version, host CPU/RAM, netem state. All of this is
  cheap to collect and is what makes a reproduction attempt succeed or fail.

---

### A.6 Stage 3 — Verification

| File | Purpose | Inputs | Outputs |
|---|---|---|---|
| `verifier.py` (1043 L) | Five rules, worst-of aggregation, per-experiment and overall status | plan + evidence | `ExperimentVerification`s |
| `plan_loader.py` (608 L) | Reads the plan into expected hops; owns `shift_carrier`, `active_usid`, `in_block`, `normalize` | `observation_plan.yaml` | `PlanModel` |
| `evidence_loader.py` (436 L) | Reads the evidence package; tolerant key sets so a differently-named field still loads | `evidence_package.yaml` | `EvidenceModel` |
| `verification_exporter.py` (131 L) | Writes the report | verifications | `verification_report.yaml` (859 L) |

**Rules implemented:** `path`, `destination_address`, `behaviour_execution`,
`observation_coverage`, `evidence_completeness`. Verdicts: `PASS` / `FAIL` / `INCOMPLETE`,
aggregated worst-first.

**Strengths.** This is the methodological core and it is done well. The distinction between
`FAIL` (evidence contradicts the plan) and `INCOMPLETE` (the evidence needed to decide was not
collected) is exactly right and is stated in the report header. Every rule carries a
human-readable `reason` *and* the evidence it read, so a verdict traces back to a named
capture point. The `destination_address` rule verifies that the DA leaving a node is the
NEXT-CSID shift of the DA entering it — a genuine protocol-level assertion, not a string
match. Per-leg transitions record `observed_at_source`, `observed_at_destination` and
`underlay_points`.

**Weaknesses / missing.**
- **No SRH rule and no Segments Left rule.** Both fields are collected and both are
  *summarised* by `_carried_summary()` (`verifier.py:732`) as counts — packets examined,
  packets carrying an SRH, distinct routing headers — but nothing asserts that they evolved
  correctly. For uSID this is the most interesting invariant in the whole experiment:
  **SL stays 0 while the DA shifts**, which is exactly what distinguishes NEXT-CSID from
  classic SRv6 SL-decrement. Adding it is a small change with a large thesis payoff.
- The vocabulary is `PASS / FAIL / INCOMPLETE`; the brief asks for `PASS / WARNING / FAIL`.
  `INCOMPLETE` is the better word and should be kept — but a genuine `WARNING` tier is
  missing: *observed, correct, but not as declared* (e.g. ECMP took the other equal-cost leg,
  or short reply count). Today those collapse into PASS or FAIL.
- No configuration-correctness rule. The brief's "verify configuration is correct" is not
  covered anywhere: Stage 1 trusts the config, Stage 3 verifies packets. Nothing checks that
  the kernel state Stage 2 collected actually *matches* the declared local SIDs — even though
  both documents are already in hand.
- `verification_report.yaml` is written to a fixed path and overwritten.

---

### A.7 Stage 4 — Interpretation

| File | Purpose |
|---|---|
| `main.py` (120 L) | CLI, orchestration |
| `report_loader.py` (461 L) | Defensive reader for the Stage 3 report, typed dataclasses |
| `plan_loader.py` (83 L) | Reads planned programs from the Stage 1 plan |
| `behaviour_registry.py` (78 L) + `behaviour_registry.yaml` (62 L) | Regex-matched interpretation layer over the RFC catalogue |
| `interpreter.py` (146 L) | Builds one profile per experiment |
| `profile_exporter.py` (219 L) | `network_program_profile.yaml` (247 L) + `characterization_report.md` (110 L) |

**Strengths.** The discipline holds to the end: Stage 4 asserts nothing that Stage 3 did not
`PASS`, and says so in the output when it declines (`"Interpretation is bounded by Stage 3's
non-PASS verdict"`). `behaviour_registry.yaml` is data-driven — new behaviour classes are
added by regex pattern, not by code. The generated `characterization_report.md` is already
close to thesis-ready prose.

**Weaknesses / missing.**
- The registry's language is generic ("Advances the SRv6 instruction sequence"). It states
  *categories*, not *packet changes*. The brief's Behaviour Database wants concrete
  before/after header deltas, and the framework already has the data to fill them.
- No resource-usage, latency or overhead field anywhere in the profile — Stage 4 is the
  natural home for the brief's "resource usage" per behaviour, but performance data never
  reaches it (A.8).
- Two independent `plan_loader.py` modules (stage3, stage4) read the same document with
  different code.

---

### A.8 Performance and reporting

| File | Purpose | Status |
|---|---|---|
| `performance/Throughput.py` (675 L) | iperf3 × 3 destinations × 3 reps, path-MTU discovery, MSS sweep, 3 figures + report | works, **uSID-only** |
| `performance/Delay.py` (133 L) | 20 ICMPv6 RTT samples to two servers, comparison figure | works, **uSID-only** |
| `performance/resource_monitor.py` (831 L) | Per-node CPU/mem/net/blkio via long-lived `docker stats` streams on background threads, plus host totals | works, well engineered |
| `performance/overhead.py` (466 L) | Scapy-based header-overhead and packet-trace extraction | **orphaned — broken paths** |
| `performance/Execution graph.py` (713 L) | Draws the verified execution path from the Stage 3 report | works, correctly sourced |
| `reporting/observation_reports.py` + `evidence_sources.py` + `report_sections.py` (1309 L) | Four thesis reports (control plane, data plane, observation, characterization) as CSV + XLSX | works |

**Strengths.** `resource_monitor.py` correctly uses streaming `docker stats` rather than
one-shot calls, and documents why (one-shot blocks 1–2 s and serialises badly across 20
routers). `Throughput.py` does warm-up exclusion, per-run port increment, and an MSS sweep —
methodologically careful. `Execution graph.py` is exemplary: it draws the Stage 3 verdict and
explicitly refuses to override it ("a FAIL is drawn as a FAIL"). The reporting package's
signature-based source detection (`SOURCE_SIGNATURES`) means evidence files can be renamed or
split without touching code, and its README documents that design.

**Weaknesses / missing.**
- **`overhead.py` is broken (confirmed):** it points at `scripts/phase1/observation_plan.json`
  and `scripts/phase1/results/observation_packets/pcaps` — the phase1–7 generation that no
  longer exists. This is the *only* script that computes header overhead, the headline uSID
  metric. It needs rewiring to `stage1/observation_plan.yaml` and
  `stage2/evidence/pcaps/`, not rewriting.
- **Performance is disconnected from the evidence chain.** `Throughput.py:23` and
  `Delay.py:20` hardcode `clab-uSID-lab-client1` and fixed server addresses; results land in
  their own folders in their own formats, tagged with neither an experiment id nor a mode.
  A CPU number cannot be joined to the behaviour that caused it. This blocks the brief's
  entire Analysis §4 and Comparison §5.
- No comparison module exists at all. Nothing reads two runs.

---

### A.9 Cross-cutting: duplicated uSID arithmetic

Four independent implementations of the same NEXT-CSID operation (confirmed):

| Location | Function |
|---|---|
| `stage1/info_collector.py:254` | `walk_usid_carrier()` |
| `stage2/journey_builder.py:118,148` | `usid_shift()`, `active_usid()` |
| `stage3/plan_loader.py:65,96` | `shift_carrier()`, `active_usid()` |
| `performance/overhead.py:66` | `active_usid()` |

Plus four `normalize`/`normalize_addr` variants. This is the one duplication that is
genuinely dangerous: if the shift used to *plan* an experiment ever diverges from the shift
used to *verify* it, Stage 3 will confirm its own arithmetic rather than the router's, and
the result will look like a clean PASS. Nothing currently prevents that drift.

---

### A.10 Repository hygiene

- **`.venv/` is committed: 5767 of 6004 tracked files (96%).** `.gitignore` lists `venv/` but
  not `.venv/`. The repo is 620 MB, of which 582 MB is `uSID-thesis-clean/`.
- 30 `.pcap` files are tracked. Raw evidence is arguably worth archiving, but not in the
  working tree of a code repository — and not overwritten in place on the next run.
- `doc/` — 14 markdown chapters are tracked in `HEAD` but deleted from the working tree.
  `doc/software_architecture.md` still describes a **phase1–phase7** pipeline that no longer
  exists (the current code is stage1–stage4). Any reader following it will be misled.
- `scripts/phase3/results/phase3.log`, `scripts/legacy/`, `unused/` — leftovers from earlier
  generations. `legacy/packet_capture_README.md` is genuinely valuable (it documents *why*
  observation and verification were split) and should be promoted into the methodology, not
  deleted.
- Every git commit message is the string `topology/`. Not fatal, but the commit log carries
  no experimental provenance.
- Three separate `requirements.txt` files with no shared pin set.

---

## Part B — Current architecture (as-is)

```
                          DECLARED                            OBSERVED
  ┌────────────────────────────────────┐        ┌──────────────────────────────┐
  │ topology/uSID.yml                  │        │  running clab-uSID-lab       │
  │ configs/uSID/*.conf                │───────▶│  (docker + FRR + kernel)     │
  │ deployment/usid/*.sh               │ deploy │                              │
  │ docker/frr-usid/Dockerfile         │        └──────────────┬───────────────┘
  └───────────────┬────────────────────┘                       │
                  │                                            │
                  ▼                                            │
   ╔══════════════════════════════╗                            │
   ║ STAGE 1  info_collector.py   ║  + behaviour_catalogue.yaml │
   ║   reads declared state only  ║                             │
   ╚══════════════╤═══════════════╝                             │
                  │ observation_plan.yaml ─────────────┐        │
                  │                                    │        │
                  ▼                                    │        ▼
   ╔══════════════════════════════╗                    │  ╔═══════════════════╗
   ║ STAGE 2  observer.py         ║◀───────────────────┘  ║ tcpdump sidecars  ║
   ║   journey_builder            ║                       ║ ip -6 route/…     ║
   ║   experiment_runner  (ping)  ║──────────────────────▶╚═══════════════════╝
   ║   evidence_collector (pcap)  ║
   ║   kernel_collector   (fib)   ║   NO VERDICTS
   ║   evidence_exporter          ║
   ╚══════════════╤═══════════════╝
                  │ evidence_package.yaml + pcaps/ + 4× *_Evidence.txt
                  │
       ┌──────────┴───────────────────────────────┐
       ▼                                          ▼
   ╔══════════════════════════════╗        ╔══════════════════════════╗
   ║ STAGE 3  verifier.py         ║        ║ reporting/               ║
   ║   plan ⨯ evidence → 5 rules  ║        ║   observation_reports.py ║
   ║   PASS / FAIL / INCOMPLETE   ║        ║   → 4 CSV/XLSX reports   ║
   ╚══════════════╤═══════════════╝        ╚══════════════════════════╝
                  │ verification_report.yaml
       ┌──────────┴──────────┐
       ▼                     ▼
   ╔═════════════════╗   ╔══════════════════════════╗
   ║ STAGE 4 main.py ║   ║ performance/             ║
   ║  + registry     ║   ║  Execution graph.py  ✓   ║
   ║  → profile.yaml ║   ╚══════════════════════════╝
   ║  → report.md    ║
   ╚═════════════════╝

  ─── DISCONNECTED ────────────────────────────────────────────────────
   performance/Throughput.py   ─┐
   performance/Delay.py         ├─ hardcoded to clab-uSID-lab, own formats,
   performance/resource_monitor ─┘  no experiment id, no mode tag
   performance/overhead.py      ─── points at deleted phase1/ paths (broken)

  ─── UNREACHED ───────────────────────────────────────────────────────
   topology/SRv6_lab.yml   + configs/SRv6/   + deployment/srv6_bash/ (empty)
   topology/IPv6 only.yml  + configs/Ipv6/
```

**Reading of the architecture.** The spine — Stage 1 → 2 → 3 → 4, files not objects, with
verification as the only comparison boundary — is correct and should not be touched. The
framework's problems are all at the *edges*: one mode reaches the spine, performance never
joins it, and no run has an identity.

**Scorecard against the research question:**

| RQ verb | State | Gap |
|---|---|---|
| Reproducible | partial | no run id, no environment capture, outputs overwritten, no entry point |
| Observe | **strong** | complete; nothing missing |
| Verify | **strong** | missing SRH/SL rules, config-vs-kernel rule, WARNING tier |
| Analyze | partial | qualitative done; quantitative measured but never joined |
| Compare | **absent** | the SRv6 arm does not run; nothing reads two runs |

---

## Part C — Improvement plan

Design rules for everything below: **reuse existing modules**, **add data files before adding
code**, **no new stage**. Nine changes, ordered by value per unit of work.

### C.0 The one structural idea: the *run directory*

Everything else depends on this. Today every stage writes to a fixed path and overwrites.
Introduce a run identity and let each stage write beneath it:

```
runs/2026-08-06T10-02-usid-OBS/
  run.yaml                  ← mode, git commit, image digest, kernel, FRR version, host
  plan/observation_plan.yaml
  evidence/{evidence_package.yaml, pcaps/, *_Evidence.txt}
  verification/verification_report.yaml
  interpretation/{network_program_profile.yaml, characterization_report.md}
  performance/{throughput.json, delay.json, resources.csv, overhead.csv}
  figures/
```

**Change required:** every stage already takes `--output-dir` (Stage 2, 3, 4 all do). This is
mostly a *wiring* change plus one new `run.yaml` writer, not a rewrite.

**Why it serves the RQ:** "reproducible" and "compare" both reduce to *being able to hold two
runs side by side*. Without this, comparison is impossible; with it, comparison is a diff.

---

### 1. Experiment Setup

**1.1 — Make Stage 1 mode-aware.** *(highest value change in the plan)*

`info_collector.py` already derives the config directory from the topology's bind mounts. Two
edits unlock all three modes:

- `--topology PATH` argument replacing the hardcoded `TOPOLOGY_FILE` (line 22).
- Derive `PROVISIONING_MARKER` (line 27) from the binds instead of hardcoding
  `/deployment/usid/`.
- Record `mode: usid | srv6 | ipv6` in the plan, inferred from whether locators carry
  `behavior usid` (uSID), a locator without it (SRv6), or no `segment-routing` stanza (IPv6).

Everything downstream already reads the plan, so Stages 2–4 become mode-aware for free.

*Why:* the research question says "SRv6 **and** uSID". One command per mode is the difference
between a thesis that observes uSID and a thesis that compares.

**1.2 — Populate `deployment/srv6_bash/`.** Write the seven empty scripts as the uncompressed
mirror of `deployment/usid/`: `action End` / `action End.X` without `flavors next-csid`, an
uncompressed `encap seg6 mode encap segs <S1>,<S2>,<S3>` policy at `edge1`/`edge4` traversing
the same nodes. Align `SRv6_lab.yml` onto `frr-usid:10.6.0` + `frr.conf.src` so both arms run
identical router software.

*Why:* without this the comparison has one arm. The header-overhead result — the single most
citable uSID finding — requires an uncompressed SRH to measure against.

**1.3 — Preflight validator (`scripts/setup/preflight.py`, new, ~200 L).** Before any capture:
topology parses; every bind path exists and is **non-empty** (this alone would have caught
1.2); required images present; containers running; IS-IS adjacencies up on every declared
interface; every declared local SID present in `ip -6 route`; netem applied where the fiber
model says it should be.

Reuse `kernel_collector.query_node()`, `experiment_runner.ensure_container_running()` and
`derive_lab_prefix()` verbatim — this is ~80% assembly of existing functions.

*Why:* "ensure experiments are reproducible" means failing loudly at t=0 rather than producing
an INCOMPLETE verdict 20 minutes later. It also directly answers the brief's
"verify configuration is correct".

**1.4 — Environment capture into `run.yaml`.** Host `uname -r`, CPU model, RAM, docker and
containerlab versions, image digest via `docker image inspect`, `vtysh -c "show version"` from
one router, netem state. Extend `evidence_exporter` — it already writes provenance headers.

*Why:* a reproduction attempt on a kernel without `seg6local next-csid` support fails
mysteriously. This makes the boundary conditions explicit.

**1.5 — Extend `apply_fiber_model.py` to all three topologies** (`--topology`, same as 1.1).

*Why:* latency compared across modes is meaningless if one lab is shaped and two are not.

---

### 2. Observation

**Assessment: this layer is already complete.** Every field in the brief is collected
(table in A.5). The only changes are plumbing.

**2.1 — Write evidence into the run directory** (C.0). Stage 2 already has `--output-dir`;
this is one call-site change in `observer.py`.

**2.2 — Stamp every evidence record with `run_id` and `mode`.** Two extra keys in
`evidence_exporter._packet_record()` and `_srv6_record()`.

*Why:* comparison needs to concatenate records from different runs and still tell them apart.
Without a mode tag, a merged dataset is unusable.

**2.3 — Extract one shared module, `scripts/common/usid.py`.** Move `shift_carrier`,
`active_usid`, `in_block`, `normalize` out of `stage3/plan_loader.py` (the most complete
implementation) and have Stage 1, Stage 2 and `overhead.py` import it. Delete the three
copies.

*Why:* see A.9 — this is a correctness risk, not a style preference. It is also the cheapest
credibility improvement in the whole plan: one module, one set of unit tests, and the
verification arithmetic is provably the same as the planning arithmetic.

**2.4 — Keep the ICMPv6 probe as the observation vehicle; do not merge iperf3 into Stage 2.**
Deliberate recommendation: `ping -i 0.2` produces a countable, per-packet-traceable stream,
which is what path reconstruction needs. Throughput load would swamp the capture. Performance
belongs in its own step (§4).

---

### 3. Verification

**3.1 — Add rule `srh_evolution`** to `verifier.py`'s `RULE_ORDER`. Assert, per hop, from data
already in `SRv6_Evidence.txt`:

| Mode | Assertion |
|---|---|
| uSID (NEXT-CSID) | `segments_left` unchanged across the shift; `sid_list` unchanged; `srh_present` stable; DA shift verified by the existing `destination_address` rule |
| SRv6 (uncompressed) | `segments_left` decrements by exactly 1 per endpoint; `sid_list` unchanged; DA equals `sid_list[segments_left]` after the update |
| Both | `routing_type == 4`; `hdr_ext_len` consistent with `last_entry`; SRH absent after the terminal decapsulation |

*Why:* this is the brief's "SRH changed correctly / Active SID changed correctly / Segments
Left changed correctly", and it is the **defining observable difference between SRv6 and
uSID**. Everything needed is already collected and already summarised at
`verifier.py:732` — the summary just needs to become an assertion. Highest thesis value per
line of code in the entire plan.

**3.2 — Add rule `configuration_conformance`.** Compare the declared local SIDs and policies
in the plan against the kernel state Stage 2 already collected: every declared SID present,
`action`/`flavors`/`lblen`/`nflen`/`nh6`/`oif` matching, no *undeclared* seg6local route on
the path. Both documents are already in hand; this is a set comparison, roughly 150 lines.

*Why:* answers "verify configuration is correct" with observed kernel state rather than by
re-reading the config file — a genuinely different and stronger claim.

**3.3 — Add a `WARNING` tier** between `PASS` and `INCOMPLETE`:
`SEVERITY = {PASS: 0, WARNING: 1, INCOMPLETE: 2, FAIL: 3}`. Route to it: ECMP took an
equal-cost path other than the declared one but delivery succeeded; reply count short of the
target; an alternative observation point produced the evidence instead of the mandatory one.

*Why:* the brief asks for PASS/WARNING/FAIL. Keep `INCOMPLETE` — it is a real and distinct
state and the report already explains it well — but stop forcing "correct but not as declared"
into a binary.

**3.4 — Write the report into the run directory** (C.0).

---

### 4. Analysis

**4.1 — Fix `overhead.py` rather than rewrite it.** Repoint `DEFAULT_PLAN_PATH` to
`stage1/observation_plan.yaml` (YAML, not the deleted `phase1/observation_plan.json`) and
`DEFAULT_CAPTURE_DIR` to the run's `evidence/pcaps/`. Import `active_usid` from
`common/usid.py` (2.3). Output one tidy CSV: `run_id, mode, experiment, node, interface,
frame_bytes, ipv6_bytes, srh_bytes, payload_bytes, overhead_pct, segments_left, active_sid`.

*Why:* header overhead is the headline quantitative uSID result and the script is 90% written.

**4.2 — One measurement driver, `scripts/analysis/measure.py` (new, ~250 L).** It does not
reimplement anything — it *calls* the existing scripts with a run context and normalises their
outputs into the run directory:

```
measure.py --run runs/<id>
  ├─ resource_monitor.py  (start)  → performance/resources.csv
  ├─ Delay.py                      → performance/delay.json
  ├─ Throughput.py                 → performance/throughput.json
  ├─ overhead.py                   → performance/overhead.csv
  └─ resource_monitor.py  (stop)
```

Required edits to the existing scripts, minimal: `--client`, `--destinations`,
`--output-dir` arguments replacing the hardcoded `clab-uSID-lab-*` constants
(`Throughput.py:23,26`, `Delay.py:20`), reading defaults from the run's plan. No logic
changes.

*Why:* "measure CPU/memory/latency/throughput/overhead" per experiment requires the
measurements to carry the experiment's identity. Today they do not.

**4.3 — Feed measurements into Stage 4.** Add a `resource_usage` block to each behaviour
profile in `network_program_profile.yaml`: per-node CPU and memory during the run, attributed
to the behaviour that node executed (Stage 3 already establishes which node executed what).
Add per-experiment latency, throughput and mean header overhead.

*Why:* this is the brief's "explain how network programming affects packet forwarding,
routing, and resource usage" — and it completes the Behaviour Database's `resource_usage`
field (Part D) from measured data rather than assertion.

**4.4 — Enrich `behaviour_registry.yaml` with concrete deltas.** Replace generic phrasing with
observable before/after statements per behaviour, e.g. for `uA`:

```yaml
packet_changes:
  destination_address: "shifted left by nflen bits; next CSID becomes active"
  segments_left:       "unchanged"
  sid_list:            "unchanged"
  hop_limit:           "decremented by 1"
  srh:                 "retained, unmodified"
  header_bytes_delta:  0
  forwarding:          "bound L3 adjacency, not a FIB lookup on the new DA"
```

*Why:* data-file change, no code change (`behaviour_registry.py` already loads arbitrary
keys). Directly populates the Behaviour Database and makes Stage 4's prose specific rather
than generic.

---

### 5. Comparison

**5.1 — `scripts/compare/compare_runs.py` (new, ~350 L — the only substantial new code).**
Input: two or more run directories. It re-verifies nothing; it reads finished artefacts.

Output — `comparison/comparison.yaml` plus CSV plus figures:

| Dimension | Source artefact |
|---|---|
| Packet path (hop sequence, hop count) | `verification_report.yaml → path.evidence.observed` |
| Header size / overhead | `performance/overhead.csv` |
| SRH presence, segment-list length, SL behaviour | `SRv6_Evidence.txt` |
| Behaviour execution chain | `network_program_profile.yaml → instruction_chain` |
| Verification outcome per rule | `verification_report.yaml → summary` |
| CPU / memory per node | `performance/resources.csv` |
| Latency (RTT distribution) | `performance/delay.json` |
| Throughput (mean, CI, MSS sweep) | `performance/throughput.json` |

Figures (reuse the established house style from `Throughput.py` — `SERIES_COLORS`,
`style_axes()`, Agg backend):
1. Grouped bar: header bytes IPv6 vs SRv6 vs uSID, per hop count.
2. Line: overhead % vs number of segments (uSID's compression advantage grows with path
   length — this is *the* figure).
3. Box: RTT distribution per mode.
4. Bar with CI: throughput per mode.
5. Grouped bar: mean CPU % per node role per mode.
6. Path diagram: hop sequences side by side.

**Guard rails the script must enforce** (and record in the output):
- Refuse to compare runs whose `run.yaml` shows different topology node/link counts, kernel
  version, image digest, or fiber model — or emit a `comparability: WARNING` block naming
  every difference. A comparison across unequal environments is worse than no comparison, and
  a thesis examiner will look for exactly this.

*Why:* "compare" is a verb in the research question and currently has no implementation. Note
that once C.0 and 1.1 exist, this script is *only* a reader — which is why it is last, not
first.

**5.2 — Report assembly, `scripts/compare/report.py` (~200 L).** Emit the six sections the
brief names, per run and across runs: **Experiment Summary, Observations, Verification
Results, Analysis, Comparison, Key Findings**. Reuse `profile_exporter.render_report()`'s
markdown-table helpers (`_overview_table`, `_verification_table`, `_bullets`) rather than
writing new ones.

---

## Part D — Behaviour Database design

**Do not build a new database.** The catalogue already exists and is excellent. What is
missing is that the RFC facts, the interpretation layer, and the *measured evidence* live in
three unconnected files — and a fourth, `behaviors/behaviors.json`, duplicates the first two
with a stale schema.

### Structure: three layers, one identity

```
behaviours/
  reference.yaml     ← LAYER 1  static RFC facts        (= stage1/behaviour_catalogue.yaml, moved)
  interpretation.yaml← LAYER 2  packet/header semantics (= stage4/behaviour_registry.yaml, enriched per 4.4)
  observed/          ← LAYER 3  measured evidence, one file per run, generated
    <run_id>.yaml
  BEHAVIOURS.md      ← generated: the human-readable database, layers 1+2+3 joined
```

Layers 1 and 2 are **hand-maintained data**; layer 3 is **generated, never edited**. The
behaviour name is the join key.

### Record schema (one behaviour, all three layers joined)

```yaml
uA:
  # ---- Layer 1: reference (from RFC text; already complete in behaviour_catalogue.yaml)
  name: uA
  title: "End.X with NEXT-CSID flavor"
  rfc: RFC 9800
  section: "4.1.2"
  iana_codepoint: 52
  purpose: >
    Compressed-encoding form of End.X. Shifts the uSID carrier as uN does, then
    forwards to a bound L3 adjacency instead of a FIB lookup on the shifted DA.
  sid_structure: {required_support: "LBL=32, LNFL=16", AL: "128 - LBL - LNFL"}
  flavors_supported: [PSP, USP, USD]

  # ---- Layer 2: interpretation (hand-written once, per 4.4)
  packet_changes:
    destination_address: "shifted left by nflen bits; next CSID becomes active"
    segments_left: "unchanged"
    sid_list: "unchanged"
    hop_limit: "decremented by 1"
  header_changes:
    srh: "retained, unmodified"
    outer_ipv6: "DA rewritten; all other fields unchanged"
    bytes_added: 0
  forwarding_effect: "bound L3 adjacency; IGP best path not consulted"

  # ---- Layer 3: observed (generated per run; never hand-edited)
  observed:
    run_id: 2026-08-06T10-02-usid-OBS
    mode: usid
    linux_encoding: "seg6local action End.X flavors next-csid lblen 32 nflen 16"
    executed_at: [R1, R7, R8]
    executions_witnessed: 15
    evidence:
      capture_points: [R1:eth1, R1:eth4, R7:eth1, R7:eth5, R8:eth3, R8:eth4]
      da_in:  "fcbb:3000:1:7:8:10:100:0"
      da_out: "fcbb:3000:7:8:10:100::"
      segments_left_in: 0
      segments_left_out: 0
      srh_bytes: 24
    verification:
      path: PASS
      destination_address: PASS
      behaviour_execution: PASS
      srh_evolution: PASS          # new, per 3.1
    resource_usage:                # per 4.3
      mean_cpu_pct: 2.4
      mean_mem_mb: 41.2
      added_latency_ms: 0.08
      header_overhead_bytes: 0
    notes: >
      FRR IS-IS does not auto-install this SID (patch 0001); it is declared in
      deployment/usid/R1.sh and observed in the kernel by Stage 2.
```

### Build path — reuse, no new machinery

| Step | Mechanism |
|---|---|
| `git mv scripts/stage1/behaviour_catalogue.yaml behaviours/reference.yaml` | path change only; Stage 1's `--catalogue` argument already exists |
| `git mv scripts/stage4/behaviour_registry.yaml behaviours/interpretation.yaml` | Stage 4's `--registry` argument already exists |
| Retire `behaviors/behaviors.json` | its unique content (`linux_route_type`, `frr_keyword`, `verify` commands) merges into layer 2 as `linux_encoding` and `verification_commands`; keep the file in `unused/` for the audit trail |
| Generate layer 3 | Stage 4 already resolves behaviour → node → verdict in `interpreter.interpret()`; extend `profile_exporter` to also emit `behaviours/observed/<run_id>.yaml` |
| Generate `BEHAVIOURS.md` | one small script joining the three layers; reuse `profile_exporter`'s markdown helpers |

**Why this design serves the RQ and future researchers.** Every field is traceable to its
origin: RFC text, a hand-written interpretation, or a named capture point in a named run.
A researcher asking "what does uA actually do on Linux, and how do I see it?" gets the RFC
statement, the expected header delta, the exact `ip -6 route` encoding, the capture points
that witnessed it, and the measured cost — in one record. That is the reusable artefact the
brief asks for, and it is ~90% assembly of files that already exist.

---

## Part E — Target layout

```
uSID-thesis-clean/
  run.sh                        ← NEW: one entry point (setup → observe → verify → interpret → measure)
  behaviours/                   ← MOVED: reference.yaml, interpretation.yaml, observed/, BEHAVIOURS.md
  topology/                     ← unchanged + apply_fiber_model.py --topology
  configs/{uSID,SRv6,Ipv6}/     ← unchanged
  deployment/{usid,srv6_bash}/  ← srv6_bash POPULATED
  docker/frr-usid/              ← unchanged
  scripts/
    common/usid.py              ← NEW: the single NEXT-CSID implementation
    setup/preflight.py          ← NEW
    stage1/ stage2/ stage3/ stage4/   ← kept; edits are arguments + output paths + 2 new rules
    analysis/measure.py         ← NEW driver; performance/*.py kept, parameterised
    compare/{compare_runs.py, report.py}  ← NEW
    reporting/                  ← unchanged
  runs/<run_id>/                ← all outputs (gitignored except a curated archive)
  doc/                          ← rewritten to match stage1–4
```

**Housekeeping, independent of everything above:** add `.venv/` to `.gitignore` and
`git rm -r --cached .venv` (5767 of 6004 tracked files); move `runs/` and `pcaps/` out of
version control with one curated archive kept for the thesis; delete
`scripts/phase3/results/phase3.log`; rewrite `doc/software_architecture.md`, which still
documents the removed phase1–7 pipeline; promote `legacy/packet_capture_README.md`'s
observation-vs-verification rationale into the methodology chapter — it is one of the better
arguments in the repository.

---

## Part F — Sequenced worklist

Ordered so that each step is usable on its own and nothing is blocked behind a large change.

| # | Change | Files | Effort | Serves |
|---|---|---|---|---|
| 1 | `common/usid.py`; delete 3 duplicate shift implementations | new + 4 edits | S | correctness of every verdict |
| 2 | Add `srh_evolution` rule (SL + SRH invariants) | `verifier.py` | S | verify; the SRv6-vs-uSID distinction |
| 3 | Run directory + `run.yaml` + environment capture | `observer.py`, exporters, new writer | M | reproducible; prerequisite for compare |
| 4 | Stage 1 `--topology` / `--mode`; derive provisioning marker | `info_collector.py` | S | **compare** — unlocks all three arms |
| 5 | Populate `deployment/srv6_bash/`; align `SRv6_lab.yml` image | 7 shell files + 1 YAML | M | compare — the missing arm |
| 6 | `setup/preflight.py` | new, reuses stage2 helpers | M | reproducible; config correctness |
| 7 | Fix `overhead.py` paths; tidy CSV output | `overhead.py` | S | analyze — the headline metric |
| 8 | Parameterise `Throughput.py` / `Delay.py`; add `analysis/measure.py` | 2 edits + new | M | analyze |
| 9 | Add `configuration_conformance` rule; add WARNING tier | `verifier.py` | M | verify |
| 10 | Behaviour Database: move files, enrich layer 2, emit layer 3 | moves + `profile_exporter.py` | M | reusable artefact |
| 11 | `compare/compare_runs.py` + `compare/report.py` | new | L | **compare**; the six report sections |
| 12 | `run.sh`; rewrite `doc/`; git hygiene | misc | S | reproducible |

Steps 1–2 are worth doing this week regardless of everything else: step 1 removes a silent
correctness risk, step 2 adds the single most thesis-relevant verification result from data
already sitting in `SRv6_Evidence.txt`.

---

## Closing assessment

The framework is in better shape than the brief implies. The four-stage separation —
declared state, observation without verdicts, verification as the sole comparison boundary,
interpretation bounded by verified results — is a genuine methodological contribution, and it
is implemented consistently, with the reasoning written into the code. The behaviour
catalogue, the FRR patch and its justification, the fiber model, and the streaming resource
monitor are all research-grade.

What the framework does not yet do is the last verb of its own research question. It observes
and verifies uSID thoroughly, and compares nothing — because the SRv6 arm is unprovisioned,
Stage 1 is bolted to one topology, and no run has an identity that would let two of them be
placed side by side. Those are three bounded, mechanical gaps, not design flaws. Closing them
uses the pipeline exactly as built.
