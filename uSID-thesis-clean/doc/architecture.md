# Framework Architecture and Methodology

**Purpose.** This repository implements a reproducible workflow for observing, verifying,
interpreting, and comparing SRv6 and uSID behaviour in emulated FRRouting and Containerlab
labs. The project is organised around one entrypoint, one declared-state plan, one evidence
package per run, and one verdict stage that stays separate from observation.

**Reading order.** If you are new to the repository, start with [README.md](README.md), then
read [architecture.md](architecture.md), [implementation_log.md](implementation_log.md), and
[why_observation_and_verification_are_separate.md](why_observation_and_verification_are_separate.md).

**How the project works at a glance.**

- [run.sh](../run.sh) is the entrypoint. It chooses a topology, runs the stages in order,
  and writes every run into its own directory under [runs](../runs) so results are comparable.
- [scripts/stage1/info_collector.py](../scripts/stage1/info_collector.py) reads the declared
  topology, FRR configuration, provisioning scripts, and image metadata and writes the
  observation plan.
- [scripts/setup/preflight.py](../scripts/setup/preflight.py) checks whether the lab is
  deployed, converged, and programmed as declared before observation begins.
- [scripts/stage2/observer.py](../scripts/stage2/observer.py) drives the active lab,
  captures packets, and records kernel state into evidence files.
- [scripts/stage3/verifier.py](../scripts/stage3/verifier.py) compares the plan with the
  observed evidence and emits the verdict.
- [scripts/stage4/main.py](../scripts/stage4/main.py) interprets the verified behaviour and
  writes the characterization report.
- [scripts/common/usid.py](../scripts/common/usid.py) is the single NEXT-CSID arithmetic
  implementation shared across planning, observation, and verification.

**Current methodology.**

1. Declare the intended program from topology, configuration, provisioning scripts, and the
   router image.
2. Preflight the lab to confirm that it is deployed and programmed as declared.
3. Observe the live lab by running traffic, capturing packets, and collecting routing state.
4. Verify the observed evidence against the declared plan.
5. Interpret the verified program and write a characterization report.
6. Compare runs by keeping each run in its own directory rather than overwriting earlier ones.

**Scope note.** [scripts](../scripts) is the framework. [topology](../topology),
[configs](../configs), [deployment](../deployment), and [docker](../docker) are the laboratory
inputs consumed by the framework.

---

## 1. The spine in one line

```
topology + configs + deployment + Dockerfile
        │  (declared state only — no lab is read)
        ▼
Stage 1  info_collector.py            → observation_plan.yaml
        ▼
Preflight  preflight.py               → preflight.yaml       (gate: is the lab worth observing?)
        ▼
Stage 2  observer.py                  → evidence_package.yaml + pcaps/ + 4× *_Evidence.txt
        ▼                                (observes; reaches no verdict)
Stage 3  verifier.py                  → verification_report.yaml
        ▼                                (the only place a verdict is formed)
Stage 4  main.py                      → network_program_profile.yaml + characterization_report.md
                                         (interprets; bounded by Stage 3's verdict)
```

Every arrow is a **file**, not an object. That is the framework's central design decision: any
stage can be re-run from the artefacts of the one before it, without the lab being present.
Only Stage 2 and Preflight require a running laboratory.

---

## 2. Internal import graph (computed)

```
common/usid.py ◀── stage1/info_collector
               ◀── stage2/journey_builder
               ◀── stage3/plan_loader
               ◀── performance/overhead
common/environment.py ◀── setup/preflight

setup/preflight ──▶ common, experiment_runner, info_collector       [crosses 3 packages]

stage1/info_collector ──▶ common.usid
stage1/program_graph  ──▶ (none — reads the plan YAML directly)

stage2/observer          ──▶ evidence_collector, evidence_exporter, experiment_runner,
                             journey_builder, kernel_collector
stage2/journey_builder   ──▶ common.usid, evidence_collector
stage2/evidence_collector──▶ experiment_runner
stage2/evidence_exporter ──▶ kernel_collector
stage2/kernel_collector  ──▶ evidence_exporter, experiment_runner, journey_builder   [cycle]

stage3/verifier          ──▶ evidence_loader, plan_loader, verification_exporter
stage3/evidence_loader   ──▶ plan_loader            (imports `normalize` only — re-export chain)
stage3/plan_loader       ──▶ common.usid

stage4/main         ──▶ behaviour_registry, interpreter, plan_loader, profile_exporter
stage4/interpreter  ──▶ behaviour_registry, plan_loader, report_loader
stage4/plan_loader  ──▶ report_loader               (imports its exception types only)

reporting/observation_reports ──▶ report_sections, evidence_sources
reporting/report_sections     ──▶ evidence_sources

performance/overhead ──▶ common.usid, packet_capture   [BROKEN — see §8]
performance/{Throughput, Delay, resource_monitor, Execution graph} ──▶ (nothing internal)
```

**Two structural problems visible in the graph:**

1. **A cycle in Stage 2**: `evidence_exporter → kernel_collector → evidence_exporter`.
   `kernel_collector` imports the exporter to write its own standalone output when run as a
   CLI; the exporter imports `kernel_collector` to build kernel records. Python tolerates it
   because the imports resolve lazily enough, but it means neither module can be understood
   alone.
2. **Every stage imports by bare module name** (`import evidence_collector`, not
   `from stage2 import evidence_collector`). There are no `__init__.py` files except in
   `common/`. Consequence: **every stage must be run from inside its own directory**, or with
   a `sys.path` bootstrap. Four modules carry a hand-written `sys.path.insert` prologue to
   work around this (`info_collector`, `journey_builder`, `plan_loader`, `overhead`,
   `preflight`).

---

## 3. Stage 1 — Declare

**Responsibility:** read declared state, model it, plan the observation. Reads no lab.

| Module                            | L     | Inputs                                                                                                                                 | Outputs                           | Imports                    |
| --------------------------------- | ----- | -------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------- | -------------------------- |
| `stage1/info_collector.py`        | 1563  | `topology/*.yml` (`-t`), `configs/<mode>/*.conf`, `deployment/*/*.sh`, `docker/frr-usid/Dockerfile`, `behaviour_catalogue.yaml` (`-c`) | `observation_plan.yaml` (`-o`)    | `common.usid.walk_carrier` |
| `stage1/behaviour_catalogue.yaml` | 1560  | — (hand-maintained RFC 8986 / RFC 9800 reference)                                                                                      | consumed by Stages 1, 3, 4        | —                          |
| `stage1/program_graph.py`         | 282   | `observation_plan.yaml`                                                                                                                | `stage1/output/program_graph.png` | matplotlib only            |
| `stage1/observation_plan.yaml`    | ~1008 | generated                                                                                                                              | Stages 2, 3, 4, preflight         | —                          |

**Imported by:** `setup/preflight.py` (`read_topology_file`), `tests/test_mode.py`,
`tests/test_usid.py`.

**Internal responsibilities of `info_collector.py`** (the largest module in the repository —
five distinct jobs in one file):

| Concern                             | Functions                                                                                                                                       | Lines (approx) |
| ----------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------- | -------------- |
| File/bind discovery                 | `find_bind`, `find_provisioning_bind`, `relative_to_root`, `read_logical_lines`                                                                 | 77–186         |
| Catalogue lookup                    | `load_catalogue`, `behaviour_reference`, `build_compressed_index`, `canonical_behaviour`, `declared_flavor_entries`, `forwards_carrier`         | 187–298        |
| Config/script parsing               | `parse_frr_config`, `parse_provisioning_script`, `parse_policy_script`, `parse_dockerfile`, `parse_flavors`, `parse_host_exec`                  | 409–740        |
| Collection into the plan            | `collect_topology`, `collect_routers`, `collect_localsids`, `collect_policies`, `collect_hosts`, `collect_frr_build`                            | 741–995        |
| Graph search + experiment synthesis | `build_adjacency`, `shortest_path`, `policy_behaviours`, `observation_point_roles`, `expected_observations`, `build_experiments`, `derive_mode` | 996–1308       |
| Emission                            | `build_plan`, `PlanDumper`, `write_plan`, `print_summary`                                                                                       | 1309–1529      |

---

## 4. Stage 2 — Observe

**Responsibility:** execute the network program and record what happened. **Reaches no
verdict** — stated in three places in the source, and honoured.

| Module                         | L   | Inputs                                       | Outputs                                                                                                            | Imports                                                                                               |
| ------------------------------ | --- | -------------------------------------------- | ------------------------------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------- |
| `stage2/observer.py`           | 210 | `observation_plan.yaml` (`--plan`), live lab | exit code, summary; drives the rest                                                                                | `evidence_collector`, `evidence_exporter`, `experiment_runner`, `journey_builder`, `kernel_collector` |
| `stage2/journey_builder.py`    | 806 | plan document                                | `Journey` objects, capture interfaces, traffic jobs                                                                | `common.usid`, `evidence_collector.CaptureInterface`                                                  |
| `stage2/experiment_runner.py`  | 210 | `topology/clab-*/topology-data.json`, docker | `TrafficResult` counts                                                                                             | —                                                                                                     |
| `stage2/evidence_collector.py` | 635 | live lab (tcpdump sidecars)                  | `pcaps/*.pcap`, parsed observations                                                                                | `experiment_runner`                                                                                   |
| `stage2/kernel_collector.py`   | 652 | live lab (`ip -6 route/rule/nexthop/sr`)     | `KernelStateRecord`s                                                                                               | `experiment_runner`, `journey_builder`, `evidence_exporter`                                           |
| `stage2/evidence_exporter.py`  | 477 | records, kernel state                        | `evidence_package.yaml`, `Packet_Evidence.txt`, `SRv6_Evidence.txt`, `Kernel_Evidence.txt`, `Capture_Metadata.txt` | `kernel_collector`                                                                                    |
| `stage2/node_profile.py`       | 397 | plan document, journeys                      | `NodeProfile` per node; lab-wide mode/geometry facts                                                               | `common.documents`, `common.usid`                                                                     |
| `stage2/node_collector.py`     | 493 | live lab (`vtysh`, `ip -s link`, `docker stats`) | control-plane answers, interface counters, container statistics                                                | `experiment_runner`                                                                                   |
| `stage2/node_exporter.py`      | 785 | profiles, observations, kernel state, capture records | `<node>/ControlPlane.txt`, `<node>/DataPlane.txt`, `<node>/Resource.txt`                                  | `common.documents`, `common.markdown`, `node_collector`                                               |

**Output directory:** `--output-dir` (defaults to `scripts/stage2/evidence/`).

**Per-node evidence** (`--nodes-dir`, default: beside the evidence directory; `--skip-node-evidence`
turns it off) reorganises the same run by node instead of by journey — see
[per_node_observation.md](per_node_observation.md). It reuses the kernel state and capture records
collected above rather than re-reading the lab, writes only text files, and adds nothing to the
evidence package, so Stages 3 and 4 read exactly what they read before.

**Contains a hand-written PCAP + IPv6 + SRH parser** (`evidence_collector.py`
`parse_srh`, `read_ipv6_packet`, `inspect_pcap`, lines 89–404) — no scapy dependency, so
Stage 2 runs anywhere. This is deliberate and worth keeping.

---

## 5. Stage 3 — Verify

**Responsibility:** compare declared against observed. The **only** place a verdict is formed.

| Module                            | L    | Inputs                         | Outputs                                       | Imports                                                   |
| --------------------------------- | ---- | ------------------------------ | --------------------------------------------- | --------------------------------------------------------- |
| `stage3/verifier.py`              | 1366 | plan + evidence                | `ExperimentVerification`s, exit code          | `plan_loader`, `evidence_loader`, `verification_exporter` |
| `stage3/plan_loader.py`           | 544  | `observation_plan.yaml` (`-p`) | `PlanModel`, `ExpectedHop`s                   | `common.usid`                                             |
| `stage3/evidence_loader.py`       | 474  | `evidence_package.yaml` (`-e`) | `EvidenceModel`, `Capture`, `ObservedJourney` | `plan_loader.normalize`                                   |
| `stage3/verification_exporter.py` | 131  | verifications + summary        | `verification_report.yaml` (`-o`)             | —                                                         |

**Rules implemented** (`RULE_ORDER`): `path`, `destination_address`, `srh_evolution`,
`behaviour_execution`, `observation_coverage`, `evidence_completeness`.
**Verdicts:** `PASS` / `INCOMPLETE` / `FAIL`, aggregated worst-first via
`SEVERITY = {PASS: 0, INCOMPLETE: 1, FAIL: 2}`.

---

## 6. Stage 4 — Interpret

**Responsibility:** characterize the verified behaviour. Asserts nothing Stage 3 did not
`PASS`, and says so in the output when it declines.

| Module                         | L   | Inputs                                                            | Outputs                                                      | Imports                                                                                 |
| ------------------------------ | --- | ----------------------------------------------------------------- | ------------------------------------------------------------ | --------------------------------------------------------------------------------------- |
| `stage4/main.py`               | 120 | `--report`, `--plan`, `--registry`, `--catalogue`, `--output-dir` | orchestration                                                | `report_loader`, `plan_loader`, `behaviour_registry`, `interpreter`, `profile_exporter` |
| `stage4/report_loader.py`      | 461 | `verification_report.yaml`                                        | `VerifiedExperiment` dataclasses                             | —                                                                                       |
| `stage4/plan_loader.py`        | 83  | `observation_plan.yaml`                                           | `PlannedProgram`                                             | `report_loader` (exceptions only)                                                       |
| `stage4/behaviour_registry.py` | 78  | `behaviour_registry.yaml`                                         | `BehaviourRegistry` (regex-matched)                          | —                                                                                       |
| `stage4/interpreter.py`        | 146 | plan + report + registry                                          | profile per experiment                                       | `behaviour_registry`, `plan_loader`, `report_loader`                                    |
| `stage4/profile_exporter.py`   | 219 | profiles                                                          | `network_program_profile.yaml`, `characterization_report.md` | `report_loader.OutputError`                                                             |

---

## 7. Common modules

| Module                  | L   | Provides                                                                                                                                                                                                              | Imported by                              |
| ----------------------- | --- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------- |
| `common/usid.py`        | 216 | `normalize`, `bare_address`, `in_block`, `shift_carrier`, `active_usid`, `active_usid_in_block`, `walk_carrier`, `carrier_progression`; `DEFAULT_BLOCK_LEN`, `DEFAULT_NODE_LEN`, `MAX_CARRIER_HOPS`, `END_OF_CARRIER` | Stage 1, Stage 2, Stage 3, `overhead.py` |
| `common/environment.py` | 180 | `host_environment`, `tooling_environment`, `image_identity`, `routing_daemon_version`, `container_kernel`, `capture`                                                                                                  | `setup/preflight.py` only                |
| `common/__init__.py`    | 8   | package marker                                                                                                                                                                                                        | —                                        |

**This is the whole shared library today: two modules.** `usid.py` is the single NEXT-CSID
implementation and is well covered by tests. Everything else that is shared between stages —
YAML reading, YAML writing, status vocabulary, SID indexing, path resolution — is **not**
here, and is duplicated instead (§9).

---

## 8. Performance modules

**None of these are wired into the stage spine.** They read the lab, or nothing, and write
into their own folders in their own formats.

| Module                            | L   | Inputs                                                                     | Outputs                                              | Status                                    |
| --------------------------------- | --- | -------------------------------------------------------------------------- | ---------------------------------------------------- | ----------------------------------------- |
| `performance/Throughput.py`       | 675 | live lab; hardcoded `clab-uSID-lab-client1` + 3 fixed server addresses     | `Throughput/*.json`, 3 PNGs, `throughput_report.txt` | works, **uSID-only, no run identity**     |
| `performance/Delay.py`            | 133 | live lab; hardcoded client + 2 servers                                     | `Delay/*.txt`, `icmpv6_rtt_comparison.png`           | works, **uSID-only, no run identity**     |
| `performance/resource_monitor.py` | 831 | docker stats streams                                                       | `resource/resource_<id>.{txt,csv}`                   | works, well engineered                    |
| `performance/Execution graph.py`  | 759 | `stage3/verification_report.yaml`                                          | `execution/<exp>_execution_path.png`                 | works, **correctly sourced from Stage 3** |
| `performance/overhead.py`         | 459 | `scripts/phase1/observation_plan.json`, `scripts/phase1/results/.../pcaps` | `outputs/*_raw.csv`, `*_raw.txt`, `*_trace.txt`      | **BROKEN**                                |

**`overhead.py` is broken in two independent ways** (confirmed by reading, not inferred):

- `PHASE1_DIR = SCRIPT_DIR.parent / "phase1"` — the `phase1–phase7` generation was removed.
  The directory survived only as orphaned bytecode (`phase1/__pycache__/validator.pyc`, no
  source), and neither `phase1/observation_plan.json` nor `phase1/results/` exists. It also
  expects JSON, whereas Stage 1 now emits YAML. _(The orphaned directories were removed in
  Task 14.)_
- Line 92 does `from packet_capture import generate_journeys, load_configs` after adding
  `performance/` to `sys.path` — but `packet_capture.py` lives in `scripts/legacy/`, not
  beside it. The import cannot resolve.

This matters more than its line count suggests: **`overhead.py` is the only module that
computes header overhead**, which is the headline quantitative uSID result.

---

## 9. Test modules

| Module                           | L   | Covers                                                                                                                      | Imports                                                           |
| -------------------------------- | --- | --------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------- |
| `tests/run_all.py`               | 28  | discovery + runner (79 tests)                                                                                               | —                                                                 |
| `tests/test_usid.py`             | 211 | `common/usid.py`; asserts planning and verification arithmetic agree; asserts every stage imports the shared implementation | `common.usid`, `info_collector`, `journey_builder`, `plan_loader` |
| `tests/test_srh_evolution.py`    | 311 | the `srh_evolution` rule, by mutating real evidence (16 negative tests)                                                     | `verifier`, `evidence_loader`, `plan_loader`                      |
| `tests/test_mode.py`             | 231 | Stage 1 mode classification across all three labs                                                                           | `info_collector`                                                  |
| `tests/test_evidence_package.py` | 196 | Stage 2 writes what Stage 3 reads (round trip)                                                                              | `evidence_collector`, `evidence_exporter`, `evidence_loader`      |
| `tests/test_preflight.py`        | 166 | route matching, severity, declared-file checks                                                                              | `preflight`                                                       |

**Baseline: 79 tests, 1.9 s, no laboratory required.** This is the safety net for every
refactor in Phases 1 and 4.

**Coverage gap:** there is no test for Stage 4 at all, and none for the exporters other than
the Stage 2 round trip.

---

## 10. Setup and reporting modules

| Module                             | L   | Inputs                                 | Outputs                                          | Imports                                                                                    |
| ---------------------------------- | --- | -------------------------------------- | ------------------------------------------------ | ------------------------------------------------------------------------------------------ |
| `setup/preflight.py`               | 587 | topology (`-t`), plan (`-p`), live lab | `preflight.yaml` (`-r`); exit code gates the run | `common.environment`, `experiment_runner.run_command`, `info_collector.read_topology_file` |
| `reporting/observation_reports.py` | 276 | `--evidence-dir` (Stage 2 `*.txt`)     | 4 CSV + XLSX reports                             | `report_sections`, `evidence_sources`                                                      |
| `reporting/report_sections.py`     | 835 | evidence records                       | 4 pandas DataFrames                              | `evidence_sources`                                                                         |
| `reporting/evidence_sources.py`    | 198 | evidence `*.txt`                       | signature-classified record sets                 | —                                                                                          |

`reporting/` re-derives from Stage 2 evidence what Stages 3 and 4 also derive — see the
duplication analysis in `doc/data_flow.md`.

---

## 11. Duplication inventory (input to Tasks 2, 3, 4, 12)

Found mechanically, then confirmed by reading each site.

| #   | Duplicated thing                                                                                     | Sites                                                                                                                                                                                                                                                                                    | Risk                                                                                                |
| --- | ---------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------- |
| D1  | **YAML read + error wrap**                                                                           | `stage1.read_topology_file`, `stage1.load_catalogue`, `stage2.journey_builder.load_plan`, `stage3.plan_loader.read_plan`, `stage3.evidence_loader.read_package`, `stage4.plan_loader.load_plan`, `stage4.report_loader.load_document`, `preflight.read_topology` — **8 implementations** | medium — divergent error messages, divergent behaviour on empty/missing                             |
| D2  | **YAML/text write** (mkdir parents, `safe_dump(sort_keys=False)`, provenance header)                 | `stage1.write_plan`, `stage2.evidence_exporter.write_package_document`, `stage3.verification_exporter.write_report`, `stage4.profile_exporter.write_yaml` + `write_text` — **5 implementations**                                                                                         | low–medium                                                                                          |
| D3  | **SID index + longest-prefix match**                                                                 | `stage1.match_localsid`, `stage2.journey_builder.build_sid_index`/`match_sid`, `stage3.plan_loader._sid_index`/`_match_sid` — **3 implementations**                                                                                                                                      | **high** — Stage 2 and Stage 3 disagreeing on which SID an address matches produces a wrong verdict |
| D4  | **Status vocabulary + `worst()` aggregation**                                                        | `stage3.verifier` (`PASS/FAIL/INCOMPLETE`, `SEVERITY`, `worst`), `stage4.report_loader` (same four constants), `setup.preflight` (`PASS/WARN/FAIL`, own `SEVERITY`, own `worst`) — **3 implementations, 2 different vocabularies**                                                       | **high** — Stage 4 re-declares Stage 3's verdict constants; they can drift                          |
| D5  | **Forwarding-behaviour set**                                                                         | `stage2.journey_builder.FORWARDING_BEHAVIOURS`, `stage3.plan_loader.FALLBACK_FORWARDING`, `legacy.FORWARDING_BEHAVIORS` — 3 copies, 2 spellings                                                                                                                                          | medium                                                                                              |
| D6  | **`DEFAULT_HEADEND_BEHAVIOUR = "H.Encaps"`**                                                         | `stage2.journey_builder`, `stage3.plan_loader`                                                                                                                                                                                                                                           | low                                                                                                 |
| D7  | **`run_command` subprocess wrapper**                                                                 | `stage2.experiment_runner.run_command`, `common.environment._run`, `legacy.run_command`                                                                                                                                                                                                  | low                                                                                                 |
| D8  | **Lab-prefix derivation**                                                                            | `experiment_runner.derive_lab_prefix`, `preflight.lab_prefix`, `legacy.derive_lab_prefix`                                                                                                                                                                                                | medium                                                                                              |
| D9  | **PCAP magic/linklayer constants + parser**                                                          | `stage2.evidence_collector`, `legacy.packet_capture`                                                                                                                                                                                                                                     | low (legacy is dead)                                                                                |
| D10 | **Tolerant document readers** (`_mapping`, `_sequence`, `_text`, `_text_list`, key-candidate `pick`) | `stage4.report_loader`, `stage3.evidence_loader`, `reporting.evidence_sources.pick`                                                                                                                                                                                                      | medium                                                                                              |
| D11 | **`build_hop_model`**                                                                                | `stage2.journey_builder:155`, `legacy.packet_capture:223`                                                                                                                                                                                                                                | low (legacy is dead)                                                                                |
| D12 | **Markdown table/bullet helpers**                                                                    | `stage4.profile_exporter._bullets`/`_overview_table`/`_verification_table`, `legacy.render_observation_markdown`                                                                                                                                                                         | low                                                                                                 |

**Ranked by risk to the correctness of a verdict: D3, D4, D1.** D3 is the same class of hazard
that `common/usid.py` was created to remove — two stages doing the same arithmetic
independently — and it has not been closed yet.

---

## 12. Dead and orphaned code (input to Task 14)

| Path                                                                                    | Status              | Evidence                                                                                                |
| --------------------------------------------------------------------------------------- | ------------------- | ------------------------------------------------------------------------------------------------------- |
| `scripts/legacy/packet_capture.py` (1060 L)                                             | **dead**            | imported only by `overhead.py`, whose import path cannot resolve it. Superseded by `stage2/`.           |
| `scripts/legacy/packet_capture_README.md`                                               | **keep — move**     | documents _why_ observation and verification were split; belongs in the methodology, not in `legacy/`   |
| `unused/stage4/characterizer.py`                                                        | dead                | superseded by `stage4/interpreter.py`                                                                   |
| `unused/deployment/srv6_bash/*.sh`, `unused/configs/`                                   | dead                | superseded                                                                                              |
| `behaviors/behaviors.json`, `behaviors/observation_methodology.json`                    | **stale duplicate** | duplicates `behaviour_catalogue.yaml` + `behaviour_registry.yaml` with an older schema; read by nothing |
| `stage2/evidence/` (committed evidence + 30 pcaps)                                      | stale artefact      | superseded by `runs/`; `test_srh_evolution.py` still reads it as a fixture                              |
| `stage3/verification_report.yaml`, `stage4/*.yaml`, `stage4/characterization_report.md` | stale artefacts     | in-tree copies of what now belongs in `runs/<id>/`                                                      |
| `stage1/observation_plan.yaml`                                                          | **fixture, in use** | read by `test_srh_evolution.py` and `test_usid.py`                                                      |

Note the tension: several "stale artefacts" are load-bearing **test fixtures**. They cannot
simply be deleted; they must be moved to `tests/fixtures/` first (Task 14).

---

## 13. What the architecture gets right

Stated plainly, because the simplification work must not damage it:

1. **Files, not objects, between stages.** Any stage re-runs from the previous stage's
   artefacts without the lab.
2. **Verdicts exist in exactly one stage.** Stage 2 refuses to interpret; Stage 4 refuses to
   re-verify. That boundary is the methodological contribution.
3. **`INCOMPLETE` is distinct from `FAIL`.** "The evidence contradicts the plan" and "the
   evidence needed was never collected" are different claims, and the report says so.
4. **Declared state is read from declared sources only.** Stage 1 never reads a running lab,
   and the plan header says so.
5. **`common/usid.py` exists and is tested for agreement across stages.** The pattern to
   extend, not to invent.

The problems found are all at the edges: duplicated readers and writers, no package
structure, performance disconnected, and stale artefacts committed beside live fixtures.
