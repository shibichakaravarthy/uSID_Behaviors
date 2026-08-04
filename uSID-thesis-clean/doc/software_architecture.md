# Software Architecture, Purpose, and Result Production

## Scope

This document describes the project as software: its configuration files, runtime
components, Python tools, data flow, and produced artefacts.  It intentionally does
not make research or protocol claims beyond what the tools record.

## Purpose

The project is a reproducible SRv6/uSID laboratory and observation toolchain.  It
turns a version-controlled network definition and a running Containerlab deployment
into durable, inspectable results.

Its principal design rule is:

> Configuration defines what is expected; packet captures provide what was observed;
> verification is the only layer that compares the two.

This separation prevents a result generated from configuration from being mistaken
for a measurement.  It also lets the collection and interpretation stages be rerun
independently.

## Software Components

| Area | Location | Responsibility |
|---|---|---|
| Topology definition | `topology/` | Containerlab YAML files define nodes, links, addressing, mounts, and lab variants. `apply_fiber_model.py` applies link-model settings (requires a host kernel with netem). |
| Router configuration | `configs/Ipv6/`, `configs/SRv6/`, `configs/uSID/` | FRR daemon and router configurations for the three experiment modes. |
| Node provisioning | `deployment/usid/`, `deployment/srv6_bash/`, `deployment/nftables/`, `deployment/suricata/` | Shell scripts and service configurations install LocalSIDs, steering policies, firewall rules, and IDS support. |
| Router image | `docker/frr-usid/` | Dockerfile, startup script, build script, and FRR patch used to produce the lab router image. |
| Behaviour catalogue | `behaviors/behaviors.json` | Machine-readable catalogue of behaviours covered by the project. |
| End-to-end workflow | `scripts/phase1/` to `scripts/phase7/` | Seven Python phases that qualify, execute, observe, extract, verify, explain, and assess end-to-end programs. |
| Individual-behaviour workflow | `scripts/Individual Network Program Evaluation/` | Independent, YAML-driven test harness for one SRv6 behaviour on a device under test. |
| Final utilities | `scripts/final/` | Packet-capture, delay, overhead, and execution-path presentation utilities. |
| Documentation | `doc/` | Methodology and generated-result explanations, including this architecture guide. |

## Runtime and Python Dependencies

The pinned Python dependencies are in `requirements.txt`:

| Tool/library | Used for |
|---|---|
| Python 3 | All orchestration, parsing, validation, extraction, reporting, and result serialization. |
| Scapy | Reading and decoding packets and SRv6/SRH fields in Python. |
| PyYAML | Loading behaviour and laboratory YAML files in the individual-behaviour workflow. |
| NumPy | Numeric arrangement used by reporting/graph generation. |
| Matplotlib | Figures generated from already-calculated metrics. |
| Python standard library | CLI parsing, JSON/CSV output, file paths, hashing, subprocess control, timestamps, and aggregation. |

The Python tools operate with the following laboratory software:

| Software | Role |
|---|---|
| Docker | Builds and runs the FRR/uSID router image and supporting containers. |
| Containerlab | Deploys the topology defined in the `*.yml` files. |
| FRRouting (FRR) | Provides routing and SRv6/uSID control-plane configuration inside router containers. |
| Linux SRv6 kernel support and `iproute2` | Installs and exposes `seg6local` and encapsulation state. |
| `tcpdump` | Captures raw traffic at configured observation interfaces. |
| Wireshark `tshark` | Independently decodes capture fields during observation qualification. |
| `ping`/`ping6` and `iperf3` | Generate probes and optional performance measurements. |
| `nicolaka/netshoot` | Capture-sidecar image used by the individual-behaviour experiments. |

Most live operations require privileges sufficient for Docker/Containerlab, packet
capture, and raw-socket traffic generation.

## Architecture and Data Flow

```text
Version-controlled sources
  topology + FRR configs + provisioning scripts + behaviour definitions
                              |
                              v
                     Phase 1: declared state
              collected/{topology,routers,localsids,policies,hosts}.json
                              |
             +----------------+----------------+
             |                                 |
             v                                 v
  Phase 2: program definitions        Phase 3: expected-state snapshot
  execution/*.json                    + live captures and measurements
             |                                 |
             |                                 v
             |                    raw/<program>/*.pcap, manifests, iperf JSON
             |                                 |
             +--------------+------------------+
                            v
                observations/observations.json
                            |
                            v
      Phase 4: validation, metrics, evidence, tables, graphs, report
                            |
             +--------------+------------------+
             |                                 |
             v                                 v
       Phase 5: verification              Phase 6: narratives
             |                                 |
             +--------------+------------------+
                            v
                   Phase 7: assessment.json
```

The arrows carry files, not in-memory objects between phases.  Each phase can
therefore be rerun from its recorded inputs without re-running a live laboratory
step.  Phase 4 never touches the lab: it only reads Phase 3 artefacts.

## End-to-End Python Workflow

| Phase | Main tools | Inputs | Result production |
|---|---|---|---|
| 1. Environment qualification | `info_collector.py`, `validator.py`, `observer.py`, `qualify.py` | Topology, configuration, provisioning files; live container state; qualification PCAPs | Writes a declared-state JSON set, validation reports, capture/dissector audit, and `qualification_verdict.json`. |
| 2. Network-program execution | `run.py`, `programs.py`, `configure.py`, `execute.py`, `lab.py` | Phase 1 collected state and running lab | Discovers policies, checks installed steering routes, sends probes, and writes one execution JSON record per program plus `summary.json`. |
| 3. Execution observation | `run.py`, `knowledge.py`, `collect.py`, `observe.py`, `pcap_parser.py`, `usid_math.py` | Collected state plus live packet capture and optional ping/iperf output | Saves raw PCAPs and collection manifests, then reconstructs per-probe paths, packet state, header fields, and operations in `observations.json`. |
| 4. Evidence extraction and analysis | `run.py`, `validate.py`, `analysis/`, `extract.py`, `summarize.py`, `aggregate.py`, `reporting/` | Phase 3 expected-state snapshot, observations, and raw measurement manifests | Produces expected-versus-observed validation, per-event evidence, four metric dimensions, composite summaries, JSON/CSV tables, figures, and Markdown reports. |
| 5. Execution verification | `run.py`, `expectation.py`, `verify.py` | Phase 2 program records, Phase 1 topology, Phase 4 evidence | Builds the expected forwarding model and writes per-property, per-probe verification counts and ratios to `verification.json`. |
| 6. Behaviour interpretation | `run.py`, `narratives.py` | Phase 2 programs, Phase 5 verification, Phase 4 evidence summary | Writes explanatory narratives to `interpretation.json`.  The generator rejects evaluative wording so this output remains explanatory. |
| 7. Impact assessment | `run.py`, `assess.py` | Phase 2 objectives, Phase 6 interpretation, Phase 4 evidence summary, Phase 3 performance manifests | Writes `assessment.json`, which relates measured effects to declared objectives and explicitly withholds categories without an applicable objective. |

### Phase boundaries

- Phases 1–3 interact with the laboratory.  Phase 1 reads and qualifies it;
  Phase 2 configures/checks steering and injects probes; Phase 3 captures and
  reconstructs observations.
- Phases 4–7 are offline consumers of earlier artefacts.  They do not alter or
  re-measure the lab.
- `validate.py` in Phase 4 is the comparison boundary for its analysis pipeline.
  Observation is derived from PCAPs; expected state comes from the Phase 3
  snapshot.

## Result Artefacts

| Directory | Primary artefacts | Meaning |
|---|---|---|
| `scripts/phase1/collected/` | `experiment.json`, `topology.json`, `routers.json`, `localsids.json`, `policies.json`, `hosts.json` | Parsed declared state used as a stable reference. |
| `scripts/phase1/results/qualification/` | validation JSON, observation audit CSV, `qualification_verdict.json` | Environment and observation-tool qualification results. |
| `scripts/phase2/results/execution/` | `<program>.json`, `summary.json` | Program definition, configuration checks, probe execution status, and timestamps. |
| `scripts/phase3/results/raw/` | PCAP files, collection manifests, optional `iperf.json` | Immutable/raw measurement inputs for later interpretation. |
| `scripts/phase3/results/observations/` | `knowledge.json`, `observations.json` | Expected-state snapshot and PCAP-derived facts for every reconstructed probe. |
| `scripts/phase4/results/` | `observations/validation.json`, `evidence/`, `analysis/`, metric directories, `metrics.json`, `summary.json`, `report/` | Validated evidence, metrics, tables, graphs, and report output. |
| `scripts/phase5/results/` | `verification.json` | Verification properties, counts, and ratios by program. |
| `scripts/phase6/results/` | `interpretation.json` | Explanatory narratives derived from verified evidence. |
| `scripts/phase7/results/` | `assessment.json` | Objective-scoped impact assessment and withheld conclusions. |

Generated directories are working results, not source configuration.  Several
controllers intentionally replace their own prior output on each run; preserve or
copy an output directory when comparing separate runs.

## Individual Network Program Evaluation Tool

The directory `scripts/Individual Network Program Evaluation/` is a separate,
smaller Python application.  It tests a single SRv6 behaviour rather than an
end-to-end policy across the main topology.

```text
behaviors/<id>/behavior.yaml
          |
          v
deploy.py -> traffic.py -> characterize.py -> verify.py/checks.py -> report.py
          |                  observed packet evolution       verdict
          +-- lab.py and _send.py support deployment and probes
```

- `run_experiment.py` orchestrates a complete behaviour run.
- `deploy.py` installs the behaviour and checks installation success.
- `traffic.py` captures ingress and egress packets while sending known probes.
- `characterize.py` derives packet evolution from captures without reading the
  expected transformation.
- `verify.py` and `checks.py` compare that evolution with the YAML/RFC-derived
  expectation.
- `report.py` writes a human-readable evolution-first report.
- `catalog.py`, `validate.py`, and `lab.py` validate definitions and lab wiring.

For each behaviour, the tool writes results below `results/<behaviour-id>/`,
including ingress/egress PCAPs, `observation.json`, an evidence manifest, and a
Markdown report.  The top-level `results/summary.json` and `summary.md` provide
the run summary.  Its principal outcomes are `VERIFIED`, `MISMATCH`, and
`NOT_INSTALLED`; the result records distinguish inability to install a behaviour
from an installed behaviour whose observed packets differ from expectation.

## Reproducing Results

From `uSID-thesis-clean/`, the phase scripts are normally executed in order:

```bash
python3 scripts/phase1/info_collector.py
python3 scripts/phase1/validator.py
python3 scripts/phase1/observer.py
python3 scripts/phase1/qualify.py
python3 scripts/phase2/run.py
python3 scripts/phase3/run.py
python3 scripts/phase4/run.py
python3 scripts/phase5/run.py
python3 scripts/phase6/run.py
python3 scripts/phase7/run.py
```

Before the live phases, build the router image and deploy the required Containerlab
topology.  The individual-behaviour tool has its own lab and command sequence;
see `scripts/Individual Network Program Evaluation/README.md`.

## Reading a Produced Result

For an auditable result, follow the trace in reverse:

```text
assessment / narrative / verification / metric
        -> Phase 4 evidence or validation
        -> Phase 3 observation
        -> raw PCAP or collection manifest
        -> Phase 1 declared state and qualification verdict
```

This trace identifies whether a value is a configured expectation, a measured
packet fact, a derived metric, a verification comparison, or an objective-based
assessment.

## Complete Project Python File Catalogue

This catalogue covers all project-owned Python files.  It excludes the `jani/`
virtual-environment directory because it contains third-party `pip` source, not
project software.  Files named `__init__.py` are package markers unless stated
otherwise.

### Topology and shared package

| File | Description |
|---|---|
| `topology/apply_fiber_model.py` | Reads the `fiber_model` section of the uSID topology and applies calculated Linux `tc netem` delay, jitter, and packet-loss settings to running Containerlab links. Requires the host kernel to provide netem (`CONFIG_NET_SCH_NETEM`); a preflight probe aborts with instructions if it is missing. |
| `scripts/__init__.py` | Marks the top-level scripts directory as a Python package. |

### Phase 1 — environment qualification

| File | Description |
|---|---|
| `scripts/phase1/info_collector.py` | Parses topology YAML, FRR configuration, and provisioning scripts into the declared-state JSON files: experiment, topology, routers, LocalSIDs, policies, and hosts. It also resolves declared uSID paths. |
| `scripts/phase1/validator.py` | Queries the deployed containers and checks infrastructure, IPv6 links, IS-IS control plane, routes, LocalSIDs, policies, and relevant SRv6 settings against the declared state. |
| `scripts/phase1/observer.py` | Qualifies stored captures: verifies capture completeness and timestamps, extracts SRH fields with a pure-Python parser, compares those fields with `tshark`, and emits the observation audit. |
| `scripts/phase1/qualify.py` | Consolidates characterization, platform-validation, and observation-qualification artefacts into the Phase 1 acceptance verdict. |

### Phase 2 — network-program execution

| File | Description |
|---|---|
| `scripts/phase2/run.py` | Phase controller. Selects discovered programs, coordinates configuration and probe execution, and writes per-program execution records and the summary. |
| `scripts/phase2/programs.py` | Converts declared policies and topology state into executable end-to-end program definitions; builds topology adjacency, resolves endpoints, and calculates shortest paths. |
| `scripts/phase2/configure.py` | Checks that the headend contains the intended SRv6 encapsulation route and segment list before traffic is sent. |
| `scripts/phase2/execute.py` | Sends probe traffic from the source node, parses ping output, and produces `EXECUTED` or explanatory non-execution records. |
| `scripts/phase2/lab.py` | Shared Containerlab/Docker helpers for loading Phase 1 state, deriving the container prefix, checking nodes, and running commands inside nodes. |

### Phase 3 — execution observation

| File | Description |
|---|---|
| `scripts/phase3/__init__.py` | Marks Phase 3 as a package. |
| `scripts/phase3/run.py` | Phase controller. Snapshots expected state, starts collection or reuses raw input in offline mode, reconstructs observations, and writes Phase 3 handoff artefacts. |
| `scripts/phase3/common.py` | Shared paths, JSON I/O, logging, provenance metadata, hashing, and Containerlab command utilities. |
| `scripts/phase3/knowledge.py` | Loads the collected state and synthesizes/validates expected journeys used for collection and later comparison. |
| `scripts/phase3/synthesize.py` | Builds expected journeys from topology and policy data, including waypoint chains, uSID containers, traffic endpoints, shortest-path references, and expected overhead. |
| `scripts/phase3/collect.py` | Captures traffic at the selected interfaces, runs probe and optional throughput measurements, and writes PCAPs plus a collection manifest for each journey. |
| `scripts/phase3/pcap_parser.py` | Parses captured packet data and exposes the IPv6/SRH fields used to reconstruct events. |
| `scripts/phase3/usid_math.py` | Provides uSID address/container decoding and shift arithmetic shared by observation and later analysis. |
| `scripts/phase3/observe.py` | Reads PCAP events, correlates them by flow/probe identity, classifies operations such as encapsulation, uN, transit, and decapsulation, and writes `observations.json`. |

### Phase 4 — evidence extraction, analysis, and reporting

| File | Description |
|---|---|
| `scripts/phase4/run.py` | Offline phase controller. Runs validation, all metric analyses, aggregation, reporting, and event-evidence extraction from Phase 3 artefacts. |
| `scripts/phase4/paths.py` | Defines the read-only Phase 3 evidence root and the Phase 4 output root; wires shared Phase 3 modules onto the import path. |
| `scripts/phase4/validate.py` | The expected-versus-observed comparison layer. It checks observed paths, behaviours, destination evolution, shifts, and related program properties against the expected model. |
| `scripts/phase4/extract.py` | Converts reconstructed hop records into normalized per-event evidence records with before/after packet state and field deltas. |
| `scripts/phase4/summarize.py` | Groups event evidence into per-program summaries: paths, transitions, header evolution, overhead, timing, and completion. |
| `scripts/phase4/aggregate.py` | Combines already-produced metrics into the execution-cost and overall-network-performance composite indicators using `weights.json`. |
| `scripts/phase4/analysis/__init__.py` | Registers and runs the four analysis dimensions, then merges their results into `metrics.json`. |
| `scripts/phase4/analysis/behavior.py` | Produces behaviour characteristics: operation counts and sequence, diversity, timeline, and order consistency. |
| `scripts/phase4/analysis/packet.py` | Produces packet characteristics from observed headers: SRH lifetime, destination-address evolution, active uSID evolution, and Segments Left evolution. |
| `scripts/phase4/analysis/execution.py` | Produces execution characteristics: measured header overhead, uSID shift count, weighted complexity, capture-based inter-hop latency, and programmed-policy descriptors. |
| `scripts/phase4/analysis/network.py` | Produces network characteristics: hops, path determinism/stability, forwarding consistency, RTT, jitter, loss, packet-size results, one-way delay, baseline, and optional throughput. |
| `scripts/phase4/reporting/__init__.py` | Exposes the reporting entry point used by the Phase 4 controller. |
| `scripts/phase4/reporting/catalog.py` | Defines the metric catalogue and the JSON/CSV/figure artefacts owned by each metric. |
| `scripts/phase4/reporting/exports.py` | Exports metric values into per-metric JSON files and inspectable CSV tables without recalculating the metrics. |
| `scripts/phase4/reporting/graphs.py` | Renders publication figures from exported CSV data. |
| `scripts/phase4/reporting/report.py` | Generates the Markdown results report and the results-directory README/catalog with experiment provenance. |
| `scripts/phase4/reporting/style.py` | Holds common plotting style, colors, labels, and presentation helpers used by graph generation. |

### Phases 5–7 — verification, explanation, and assessment

| File | Description |
|---|---|
| `scripts/phase5/run.py` | Builds expected models for Phase 2 programs, verifies Phase 4 evidence, and writes verification properties, counts, and ratios. |
| `scripts/phase5/expectation.py` | Derives expected waypoints, acceptable paths, SID order, and unsteered references from program definitions and topology. |
| `scripts/phase5/verify.py` | Groups extracted events by probe and evaluates forwarding path, SID sequence, destination evolution, encapsulation, decapsulation, and delivery properties. |
| `scripts/phase6/run.py` | Reads program definitions, verification, and evidence summaries; produces or prints the Phase 6 interpretation file. |
| `scripts/phase6/narratives.py` | Generates explanation-only narratives for path steering, uSID advancement, SRH invariance, and encapsulation lifecycle; rejects evaluative language. |
| `scripts/phase7/run.py` | Loads all required upstream artefacts and Phase 3 performance manifests, then writes or prints the final objective-scoped assessment. |
| `scripts/phase7/assess.py` | Implements routing, protocol, service, and performance assessments; determines whether each category is admissible for the declared objective. |

### Individual Network Program Evaluation application

| File | Description |
|---|---|
| `scripts/Individual Network Program Evaluation/srv6observe/__init__.py` | Marks `srv6observe` as the package for the standalone behaviour-evaluation tool. |
| `scripts/Individual Network Program Evaluation/srv6observe/run_experiment.py` | Main orchestrator. Runs deployment, capture, characterization, verification, and reporting repeatedly for one behaviour or the whole catalogue. |
| `scripts/Individual Network Program Evaluation/srv6observe/catalog.py` | Finds behaviour directories and loads their `behavior.yaml` definitions. |
| `scripts/Individual Network Program Evaluation/srv6observe/validate.py` | Validates the behaviour definition for protocol constraints and experiment completeness before deployment. |
| `scripts/Individual Network Program Evaluation/srv6observe/lab.py` | Loads rig/behaviour YAML and provides Docker and node-command helpers. |
| `scripts/Individual Network Program Evaluation/srv6observe/deploy.py` | Installs a behaviour on the DUT and verifies the installed `seg6local` route, route lookup, and required sysctls. |
| `scripts/Individual Network Program Evaluation/srv6observe/traffic.py` | Creates known Scapy probes, starts `tcpdump` sidecars, sends traffic, and saves DUT ingress and egress PCAPs. |
| `scripts/Individual Network Program Evaluation/srv6observe/_send.py` | Standard-library raw-socket sender copied into the tester container; replays Ethernet frames from a PCAP at a requested packet rate. |
| `scripts/Individual Network Program Evaluation/srv6observe/characterize.py` | Reads only ingress/egress PCAPs and creates an expectation-blind description of paired-packet evolution. |
| `scripts/Individual Network Program Evaluation/srv6observe/checks.py` | Defines reusable pure verification checks, including uSID shift, SRH/payload transitions, forwarding, and packet-completeness checks. |
| `scripts/Individual Network Program Evaluation/srv6observe/verify.py` | Applies the YAML-declared checks to the characterization and derives `NOT_INSTALLED`, `VERIFIED`, or `MISMATCH`. |
| `scripts/Individual Network Program Evaluation/srv6observe/report.py` | Writes machine-readable observations, human-readable per-behaviour reports, and the cross-behaviour Markdown summary. |
| `scripts/Individual Network Program Evaluation/tests/test_validate.py` | Automated tests for behaviour-definition validation. |
| `scripts/Individual Network Program Evaluation/tests/test_checks.py` | Automated tests for reusable verification-check behaviour. |

### Final/standalone utilities

| File | Description |
|---|---|
| `scripts/final/packet_capture.py` | Standalone capture workflow that derives journeys and interfaces from configuration, runs captures and traffic, reconstructs observations, and produces a Markdown/Mermaid capture report. |
| `scripts/final/overhead.py` | Reads observation plans and PCAPs, extracts raw packet fields, correlates packet progression, and writes CSV/text traces for uSID overhead analysis. |
| `scripts/final/Network Programming Execution Path.py` | Reads the extracted CSV observations and LocalSID state, classifies execution steps, and renders execution-path PNG diagrams. |
| `scripts/final/Delay.py` | Runs repeated pings to configured service endpoints, stores measurements, and produces a Matplotlib delay-comparison graph. |
