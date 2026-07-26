# Phase 1 — Migration from Information Collection to Environment Qualification

Companion to `phase1_environment_qualification_chapter.md`. It records what changed, what did not, and why — so that the reframing is auditable rather than asserted.

---

## 1. Old methodology → new methodology

| Old | New |
|---|---|
| Phase 1 — Information Collection and Platform Readiness | **Phase 1 — Environment Qualification** |
| Purpose: collect information and validate the platform | Purpose: establish a qualified experimental environment capable of producing trustworthy and reproducible evidence |
| Question: is the platform ready? | Question: is the environment sufficiently qualified to execute and observe SRv6 network programs while producing reliable and reproducible evidence? |
| Outcome: Platform Ready | **Outcome: Qualified Experimental Environment** |
| Three modules, three unrelated questions | Three **activities** answering one question between them |
| Stages A/B/C + a separate "Stage 4" | Stages A/B/C belong to one activity; the toolchain activity uses `O.x` |
| Verdict split across `platform_readiness.json` and a bare check array | One verdict: `qualification_verdict.json` |

**Module reinterpretation** — filenames unchanged, research purpose restated:

| Module | Old role | New activity | Question |
|---|---|---|---|
| `info_collector.py` | Collect configuration | **Environment Characterization** | What experimental environment has been prepared? |
| `validator.py` | Platform validation | **Platform Validation** | Does the deployed environment conform to its intended design? |
| `observer.py` | Observation audit | **Observation Qualification** | Can the observation infrastructure be trusted? |
| `qualify.py` *(new)* | — | **Qualification verdict** | Is the environment qualified? |

---

## 2. Terminology

| Retired | Adopted |
|---|---|
| Information Collection | Environment Characterization |
| Platform Readiness / Platform Ready | Qualified Experimental Environment |
| Readiness gate | Qualification |
| Observation toolchain audit | Observation Qualification |
| Stage 4 / `PHASE = 4` | Observation Qualification, checks prefixed `O.` |
| Validation stage (as a top-level unit) | Activity (three), with stages A/B/C *inside* Platform Validation |
| Collected configuration | Environment description |
| Expected state | Described design |
| Failure reason | Divergence (activity level) / disqualifying finding (phase level) |
| `platform_ready` | `environment_qualified` |

Deliberately **not** adopted, to keep the vocabulary from collapsing into repetition: *Qualification Component*, *Qualification Module*, *Qualification Stage*, *Environment Qualification Component*.

Three terms now do distinct work and should not be interchanged:

- **Characterization** — describing what was prepared.
- **Validation** — comparing a deployment against that description.
- **Qualification** — the phase, and the judgement that the environment may be used as an instrument.

---

## 3. JSON artefacts — keep, rename, reinterpret

### Renamed (zero consumers in code; rename is free)

| Old | New |
|---|---|
| `results/validation/stageA_report.json` | `results/qualification/infrastructure_validation.json` |
| `results/validation/stageB_report.json` | `results/qualification/control_plane_validation.json` |
| `results/validation/stageC_report.json` | `results/qualification/srv6_validation.json` |
| `results/validation/platform_readiness.json` | `results/qualification/platform_validation.json` |
| `results/observation_audit/observer_checks.json` | `results/qualification/observation_qualification.json` |
| `results/observation_audit/field_audit.csv` | `results/qualification/observation_field_audit.csv` |

Both output directories collapse into `results/qualification/` — one phase, one evidence set.

### Added

| New | Why |
|---|---|
| `results/qualification/qualification_verdict.json` | The single artefact later phases cite. Nothing previously combined validation and observation evidence. |

### Kept unchanged and reinterpreted

`collected/experiment.json`, `topology.json`, `routers.json`, `localsids.json`, `policies.json`, `hosts.json` keep their names and schemas. They are reinterpreted in prose as the **environment description**.

**Trade-off.** Research-oriented names (e.g. `environment_characterization.json`) would read better in isolation, but these six files are read by six modules outside Phase 1 — `scripts/phase3/{knowledge,common,synthesize,run}.py`, `scripts/phase4/reporting/report.py`, and `scripts/final/packet_capture.py`. Renaming them buys a marginal narrative gain and costs a cross-phase refactor with real regression risk, against the explicit goal of minimum implementation effort. They are also named for *what they describe* rather than for the activity that produced them, which is correct precisely because Phases 2–7 read them as a description, not as qualification evidence.

`results/observation_packets/pcaps/` is likewise unchanged: `scripts/final/packet_capture.py` writes it and `scripts/final/overhead.py` reads it.

### Not renamed

The three Python modules keep their filenames. Their research purpose is reinterpreted, not their identity; `scripts/phase3/knowledge.py` and `synthesize.py` reference `info_collector.py` by path in their documentation.

---

## 4. Migration plan — changed vs. unchanged

### `info_collector.py` — documentation only

- **Rewritten:** module docstring and `--help` text.
- **Unchanged:** everything else. Every parser, every collector, every output file and field is byte-for-byte as before.

### `validator.py` — renames and narrative only

- **Renamed:** four output files (§3); `write_readiness()` → `write_activity_verdict()`; `platform_ready` → `platform_validated`; `reasons` → `divergences`; default output directory.
- **Added:** `activity` and `phase` fields in each report; a `report` filename in each stage's metadata; a `question` field in the activity verdict.
- **Removed:** `spec_git_revision` from both report shapes, and the `sources` key from the in-memory spec. It was always `null`, since no collector ever wrote it.
- **Rewritten:** module docstring, stage objectives, console output.
- **Unchanged:** **every check.** Stage A/B/C logic, the retry mechanism, the `Lab` query interface, the `Check` dataclass, `PASS`/`FAIL`/`SKIP`/`ERROR`, and the acceptance rule are untouched.

### `observer.py` — envelope and renames

- **Changed:** `PHASE = 4` → `ACTIVITY_ID = "O"`; check identifiers `4.x` → `O.x` (15 identifiers); output filenames and directory.
- **Added:** `build_report()` — output is now the same envelope the validator writes (`phase`, `activity`, `question`, `objective`, `executed_utc`, `observation_points`, `summary`, `accepted`, `checks`) instead of a bare JSON array. This is what lets `qualify.py` read both activities uniformly.
- **Unchanged:** the pure-Python PCAP parser, the `tshark` extraction, all capture/dissection/agreement/negative-control logic, ECMP and post-decapsulation classification, and the CSV field audit contents.

### `qualify.py` — new, ~245 lines

Reads evidence only; issues no query against the laboratory. Establishes characterization acceptance (10 checks), aggregates the other two activities, writes `qualification_verdict.json`, exits non-zero when the environment is not qualified.

### Documentation

- **Added:** `phase1_environment_qualification_chapter.md`, this file.
- **Superseded:** `phase1_information_collection_chapter.md` — retained for reference; delete once the new chapter is adopted.
- **Edited for terminology only:** `observation_methodology_chapter.md` (§W.3, §W.4), `platform_validation_chapter.md` (§X.1, §X.8).

### Compatibility with Phases 2–7

Phases 2–7 read exactly two things from Phase 1: the six `collected/*.json` files and `results/observation_packets/pcaps/`. Both keep their names, locations, and schemas. No downstream file required any edit. Verified by re-running the collector and importing `scripts/phase3/{common,knowledge}.py` against the regenerated output.

---

## 5. Recommendations — implement or leave conceptual

| Change | Recommendation | Reasoning |
|---|---|---|
| Rename Phase 1 to Environment Qualification | **Implemented** | The whole point; costs nothing in code |
| Reinterpret the three modules as activities | **Implemented** — prose + docstrings | No code restructuring needed; the modules already had these boundaries |
| Rename stage/readiness report files | **Implemented** | Zero consumers; removes retired vocabulary from the artefacts themselves |
| Consolidate into `results/qualification/` | **Implemented** | One phase, one evidence set; zero consumers |
| `observer.py` report envelope | **Implemented** | Required for a single verdict; also fixes a genuine asymmetry — this activity previously produced no summary and no acceptance flag |
| `qualification_verdict.json` | **Implemented** | The one substantive addition. Without it "Qualified Experimental Environment" is a phrase with no artefact behind it |
| Git revision and source digests in `experiment.json` | **Rejected** | Prototyped, then removed. It bound the methodology to one version-control system and added code whose only purpose was tracking, for a reproducibility claim that §Y.11 makes without it: characterization is a pure function of its static sources, so the description is regenerable rather than needing to be fingerprinted. The vestigial `spec_git_revision` field was removed with it. |
| `4.x` → `O.x` check identifiers | **Implemented** | Dissolves the three-numbering-scheme collision that the old chapter needed a §Y.1 terminological note to apologise for |
| Rename `collected/*.json` | **Conceptual only** | Six downstream consumers across Phases 2–4; marginal gain, real regression risk |
| Rename the Python modules | **Not done** | Excluded by scope; referenced by path in Phase 3 documentation |
| `Check.stage` → `Check.activity` | **Conceptual only** | Would churn both modules and every emitted record for no methodological gain; the field's *values* now carry the meaning |
| Four components incl. a separate "verdict component" | **Rejected** | Three activities and one consolidated artefact read more clearly, and the verdict is an output rather than an activity |
| Collect SR-TE policies and sysctls | **Recommended, not done** | Would activate two `SKIP`ped Stage C checks with no change to validation logic. Out of scope for a reframing; recorded in §Y.14 as a known gap |

---

## 6. Verification performed

| Check | Result |
|---|---|
| `info_collector.py` regenerates all six files unchanged | 23 nodes, 34 links, 13 locators, 13 LocalSIDs, 2 resolved policies |
| `validator.py` runs all three stages and writes four renamed artefacts | Ran against the live lab; correctly reported divergence (see note) |
| `observer.py` writes the enveloped report | 52 checks over 8 observation points, all passing |
| `qualify.py` — qualified path | `QUALIFIED`, exit 0 |
| `qualify.py` — missing evidence | `NOT QUALIFIED`, names the absent activity, exit 1 |
| Phase 3 modules still import and read `collected/` | No change required |

**Note on the live run.** At the time of migration the laboratory's containers were running but their topology links were detached, leaving only management interfaces. Platform Validation correctly reported this as a divergence and the environment as `NOT QUALIFIED`. This exercised the disqualification path against real state; the qualified path was verified separately against the Platform Validation evidence recorded on 2026-07-24, when all three stages were accepted. A consolidated `QUALIFIED` verdict for the live laboratory should be regenerated once the topology is redeployed.
