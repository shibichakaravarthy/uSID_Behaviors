# Project structure

The directory names state what each part of the pipeline *does*. They used to
state what order it ran in (`stage1` … `stage5`), which the entry point already
records and which told a reader nothing about the contents.

```
scripts/
  common/            shared kernel: carrier arithmetic, SID matching, documents,
                     verdict vocabulary, environment identity
  declaration/       reads topology, configuration and provisioning; emits the
                     observation plan. Never reads a running laboratory.
  preflight/         qualifies the laboratory before a run is spent on it
  collectors/        everything that requires a live laboratory
    cli/             command execution inside nodes, and traffic generation
    packet/          capture and IPv6/SRH parsing
    control_plane/   routing state as the daemon reports it
    data_plane/      kernel forwarding and seg6local state
    (root)           the observation controller, the journey model, the writers
  models/            the canonical observation, its evidence classes, and what
                     each behaviour is required to do
  correlation/       joining observations into per-packet journeys; node
                     execution and link traversal events
  analysis/          field-level expected-vs-observed comparison
  verification/      the six rules and the single verdict site
  characterization/  RFC meaning attached to what verification passed
  metrics/
    structural/      the closed-form header cost model, and its residual against
                     measurement
    performance/     delay, throughput, resource sampling
    repeatability/   execution-trace stability across runs
  outputs/           the experiment record
  reconstruct.py     rebuilds the packet-level record from archived evidence
```

## Where the data lives, and why not in `raw_data/` and `derived_data/`

A global split into `raw_data/` and `derived_data/` was considered and not
adopted, because it would break the invariant that makes this project
reproducible: **the run directory is the unit of reproducibility.** One
directory holds the plan, the evidence, the verdicts and the environment that
produced them, so two runs can be compared without either having been
overwritten, and any stage can be re-run from the artefacts of the one before it
with the laboratory long gone. Splitting a run's raw evidence away from its
derived analysis would put those two halves in different places and make the
pairing implicit rather than structural.

The raw/derived distinction is preserved *inside* each run, where it belongs:

```
runs/<date>_<nnn>-<mode>/
  observation_plan.yaml      declared, before anything was observed
  preflight.yaml             the laboratory's condition and identity
  evidence/                  RAW — never modified, never regenerated
    pcaps/                     the captures themselves
    Packet_Evidence.txt        one JSON Lines record per packet per point
    SRv6_Evidence.txt          the parallel routing-header record
    Kernel_Evidence.txt        forwarding state as collected
    evidence_package.yaml      the aggregated view of the above
  <node>/                    RAW — per-node control plane, data plane, resources
  derived/                   DERIVED — regenerable, safe to delete
    observations.jsonl         the canonical observation stream
    journeys.jsonl             per-packet paths and correlation confidence
    executions.jsonl           per-node field comparison and derived verdict
    traversals.jsonl           the link invariant
    observability.json         per-attribute observability
    summary.json               counts and verdicts
  verification_report.yaml   DERIVED
  characterization_report.md DERIVED
```

Deleting any `derived/` directory loses nothing: `scripts/reconstruct.py` rebuilds
it from `evidence/` without a laboratory.

## `policies/` and `experiments/`

Neither directory was created, because creating an empty one would suggest a
separation that does not yet exist. Today a policy is declared inside the
provisioning scripts under `deployment/`, and an experiment is synthesised by
the declaration stage from those scripts plus the topology. Extracting policies
into standalone declarative files is a worthwhile change — it is what would make
adding a policy a data change rather than a configuration edit — but it is a
change to how the laboratory is described, not to how it is analysed, and it
should be made deliberately rather than as a side effect of moving directories.

## What moved

| Was | Is | Note |
|---|---|---|
| `scripts/stage1/` | `scripts/declaration/` | |
| `scripts/setup/` | `scripts/preflight/` | |
| `scripts/stage2/` | `scripts/collectors/` | split by evidence source |
| `scripts/stage3/` | `scripts/verification/` | |
| `scripts/stage4/` | `scripts/characterization/` | |
| `scripts/stage5/` | `scripts/metrics/repeatability/` | |
| `scripts/performance/` | `scripts/metrics/performance/` | still outside the pipeline |
| `scripts/reporting/` | `archive/reporting/` | see `archive/README.md` |
| `doc/` | `docs/` | |

The move was checked the way the earlier structural refactor was checked: the
verification and characterization stages were re-run against three archived runs
across both arms, and their output compared line by line with the pre-move
output. Everything was identical apart from the provenance strings that name the
producing script, which changed because the scripts genuinely moved.
