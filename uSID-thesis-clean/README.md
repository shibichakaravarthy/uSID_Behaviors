# SRv6 Network-Programming Execution Characterization

This repository implements the active thesis methodology:

SRv6 Network-Programming Execution Characterization

The active flow is:

Policy -> policy validation -> topology understanding -> logical SRv6 program -> Classic / uSID representation -> expected execution model -> policy installation -> preflight -> observation-plan generation -> packet/node/performance collection -> raw evidence -> packet parsing -> packet correlation -> execution-event reconstruction -> normalized dataset -> mathematical metrics -> experiment analysis -> tables -> graphs -> Excel / thesis outputs

The central analytical unit is the execution event.

An execution event is:

E_i = (N_i, B_i, X_i^before, X_i^after, F_i)

where:

- N_i is the node that executed the behaviour
- B_i is the SRv6 behaviour
- X_i^before is the observed packet/node state before execution
- X_i^after is the observed packet/node state after execution
- F_i is the forwarding transition

This methodology replaces the old D/I/U classification and PASS/FAIL verification centre with event-based characterization.

## What the repository does

- validates a logical policy against the lab topology
- derives a representation-neutral program into Classic or uSID
- predicts the expected execution model before observation
- plans passive observation points and failure timing
- collects raw packet, node and performance evidence
- correlates packet observations deterministically
- reconstructs execution events from valid before/after observations
- derives a normalized research dataset
- calculates metrics that can be reproduced from that dataset
- generates experiment analysis, tables, graphs and Excel outputs

## Active policy set

The current active policies are:

- P01: Traffic steering / traffic engineering
- P02: Service chaining
- P03: Policy-based / VRF-aware routing

These are represented as logical policy definitions in the `policies/` directory and encoded into Classic and uSID representations by the active representation engine.

## Dry run

```bash
python3 run_experiment.py --policy P01 --representation classic --dry-run
```

This validates the policy, topology and representation without contacting the lab.

## Active layout

```text
uSID-thesis-clean/
├── run_experiment.py
├── policies/
├── catalogue/
├── docs/
├── src/srv6obs/
├── topology/
├── configs/
├── deployment/
├── docker/
├── results/
├── tests/
├── archive/
└── .venv/
```

## Documentation

- [docs/NEW_METHODOLOGY.md](docs/NEW_METHODOLOGY.md)
- [docs/MIGRATION_REPORT.md](docs/MIGRATION_REPORT.md)

Historical material remains under [archive/](archive/).

## Research model

The current research question is not:

- D, I, or U?
- PASS or FAIL?

The current research question is:

- What changed?
- Where did the change occur?
- Which SRv6 behaviour was associated with the transition?
- How did the packet and forwarding state evolve?
- How did representation affect the evolution?
- How did failure affect execution?
- How repeatable was the execution?

## Notes

- Active outputs are written under `results/`.
- Historical work is preserved under `archive/`.
- The live repository does not rely on archived D/I/U or verification code paths.

