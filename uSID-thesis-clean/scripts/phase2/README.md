# SRv6 Behavior Verification Environment (BVE) — Phase 2

A reusable, reproducible framework that verifies each SRv6/uSID behavior
executes exactly according to its expected forwarding semantics before it
is used inside larger SRv6 network programs (Phase 3/4). Stdlib-only
Python, following the Phase 1 toolchain philosophy.

## Pipeline

```
Behavior Registry (../../behaviors/behaviors.json — single source of truth)
  → Experiment Generator      → experiments/generated/<BH>.json
  → Expected State Generator  → <run>/expected.json      (never in git)
  → Behavior Deployment       → deployment.json          (iproute2 | frr)
  → Installation Verification → install_verification.json (3-gate)
  → Traffic Execution         → injection/*.pcap, injection.json
  → Observation Framework     → pcaps/, state/*.json
  → Behavior Characterization → characterized.json + behavior_trace.md
  → Behavior Verification     → comparison.json (verdict + confidence)
  → Evidence Collection       → evidence.json (sha256) + manifest.json
  → Automatic Report          → report.md
  → Verified Behavior Library → results/library.{json,md}
```

Core methodological rule: **characterization is expectation-blind** — it
reads only evidence (pcaps, state snapshots, the injection record), never
`expected.json`. Verification is a mechanical field-by-field comparison
of two structured models. `behavior_trace.md` is a human-readable
reconstruction for the reader; it never participates in verification.

Verdicts: `VERIFIED` / `FAILED` / `PARTIALLY_VERIFIED` / `NOT_SUPPORTED`.
Confidence (HIGH/MEDIUM/LOW) is derived mechanically from which evidence
classes are present — never assigned by hand.

## Layout

```
registry/           loader for the repo-root behavior registry
generation/         rig model + generator.py (behavior data, experiment,
                    expected model)
deployment/         deploy (iproute2/frr) + 3-gate installation verifier
execution/          injector.py (packet build + pcap + replay)
                    sender.py (runs inside tester container)
observation/        packet / routing / interface / system / topology
characterization/   expectation-blind evidence -> characterized.json
verification/       invariant library + verdict engine
reporting/          report.md, library, manifest + evidence index
orchestration/      run_behavior.py (end-to-end), selftest_offline.py
topology/           behavior_lab.clab.yml — 4-node rig
```

## Workflow

When you open `phase2/`, the experimental flow is:

1. `registry/` loads the behavior definition.
2. `generation/generator.py` builds the runnable experiment and the expected model.
3. `deployment/` installs the behavior and checks that it is really active.
4. `execution/injector.py` builds packets, writes pcaps, and replays them from the tester.
5. `observation/observers.py` collects packet captures and state snapshots.
6. `characterization/` reconstructs what happened from evidence only.
7. `verification/` compares observed behavior against the expected model.
8. `reporting/` writes the report, manifest, evidence index, and updates the behavior library.
9. `orchestration/` ties the whole run together.

Rig: `tester — dut — helper — sink`; one behavior per DUT per experiment.
Captures run in netshoot tcpdump sidecars at `dut:eth1` (ingress) and
`dut:eth2` (egress); injection replays crafted frames from the tester's
namespace, addressed to the DUT's real MAC.

## Usage

```bash
cd scripts/phase2

# 0. validate the pipeline itself (no lab needed)
python3 -m orchestration.selftest_offline

# 1. bring up the rig
sudo containerlab deploy -t topology/behavior_lab.clab.yml

# 2. Run B — kernel installation (expected: VERIFIED)
python3 -m orchestration.run_behavior BH001 --method iproute2

# 3. Run A — FRR-managed installation (gap probe; a NOT_SUPPORTED verdict
#    with full evidence is the finding, not an error)
python3 -m orchestration.run_behavior BH001 --method frr

# results
cat results/library.md
```

## Adding a behavior

1. Registry entry in `../../behaviors/behaviors.json` (if not present).
2. Add the behavior data entry in `generation/generator.py`.
3. If its semantics need a check that no existing invariant expresses,
   add one function to `verification/invariants.py`.

No other code changes: the framework/experiment separation is the point.
