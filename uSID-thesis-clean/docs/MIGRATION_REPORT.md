# Migration report

## A. Current active files

The repository was still split between:

- the new dry-run planning pipeline in `src/srv6obs/`
- the legacy D/I/U and PASS/FAIL pipeline in `src/srv6obs/classify.py`, `src/srv6obs/verify.py`, `src/srv6obs/analyse.py`, and the archive-only legacy analysis tree
- old run outputs under `runs/`, `evidence/extracted_data/`, `evidence/extracted/`, and `results/canonical/`
- legacy shell scripts and analysis tooling that still described the pre-migration methodology
- active tests that still exercised D/I/U classification and verification semantics rather than execution events

## B. Files to KEEP ACTIVE

- `run_experiment.py`
- `policies/P01.yaml`, `policies/P02.yaml`, `policies/P03.yaml`
- `catalogue/behaviours.yaml`
- `catalogue/variables.yaml`
- `catalogue/sid_allocation.yaml`
- `src/srv6obs/policy.py`
- `src/srv6obs/topology.py`
- `src/srv6obs/represent.py`
- `src/srv6obs/expect.py`
- `src/srv6obs/capture_plan.py`
- `src/srv6obs/install.py`
- `src/srv6obs/qualify.py`
- `src/srv6obs/collect.py`
- `src/srv6obs/observe.py`
- `src/srv6obs/evidence.py`
- `src/srv6obs/correlate.py`
- `src/srv6obs/performance.py`
- `src/srv6obs/dataset.py`
- `src/srv6obs/metrics.py`
- `src/srv6obs/pipeline.py`
- `src/srv6obs/runlog.py`
- `tests/test_topology_policy_plan.py`
- `tests/test_expected_execution.py`
- `tests/test_program_representation.py`
- `tests/test_reconstruction.py`
- `tests/test_catalogue_consistency.py`
- `tests/test_execution_metrics.py`

## C. Files to REFACTOR

- `README.md`: rewrite as a new methodology overview
- `src/srv6obs/__init__.py`: remove legacy reporting claims
- `src/srv6obs/metrics.py`: replace legacy D/I/U-oriented metrics with execution-event metrics
- `docs/`: replace old methodology docs with the new research narrative
- `catalogue/variables.yaml`: define the new variable and metric model explicitly

## D. Files to MOVE TO ARCHIVE

- `analysis/`
- `analysis/experiments.py`
- `analysis/verification.py`
- `analysis/extract.py`
- `analysis/models/`
- `analysis/comparison/`
- `analysis/correlation/`
- `analysis/reconstruction/`
- `analysis/observability/`
- `analysis/verification/`
- `evidence/extracted_data/`
- `evidence/extracted/`
- `evidence/raw/`
- `runs/`
- `results/canonical/`
- `results/excel/`
- `docs/ANALYSIS_METHOD.md`
- `docs/FORMULAS.md`
- `docs/EVIDENCE_MODEL.md`
- `docs/VALIDATION.md`
- `docs/METHODOLOGY_CORRECTIONS.md`
- `docs/README.md`
- `docs/experiment_protocols/`
- `ARCHITECTURE.md`
- `DATA_MODEL.md`
- `EXPERIMENTS.md`
- `EXTRACTION_SUMMARY.md`
- `README_EXTRACTED_DATA.md`
- `RECONSTRUCTION_REPORT.md`
- `analyse.sh`
- `characterise.sh`
- `run.sh`
- `run_all.sh`
- `run_full_methodology.sh`
- `run_qualification.sh`
- `tests/test_analyse.py`
- `tests/test_classification.py`
- `tests/test_formulas_and_edges.py`
- `tests/test_new_analysis_layer.py`
- `src/srv6obs/analyse.py`
- `src/srv6obs/classify.py`
- `src/srv6obs/verify.py`
- `src/srv6obs/characterise.py`
- `src/srv6obs/extract.py`
- `src/srv6obs/reconstruct.py`

## E. Files to CREATE

- `docs/NEW_METHODOLOGY.md`
- `docs/MIGRATION_REPORT.md`
- `catalogue/variables.yaml`
- `tests/test_execution_metrics.py`
- `archive/legacy_analysis/`
- `archive/legacy_verification/`
- `archive/legacy_datasets/`
- `archive/legacy_results/`
- `archive/legacy_documents/`
- `archive/legacy_scripts/`
- `archive/legacy_tests/`
- `archive/historical_runs/`

## F. Old formulas being removed

- D/I/U observability classification ratios
- PASS/FAIL verification verdicts
- `k_eff` and legacy coverage formulae associated with observability analysis
- old transition-coverage / applicability formulae
- pre-registered verdict comparison based on D/I/U classification
- legacy compatibility or size-control metrics used only for pass/fail reporting

## G. New formulas being introduced

- $\Delta SL = SL_{after} - SL_{before}$
- $\Delta HL = HL_{after} - HL_{before}$
- $\Delta L = L_{after} - L_{before}$
- $\Delta SRH = SRH_{size,after} - SRH_{size,before}$
- $C_f = 1$ if $f_{before} \ne f_{after}$ else $0$
- $PTD = N_{changed\_fields} / N_{observed\_fields}$
- $STC(P) = \sum N_{changed\_fields}(E_i)$
- $\mu = (1/N) \sum x_i$
- $\sigma = \sqrt{1/(N-1) \sum (x_i - \mu)^2}$
- $CV = \sigma / \mu$
- $TC = N_{consistent\_transitions} / N_{total\_transitions}$
- $PLR = (N_{sent} - N_{received}) / N_{sent}$
- $PDR = N_{received} / N_{sent}$
- $T = 8 \times bytes_{transferred} / duration$
- $T_{recovery} = t_{recovery} - t_{failure}$
- $O = L_{representation} - L_{baseline}$
- $R_O = (O_{classic} - O_{uSID}) / O_{classic} \times 100$

## H. Old datasets being retired

- `evidence/extracted_data/`
- `evidence/extracted/`
- `results/canonical/`
- `results/excel/`
- `runs/`
- all D/I/U and verification outputs derived from legacy analysis
- all archived `observability.json` and `verification.json` artefacts used for old verdicts

## I. New datasets being created

- raw immutable evidence under `results/<policy>/run_XXX/raw/`
- processed execution-event datasets under `results/<policy>/run_XXX/processed/`
- metric payloads under `results/<policy>/run_XXX/metrics/`
- graph and table generation inputs under `results/<policy>/run_XXX/graphs/` and `tables/`
- final reports under `results/<policy>/run_XXX/reports/`

## J. Old D/I/U dependencies being removed

- direct imports of `srv6obs.classify`
- direct imports of `srv6obs.verify`
- logic that labels observations as D, I, or U as the analytical centre
- `verification_status`, `visibility_class`, `PASS`, `FAIL`, or `INCONCLUSIVE` as required active output fields
- all tests that assert D/I/U or verdict behaviour as the primary methodology

## K. New methodology dependency graph

```text
Policy
  -> Policy validation
  -> Topology understanding
  -> Logical SRv6 program
  -> Classic / uSID representation
  -> Expected execution model
  -> Policy installation
  -> Preflight
  -> Observation-plan generation
  -> Packet / node / performance collection
  -> Raw evidence
  -> Packet parsing
  -> Packet correlation
  -> Execution-event reconstruction
  -> Normalized dataset
  -> Metrics
  -> Experiment analysis
  -> Tables
  -> Graphs
  -> Excel / thesis output
```

## L. Test migration plan

1. Keep the planning/topology/representation tests that exercise the current dry-run method.
2. Move the D/I/U and PASS/FAIL tests into `archive/legacy_tests/`.
3. Add a focused test file for the new execution metrics and state transitions.
4. Run the remaining active suite and verify it passes without access to archived code.

## M. Documentation migration plan

1. Write `docs/NEW_METHODOLOGY.md` as the sole active thesis methodology document.
2. Rewrite `README.md` to summarise only the execution-event methodology.
3. Move the historical methodology files and experiment protocol docs to `archive/legacy_documents/`.
4. Remove active references to D/I/U, PASS/FAIL, and legacy analysis from the repo root docs.

## N. Final directory tree

```text
uSID-thesis-clean/
├── README.md
├── run_experiment.py
├── policies/
│   ├── P01.yaml
│   ├── P02.yaml
│   └── P03.yaml
├── catalogue/
│   ├── behaviours.yaml
│   ├── sid_allocation.yaml
│   └── variables.yaml
├── docs/
│   ├── NEW_METHODOLOGY.md
│   └── MIGRATION_REPORT.md
├── src/
│   └── srv6obs/
│       ├── policy.py
│       ├── topology.py
│       ├── represent.py
│       ├── expect.py
│       ├── capture_plan.py
│       ├── install.py
│       ├── qualify.py
│       ├── collect.py
│       ├── observe.py
│       ├── evidence.py
│       ├── correlate.py
│       ├── performance.py
│       ├── dataset.py
│       ├── metrics.py
│       ├── pipeline.py
│       ├── runlog.py
│       └── __init__.py
├── topology/
├── configs/
├── deployment/
├── docker/
├── results/
├── tests/
├── archive/
│   ├── legacy_analysis/
│   ├── legacy_verification/
│   ├── legacy_datasets/
│   ├── legacy_results/
│   ├── legacy_documents/
│   ├── legacy_scripts/
│   ├── legacy_tests/
│   └── historical_runs/
└── .venv/
```
