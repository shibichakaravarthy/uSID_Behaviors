# Phase 2 Findings

This file records defects found during the rebuild, why they mattered, and the evidence used to close them.

## F001 Flat Behavior Catalogue

The old runner discovered `behaviors/*.yaml`. Several filenames did not match their contents, including files named for REPLACE-CSID or NEXT-CSID that actually described other behaviors. That made the catalogue itself unreliable evidence.

Fix: behavior discovery now scans directories containing `behavior.yaml` via `srv6observe.catalog`. The runner no longer uses the flat YAML files.

Evidence after fix:

```text
PYTHONPATH=. python3 -m srv6observe.validate behaviors
Phase 2 validation passed
```

## F002 Missing RFC 9800 Static Validation

Several RFC facts were previously left to runtime: reserved CSID 0000, Segments Left bounds, flavor applicability, FRR static-sids limits, and DA.Argument branch consistency. A malformed probe could therefore masquerade as a platform finding.

Fix: `srv6observe.validate` enforces those checks before deployment and aborts on error.

Evidence after fix:

```text
PYTHONPATH=. python3 -m unittest discover -s tests -p 'test_*.py'
Ran 5 tests in 0.000s
OK
```

## F003 SRH Segment Order Drift

Behavior files are written in human path order, but RFC 8754 Segment List entries are processed in reverse list order. The old crafter used the YAML order directly.

Fix: `traffic.py` now reverses `srh.segments` at craft time, with an inline comment explaining why.

Evidence after fix: the validator accepts BH006/BH008 SRH probes with `segments_left: 1` and two human-ordered segments.

## F004 Verdict Vocabulary Was Too Coarse

The old code distinguished only `VERIFIED`, `MISMATCH`, and `NOT_INSTALLED`. It could not separate unsupported control-plane expression from an attempted-but-failed install, or unusable capture evidence from a true behavior mismatch.

Fix: `verify.py`, `deploy.py`, and `run_experiment.py` now carry `NOT_SUPPORTED`, `UNSTABLE`, and `INVALID_OBSERVATION` alongside the original verdicts.

## F005 Rig Accepted Too Broad a Post-Shift Locator

The helper previously accepted `fcbb:3000:2::/48`. That could hide a mis-shift by making too many destinations appear routable.

Fix: `lab.clab.yml` now installs the helper post-shift address as `/128` and the DUT route toward it as `/128`.

## F006 Reproducibility Artefacts Were Not Hashed

Reports named evidence files but did not hash them.

Fix: each run now writes `evidence_manifest.json` with SHA-256 hashes for run artefacts and behavior config fragments.

## Not Executed Here

Containerlab/Docker experiments were not run in this coding pass. The fixes above were verified with static validation, unit tests, and Python bytecode compilation. Full before/after packet evidence still requires a live rig run.
