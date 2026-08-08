# Project documentation guide

Use this file as the starting point for reading the repository documentation.

## Recommended reading order

1. [architecture.md](architecture.md)  
   Start here for the overall framework design, the four-stage methodology, and the main files involved.

2. [implementation_log.md](implementation_log.md)  
   Read this next for the practical run flow, the current entrypoint, and the key changes that shaped the repository.

3. [why_observation_and_verification_are_separate.md](why_observation_and_verification_are_separate.md)  
   This explains the conceptual split between observing the lab and verifying the declared program.

4. [framework_review.md](framework_review.md)  
   Use this for the deeper review of strengths, weaknesses, and the improvement plan.

5. [data_flow.md](data_flow.md)  
   Read this when you want to understand how artefacts move between stages.

6. [research_question_map.md](research_question_map.md)  
   Use this if you want to connect the files to the thesis questions and methodology.

## Archived material

The following documents are now kept in [archive](archive) because they are more specialized and are not needed for the main reading path:

- [archive/case_studies.md](archive/case_studies.md)
- [archive/comparative_analysis.md](archive/comparative_analysis.md)
- [archive/outputs_review.md](archive/outputs_review.md)
- [archive/performance_evaluation.md](archive/performance_evaluation.md)
- [archive/stage_audit.md](archive/stage_audit.md)

## Quick summary

The repository is centered on one workflow:

- declare the intended network behavior,
- preflight the lab,
- observe it live,
- verify the evidence,
- interpret the result.

The main entrypoint is [run.sh](../run.sh).

For repeatable thesis-style reporting, the lightweight automation wrapper is available at [scripts/automation/automate_srv6_runs.py](../scripts/automation/automate_srv6_runs.py). It reuses the existing workflow and writes CSV tables plus PNG plots into an output directory for either a single run or a batch of repeated runs.

Examples:

- Single run: python scripts/automation/automate_srv6_runs.py --mode single --output-dir runs/automation-demo
- Multiple runs: python scripts/automation/automate_srv6_runs.py --mode multiple --runs 20 --output-dir runs/automation-batch
