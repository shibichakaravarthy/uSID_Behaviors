# BHxxx <behaviour name>

> Blank form for the nine-heading behaviour description schema defined in the Observation
> Methodology chapter (§W.8). Copy this file to `BHxxx_<name>/README.md` and fill it in.
>
> Headings 5 and 7 must be written in that order and kept apart: heading 5 records what was
> measured and must be writable by an observer who has not read heading 2. Do not write a
> verdict into heading 5.
>
> Any heading whose experiment has not been run yet says "Not yet executed." — never a
> predicted value.

## 1. Objective

The single question this experiment answers.

## 2. RFC expectation

The specified behaviour, with clause-level citation.

## 3. Laboratory setup

Topology subset, DUT, observation points.

## 4. Execution

Install command and probe definition; point to `behavior.yaml`.

## 5. Observation

Measured packet evolution: ingress field values, egress field values, difference. No verdict.

## 6. Evidence collected

The artefact files produced, with their location.

## 7. Verification

Observed evolution compared against heading 2; verdict.

## 8. Characterisation

What the behaviour does on this platform, stated from the observation.

## 9. Limitations

What this experiment does not establish.
