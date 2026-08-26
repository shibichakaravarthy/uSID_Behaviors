# SRv6 Network-Programming Execution Characterization

This repository implements one active methodology only:

SRv6 Network-Programming Execution Characterization

It is an execution-event methodology. It does not classify each parameter as D, I, or U and it does not centre the analysis on PASS/FAIL verdicts.

## Core concept

The analytical unit is the execution event.

An execution event is defined as:

E_i = (N_i, B_i, X_i^before, X_i^after, F_i)

where:

- N_i is the node where the behaviour executed
- B_i is the behaviour that executed
- X_i^before is the observed packet and node state before execution
- X_i^after is the observed packet and node state after execution
- F_i is the forwarding transition associated with the execution

The key research questions are:

- What changed?
- Where did the change occur?
- Which behaviour produced the transition?
- How did the packet state evolve?
- How did the forwarding state evolve?
- How did representation affect the execution?
- How did failure alter execution dynamics?
- How consistent were repeated executions?

## Active pipeline

The active repository pipeline is:

1. Policy declaration
2. Policy validation
3. Topology validation
4. Representation selection
5. Expected execution model generation
6. Observation plan generation
7. Packet, node and performance capture
8. Raw evidence collection
9. Packet parsing and normalization
10. Deterministic correlation
11. Execution-event reconstruction
12. Normalized dataset derivation
13. Execution-event metrics
14. Experiment analysis and reporting

This is the only active research method. The archived D/I/U and PASS/FAIL pipeline remains in the archive tree and is not an active dependency.

## Policy model

Policies are declared in the active policy directory and describe the logical SRv6 program without embedding concrete SID values. The SID geometry, behaviour aliases and representation mapping are produced by the representation layer.

The active path is therefore:

logical policy -> representation -> expected execution -> observation -> event reconstruction -> metrics -> analysis

## Representation model

The repository supports the active representations needed by the research question:

- Classic SRv6
- uSID / NEXT-CSID

Researchers compare the same logical program under both representations, while treating the network fabric as one common base topology and analysing the execution events produced in each representation.

## Data model

The active evidence model records:

- packet-level state before transition
- packet-level state after transition
- node-level state before transition
- node-level state after transition
- forwarding transition
- execution context and representation metadata

The repository stores research data as normalized execution-event evidence rather than D/I/U classified observability claims.

## Metrics

The active metrics are execution-oriented and reproducible from the normalized event dataset. They include:

- mean
- sample standard deviation
- coefficient of variation
- packet state delta
- field change indicator
- packet transformation density
- state transition count
- transition consistency

These values quantify how the packet and forwarding state evolve across execution events rather than classify an observation as direct, indirect, or unestablishable.

## Validation stance

The repository validates:

- policy correctness
- topology and node capability correctness
- representation correctness
- expected execution generation correctness
- catalogue consistency
- execution-event metric math

It does not treat verification as a central PASS/FAIL classification layer for interpreting the experiment.

## Archived legacy material

Historical files relating to D/I/U classification, PASS/FAIL verification, legacy reports and superseded run analysis remain under the archive tree only. They are retained for traceability but are not part of the active methodology.
