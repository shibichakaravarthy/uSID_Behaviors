# Experiment 1 — SRv6 Behaviour-to-Packet Transformation

This directory holds the configuration and outputs for Experiment 1 of the SRv6 research thesis.
Experiment 1 focuses on observing the observable packet-state changes that occur when supported
SRv6 behaviours execute in the emulated environment.

## Execution
Run the experiment with the command line interface:

    python -m srv6obs.exp1 run --config experiments/EXP1/config/exp1.yaml
    python -m srv6obs.exp1 analyse --run <run_id>
