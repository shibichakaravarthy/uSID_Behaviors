# Experiment 3 — Classic SRv6 vs uSID Representation Comparison Workbench

## Objective

Experiment 3 performs a controlled comparison between **Classic SRv6** and **uSID (NEXT-CSID)** packet representations while keeping the logical network program constant. 

This experiment isolates the *representation* variable to observe differences in:
- Packet lengths and SRH structures.
- Observable execution states and routing fields.
- Transformational metrics like PTD (Packet Transformation Degree) and STC (State Transition Count).
- Selected performance metrics in emulated settings (packet loss, RTT, etc.).

## Methodological Constraints

- **Absolute Control Rule**: The logical policy, behavior sequence, routing topology, traffic generator settings, and intended behavior must remain absolutely identical between representations.
- **Fair Comparison**: Do not compare different paths or logically divergent instructions. The central validation equation is `decode(rep(P, Classic)) == decode(rep(P, uSID)) == P`.

## Usage

Use the CLI at the root directory to interact with EXP3:

```bash
# Validate configs and check for logical equivalence
python run_experiment3.py validate

# Perform a dry-run without executing the lab (shows plan and validation)
python run_experiment3.py dry-run --representation classic
python run_experiment3.py dry-run --representation usid

# Run the experiment
python run_experiment3.py run --representation classic
python run_experiment3.py run --representation usid

# Analyse results and generate artifacts
python run_experiment3.py analyse

# Generate the Master Excel, CSV figures data, and Final Report
python run_experiment3.py report
```

All analysis and output files are generated in `results/EXP3/`.
