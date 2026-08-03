# Phase 2 — SRv6 Behavior Observation

A small, research-oriented toolkit designed to observe one SRv6/uSID behavior at a time by addressing a single research question:

> Does the packet evolve across the DUT as specified by the RFC for this behavior, and can the behavior therefore be considered verified on this platform?

The **packet evolution** (how the packet changes from ingress to egress) is the primary observation. The verification verdict is derived from that observation.

## Methodology (Three Acts, Three Files)

| Act              | Module                    | Purpose                                                                                                            |
| ---------------- | ------------------------- | ------------------------------------------------------------------------------------------------------------------ |
| **Observe**      | `traffic.py`              | Captures the packet at the DUT ingress and egress while transmitting a known probe.                                |
| **Characterize** | `characterize.py`         | Describes how the packet evolved based solely on the observations, **without knowledge of the expected behavior**. |
| **Verify**       | `verify.py` + `checks.py` | Compares the observed packet evolution against the RFC-defined expectation and derives the verification verdict.   |

The methodology is supported by two additional components:

* `deploy.py` installs the behavior and confirms that the installation succeeded.
* `report.py` generates an evolution-first report based on the observations.

The entire workflow is orchestrated by `run_experiment.py`, while `lab.py` and `_send.py` provide supporting functionality rather than performing analysis.

## One Behavior = One YAML File

Each experiment is defined by a single hand-written YAML file in the `behaviors/` directory. Every YAML file specifies:

1. How the behavior should be installed.
2. Which probe(s) should be transmitted.
3. The RFC-defined packet transformation expected for that behavior.

An example is provided in `behaviors/uN.yaml`.

## Repository Layout

```text
lab.yaml            Rig configuration (nodes, interfaces, capture points)
lab.clab.yml        Four-node Containerlab topology
configs/dut.conf    Minimal FRR baseline configuration for the DUT
behaviors/*.yaml    One YAML file per behavior (INPUT)
srv6observe/        Core methodology scripts, plus lab.py and _send.py
results/<id>/       ingress.pcap, egress.pcap, observation.json, report.md
results/summary.md  Summary of all behavior verification results
```

## Requirements

* Containerlab and Docker, along with the `frr-usid:10.6.0` image (generated during Phase 1)
* `nicolaka/netshoot` for packet capture sidecars
* Python 3 with **Scapy** and **PyYAML**
  (`pip install scapy pyyaml`; the repository virtual environment at `scripts/venv` can also be used)
* Root privileges (required for raw-socket packet transmission and `tcpdump` capture sidecars)

## Running an Experiment

```bash
cd "scripts/Individual Network Program Evaluation"

# 1. Deploy the laboratory topology (run once)
sudo containerlab deploy -t lab.clab.yml

# 2. Execute a complete behavior experiment
sudo python3 -m srv6observe.run_experiment behaviors/uN.yaml

# 3. Review the generated results
cat results/uN/report.md
cat results/summary.md
```

## Outputs

Only the artifacts required for the research are generated.

| File                          | Purpose                                                                                         |
| ----------------------------- | ----------------------------------------------------------------------------------------------- |
| `ingress.pcap`, `egress.pcap` | Raw packet captures that can be reopened and inspected using Wireshark.                         |
| `observation.json`            | Packet evolution, individual verification checks, and the overall verdict.                      |
| `report.md`                   | A human-readable report presenting the packet evolution followed by the verification verdict.   |
| `summary.md`                  | A summary indicating which SRv6 behaviors were successfully verified on the evaluated platform. |

## Verification Verdicts

* **NOT_INSTALLED** — The behavior could not be programmed on the platform. This is itself a research finding, demonstrating that successful installation and successful execution are not equivalent.
* **VERIFIED** — The behavior was successfully installed, and all RFC-defined verification checks passed.
* **MISMATCH** — The behavior was installed, but the observed packet evolution differed from the RFC-defined expectation.

The `negative_no_srh` probe defined in `uN.yaml` serves as the experiment's control case. It is expected to be dropped, demonstrating that the methodology can correctly identify and report a non-VERIFIED outcome.
