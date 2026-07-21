# Phase 2 — SRv6 Behavior Observation

A small, research-oriented toolkit that observes one SRv6/uSID behavior at
a time and asks a single question:

> Does the packet evolve across the DUT the way the RFC says this behavior
> should — and can the behavior therefore be considered verified on this
> platform?

The **packet evolution** (how the packet changed from ingress to egress)
is the result; the verdict is a consequence of it.

## Methodology (three acts, three files)

| Act | Module | What it does |
|---|---|---|
| **Observe** | `traffic.py` | capture the packet at DUT ingress and egress while a known probe is sent |
| **Characterize** | `characterize.py` | describe how the packet evolved — **blind to the expectation** |
| **Verify** | `verify.py` + `checks.py` | compare that description to the RFC expectation; derive the verdict |

`deploy.py` (install + installation check) and `report.py` (evolution-first
report) bracket the three acts; `run_experiment.py` runs them in order.
`lab.py` and `_send.py` are support, not analysis.

## One behavior = one YAML

Each experiment is a single hand-written file in `behaviors/` declaring
three things: how to install the behavior, what probe(s) to send, and the
RFC-defined transformation to expect. See `behaviors/uN.yaml`.

## Layout

```
lab.yaml            rig facts (nodes, interfaces, capture points)
lab.clab.yml        4-node containerlab topology
configs/dut.conf    minimal FRR baseline for the DUT
behaviors/*.yaml    one experiment per behavior  (INPUT)
srv6observe/        the 7 methodology scripts + lab.py + _send.py
results/<id>/       ingress.pcap, egress.pcap, observation.json, report.md
results/summary.md  one row per behavior across the phase
```

## Requirements

- containerlab + docker, and the `frr-usid:10.6.0` image (from Phase 1)
- `nicolaka/netshoot` (capture sidecars)
- Python 3 with **Scapy** and **PyYAML**
  (`pip install scapy pyyaml` — the repo venv `scripts/venv` works)
- run as root (raw-socket send + tcpdump sidecars)

## Run

```bash
cd scripts/phase2_redesign

# 1. bring up the rig (once)
sudo containerlab deploy -t lab.clab.yml

# 2. run one behavior end to end
sudo python3 -m srv6observe.run_experiment behaviors/uN.yaml

# 3. read the result
cat results/uN/report.md
cat results/summary.md
```

## Outputs (only what the research uses)

| File | Purpose |
|---|---|
| `ingress.pcap`, `egress.pcap` | raw evidence — re-openable in Wireshark |
| `observation.json` | packet evolution + per-check results + verdict |
| `report.md` | the human story: evolution table, then verdict |
| `summary.md` | which behaviors are verified on this platform |

## Verdicts

- **NOT_INSTALLED** — the behavior did not program on this platform
  (a finding: installed ≠ executed).
- **VERIFIED** — installed, and every declared RFC check passed.
- **MISMATCH** — installed, but the observed evolution differed from the RFC.

The `negative_no_srh` probe in `uN.yaml` is the experiment's control: it
must be dropped, proving the method can produce a non-VERIFIED result.
