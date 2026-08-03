# Archived: `packet_capture.py`

Kept for reference only. Not runnable against the current pipeline: it reads the
seven per-section JSON files (`experiment.json`, `hosts.json`, `localsids.json`,
`policies.json`, `routers.json`, `topology.json`) that Stage 1 stopped emitting
when it moved to a single `observation_plan.yaml`.

## Why it was replaced

The script performed Stage 2 and Stage 3 work at once. Alongside traffic
generation and packet capture it also built a hop model, validated the captures
against it, and emitted an observation report with pass/fail markers
(`shift_verified`, `traversal_completed`, `observed`). Deciding whether a packet
behaved as expected is verification, not observation, so the responsibilities
were split to match the four-stage methodology:

| Was | Is now |
| --- | --- |
| `generate_journeys`, `build_hop_model`, `build_journey_validation` | `stage2/journey_builder.py` |
| `generate_traffic`, `run_command`, `derive_lab_prefix` | `stage2/experiment_runner.py` |
| `CaptureSession`, `pcap_dst_addresses` | `stage2/evidence_collector.py` |
| `write_observation_report`, `print_summary` | `stage2/evidence_exporter.py` (evidence only) |
| `main` | `stage2/observer.py` |
| `validate_pcaps`, `build_observation`, `VERIFICATION_STATES` | Stage 3 — not carried over |

Stage 2 now emits `evidence_package.yaml` and `pcaps/`, and reaches no verdict.
