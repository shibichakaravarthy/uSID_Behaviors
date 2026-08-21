# Why observation and verification are separate

This note explains the methodological split that the current pipeline follows.

Observation answers one question: what did the network actually do while the lab was running?
Verification answers a different question: did the observed behaviour match the declared
network program?

The current workflow keeps those concerns separate:

| Concern                                        | Current home                                                                                                                                                    |
| ---------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Build the journey model from the declared plan | [scripts/stage2/journey_builder.py](../scripts/stage2/journey_builder.py)                                                                                       |
| Generate traffic and drive the lab             | [scripts/stage2/experiment_runner.py](../scripts/stage2/experiment_runner.py)                                                                                   |
| Capture packets and collect kernel state       | [scripts/stage2/evidence_collector.py](../scripts/stage2/evidence_collector.py) and [scripts/stage2/kernel_collector.py](../scripts/stage2/kernel_collector.py) |
| Write evidence only                            | [scripts/stage2/evidence_exporter.py](../scripts/stage2/evidence_exporter.py)                                                                                   |
| Decide whether the evidence matched the plan   | [scripts/stage3/verifier.py](../scripts/stage3/verifier.py)                                                                                                     |
| Interpret the verified program                 | [scripts/stage4/main.py](../scripts/stage4/main.py)                                                                                                             |

This separation matters because a packet capture can be complete but still fail verification if
it does not match the declared path, destination progression, or SRH behaviour. The project
therefore treats observation as data collection and verification as judgement.
