# Network Program Characterization

- **Source:** `scripts/stage4/samples/sample_verification_report.yaml`
- **Source status:** PASS
- **Generated:** 2026-08-04T11:56:08+02:00
- **Programs characterized:** 1

This report restates evidence already verified in Stage 3. It performs no verification of its own
and introduces no fact absent from the verification report.

## Network Function

Tenant traffic delivery across a shared SRv6 core

## Behaviour Chain

- End.X
- End
- End.DT6

## Packet Behaviour

- Outer encapsulation removed at edge2 (End.DT6); inner packet delivered to fc00:1000:2000::10
- Destination address advanced through the observed progression fcbb:3000:1:2:: -> fcbb:3000:2:: -> fcbb:3000:20::

## Forwarding Behaviour

Explicit forwarding path: edge1 -> R1 -> R2 -> edge2

## Programming Behaviour

Sequential execution of 3 SRv6 behaviour instance(s) composing End.X -> End -> End.DT6, encoded in the segment list and executed by the node that declares each segment

## Research Insight

The verification report records 3 behaviour execution(s) for OBS-SAMPLE - End.X at R1; End at R2; End.DT6 at edge2 - along the observed path edge1 -> R1 -> R2 -> edge2. The segment list was carried in a routing header rather than in the destination address, so the program advanced by consuming segments at each endpoint. The composition therefore demonstrates programmable forwarding through sequential execution of SRv6 endpoint behaviours: the headend expressed the program, and each node executed only the behaviour bound to its own segment, producing tenant traffic delivery across a shared SRv6 core. Stage 3 reached PASS on every rule (path, destination_address, behaviour_execution, observation_coverage, evidence_completeness).
