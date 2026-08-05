# Network Program Characterization

- **Source:** `scripts/stage4/samples/sample_verification_report.yaml`
- **Source status:** PASS
- **Generated:** 2026-08-04T13:57:34+02:00
- **Programs characterized:** 1

This report restates evidence already verified in Stage 3. It performs no verification of its own,
introduces no fact absent from the verification report, and asserts nothing whose Stage 3 rule did
not reach PASS.

## Programs

| Experiment | Program | Policy | Status |
| --- | --- | --- | --- |
| OBS-SAMPLE | VPN | Explicit | verified (PASS) |

## OBS-SAMPLE - VPN

- **Verification:** verified (PASS)
- **Classification:** VPN, Traffic Engineering

### Verification

| Rule | Status | Reason |
| --- | --- | --- |
| path | PASS | the observed hop sequence matches the planned execution path (edge1 -> R1 -> R2 -> edge2) |
| destination_address | PASS | the destination address followed the declared segment list |
| behaviour_execution | PASS | every behaviour on the declared path was observed executing at the node that declares it |
| observation_coverage | PASS | all 6 mandatory observation points produced evidence |
| evidence_completeness | PASS | every observation the plan expects is present in the package |

### Network Function

Tenant traffic delivery across a shared SRv6 core

### Behaviour Chain

- End.X
- End
- End.DT6

### Packet Behaviour

- Outer encapsulation removed at edge2 (End.DT6); inner packet delivered to fc00:1000:2000::10
- Destination address advanced through the observed progression fcbb:3000:1:2:: -> fcbb:3000:2:: -> fcbb:3000:20::

### Forwarding Behaviour

Explicit forwarding path: edge1 -> R1 -> R2 -> edge2

### Programming Behaviour

Sequential execution of 3 SRv6 behaviour instance(s) composing End.X -> End -> End.DT6, encoded in the segment list and executed by the node that declares each segment

### Research Finding

Verified evidence confirms that End.X -> End -> End.DT6 executed as a composed network program realising tenant traffic carried across a shared core and delivered by a decapsulation segment; no expected observation is recorded as missing.

### Research Insight

The verification report confirms 3 behaviour execution(s) for OBS-SAMPLE - End.X at R1; End at R2; End.DT6 at edge2 - along the observed path edge1 -> R1 -> R2 -> edge2. No rewrite of the destination address is recorded, so the segment list was not carried there; the program advanced by consuming one segment at each endpoint. The composition therefore demonstrates programmable forwarding through sequential execution of SRv6 endpoint behaviours: the headend expressed the program, and each node executed only the behaviour bound to its own segment, producing tenant traffic delivery across a shared SRv6 core. Stage 3 reached PASS on every rule (path, destination_address, behaviour_execution, observation_coverage, evidence_completeness).
