# Network Program Characterization

- **Source:** `scripts/stage3/verification_report.yaml`
- **Source status:** INCOMPLETE
- **Generated:** 2026-08-04T11:56:08+02:00
- **Programs characterized:** 2

This report restates evidence already verified in Stage 3. It performs no verification of its own
and introduces no fact absent from the verification report.

## Programs

| Experiment | Program | Policy | Status |
| --- | --- | --- | --- |
| OBS-001 | VPN (uSID / NEXT-CSID encoding) | Explicit | not fully verified (INCOMPLETE) |
| OBS-002 | VPN (uSID / NEXT-CSID encoding) | Explicit | not fully verified (INCOMPLETE) |

## OBS-001 - VPN (uSID / NEXT-CSID encoding)

- **Verification:** not fully verified (INCOMPLETE)
- **Classification:** VPN, Traffic Engineering, uSID, Header Compression

### Network Function

Tenant traffic delivery across a shared SRv6 core

### Behaviour Chain

- H.Encaps
- uA
- End.DX6

### Packet Behaviour

- Outer IPv6 encapsulation added at edge1 (H.Encaps); destination address set to fcbb:3000:1:7:8:10:100:0
- Outer encapsulation removed at edge4 (End.DX6); inner packet delivered to fc00:1000:1213::10
- Destination address rewritten at R1, R7, R8 by NEXT-CSID shift, advancing the segment list without an additional header
- SRH not observed: the verification report carries no SRH evidence, so segment list and Segments Left evolution are not characterised here
- Routing State not observed: no evidence of it was collected

### Forwarding Behaviour

Explicit forwarding path: edge1 -> R1 -> R7 -> R8 -> edge4

### Programming Behaviour

Sequential execution of 5 SRv6 behaviour instance(s) composing H.Encaps -> uA -> End.DX6, encoded in the destination address and executed by the node that declares each segment

### Research Insight

The verification report records 5 behaviour execution(s) for OBS-001 - H.Encaps at edge1; uA at R1, R7, R8; End.DX6 at edge4 - along the observed path edge1 -> R1 -> R7 -> R8 -> edge4. At each of the 3 transit node(s) the destination address observed leaving the node is the NEXT-CSID shift of the address observed entering it, so the remainder of the program travelled with the packet instead of being installed per flow along the path. The composition therefore demonstrates programmable forwarding through sequential execution of SRv6 endpoint behaviours: the headend expressed the program, and each node executed only the behaviour bound to its own segment, producing tenant traffic delivery across a shared SRv6 core. Stage 3 reached PASS on path, destination_address, behaviour_execution, observation_coverage and closed the experiment as INCOMPLETE, because SRH and Routing State evidence was not collected, so no claim is made about it.

## OBS-002 - VPN (uSID / NEXT-CSID encoding)

- **Verification:** not fully verified (INCOMPLETE)
- **Classification:** VPN, Traffic Engineering, uSID, Header Compression

### Network Function

Tenant traffic delivery across a shared SRv6 core

### Behaviour Chain

- H.Encaps
- uA
- End.DX6

### Packet Behaviour

- Outer IPv6 encapsulation added at edge4 (H.Encaps); destination address set to fcbb:3000:8:7:1:11:100:0
- Outer encapsulation removed at edge1 (End.DX6); inner packet delivered to fc00:1000:1101::10
- Destination address rewritten at R8, R7, R1 by NEXT-CSID shift, advancing the segment list without an additional header
- SRH not observed: the verification report carries no SRH evidence, so segment list and Segments Left evolution are not characterised here
- Routing State not observed: no evidence of it was collected

### Forwarding Behaviour

Explicit forwarding path: edge4 -> R8 -> R7 -> R1 -> edge1

### Programming Behaviour

Sequential execution of 5 SRv6 behaviour instance(s) composing H.Encaps -> uA -> End.DX6, encoded in the destination address and executed by the node that declares each segment

### Research Insight

The verification report records 5 behaviour execution(s) for OBS-002 - H.Encaps at edge4; uA at R8, R7, R1; End.DX6 at edge1 - along the observed path edge4 -> R8 -> R7 -> R1 -> edge1. At each of the 3 transit node(s) the destination address observed leaving the node is the NEXT-CSID shift of the address observed entering it, so the remainder of the program travelled with the packet instead of being installed per flow along the path. The composition therefore demonstrates programmable forwarding through sequential execution of SRv6 endpoint behaviours: the headend expressed the program, and each node executed only the behaviour bound to its own segment, producing tenant traffic delivery across a shared SRv6 core. Stage 3 reached PASS on path, destination_address, behaviour_execution, observation_coverage and closed the experiment as INCOMPLETE, because SRH and Routing State evidence was not collected, so no claim is made about it.
