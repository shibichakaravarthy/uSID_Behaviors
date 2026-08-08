# Network Program Behaviour Interpretation

- **Observation plan:** `scripts/stage1/observation_plan.yaml`
- **Verified results:** `scripts/stage3/verification_report.yaml`
- **Source status:** PASS
- **Generated:** 2026-08-09T01:01:42+02:00
- **Programs interpreted:** 2

This report interprets only the Stage 1 plan and Stage 3 verified results. It performs no new verification.

## Programs

| Experiment | Network function | Categories | Status |
| --- | --- | --- | --- |
| OBS-001 | SRv6 policy ingress; VPN or native service delivery | Compressed segment processing, Program entry, Program termination | PASS |
| OBS-002 | SRv6 policy ingress; VPN or native service delivery | Compressed segment processing, Program entry, Program termination | PASS |

## OBS-001

- **Verification status:** PASS
- **Program categories:** Compressed segment processing, Program entry, Program termination

### Verification

| Rule | Status | Reason |
| --- | --- | --- |
| path | PASS | the observed hop sequence matches the planned execution path (edge1 -> ids1 -> R1 -> R2 -> R4 -> R7 -> R8 -> firewall -> edge4); all 8 hop transitions were captured at both the emitting and the consuming node, and edge4 delivered the inner packet to fc00:1000:1213::10 |
| destination_address | PASS | destination address evolution follows the declared uSID carrier progression (fcbb:3000:82:1:2:4:7:8 -> fcbb:3000:1:2:4:7:8:0 -> fcbb:3000:2:4:7:8:: -> fcbb:3000:4:7:8:: -> fcbb:3000:7:8:: -> fcbb:3000:8:: -> fcbb:3000:77:10:100:: -> fcbb:3000:10:100::); at each carrier-forwarding hop the address observed leaving the node is the NEXT-CSID shift of the address observed entering it |
| srh_evolution | PASS | the routing header changed as the NEXT-CSID encoding requires at all 8 hop(s) past the headend |
| behaviour_execution | PASS | every behaviour on the declared path was observed executing at the node that declares it - 9 executions of H.Encaps, uN, End.DX6 - each producing the transformation the behaviour defines |
| observation_coverage | PASS | all 18 mandatory observation points produced evidence |
| evidence_completeness | PASS | every kind of observation the plan expects (Packet Path, Destination Address, SRH, Routing State) is carried by the evidence package, and all 18 referenced capture files are present |

### Network Program

Program entry installs packet-carried instructions; each verified endpoint executes its local instruction; the terminal behaviour returns the packet to native forwarding.
Instruction chain: H.Encaps → uN → uN → uN → uN → uN → uN → uN → End.DX6
Forwarding path: edge1 → ids1 → R1 → R2 → R4 → R7 → R8 → firewall → edge4

### Packet Evolution

- edge1: H.Encaps — Encapsulates the native packet in an outer IPv6/SRv6 packet. Forwarding effect: Sends the first instruction towards the SRv6 domain.
- ids1: uN — Advances a compressed instruction sequence in the destination address. Forwarding effect: Selects the next forwarding context after compressed-instruction processing.
- R1: uN — Advances a compressed instruction sequence in the destination address. Forwarding effect: Selects the next forwarding context after compressed-instruction processing.
- R2: uN — Advances a compressed instruction sequence in the destination address. Forwarding effect: Selects the next forwarding context after compressed-instruction processing.
- R4: uN — Advances a compressed instruction sequence in the destination address. Forwarding effect: Selects the next forwarding context after compressed-instruction processing.
- R7: uN — Advances a compressed instruction sequence in the destination address. Forwarding effect: Selects the next forwarding context after compressed-instruction processing.
- R8: uN — Advances a compressed instruction sequence in the destination address. Forwarding effect: Selects the next forwarding context after compressed-instruction processing.
- firewall: uN — Advances a compressed instruction sequence in the destination address. Forwarding effect: Selects the next forwarding context after compressed-instruction processing.
- edge4: End.DX6 — Removes the SRv6 encapsulation or cross-connects the exposed packet/frame. Forwarding effect: Delivers using the behaviour's bound adjacency or forwarding table.
- Destination-address instruction progression: fcbb:3000:82:1:2:4:7:8 → fcbb:3000:1:2:4:7:8:0 → fcbb:3000:2:4:7:8:: → fcbb:3000:4:7:8:: → fcbb:3000:7:8:: → fcbb:3000:8:: → fcbb:3000:77:10:100:: → fcbb:3000:10:100::.
- Program termination at edge4: End.DX6 delivered the exposed packet to fc00:1000:1213::10.

### Behaviour Interpretation

- H.Encaps (RFC 8986): Installs the instruction sequence in the packet at program entry Forwarding: Sends the first instruction towards the SRv6 domain.
- uN (RFC 9800): Executes a packet-carried micro-segment instruction Forwarding: Selects the next forwarding context after compressed-instruction processing.
- uN (RFC 9800): Executes a packet-carried micro-segment instruction Forwarding: Selects the next forwarding context after compressed-instruction processing.
- uN (RFC 9800): Executes a packet-carried micro-segment instruction Forwarding: Selects the next forwarding context after compressed-instruction processing.
- uN (RFC 9800): Executes a packet-carried micro-segment instruction Forwarding: Selects the next forwarding context after compressed-instruction processing.
- uN (RFC 9800): Executes a packet-carried micro-segment instruction Forwarding: Selects the next forwarding context after compressed-instruction processing.
- uN (RFC 9800): Executes a packet-carried micro-segment instruction Forwarding: Selects the next forwarding context after compressed-instruction processing.
- uN (RFC 9800): Executes a packet-carried micro-segment instruction Forwarding: Selects the next forwarding context after compressed-instruction processing.
- End.DX6 (RFC 8986): Terminates the SRv6 instruction sequence and returns to native forwarding Forwarding: Delivers using the behaviour's bound adjacency or forwarding table.

### Network Function

SRv6 policy ingress; VPN or native service delivery

### Research Insight

The verified execution demonstrates distributed programmable networking: forwarding intent travels with the packet, while each endpoint contributes one local instruction rather than requiring per-flow state across the domain.

## OBS-002

- **Verification status:** PASS
- **Program categories:** Compressed segment processing, Program entry, Program termination

### Verification

| Rule | Status | Reason |
| --- | --- | --- |
| path | PASS | the observed hop sequence matches the planned execution path (edge4 -> firewall -> R8 -> R7 -> R4 -> R2 -> R1 -> ids1 -> edge1); all 8 hop transitions were captured at both the emitting and the consuming node, and edge1 delivered the inner packet to fc00:1000:1101::10 |
| destination_address | PASS | destination address evolution follows the declared uSID carrier progression (fcbb:3000:77:8:7:4:2:1 -> fcbb:3000:8:7:4:2:1:0 -> fcbb:3000:7:4:2:1:: -> fcbb:3000:4:2:1:: -> fcbb:3000:2:1:: -> fcbb:3000:1:: -> fcbb:3000:82:11:100:: -> fcbb:3000:11:100::); at each carrier-forwarding hop the address observed leaving the node is the NEXT-CSID shift of the address observed entering it |
| srh_evolution | PASS | the routing header changed as the NEXT-CSID encoding requires at all 8 hop(s) past the headend |
| behaviour_execution | PASS | every behaviour on the declared path was observed executing at the node that declares it - 9 executions of H.Encaps, uN, End.DX6 - each producing the transformation the behaviour defines |
| observation_coverage | PASS | all 18 mandatory observation points produced evidence |
| evidence_completeness | PASS | every kind of observation the plan expects (Packet Path, Destination Address, SRH, Routing State) is carried by the evidence package, and all 18 referenced capture files are present |

### Network Program

Program entry installs packet-carried instructions; each verified endpoint executes its local instruction; the terminal behaviour returns the packet to native forwarding.
Instruction chain: H.Encaps → uN → uN → uN → uN → uN → uN → uN → End.DX6
Forwarding path: edge4 → firewall → R8 → R7 → R4 → R2 → R1 → ids1 → edge1

### Packet Evolution

- edge4: H.Encaps — Encapsulates the native packet in an outer IPv6/SRv6 packet. Forwarding effect: Sends the first instruction towards the SRv6 domain.
- firewall: uN — Advances a compressed instruction sequence in the destination address. Forwarding effect: Selects the next forwarding context after compressed-instruction processing.
- R8: uN — Advances a compressed instruction sequence in the destination address. Forwarding effect: Selects the next forwarding context after compressed-instruction processing.
- R7: uN — Advances a compressed instruction sequence in the destination address. Forwarding effect: Selects the next forwarding context after compressed-instruction processing.
- R4: uN — Advances a compressed instruction sequence in the destination address. Forwarding effect: Selects the next forwarding context after compressed-instruction processing.
- R2: uN — Advances a compressed instruction sequence in the destination address. Forwarding effect: Selects the next forwarding context after compressed-instruction processing.
- R1: uN — Advances a compressed instruction sequence in the destination address. Forwarding effect: Selects the next forwarding context after compressed-instruction processing.
- ids1: uN — Advances a compressed instruction sequence in the destination address. Forwarding effect: Selects the next forwarding context after compressed-instruction processing.
- edge1: End.DX6 — Removes the SRv6 encapsulation or cross-connects the exposed packet/frame. Forwarding effect: Delivers using the behaviour's bound adjacency or forwarding table.
- Destination-address instruction progression: fcbb:3000:77:8:7:4:2:1 → fcbb:3000:8:7:4:2:1:0 → fcbb:3000:7:4:2:1:: → fcbb:3000:4:2:1:: → fcbb:3000:2:1:: → fcbb:3000:1:: → fcbb:3000:82:11:100:: → fcbb:3000:11:100::.
- Program termination at edge1: End.DX6 delivered the exposed packet to fc00:1000:1101::10.

### Behaviour Interpretation

- H.Encaps (RFC 8986): Installs the instruction sequence in the packet at program entry Forwarding: Sends the first instruction towards the SRv6 domain.
- uN (RFC 9800): Executes a packet-carried micro-segment instruction Forwarding: Selects the next forwarding context after compressed-instruction processing.
- uN (RFC 9800): Executes a packet-carried micro-segment instruction Forwarding: Selects the next forwarding context after compressed-instruction processing.
- uN (RFC 9800): Executes a packet-carried micro-segment instruction Forwarding: Selects the next forwarding context after compressed-instruction processing.
- uN (RFC 9800): Executes a packet-carried micro-segment instruction Forwarding: Selects the next forwarding context after compressed-instruction processing.
- uN (RFC 9800): Executes a packet-carried micro-segment instruction Forwarding: Selects the next forwarding context after compressed-instruction processing.
- uN (RFC 9800): Executes a packet-carried micro-segment instruction Forwarding: Selects the next forwarding context after compressed-instruction processing.
- uN (RFC 9800): Executes a packet-carried micro-segment instruction Forwarding: Selects the next forwarding context after compressed-instruction processing.
- End.DX6 (RFC 8986): Terminates the SRv6 instruction sequence and returns to native forwarding Forwarding: Delivers using the behaviour's bound adjacency or forwarding table.

### Network Function

SRv6 policy ingress; VPN or native service delivery

### Research Insight

The verified execution demonstrates distributed programmable networking: forwarding intent travels with the packet, while each endpoint contributes one local instruction rather than requiring per-flow state across the domain.
