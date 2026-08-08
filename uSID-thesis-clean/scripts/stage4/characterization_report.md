# Network Program Behaviour Interpretation

- **Observation plan:** `scripts/stage1/observation_plan.yaml`
- **Verified results:** `scripts/stage3/verification_report.yaml`
- **Source status:** PASS
- **Generated:** 2026-08-07T09:49:55+02:00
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
| path | PASS | the observed hop sequence matches the planned execution path (edge1 -> R1 -> R7 -> R8 -> edge4); all 4 hop transitions were captured at both the emitting and the consuming node, and edge4 delivered the inner packet to fc00:1000:1213::10 |
| destination_address | PASS | destination address evolution follows the declared uSID carrier progression (fcbb:3000:1:7:8:10:100:0 -> fcbb:3000:7:8:10:100:: -> fcbb:3000:8:10:100:: -> fcbb:3000:10:100::); at each carrier-forwarding hop the address observed leaving the node is the NEXT-CSID shift of the address observed entering it |
| srh_evolution | PASS | the routing header changed as the NEXT-CSID encoding requires at all 4 hop(s) past the headend |
| behaviour_execution | PASS | every behaviour on the declared path was observed executing at the node that declares it - 5 executions of H.Encaps, uA, End.DX6 - each producing the transformation the behaviour defines |
| observation_coverage | PASS | all 14 mandatory observation points produced evidence |
| evidence_completeness | PASS | every kind of observation the plan expects (Packet Path, Destination Address, SRH, Routing State) is carried by the evidence package, and all 14 referenced capture files are present |

### Network Program

Program entry installs packet-carried instructions; each verified endpoint executes its local instruction; the terminal behaviour returns the packet to native forwarding.
Instruction chain: H.Encaps → uA → uA → uA → End.DX6
Forwarding path: edge1 → R1 → R7 → R8 → edge4

### Packet Evolution

- edge1: H.Encaps — Encapsulates the native packet in an outer IPv6/SRv6 packet. Forwarding effect: Sends the first instruction towards the SRv6 domain.
- R1: uA — Advances a compressed instruction sequence in the destination address. Forwarding effect: Selects the next forwarding context after compressed-instruction processing.
- R7: uA — Advances a compressed instruction sequence in the destination address. Forwarding effect: Selects the next forwarding context after compressed-instruction processing.
- R8: uA — Advances a compressed instruction sequence in the destination address. Forwarding effect: Selects the next forwarding context after compressed-instruction processing.
- edge4: End.DX6 — Removes the SRv6 encapsulation or cross-connects the exposed packet/frame. Forwarding effect: Delivers using the behaviour's bound adjacency or forwarding table.
- Destination-address instruction progression: fcbb:3000:1:7:8:10:100:0 → fcbb:3000:7:8:10:100:: → fcbb:3000:8:10:100:: → fcbb:3000:10:100::.
- Program termination at edge4: End.DX6 delivered the exposed packet to fc00:1000:1213::10.

### Behaviour Interpretation

- H.Encaps (RFC 8986): Installs the instruction sequence in the packet at program entry Forwarding: Sends the first instruction towards the SRv6 domain.
- uA (RFC 9800): Executes a packet-carried micro-segment instruction Forwarding: Selects the next forwarding context after compressed-instruction processing.
- uA (RFC 9800): Executes a packet-carried micro-segment instruction Forwarding: Selects the next forwarding context after compressed-instruction processing.
- uA (RFC 9800): Executes a packet-carried micro-segment instruction Forwarding: Selects the next forwarding context after compressed-instruction processing.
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
| path | PASS | the observed hop sequence matches the planned execution path (edge4 -> R8 -> R7 -> R1 -> edge1); all 4 hop transitions were captured at both the emitting and the consuming node, and edge1 delivered the inner packet to fc00:1000:1101::10 |
| destination_address | PASS | destination address evolution follows the declared uSID carrier progression (fcbb:3000:8:7:1:11:100:0 -> fcbb:3000:7:1:11:100:: -> fcbb:3000:1:11:100:: -> fcbb:3000:11:100::); at each carrier-forwarding hop the address observed leaving the node is the NEXT-CSID shift of the address observed entering it |
| srh_evolution | PASS | the routing header changed as the NEXT-CSID encoding requires at all 4 hop(s) past the headend |
| behaviour_execution | PASS | every behaviour on the declared path was observed executing at the node that declares it - 5 executions of H.Encaps, uA, End.DX6 - each producing the transformation the behaviour defines |
| observation_coverage | PASS | all 12 mandatory observation points produced evidence; each of the 3 declared ECMP group(s) carried a leg of this experiment on one of its branches; 4 zero-packet capture(s) occurred only on points the plan does not require |
| evidence_completeness | PASS | every kind of observation the plan expects (Packet Path, Destination Address, SRH, Routing State) is carried by the evidence package, and all 30 referenced capture files are present |

### Network Program

Program entry installs packet-carried instructions; each verified endpoint executes its local instruction; the terminal behaviour returns the packet to native forwarding.
Instruction chain: H.Encaps → uA → uA → uA → End.DX6
Forwarding path: edge4 → R8 → R7 → R1 → edge1

### Packet Evolution

- edge4: H.Encaps — Encapsulates the native packet in an outer IPv6/SRv6 packet. Forwarding effect: Sends the first instruction towards the SRv6 domain.
- R8: uA — Advances a compressed instruction sequence in the destination address. Forwarding effect: Selects the next forwarding context after compressed-instruction processing.
- R7: uA — Advances a compressed instruction sequence in the destination address. Forwarding effect: Selects the next forwarding context after compressed-instruction processing.
- R1: uA — Advances a compressed instruction sequence in the destination address. Forwarding effect: Selects the next forwarding context after compressed-instruction processing.
- edge1: End.DX6 — Removes the SRv6 encapsulation or cross-connects the exposed packet/frame. Forwarding effect: Delivers using the behaviour's bound adjacency or forwarding table.
- Destination-address instruction progression: fcbb:3000:8:7:1:11:100:0 → fcbb:3000:7:1:11:100:: → fcbb:3000:1:11:100:: → fcbb:3000:11:100::.
- Program termination at edge1: End.DX6 delivered the exposed packet to fc00:1000:1101::10.

### Behaviour Interpretation

- H.Encaps (RFC 8986): Installs the instruction sequence in the packet at program entry Forwarding: Sends the first instruction towards the SRv6 domain.
- uA (RFC 9800): Executes a packet-carried micro-segment instruction Forwarding: Selects the next forwarding context after compressed-instruction processing.
- uA (RFC 9800): Executes a packet-carried micro-segment instruction Forwarding: Selects the next forwarding context after compressed-instruction processing.
- uA (RFC 9800): Executes a packet-carried micro-segment instruction Forwarding: Selects the next forwarding context after compressed-instruction processing.
- End.DX6 (RFC 8986): Terminates the SRv6 instruction sequence and returns to native forwarding Forwarding: Delivers using the behaviour's bound adjacency or forwarding table.

### Network Function

SRv6 policy ingress; VPN or native service delivery

### Research Insight

The verified execution demonstrates distributed programmable networking: forwarding intent travels with the packet, while each endpoint contributes one local instruction rather than requiring per-flow state across the domain.
