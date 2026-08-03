# BH002 — End.X with NEXT-CSID

> Structured to the nine-heading behaviour description schema (Observation Methodology
> chapter, §W.8). Headings 5 and 7 are kept apart: heading 5 records what was measured,
> heading 7 compares it against heading 2.

## 1. Objective

Does the DUT perform the NEXT-CSID shift and forward the packet to the configured Layer-3 adjacency rather than by ordinary route lookup?

## 2. RFC expectation

RFC 9800 §4.1.2 applied to the End.X behaviour of RFC 8986 §4.2. End.X is End plus cross-connect to a specified next hop, so the observable difference from BH001 is the egress path, not the address transformation.

## 3. Laboratory setup

The four-node Phase 2 rig (`lab.clab.yml`): `tester` → `dut` → `helper` → `sink`. The DUT is the sole device under test. Observation points are `dut:eth1` (ingress, tester-facing) and `dut:eth2` (egress, helper-facing), as declared in `lab.yaml`. uSID parameters: block `fcbb:3000::/32`, locator-block length 32, node-function length 16.

## 4. Execution

```
ip -6 route replace fcbb:3000:3::/48 encap seg6local \
  action End.X nh6 2001:db8:101::2 flavors next-csid lblen 32 nflen 16 dev eth2
```

Probe `cross_connect_shift`: one packet, outer DA `fcbb:3000:3:2::`, no SRH, hop limit 64.

FRR expressibility: installable as `uA` via static-sids.

## 5. Observation

| field | ingress | egress |
|---|---|---|
| outer DA | `fcbb:3000:3:2::` | `fcbb:3000:2::` |
| outer SA | `2001:db8:100::10` | `2001:db8:100::10` |
| hop limit | 64 | 63 |
| SRH | absent | absent |
| decapsulated | — | no |
| inner payload | — | identical |

1 ingress frame, 1 egress frame, 1 matched pair. Observation status: observed; quality clean; no anomalies.

## 6. Evidence collected

- `results/BH002/run-01` — ingress and egress PCAPs
- `results/BH002/observation.json`
- `results/BH002/report.md`
- `results/BH002/evidence_manifest.json`

## 7. Verification

All eight checks PASS: `next_csid_shift`, `destination_changed_to`, `hop_limit_decremented`, `srh_transition`, `payload_transition`, `forwarded`, `pair_completeness`, `packet_consistency`.

**Verdict: VERIFIED** — on a single run.

## 8. Characterisation

The address transformation is identical to BH001; the behaviour is distinguished by the cross-connect, the entry being bound to `eth2` with next hop `2001:db8:101::2`.

## 9. Limitations

**One run only** — repeatability is not established for this behaviour, unlike BH001. The capture at `dut:eth2` shows the packet leaving on the cross-connect interface, but the experiment does not include a negative case demonstrating that the packet would have left elsewhere under ordinary lookup; the cross-connect is therefore observed, not isolated.
