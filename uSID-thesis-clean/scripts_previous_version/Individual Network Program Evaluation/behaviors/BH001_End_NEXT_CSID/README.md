# BH001 — End with NEXT-CSID

> Structured to the nine-heading behaviour description schema (Observation Methodology
> chapter, §W.8). Headings 5 and 7 are kept apart: heading 5 records what was measured,
> heading 7 compares it against heading 2.

## 1. Objective

Does the DUT, on receiving a packet whose Destination Address carries a non-zero Argument field, shift the next CSID into the Function field and forward the packet without otherwise altering it?

## 2. RFC expectation

RFC 9800 §4.1.1 (NEXT-CSID flavour) applied to the End behaviour of RFC 8986 §4.1. Pseudocode line N01 tests whether the whole Argument field is non-zero; when it is, the next CSID is shifted into the Function field. Segments Left is not consulted, because no SRH is present.

## 3. Laboratory setup

The four-node Phase 2 rig (`lab.clab.yml`): `tester` → `dut` → `helper` → `sink`. The DUT is the sole device under test. Observation points are `dut:eth1` (ingress, tester-facing) and `dut:eth2` (egress, helper-facing), as declared in `lab.yaml`. uSID parameters: block `fcbb:3000::/32`, locator-block length 32, node-function length 16.

## 4. Execution

Installed by iproute2 (`behavior.yaml`):

```
ip -6 route replace fcbb:3000:1::/48 encap seg6local \
  action End flavors next-csid lblen 32 nflen 16 dev eth1
```

Probe `shift`: one packet, outer DA `fcbb:3000:1:2::` (Argument non-zero), no SRH, hop limit 64, inner packet `2001:db8:100::10 → 2001:db8:102::2`.

FRR expressibility: installable as `uN` via static-sids.

## 5. Observation

| field | ingress | egress |
|---|---|---|
| outer DA | `fcbb:3000:1:2::` | `fcbb:3000:2::` |
| outer SA | `2001:db8:100::10` | `2001:db8:100::10` |
| hop limit | 64 | 63 |
| SRH | absent | absent |
| decapsulated | — | no |
| inner payload | — | identical |

1 ingress frame, 1 egress frame, 1 matched pair. Observation status: observed; quality clean; no anomalies.

## 6. Evidence collected

- `results/BH001/run-01` … `run-05` — ingress and egress PCAPs per run
- `results/BH001/observation.json` — packet evolution and per-check records
- `results/BH001/aggregate.json` — five-run aggregation
- `results/BH001/report.md` — evolution-first report
- `results/BH001/evidence_manifest.json` — SHA-256 digests of the above

## 7. Verification

All eight checks PASS: `next_csid_shift`, `destination`, `hop_limit_delta`, `srh`, `payload`, `forwarded`, `complete`, `packet_consistency`.

**Verdict: VERIFIED.** Repeated over five runs with consistency 1.0 — VERIFIED in all five.

## 8. Characterisation

On this platform the Linux `seg6local action End flavors next-csid` entry performs the shift arithmetic in the Destination Address alone: `fcbb:3000:1:2::` becomes `fcbb:3000:2::`, consistent with lblen 32 / nflen 16. No SRH is created, the payload is untouched, and the hop limit decrements once, as for ordinary forwarding.

## 9. Limitations

Establishes the shift for one SID value on one kernel (`7.0.0-28-generic`) with one FRR build (`10.6.0-usid`). It does not establish behaviour for other Argument values, for packets carrying an SRH, or under load. The complementary false branch of N01 is BH008.
