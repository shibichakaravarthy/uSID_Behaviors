# BH007 — H.Encaps headend

> Structured to the nine-heading behaviour description schema (Observation Methodology
> chapter, §W.8). Headings 5 and 7 are kept apart: heading 5 records what was measured,
> heading 7 compares it against heading 2.

## 1. Objective

Does the DUT, acting as a headend, encapsulate an ordinary IPv6 packet in an outer IPv6 header carrying an SRH with the configured segment list?

## 2. RFC expectation

RFC 8986 §5.1 (H.Encaps). This is the only catalogued behaviour that adds a header rather than consuming or rewriting one.

## 3. Laboratory setup

The four-node Phase 2 rig (`lab.clab.yml`): `tester` → `dut` → `helper` → `sink`. The DUT is the sole device under test. Observation points are `dut:eth1` (ingress, tester-facing) and `dut:eth2` (egress, helper-facing), as declared in `lab.yaml`. uSID parameters: block `fcbb:3000::/32`, locator-block length 32, node-function length 16.

## 4. Execution

```
ip -6 route replace 2001:db8:102::2/128 encap seg6 mode encap \
  segs fcbb:3000:1:2:: dev eth2
```

Probe `headend_encap`: an ordinary packet to `2001:db8:102::2` with no SRH at ingress; an SRH is expected at egress.

**FRR expressibility: not installable.** Headend steering is not a static-sids local behaviour on this rig.

## 5. Observation

Not yet executed. No capture, observation record, or verdict exists for this behaviour; `scripts/phase2/results/` contains no directory for it.

## 6. Evidence collected

None. The behaviour is specified in `behavior.yaml`; no artefacts exist.

## 7. Verification

Not yet executed.

## 8. Characterisation

Not yet executed.

## 9. Limitations

Encapsulation is observed at a single node. The experiment does not follow the encapsulated packet to a decapsulating tail, so it establishes that an SRH was imposed, not that the resulting policy is end-to-end usable.
