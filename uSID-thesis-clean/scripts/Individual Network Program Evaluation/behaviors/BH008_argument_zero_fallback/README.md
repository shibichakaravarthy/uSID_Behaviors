# BH008 — Argument-zero fallback

> Structured to the nine-heading behaviour description schema (Observation Methodology
> chapter, §W.8). Headings 5 and 7 are kept apart: heading 5 records what was measured,
> heading 7 compares it against heading 2.

## 1. Objective

When the Argument field of the Destination Address is zero, does the same NEXT-CSID entry that shifts in BH001 instead fall through to ordinary SRH-based End processing?

## 2. RFC expectation

RFC 9800 §4.1.1, the **false** branch of pseudocode line N01. Where BH001 exercises the true branch, this experiment exercises the complement on the same installed SID.

## 3. Laboratory setup

The four-node Phase 2 rig (`lab.clab.yml`): `tester` → `dut` → `helper` → `sink`. The DUT is the sole device under test. Observation points are `dut:eth1` (ingress, tester-facing) and `dut:eth2` (egress, helper-facing), as declared in `lab.yaml`. uSID parameters: block `fcbb:3000::/32`, locator-block length 32, node-function length 16.

## 4. Execution

Same installed entry as BH001 (`fcbb:3000:1::/48`, `action End flavors next-csid lblen 32 nflen 16`).

Probe `fallback_to_end`: outer DA `fcbb:3000:1::` — Argument zero — with an SRH carrying `[fcbb:3000:1::, fcbb:3000:2::]` and Segments Left 1. Expected egress: DA `fcbb:3000:2::`, SRH retained, Segments Left decremented.

## 5. Observation

Not yet executed. No capture, observation record, or verdict exists for this behaviour; `scripts/phase2/results/` contains no directory for it.

## 6. Evidence collected

None. The behaviour is specified in `behavior.yaml`; no artefacts exist.

## 7. Verification

Not yet executed.

## 8. Characterisation

Not yet executed.

## 9. Limitations

This is the experiment that distinguishes a conforming implementation from one that always shifts. Until it is run, BH001 alone does not establish that the implementation tests the Argument field at all — it is consistent with an implementation that shifts unconditionally. BH001 and BH008 must therefore be read together.
