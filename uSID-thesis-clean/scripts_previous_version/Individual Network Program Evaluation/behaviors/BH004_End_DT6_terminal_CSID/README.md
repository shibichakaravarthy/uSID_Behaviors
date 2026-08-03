# BH004 — End.DT6 as terminal CSID

> Structured to the nine-heading behaviour description schema (Observation Methodology
> chapter, §W.8). Headings 5 and 7 are kept apart: heading 5 records what was measured,
> heading 7 compares it against heading 2.

## 1. Objective

When a CSID with a zero Argument is reached, does the DUT treat it as a terminal SID, decapsulate, and forward the inner packet using the associated VRF table?

## 2. RFC expectation

RFC 8986 §4.6 (End.DT6) reached as an RFC 9800 §4.1 terminal CSID. The Argument being zero is what makes the CSID terminal rather than shiftable.

## 3. Laboratory setup

The four-node Phase 2 rig (`lab.clab.yml`): `tester` → `dut` → `helper` → `sink`. The DUT is the sole device under test. Observation points are `dut:eth1` (ingress, tester-facing) and `dut:eth2` (egress, helper-facing), as declared in `lab.yaml`. uSID parameters: block `fcbb:3000::/32`, locator-block length 32, node-function length 16.

## 4. Execution

```
ip -6 route replace fcbb:3000:5::/48 encap seg6local \
  action End.DT6 vrftable 100 dev eth1
```

Probe `terminal_dt6`: outer DA `fcbb:3000:5::`, SRH present with segment list `[fcbb:3000:5::]` and Segments Left 0, inner packet `2001:db8:100::10 → 2001:db8:102::2`. Decapsulation detected by `outer_removed`.

FRR expressibility: installable as `uDT6`.

## 5. Observation

Not yet executed. No capture, observation record, or verdict exists for this behaviour; `scripts/phase2/results/` contains no directory for it.

## 6. Evidence collected

None. The behaviour is specified in `behavior.yaml`; no artefacts exist.

## 7. Verification

Not yet executed.

## 8. Characterisation

Not yet executed.

## 9. Limitations

Decapsulation is observed as the disappearance of the outer header between `dut:eth1` and `dut:eth2`. The experiment observes that the inner packet emerges; it does not establish which VRF table was consulted, since table identity is not carried on the wire.
