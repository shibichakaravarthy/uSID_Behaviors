# BH006 — End, uncompressed baseline

> Structured to the nine-heading behaviour description schema (Observation Methodology
> chapter, §W.8). Headings 5 and 7 are kept apart: heading 5 records what was measured,
> heading 7 compares it against heading 2.

## 1. Objective

Does the DUT perform classical SRH-based End processing — decrement Segments Left and copy the next segment into the Destination Address — when no compression flavour is configured?

## 2. RFC expectation

RFC 8986 §4.1, the uncompressed End behaviour. This is the baseline against which the compressed behaviours are read, and the only catalogued behaviour in which Segments Left is expected to change.

## 3. Laboratory setup

The four-node Phase 2 rig (`lab.clab.yml`): `tester` → `dut` → `helper` → `sink`. The DUT is the sole device under test. Observation points are `dut:eth1` (ingress, tester-facing) and `dut:eth2` (egress, helper-facing), as declared in `lab.yaml`. uSID parameters: block `fcbb:3000::/32`, locator-block length 32, node-function length 16.

## 4. Execution

```
ip -6 route replace fcbb:3000:7::/48 encap seg6local action End dev eth1
```

Probe `uncompressed_end`: outer DA `fcbb:3000:7::`, SRH with segment list `[fcbb:3000:7::, fcbb:3000:2::]` and Segments Left 1. Expected egress: DA `fcbb:3000:2::`, SRH still present, Segments Left decremented by one.

**FRR expressibility: not installable.** FRR static-sids supports `uN`, not plain uncompressed End.

Note on segment order: `behavior.yaml` lists segments in human path order, while RFC 8754 processes the Segment List in reverse; `traffic.py` reverses the list at craft time (`FINDINGS.md`, F003).

## 5. Observation

Not yet executed. No capture, observation record, or verdict exists for this behaviour; `scripts/phase2/results/` contains no directory for it.

## 6. Evidence collected

None. The behaviour is specified in `behavior.yaml`; no artefacts exist.

## 7. Verification

Not yet executed.

## 8. Characterisation

Not yet executed.

## 9. Limitations

Provides the contrast case for the compressed behaviours but is not itself a uSID behaviour. It establishes nothing about NEXT-CSID processing.
