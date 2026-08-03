# BH003 — End.T with NEXT-CSID

> Structured to the nine-heading behaviour description schema (Observation Methodology
> chapter, §W.8). Headings 5 and 7 are kept apart: heading 5 records what was measured,
> heading 7 compares it against heading 2.

## 1. Objective

Does the DUT perform the NEXT-CSID shift and then forward using a specified routing table rather than the main table?

## 2. RFC expectation

RFC 9800 §4.1.3 applied to the End.T behaviour of RFC 8986 §4.3.

## 3. Laboratory setup

The four-node Phase 2 rig (`lab.clab.yml`): `tester` → `dut` → `helper` → `sink`. The DUT is the sole device under test. Observation points are `dut:eth1` (ingress, tester-facing) and `dut:eth2` (egress, helper-facing), as declared in `lab.yaml`. uSID parameters: block `fcbb:3000::/32`, locator-block length 32, node-function length 16.

## 4. Execution

```
ip -6 route replace fcbb:3000:4::/48 encap seg6local \
  action End.T table 254 flavors next-csid lblen 32 nflen 16 dev eth1
```

Probe `table_shift`: outer DA `fcbb:3000:4:2::`, no SRH, hop limit 64.

**FRR expressibility: not installable.** FRR static-sids provides no End.T/uT command, so this behaviour can be reached only through iproute2. That asymmetry between control-plane expressibility and kernel capability is itself a finding and is recorded in `FRR_SUPPORT.md`.

## 5. Observation

Not yet executed. No capture, observation record, or verdict exists for this behaviour; `scripts/phase2/results/` contains no directory for it.

## 6. Evidence collected

None. The behaviour is specified in `behavior.yaml`; no artefacts exist.

## 7. Verification

Not yet executed.

## 8. Characterisation

Not yet executed.

## 9. Limitations

Table selection is observable at the DUT only as a change in egress interface or next hop. If the specified table resolves the destination identically to the main table, the behaviour will not be distinguishable from BH001 by capture alone; the experiment must therefore be designed so that the two tables differ before it is run.
