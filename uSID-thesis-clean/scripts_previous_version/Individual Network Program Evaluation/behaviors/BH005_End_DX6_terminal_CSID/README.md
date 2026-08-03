# BH005 — End.DX6 as terminal CSID

> Structured to the nine-heading behaviour description schema (Observation Methodology
> chapter, §W.8). Headings 5 and 7 are kept apart: heading 5 records what was measured,
> heading 7 compares it against heading 2.

## 1. Objective

At a terminal CSID, does the DUT decapsulate and cross-connect the inner packet to a configured IPv6 next hop?

## 2. RFC expectation

RFC 8986 §4.7 (End.DX6) reached as an RFC 9800 §4.1 terminal CSID.

## 3. Laboratory setup

The four-node Phase 2 rig (`lab.clab.yml`): `tester` → `dut` → `helper` → `sink`. The DUT is the sole device under test. Observation points are `dut:eth1` (ingress, tester-facing) and `dut:eth2` (egress, helper-facing), as declared in `lab.yaml`. uSID parameters: block `fcbb:3000::/32`, locator-block length 32, node-function length 16.

## 4. Execution

```
ip -6 route replace fcbb:3000:6::/48 encap seg6local \
  action End.DX6 nh6 2001:db8:101::2 dev eth2
```

Probe `terminal_dx6`: outer DA `fcbb:3000:6::`, SRH present with segment list `[fcbb:3000:6::]` and Segments Left 0.

**FRR expressibility: not installable.** FRR static-sids provides no uDX6/End.DX6 command; the behaviour is reachable only through iproute2.

## 5. Observation

Not yet executed. No capture, observation record, or verdict exists for this behaviour; `scripts/phase2/results/` contains no directory for it.

## 6. Evidence collected

None. The behaviour is specified in `behavior.yaml`; no artefacts exist.

## 7. Verification

Not yet executed.

## 8. Characterisation

Not yet executed.

## 9. Limitations

Combines decapsulation with cross-connect, so a failure of the verdict would not by itself indicate which of the two operations was at fault. Reading it alongside BH004 (decapsulation without cross-connect) is what separates them.
