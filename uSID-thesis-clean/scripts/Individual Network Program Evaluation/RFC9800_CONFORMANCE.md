# RFC 9800 Conformance Map

| RFC requirement | Study status | Enforcement |
|---|---|---|
| §4.1 NEXT-CSID applies to End, End.X, End.T, End.B6.Encaps, End.B6.Encaps.Red, End.BM | Checked for all behavior files | `srv6observe.validate.NEXT_CSID_BEHAVIORS` |
| §4.2 REPLACE-CSID applies to the larger behavior set including End.DX/End.DT | Out of scope | Documented; no behavior uses REPLACE-CSID |
| §4.1.1 N01 tests the whole DA.Argument field | Verified by BH001 true branch and BH008 false branch | `next_csid_shift` and `argument_zero_fallback` validation markers |
| §4.1.1 non-zero Argument does not change Segments Left | Verified where probes carry SRH and expect no shift in SL | Behavior `expect.srh.sl_delta` checks |
| §4.1 mandatory LBL=32, LNFL=16 support | This lab uses exactly that | `lab.yaml usid`, `validate.py` |
| §4.1 AL = 128 - LBL - LNFL | Checked | `validate.py` |
| §4.1 K = floor((128-LBL)/LNFL) | Declared as 6 for f3216 | `lab.yaml usid.csids_per_container` |
| §5 CSID value 0 reserved as end marker | Checked | `validate.py` |
| §5.3 Local SID FIB entries match Locator+Function | Checked as /48 in this lab | behavior `locator` prefix validation |
| §6.3 rule 4 unused Argument bits zero | Checked | `validate.py` |
| §7 End.LBS/End.XLBS | Not covered | Four-node rig does not model inter-domain compression |
| RFC 8754 §4.1 Segment List entries are reverse processing order | Implemented | `traffic.py` reverses human-ordered YAML segments at craft time |
| RFC 8754 §4.3.1.1 Segments Left must not exceed Last Entry | Checked | `validate.py` |

## REPLACE-CSID Scope

REPLACE-CSID is intentionally out of scope. The Linux kernel and FRR setup used by this phase do not expose REPLACE-CSID, and Scapy does not natively construct packed REPLACE-CSID SRH containers. Claiming coverage would not survive examination.
