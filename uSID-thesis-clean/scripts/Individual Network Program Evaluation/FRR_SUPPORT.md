# FRR Support Boundary

FRR `static-sids` in this rig is treated as a control-plane capability boundary, not as a data-plane verdict.

Supported static-sids aliases:

| Alias | Meaning in this study | Required attributes |
|---|---|---|
| `uN` | End with NEXT-CSID | none |
| `uA` | End.X with NEXT-CSID | interface, optional nexthop |
| `uDT4` | terminal End.DT4 in uSID locator | VRF |
| `uDT6` | terminal End.DT6 in uSID locator | VRF |
| `uDT46` | terminal End.DT46 in uSID locator | VRF |

Unsupported through `static-sids`: End.T, End.DX6, plain uncompressed End, and headend H.Encaps. Where the Linux kernel/iproute2 can express the behavior, the behavior remains in scope for data-plane characterization and the FRR column records `NOT_SUPPORTED`.

## uDT6 Naming

FRR calls End.DT6 inside a uSID locator `uDT6`. RFC 9800 registers no NEXT-CSID flavor for End.DT6. In this study, `uDT6` means an RFC 8986 §4.6 End.DT6 behavior instantiated inside the uSID locator and reached as the terminal CSID. It does not mean "End.DT6 with NEXT-CSID".

## Locator-Only Finding

The previous claim that FRR 10.6.0 accepts a uSID locator but never programs End with NEXT-CSID remains unresolved until the live rig check is rerun with two separate cases:

1. Configure locator only and record `ip -6 route show` plus `show segment-routing srv6 sid`.
2. Add `static-sids sid fcbb:3000:1::/48 locator MAIN behavior uN` and record the same evidence.

If case 1 has no seg6local route and case 2 installs one, the earlier finding was a configuration error, not a platform gap. The rebuilt catalogue includes BH001 FRR fragments to make that check explicit.
