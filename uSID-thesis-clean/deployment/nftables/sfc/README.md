# SRv6 SID-gated Service Function Framework

Turns the Firewall and IDS into **SRv6-aware service functions**: a service runs
**only when its SID is the active segment** of the packet. Otherwise the node is a
plain SRv6 transit node and forwards toward the next SID, inspecting nothing.

This follows the SRv6 Network Programming model — *a SID is an instruction to run a
network function*, not just a destination.

## The one principle

> The **active SID is the outer IPv6 Destination Address** at the instant the packet
> reaches the node — **before** the End.uN shift rewrites it.

So the trigger is exact and native:

| Outer DA on arrival (pre-shift) | Meaning              | Action                              |
| ------------------------------- | -------------------- | ----------------------------------- |
| `fcbb:3000:<svc-usid>::/48`     | this service's SID is active | run the service, then End.uN + forward |
| anything else                   | only transiting      | **no inspection** → plain forward   |

The old design matched the *post-shift* DA in a `forward` chain, so it fired on every
packet that physically crossed the box. This framework matches the *pre-shift* DA and
defaults everything else to `accept`.

## Architecture (three layers)

```
 prerouting/raw   L0 CLASSIFIER   active SID == service SID → set meta mark (per SID)
 prerouting/mangle L2a SHIFT       End.uN rewrites DA          (table usid_shift, untouched)
 forward/filter   L1 DISPATCH     mark set → jump svc_<name> ; else ACCEPT (plain transit)
                  L1 SERVICE       services/<name>.nft — verdict logic, SID-unaware
 postrouting      L2b FORWARD      emit toward next segment
```

`meta mark` (set from the pre-shift DA in `raw`, evaluated in `forward` after the
shift) is what carries *"this SID was active"* across the End.uN rewrite.

The forwarding core is the kernel `seg6local` NEXT-CSID route. Destination
rewriting by an nftables emulation ruleset is not admissible execution evidence.

## Files

| File                     | Role                                                             |
| ------------------------ | --------------------------------------------------------------- |
| `registry.conf`          | **Data**: SID → service bindings (`name  usid  class  desc`)     |
| `services/<name>.nft`    | **Service interface**: a `svc_<name>` chain; SID-unaware verdict |
| `sfc_gen.sh`             | **Engine**: emits classify + dispatch + service chains for a node |

## Chaining is order-independent — for free

Each node acts only when *its* SID is active, then End.uN hands the next SID onward.
`Ingress → FW → IDS → Dst` and `Ingress → IDS → FW → Dst` both work with **no code
changes** — order lives entirely in the SR policy at the ingress edge.

## Add a new service (NAT, DPI, IPS, LB, …)

1. Add a row to `registry.conf` (assign a uSID + `class`).
2. Add `services/<name>.nft` defining `chain svc_<name>` (+ any counters).
3. Reference the SID in the ingress SR policy where you want it.

No edits to the forwarding core or the engine. `filter`/`inspect` classes dispatch in
`forward`; `rewrite` (NAT/LB) is reserved for a future `mangle` dispatch lane.

## Regenerate / inspect

```bash
./sfc_gen.sh fw          # firewall node ruleset  → stdout
./sfc_gen.sh ids         # IDS node ruleset
./sfc_gen.sh ids fw      # a node hosting both services
# syntax/kernel check without root:
./sfc_gen.sh fw > /tmp/x.nft && unshare -rn nft -f /tmp/x.nft
# live counters on a node:
nft list table ip6 srv6_sfc
```

## Evolution → kernel-native dispatch (`seg6local End.BPF`)

The nftables classifier is the pragmatic backend for the *service* layer. It is not a
forwarding backend and never was: the images run Alpine 3.22 with iproute2 6.15.0, well
above the 5.19 that `flavors next-csid` needs, so the SRv6 behaviour is always the kernel
`seg6local` route. The **truly SRv6-native** form of the service dispatch binds a BPF
program directly to the SID, so the kernel dispatches on the active segment:

```bash
ip -6 route add fcbb:3000:77::/48 encap seg6local action End.BPF \
    obj fw_gate.o sec fw_gate dev eth0     # runs ONLY when 0077 is active
```

Migration replaces **only `sfc_gen.sh`** (emit `End.BPF` route installs instead of
nft classify/dispatch). `registry.conf` and `services/*.nft` — the service interface —
stay identical.
