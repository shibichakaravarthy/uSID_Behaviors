# SRv6 Behavior Verification Environment (BVE) — Architecture Report

Phase 2 of *"Observation of IPv6 Segment Routing (SRv6) Network Routing in
Simulated Lab Environments"*.
Implementation: `scripts/phase2/` — 19 Python modules (~2,330 lines),
Python 3 standard library only.

---

## 1. Purpose and research contribution

Phase 2 does not propose new SRv6 forwarding behaviors. It provides a
**reproducible methodology for observing, characterizing, and verifying
SRv6/uSID behavior execution** in a Linux-based experimental environment.

The methodology separates *observation* from *verification* by inserting
an **expectation-blind characterization stage** between them, and produces
evidence-backed verdicts for each behavior. Its deliverable is the
**Verified Behavior Library**: for every SRv6 endpoint behavior in the
registry, an evidence-backed statement of whether it executes exactly
according to its RFC 8986 / RFC 9800 forwarding semantics on this
platform (Linux kernel + FRR 10.6.0 in containerlab).

Phase progression:

| Phase | Output |
|---|---|
| 1 | Verified Platform (completed) |
| 2 | **Verified Behavior Library** (this framework) |
| 3 | Verified Network Programs — composed from library entries |
| 4 | Observed Network Program Execution — reusing this observation framework |

---

## 2. Design principles

**P1 — Generated artifacts, never hand-edited.** Experiment definitions
and expected execution models are generated from the behavior registry +
rig model. Each carries provenance (`generated_by`, `generated_at`,
`git_revision`) so a manual edit is always detectable. Generated files
(`experiments/generated/`, `results/`) are excluded from git; only
generator inputs are committed.

**P2 — Expectation-blind characterization.** The characterization stage
reads *only evidence* (pcaps, state snapshots, the injection record). It
never opens `expected.json` or the experiment definition — enforced by
construction: no such path exists in `characterization/`. It answers
"what happened", never "was that correct". This makes the final
verification a mechanical comparison of two independently produced
structured models, and defends the results against the criticism of
having found only what was looked for.

**P3 — Framework/experiment separation.** All behavior-specific content
is *data*: a registry entry plus a vector template. There are no
per-behavior code paths. This is enforced from both sides:
characterization always computes the same fixed *transformation
vocabulary* for every packet pair regardless of behavior, and
verification dispatches on *invariant references* (name + parameters)
listed in `expected.json`.

**P4 — Installed ≠ executed.** Installation verification (a
deployment-side gate, run before any traffic) and execution verification
(invariant checking against packet evidence) are separate stages with
separate outcomes. A seg6local route can be present in the FIB and never
match (e.g. the `dev lo` silent failure found in Phase 1); the gate's
`ip -6 route get` check exists precisely for that trap.

**P5 — Same toolchain philosophy as Phase 1.** Standard library only: no
Scapy, no PyShark, no pandas. Packets are crafted with `struct` +
`ipaddress`; pcaps are dissected by a pure-Python parser descended from
the Phase 1 programmatic parser (which Phase 1 validated field-for-field
against tshark). Anything the FRR images lack (tcpdump) runs
in `nicolaka/netshoot` sidecar containers attached to the target node's
network namespace — the capture/injection toolchain is therefore
identical at every observation point. Crafting and dissection are two
independent implementations, so a crafting bug cannot silently cancel a
dissection bug.

---

## 3. The rig

`topology/behavior_lab.clab.yml` — a minimal 4-node line topology, one
behavior per DUT per experiment:

```
 tester ──────── dut ──────── helper ──────── sink
 (inject)   (behavior under  (downstream      (inner-packet
             test)            next-hop)        destination)
```

| Link | Subnet | Addresses |
|---|---|---|
| tester:eth1 – dut:eth1 | 2001:db8:100::/64 | tester ::10, dut ::1 |
| dut:eth2 – helper:eth1 | 2001:db8:101::/64 | dut ::1, helper ::2 |
| helper:eth2 – sink:eth1 | 2001:db8:102::/64 | helper ::1, sink ::2 |

uSID plan (from the registry, block `fcbb:3000::/32`, 16-bit uSIDs):
the DUT is node `0001` (locator `fcbb:3000:1::/48`); the helper stands in
as node `0002` and carries `fcbb:3000:2::/128` on its loopback so it
accepts post-shift packets. The DUT has a static route
`fcbb:3000:2::/48 via 2001:db8:101::2` so its second FIB lookup (after
behavior execution) resolves via eth2.

Why not the 37-node lab: on the full topology, IS-IS convergence, ECMP
and neighboring SIDs are confounding variables. The rig gives a
controlled unit-verification environment; the full lab is where Phase 3
composes verified behaviors. All nodes run the same `frr-usid:10.6.0`
image with the SRv6 sysctls preset (`forwarding=1`, `seg6_enabled=1`,
`accept_ra=0` to keep captures clean). The rig always boots
behavior-free: deployment is an experiment step, not a topology property
(clean-slate principle from Phase 1).

---

## 4. Pipeline

One run = one (behavior, installation method) pair, orchestrated by
`orchestration/run_behavior.py`:

```
 Behavior Registry (../../behaviors/behaviors.json)
        │  registry/loader.py — structural validation
        ▼
 Generation                      generation/generator.py
        │  → experiments/generated/BH001.json
        │  → <run>/expected.json  (invariant references, never in git)
        ▼
 Behavior Deployment              deployment/deploy.py
        │  → deployment.json      (iproute2 | frr; commands are evidence)
        ▼
 Installation Verification        deployment/install_verifier.py
        │  → install_verification.json  (3 gates)
        │      gate FAILED ──────────────► verdict NOT_SUPPORTED,
        ▼      gate PASSED                 traffic skipped, evidence kept
 Traffic Execution                execution/injector.py
        │  → injection/*.pcap, injection.json
        ▼
 Observation Framework            observation/  (5 observers)
        │  → pcaps/dut_eth1.pcap, pcaps/dut_eth2.pcap, state/*.json
        ▼
 Behavior Characterization        characterization/characterize.py
        │  → characterized.json  +  behavior_trace.md
        ▼
 Behavior Verification            verification/verify.py + invariants.py
        │  → comparison.json  (verdict + derived confidence)
        ▼
 Evidence Collection              reporting/report.py
        │  → evidence.json (sha256 per artifact) + manifest.json
        ▼
 Automatic Report                 reporting/report.py
        │  → report.md
        ▼
 Verified Behavior Library        results/library.json + library.md
```

### 4.1 Registry loading

`registry/loader.py` reads the repo-root `behaviors/behaviors.json`
(schema 2.0, 8 behaviors BH001–BH008) — the single source of truth shared
with Phase 3; the framework keeps no copy. Validation is structural only:
required fields present, no duplicate IDs, no locator collisions.

### 4.2 Experiment generation

`generation/generator.py` combines three inputs — the registry entry,
the rig model (`generation/rig.py`, a declarative mirror of the clab
file), and the behavior's per-behavior data entry — into a fully
resolved, self-contained experiment definition. Placeholder resolution:
`@tester`, `@sink`, `@next_sid`, `@dut_container`, `@dut_locator_base`
become concrete addresses; `{locator}`, `{block_bits}`, `{usid_bits}`,
`{dut_ingress_iface}` are formatted into deployment commands and
invariant parameters. uSID arithmetic (kept inside
`generation/generator.py`) builds
the container: for BH001, block `fcbb:3000::/32` + DUT uSID `0001` +
next uSID `0002` → `fcbb:3000:1:2::`.

### 4.3 Expected state generation

`generation/generator.py` turns the experiment into the
expected execution model, written into the run directory:

- **installation rules**: exact route-attribute tokens the kernel route
  must contain, the forbidden device (`lo`), the `route get` target
  (the actual test DA), required sysctls;
- **per-vector checks**: a list of invariant references
  `{"invariant": "da_shift", "params": {"block_bits": 32,
  "shift_bits": 16, "expected_da": "fcbb:3000:2::"}}` — names resolved
  later by the verification engine;
- provenance: generator, timestamp, git revision, sha256 of the
  experiment file it was derived from, installation method.

### 4.4 Deployment

`deployment/deploy.py` installs the behavior on the DUT via `docker
exec`. Two first-class methods (the method is an experiment variable,
recorded in the manifest and the library):

- `iproute2` (Run B): `ip -6 route replace fcbb:3000:1::/48 encap
  seg6local action End flavors next-csid lblen 32 nflen 16 dev eth1`
- `frr` (Run A): the locator configuration via vtysh
  (`locator MAIN / prefix ... / behavior usid`). Whether FRR programs
  the kernel route is exactly what the gate then measures — the FRR
  10.6.0 End.uN gap probe. A NOT_SUPPORTED verdict here is a research
  finding, not an error.

Every command and its output is recorded (`deployment.json`):
deployment actions are themselves evidence. `cleanup()` removes behavior
state before and after each run so consecutive runs start clean.

### 4.5 Installation verification (the gate)

`deployment/install_verifier.py`, three mechanical sub-checks:

| Gate | Check | Trap it catches |
|---|---|---|
| 1 | seg6local route present with the exact action/flavor/lblen/nflen tokens, and not `dev lo` | wrong flavor, missing route, silent `dev lo` failure |
| 2 | `ip -6 route get <test DA>` resolves to the seg6local route | shadowing by a more specific route; unmatched prefixes |
| 3 | required sysctls (`forwarding`, `seg6_enabled`) | SRH processing disabled |

Gate failure short-circuits to verification with verdict NOT_SUPPORTED;
all evidence collected so far is retained.

### 4.6 Traffic execution

`execution/injector.py` crafts complete
Ethernet/IPv6[/SRH]/IPv6/ICMPv6-echo frames as raw bytes (ICMPv6
checksum computed over the pseudo-header; SRH encoded per RFC 8754).
`execution/injector.py` resolves the tester's and DUT's real MAC
addresses live (no ND involvement — frames are pre-addressed), writes
each vector to a pcap, and replays it from the tester's network
namespace by an AF_PACKET raw-socket sender (`execution/sender.py`, stdlib, executed with the tester container's own python3) at 20 pps. Injection therefore depends only on the pinned rig image plus version-controlled framework code; capability preflights verify injection and capture tooling before any deployment.

Every packet carries a unique pairing key: ICMPv6 identifier `0xBE00+k`
identifies vector *k*; the sequence number identifies the packet within
the vector. The injection record (`injection.json`) — how many packets of
which identifier were offered — is evidence available to
characterization.

### 4.7 Observation

The observation layer is consolidated in `observation/observers.py`.
Every observation carries a UTC + monotonic + node stamp — timestamps
are metadata on every observation, not an observer:

| Observer | Collects | Output |
|---|---|---|
| packet | tcpdump sidecars at `dut:eth1` (ingress) and `dut:eth2` (egress), full snap length | `pcaps/*.pcap` |
| routing | kernel FIB (text + JSON), seg6local subset, `route get` resolutions, FRR RIB + locator (vtysh JSON), neighbor table | `state/routing_{pre,post}.json` |
| interface | per-interface MACs, oper-state, RX/TX packet+byte counters | `state/interfaces_{pre,post}.json` |
| system | kernel version, SRv6 sysctls, image identity, FRR version | `state/system_{pre,post}.json` |
| topology | container run-state per rig node, containerlab version | `state/topology_{pre,post}.json` |

Pre snapshots are taken before injection, post snapshots after; counter
deltas across the window become verifiable quantities.

### 4.8 Characterization (expectation-blind)

`characterization/characterize.py` + `pcap_parser.py`:

1. Dissect both pcaps with the pure-Python parser (outer IPv6 fields
   incl. hop limit and raw DA bytes, SRH segment list/SL/last-entry,
   inner ICMPv6 id/seq, sha256 over the inner packet bytes).
2. Match ingress/egress packets into pairs on `(icmp_id, icmp_seq)`;
   attribute pairs to vectors via the injection record. Background IPv6
   frames (ND etc.) carry no pairing key and are counted separately.
3. For every pair compute the **fixed transformation vocabulary** — the
   same facts for every behavior:

   `sa_unchanged, da_unchanged, da_shift16_after_block32,
   da_equals_ingress_srh_segment (index|None), srh_ingress/egress
   presence, srh_added, srh_removed, sl_before/after/delta,
   segment_list_unchanged, hl_delta, payload_identical`

   The uSID shift is a byte-level fact, not a judgment:
   `de[0:4]==di[0:4] and de[4:14]==di[6:16] and de[14:16]==0x0000`.
4. Aggregate facts per vector: a single value when consistent across all
   pairs, otherwise an explicit `{"inconsistent": [...]}` record (itself
   a finding). Add counter deltas from the interface snapshots.

Outputs: `characterized.json` (machine-readable, verification input) and
`behavior_trace.md` — a human-readable reconstruction of the execution
sequence ("offered 10 packets… DA `fcbb:3000:1:2::` → `fcbb:3000:2::`
(16-bit shift)… hop limit delta −1…"). The trace is a reporting artifact
only; verification never parses it.

### 4.9 Verification

`verification/verify.py` is a pure function of three artifacts:
`expected.json`, `characterized.json`, `install_verification.json`.
For every invariant reference in the expected model it dispatches into
the **invariant library** (`verification/invariants.py`):

| Invariant | Verifies |
|---|---|
| pair_completeness | every offered packet observed at ingress AND egress |
| da_shift | 16-bit-after-block32 shift fact true AND resulting DA exact |
| da_from_srh | egress DA copied from the ingress SRH segment list |
| sa_unchanged | outer source address untouched |
| srh_state | SRH presence at ingress/egress matches (present/absent) |
| sl_delta | Segments Left delta exact (e.g. −1, or unchanged) |
| segment_list_unchanged | no segment rewriting |
| hl_delta | hop limit decremented exactly once (forwarding path proof) |
| payload_identical | inner packet byte-identical — no decap/re-encap |
| counters_min_delta | RX(ingress)/TX(egress) counter deltas ≥ offered |
| dropped | ingress seen, zero egress (negative vectors) |

Each returns PASS / FAIL / **SKIP** — SKIP means the evidence needed to
decide is unavailable; it never silently passes.

**Verdict** (pure function of gate + check results):

| Verdict | Condition |
|---|---|
| NOT_SUPPORTED | installation gate failed (behavior never admitted to traffic) |
| FAILED | installed, but ≥1 execution check FAILed |
| PARTIALLY_VERIFIED | no failures, but ≥1 check SKIPped for missing evidence |
| VERIFIED | every check decided and passed |

**Confidence is derived, never assigned** — it counts evidence classes
actually present in the run directory: HIGH = pcaps + injection +
routing + interfaces + system all present; MEDIUM = pcaps + injection +
≥1 state class; LOW = less.

### 4.10 Evidence, manifest, report, library

- `manifest.json` — *under what conditions did this run execute*:
  behavior, installation method, kernel, FRR, image, containerlab, git
  revision, timestamp.
- `evidence.json` — *what artifacts were produced and are they intact*:
  sha256 + byte size for every file in the run directory. Every verdict
  is traceable to checksummed evidence. (Deliberately two files:
  context vs contents.)
- `report.md` — the manifest, the installation gate table, per-vector
  invariant tables (expected | observed | ✓/✗/–), totals, and the
  embedded behavior trace.
- `results/library.{json,md}` — the **Verified Behavior Library**: one
  row per (behavior, installation method) with installed / executed /
  verdict / confidence / checks / run pointer, upserted after every run.

### 4.11 Run directory

```
results/<BHxxx>/<UTC-timestamp>_<method>/
├── expected.json               expected execution model (generated)
├── deployment.json             deployment commands + outputs
├── install_verification.json   3-gate result
├── injection/                  crafted per-vector pcaps
├── injection.json              what was offered (ids, counts, timing)
├── pcaps/dut_eth1.pcap         ingress evidence
├── pcaps/dut_eth2.pcap         egress evidence
├── state/                      routing/interfaces/system/topology ×
│                               pre/post + capture metadata
├── characterized.json          expectation-blind observed model
├── behavior_trace.md           human-readable reconstruction
├── comparison.json             verdict + per-check table + confidence
├── manifest.json               execution context
├── evidence.json               artifact index with sha256
├── report.md                   rendered report
├── cleanup.json                post-run cleanup record
└── logs.txt                    orchestrator log
```

---

## 5. BH001 (uN) — the pipeline-validating experiment

uN is the NEXT-C-SID flavor of End (RFC 9800 §4.2 / RFC 8986 §4.1;
kernel: `action End flavors next-csid lblen 32 nflen 16`; requires
Linux ≥ 6.2). Two runs × three vectors:

**Run B (iproute2)** — expected VERIFIED. Vectors:

1. **shift** (10 pkts): DA `fcbb:3000:1:2::`, no SRH, inner
   IPv6/ICMPv6 to the sink. Expected egress: DA `fcbb:3000:2::`
   (uSID `0001` consumed, remainder shifted 16 bits, tail zero-filled),
   SA unchanged, no SRH appears, HL 64→63, inner bytes identical,
   egress eth2. Proves uN operates without any SRH (reduced mode).
2. **end_of_container** (10 pkts): DA `fcbb:3000:1::` (argument zero),
   SRH `[fcbb:3000:2::]` SL=1. Expected: classic End fallback — SL 1→0,
   DA copied from the segment list, SRH retained (no PSP).
3. **negative_no_srh** (5 pkts): DA `fcbb:3000:1::`, argument zero, no
   SRH — malformed for the End fallback. Expected: ingress observed,
   zero egress (drop).

Both execution branches of uN plus its drop path are covered; a uN entry
verified only on the shift path would be half-verified.

**Run A (frr)** — expected NOT_SUPPORTED with evidence: FRR 10.6.0
accepts the uSID locator configuration but does not program the End
(NEXT-C-SID) kernel route; gate-1 fails and the run records the
machine-readable discrepancy (locator configured in FRR, no kernel
route). This is the implementation-maturity finding, preserved in the
library through the `installation_method` column.

---

## 6. Self-validation without a lab

`orchestration/selftest_offline.py` validates the analytical core end to
end using synthetic evidence: it generates the real BH001 experiment and
expected model, crafts ingress pcaps exactly as the tester would and
egress pcaps exactly as a *correct* uN would emit (shifted DA, HL−1,
SL semantics), plus state snapshots and a stand-in gate result, then runs
the **real** characterization → verification → reporting modules.

- positive control → must yield VERIFIED (16/16 checks) ✅
- negative control (wrong egress DA on the shift vector, hop limit not
  decremented) → must yield FAILED, on exactly those checks ✅

The negative control demonstrates the framework *discriminates* — it
fails on precisely the injected defects and nothing else. Self-test
results live under `results/selftest/` and never touch the real library.
Only deployment, injection and observation (which need a live rig) are
outside its scope.

---

## 7. Reuse in Phases 3 and 4

- The **invariant library** is behavior-agnostic and parameterized;
  Phase 3 applies the same invariants per-hop to composed network
  programs (e.g. `da_shift` is the transit invariant at every uN hop of
  a compressed program).
- The **observation package** has no Phase-2-specific paths; Phase 4
  attaches the same observers (packet sidecars, routing/system
  snapshots) to network-program executions.
- The **characterization vocabulary** and `behavior_trace.md` format
  seed Phase 4's execution-observation reports.
- The **library** is the contract: Phase 3 composes only behaviors whose
  library entry is VERIFIED on this platform, citing run evidence.

## 8. Extension procedure (adding BH002…BH008)

1. Registry entry exists (all 8 already do).
2. Add the per-behavior data entry in `generation/generator.py`
   (deployment commands, vectors, invariant references).
3. Only if the behavior's semantics need a check no existing invariant
   expresses (e.g. uA's forced-adjacency egress, uDT6's decapsulation
   into a VRF), add one function to `verification/invariants.py` — the
   characterization vocabulary already records decap/encap facts.
4. Adjust the rig if the behavior needs extra topology (e.g. a VRF on
   the DUT and a CE role for uDT6/uDX6 — the sink is positioned for
   this).

## 9. Known limitations

- The lab-facing modules (deployment, injection, capture) follow the
  Phase 1 sidecar patterns but had not met a live rig at implementation
  time; first contact validated deployment/capture, and injection was rebuilt in-container after the netshoot image dropped tcpreplay.
- The characterization vocabulary currently encodes the shift fact for
  the 32/16 uSID geometry used by this addressing plan; other geometries
  would add parallel facts (data, not redesign).
- The registry's `linux_kernel_baseline: 6.1` predates NEXT-C-SID
  support for End (Linux ≥ 6.2) and should be corrected; the per-run
  manifest records the authoritative kernel anyway.
- Sequential vector injection at 20 pps is deliberate (observability
  over load); the BVE measures semantics, not performance.
