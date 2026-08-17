# Research Methodology

The methodology this repository implements, stated as a thesis chapter. Companion to
[`architecture.md`](architecture.md) (which maps the modules), [`data_flow.md`](data_flow.md)
(which maps the information), and [`research_question_map.md`](research_question_map.md)
(which maps files to the research question's verbs).

---

## 1. The research question and what each of its verbs demands

> **RQ.** How can a reproducible experimental methodology be developed to systematically
> **observe**, **verify**, **analyze**, and **compare** the execution of SRv6 and uSID network
> programming behaviours in emulated FRRouting and Containerlab environments?

The question is not *which technology performs better*. It is a question about method: whether
the execution of a network program can be made observable, and whether claims about that
execution can be held to evidence. Five words carry the load, and each imposes a distinct
requirement on the design.

| Word | What it demands of the design |
|---|---|
| **Reproducible** | Another party, given the repository, must obtain the same result — so boundary conditions (kernel, image digest, daemon version, CPU/memory caps, impairment model) are recorded as data, and no run may overwrite another |
| **Observe** | Record what the network did without deciding whether it was correct. Observation is data collection; a stage that observes may not conclude |
| **Verify** | Compare the record against the declaration and issue a verdict. Exactly one stage may do this, so there is exactly one place a claim can originate |
| **Analyze** | Attach specification meaning to what was verified, and quantify it. Analysis may assert nothing the verification stage did not pass |
| **Compare** | Set finished results side by side. Comparison is a join over completed artefacts, never a fresh experiment — which is why it comes last |

Restated as sub-questions, these produce the experiment classes in §9 directly:

1. Can a declared network program be observed executing hop by hop?
2. Does the same declared program execute identically on repetition?
3. How does the packet representation of one logical program change as the program grows?
4. What does each encoding cost in header bytes, usable MTU, latency and throughput?

---

## 2. Research strategy

The work is a **controlled laboratory experiment** on an emulated network, with a
**design-science** component: the methodology is itself an artefact that had to be built before
it could be applied. The thesis therefore has two kinds of claim and keeps them apart:

- **about the instrument** — that a network program's execution can be declared, observed and
  verified as separable activities;
- **about the object** — what SRv6 and uSID actually did when measured with that instrument.

Emulation rather than hardware is a deliberate trade. It buys full observability (every
interface of every node captured simultaneously), exact repeatability of the topology, and a
single shared host clock across all nodes — which removes the clock-synchronisation problem a
physical testbed would impose on any per-hop timing measurement. It costs generality on anything
that depends on forwarding hardware. §12 keeps the two classes of result apart on exactly that
line.

- **Unit of analysis:** one *network program* — a declared SR policy, its segment list, the
  behaviours each node executes, and the observable evolution of a packet along it.
- **Unit of reproducibility:** one *run directory* — a self-contained folder holding the plan,
  the evidence, the verdicts, and the environment they were produced in.

> **The ordering principle.** *Observe independently, verify independently, analyze
> independently, characterize independently — and only then compare.*

Each technology is studied as a self-contained experiment, so no observation of one can be shaped
by expectations formed from another. It is also why comparison is structurally the *last*
operation, reading finished artefacts and re-verifying nothing.

---

## 3. The laboratory: object of study

Three topology arms, each a Containerlab deployment. The uSID and SRv6 arms are wired
**identically — 23 nodes and 34 links each** — and differ only in the network program installed
on them. The IPv6 arm is a native-forwarding baseline with no segment routing.

| Arm | Topology file | Encoding | Locator geometry | Reference |
|---|---|---|---|---|
| **uSID** | `topology/uSID.yml` | NEXT-CSID, compressed | LBL 32 / LNFL 16 → 6 slots | RFC 9800 |
| **SRv6** | `topology/SRv6_lab.yml` | Uncompressed segment list | /48 locator, no CSID | RFC 8986 |
| **IPv6** | `topology/IPv6 only.yml` | None — native forwarding | — | Baseline control |

Nodes run `frr-usid:10.6.0` under `cpu: 0.5` / `memory: 256Mi`, with `seg6_enabled` sysctls and
`NET_ADMIN`/`SYS_ADMIN`. The control plane is IS-IS; the data plane is the Linux kernel's
`seg6local` implementation.

### 3.1 Node roles

Roles are **derived, not hard-coded** — computed from the declared policies and the resolved
path, so adding a router to the topology adds it to observation without any code being edited.

| Class | Nodes | Function in the program |
|---|---|---|
| Headend | `edge1` | Executes `H.Encaps` — the only place the carrier is created |
| Transit | `R1`–`R9` | Execute `uN` / `End` / `End.X` — leaf-and-spine fabric |
| Service | `firewall`, `ids1` | Service-chaining hops (nftables, Suricata) |
| Tailend | `edge4` | Executes `End.DX6` — the only place the carrier is consumed |
| Customer edge | `ce1`, `ce2` | Domain boundary; confirms the SR domain is opaque to the customer |
| Hosts | `client1`–`3`, `webserver`, `cloudserver` | Traffic sources and sinks |
| Switches | `sw1`, `sw2` | Layer 2 only; interface counters |

### 3.2 The carrier, and why its boundary matters

Under NEXT-CSID a 128-bit destination address is a 32-bit locator block followed by six 16-bit
micro-SID slots:

```
| fcbb:3000 | 0082 | 0001 | 0002 | 0004 | 0010 | 0100 |
|  32-bit   |  ids1  R1     R2     R4   | edge4  DX6  |
|  block    |<- 4 programmable ------->|<- reserved ->|
```

Two slots are permanently consumed by the egress pair — the egress node and its `End.DX6`
function — so **one carrier holds at most four explicitly programmed waypoints**. A fifth forces
a second carrier into the SRH, costing 16 bytes at once. That boundary is where the compression
benefit stops growing, and §9C is designed to cross it deliberately.

Each transit node consumes the leading slot and shifts the remainder left, so the destination
address functions as a **program counter**: one address in, a different address out, is the
observation that an instruction executed.

### 3.3 Link impairment model

Virtual links are otherwise instantaneous, which would make every latency measurement
meaningless. One physically-derived model is applied to both segment-routing arms
(`topology/apply_fiber_model.py`). It is the sole source of truth for impairments — the topology
files carry none, so model and code cannot drift apart.

- **Delay** is the only quantity derived from length:
  `geographic km × 1.30 route factor × 4.9 µs/km` = 6.37 µs per geographic km. Tiers span access
  (2–10 km), metro (20–45 km), core (440–750 km) and WAN (560–700 km).
- **Jitter and loss are distance-independent**, set per tier and per link quality. Propagation is
  deterministic — a longer span is not a more variable one — so real IPDV comes from queueing and
  equipment condition, which is how carrier SLAs quote it.
- A **child `pfifo` replaces netem's internal tfifo**. netem reorders whenever jitter is non-zero,
  which would trigger spurious TCP fast retransmits and be recorded as a property of the modelled
  link rather than an artefact of the emulator.
- **Bandwidth is deliberately not rate-limited.** Stated as a threat to validity: throughput
  characterises the emulator plus the delay/loss model, not a modelled optical capacity.

> **A control established by measurement, not assumption.** The two arms are separate
> deployments, and initially only the uSID arm carried the impairment model — ~0.5 ms end to end
> against ~34 ms. Comparing them in that state would have measured two netem configurations
> rather than two encodings. The model is now applied to both arms before any timing comparison,
> and the return path — part of any round-trip measurement — is equalised and held constant
> across both.

---

## 4. The instrument: a five-stage pipeline in which every arrow is a file

The framework separates the activities the research question names into stages that cannot borrow
each other's authority. The central design decision is that **stages communicate only through
files**. No stage holds another's objects in memory, so any stage can be re-run from the
artefacts of the one before it with the laboratory long gone.

```
topology + configs + deployment + Dockerfile
        │  (declared state only — no lab is read)
        ▼
STAGE 1  Declare      info_collector.py  → observation_plan.yaml
        ▼
GATE     Preflight    preflight.py       → preflight.yaml        [requires a live lab]
        ▼
STAGE 2  Observe      observer.py        → evidence_package.yaml + pcaps/
        ▼                                  + 4× *_Evidence.txt + <node>/×3
        │                                  [requires a live lab; reaches no verdict]
        ▼
STAGE 3  Verify       verifier.py        → verification_report.yaml
        ▼                                  [the only place a verdict is formed]
STAGE 4  Interpret    main.py            → network_program_profile.yaml
        ▼                                  + characterization_report.md
        │                                  [asserts nothing Stage 3 did not PASS]
        ▼
STAGE 5  Repeat       determinism.py     → determinism_report.yaml + .md
                                           [reads N finished run directories]
```

| Stage | Responsibility | Lab required |
|---|---|---|
| **1 Declare** | Read topology, FRR configuration, provisioning scripts and image. Classify the mode from what the configuration *does*, derive the expected carrier walk and shortest path, synthesise experiments and observation roles | no |
| **Gate Preflight** | Seven read-only checks (§8); record environment identity | **yes** |
| **2 Observe** | Generate ICMPv6 probes, capture at both ends of every link, read each node's forwarding state, bracket traffic with counter reads, write per-node evidence | **yes** |
| **3 Verify** | Apply six rules comparing declaration against evidence; emit verdict, reason and cited evidence per rule | no |
| **4 Interpret** | Attach RFC meaning, describe observed packet evolution, name the network function | no |
| **5 Repeat** | Compare execution traces across N completed runs | no |

### 4.1 Six commitments the design enforces

1. **Files, not objects.** Every inter-stage boundary is a serialised artefact, so no stage
   depends on another being in memory, or on the lab still existing.
2. **One verdict site.** Stage 2 refuses to interpret; Stage 4 refuses to re-verify. A finding
   traces to exactly one place, and two artefacts from one run cannot disagree about it.
3. **`INCOMPLETE` ≠ `FAIL`.** "The evidence contradicts the plan" and "the evidence needed was
   never collected" are different claims. Conflating them would let a gap in instrumentation read
   as a defect in the network.
4. **Declared means declared.** Stage 1 never reads a running lab. The expectation cannot be
   quietly fitted to the observation, because when the expectation is written the observation does
   not exist.
5. **One arithmetic.** The NEXT-CSID carrier arithmetic exists once, in `common/usid.py`, shared
   by planning, observation and verification. Two copies could drift, and the drift would present
   as a clean PASS — Stage 3 confirming its own arithmetic rather than the router's.
6. **Compare last.** No stage reads two runs. Cross-run work is a separate operation over
   finished artefacts.

---

## 5. Variables and controls

| Role | Quantity | How it is handled |
|---|---|---|
| **Independent** | SID encoding (uSID / SRv6 / native) | Selected by topology arm; identical wiring across the two SR arms |
| | Number of programmed segments (2–6) | Varied by rewriting one SR policy at the headend; nothing else changes |
| **Controlled** | Topology, wiring, node images | 23 nodes / 34 links; `frr-usid:10.6.0` pinned by digest |
| | Source, destination, forwarding intention | `client1` → `webserver`, one destination for all programs |
| | Link impairment | One fiber model applied to both SR arms |
| | Return path | Equalised across arms, held constant — RTT and TCP throughput are round-trip quantities |
| | MTU and clamped MSS | 9500 B link MTU, 9168 B MSS, one value for every configuration |
| | Per-node resources | `cpu: 0.5`, `memory: 256Mi`; recorded as a condition of every resource result |
| **Dependent** | Verification verdict | Per rule and aggregate, from Stage 3 |
| | Packet and SRH size on the wire | Parsed from capture at the ingress PE |
| | Effective forward MTU | Independent one-way UDP size sweep |
| | RTT, loss, jitter | ICMPv6 probes; distributions, not single means |
| | TCP throughput | iperf3, steady state after t > 1 s, repeated |

### 5.1 Two negative controls

- **Off-path nodes are observed anyway.** Observing a packet where it should be is weaker
  evidence than also observing its absence where it should not be. Every router in the topology
  receives an evidence folder, and one no journey traverses says so explicitly — state that was
  installed but never exercised is a different observation from state that was never installed.
- **Two destinations stay off the policies.** The backup and cloud server addresses are
  deliberately left on the plain IS-IS route as a native-IPv6 control group, so a policy's effect
  can be distinguished from ordinary reachability.

---

## 6. Data collection procedure

### 6.1 Phase ordering

Measurements are comparable only if taken at defined points relative to the traffic. The ordering
is a correctness requirement, not a convenience: captures start before traffic and stop after it;
counter reads bracket the traffic as tightly as possible, so **all control-plane collection
happens before the baseline read** — any collection between the two reads contaminates the delta.

| Phase | When | Collected |
|---|---|---|
| **P0** Environment | Once, before anything | Host kernel, CPU, Docker/Containerlab versions, image digests, daemon build |
| **P1** Steady state | After convergence, before traffic | RIB, adjacencies, locators, SID tables, kernel `seg6local` entries, policy routes, rules, nexthops |
| **P2** Baseline | Immediately before traffic | Absolute interface counters, container statistics |
| **P3** Traffic | During | Packet captures on every interface of every path node; RTT; throughput |
| **P4** Delta | Immediately after traffic | Second counter read; forwarding state re-read |

Re-reading forwarding state in P4 and finding it unchanged is a **positive result**: it
establishes that the observed data-plane behaviour is attributable to the state recorded in P1.

### 6.2 Packet evidence

Captures run as `tcpdump` sidecars on both ends of every link a journey crosses, so each hop
transition is witnessed twice — at the emitting node and at the consuming one. PCAPs are parsed
by a **hand-written IPv6 and SRH parser with no external packet-library dependency**, which keeps
observation runnable anywhere and keeps a single parser as the source of truth for header
arithmetic. Recorded per packet: destination address, SRH presence and routing type, Segments
Left, Last Entry, segment list, flags and tag, next header, payload length.

### 6.3 Per-node evidence

The same run is additionally reorganised **by node** rather than by journey, giving every router
its own folder. Nothing is collected twice — these files render records the packet and kernel
collectors already produced, because asking the lab the same question twice would give two
answers with no way to say which one the packets were forwarded under.

| File | Metrics | What it establishes |
|---|---|---|
| `ControlPlane.txt` | C1–C17 | Declared programme, daemon version, full RIB and RIB size, adjacencies and interfaces, routes per protocol, SRv6 locators and SID table, kernel local SIDs, policy routes, tunnel source, rules and nexthops, address resolution, plus an audit of every question asked |
| `DataPlane.txt` | D1–D6 | The declared part of each journey beside the observed destination addresses and SRH fields per interface, and interface counter deltas over the traffic window |
| `Resource.txt` | R1–R5 | CPU and memory before and after, process and I/O context, per-interface utilisation over the window, and the stated limits of those figures |

Two collection details that are easy to get wrong, and are handled explicitly:

- **Interface counters are cumulative since container start.** A single reading afterwards states
  what the container has ever forwarded, not what this experiment put across the link. They are
  read before and after; the difference is what enters the evidence.
- **`vtysh` exits 0 for a command it did not understand**, printing `% Unknown command` on stdout.
  A build lacking a command is a real difference between laboratories, so reply text is inspected
  and the question is recorded as *unanswered* rather than as an empty success — the same
  distinction as `INCOMPLETE` versus `FAIL`, one level down.

---

## 7. Verification logic

Verification is the only place a claim originates, so its rules are stated explicitly and each
returns not just a verdict but its reason and the evidence it read. A rule that cannot decide
says so rather than guessing in either direction.

- **`PASS`** — the evidence supports the plan
- **`FAIL`** — the evidence contradicts it
- **`INCOMPLETE`** — the evidence needed to decide was never collected

Verdicts aggregate worst-first (`SEVERITY = {PASS: 0, INCOMPLETE: 1, FAIL: 2}`).

| Rule | Asserts |
|---|---|
| `path` | The observed hop sequence matches the planned execution path, each transition captured at both the emitting and the consuming node, and the tailend delivered the inner packet to its declared destination |
| `destination_address` | At every carrier-forwarding hop, the address observed leaving the node is the NEXT-CSID shift of the address observed entering it |
| `srh_evolution` | The routing header changed exactly as the hop's own encoding requires (below) |
| `behaviour_execution` | Every behaviour on the declared path was observed executing at the node that declares it, producing the transformation that behaviour defines |
| `observation_coverage` | Every mandatory observation point produced evidence |
| `evidence_completeness` | Every kind of observation the plan expects is carried by the package, and every referenced capture file is present |

### 7.1 The `srh_evolution` contract

This rule carries the most methodological weight, because Segments Left is the single observable
that most sharply distinguishes the two encodings. Each hop is held to the contract its own
catalogue entry declares — the same observation can legitimately pass as NEXT-CSID and fail as
uncompressed.

| Encoding at that hop | Required behaviour of the routing header |
|---|---|
| NEXT-CSID (`uN`, `uA`) | Segments Left and the segment list unchanged — the carrier advances in the destination address instead |
| Uncompressed (`End`, `End.X`, `End.T`) | Segments Left decrements by exactly one, and the new destination is the segment it indexes |
| Decapsulation (`End.DX*`, `End.DT*`) | No routing header on the exposed inner packet |
| Any | Routing type 4; Last Entry indexes the list; Segments Left within it |

### 7.2 Tested to fail, not only to pass

A verification rule that has only ever been shown to accept correct evidence has not been shown
to reject incorrect evidence. The rules were exercised against deliberately mutated evidence —
Segments Left moving on a compressed hop, a rewritten segment list, a routing header surviving
decapsulation, a malformed Last Entry — and against hand-built uncompressed hops, so the
uncompressed branch was pinned *before* the SRv6 arm first ran rather than debugged against its
own first result. Missing evidence was confirmed to yield `INCOMPLETE` and never `FAIL`.

Stage 4 is bounded by these verdicts: it attaches specification meaning to behaviours that
passed, states plainly when it declines to interpret, and recomputes nothing. A verification
failure is a result, not a crash — the pipeline continues and the report records it.

---

## 8. The gate: qualifying the laboratory before spending a run on it

Between declaration and observation sits a read-only gate. Its purpose is narrow and important: a
converged, healthy-looking laboratory can silently have lost its data-plane programming, and any
capture taken in that state produces a broken experiment that looks like a finding.

| Check | Question |
|---|---|
| `declared_files` | Does every declared bind exist **and carry content**? |
| `images` | Are the named images built? (recorded by digest, not tag) |
| `deployment` | Is every declared node running? |
| `mode` | Do the control plane and data plane agree about what this lab is? |
| `adjacencies` | Is IS-IS up on every declared interface? |
| `local_sids` | Is every declared SID actually installed in the kernel? |
| `policies` | Is every declared steering policy installed? |

The gate separates a contradiction (`FAIL`) from a question it could not answer (`WARN`) — the
same distinction Stage 3 makes. It justified itself on its first execution by reporting 9 of 12
local SIDs and 1 of 2 policies missing, on a lab whose IGP was fully converged at 52 of 52
adjacencies and which therefore looked entirely healthy.

Where the plan marks a SID `install: conditional` — the service nodes implement their behaviour
in nftables rather than as kernel routes — the gate honours that flag and reports `WARN` with the
consequence spelled out, rather than either failing or silently passing.

---

## 9. Experiment classes

### A · Behaviour characterization

The base class, and the one the whole pipeline exists to serve: one declared policy, executed and
verified end to end, then interpreted against the specifications. The corpus stands at **84 run
directories** — 81 on the uSID arm and 3 on the SRv6 arm — of which 73 carry the per-node
evidence layer. Each run costs roughly 1.5 MB and 1–2 minutes without the performance sweep.

### B · Repeatability

Stages 1–4 answer "did *this* run execute the declared program?". Determinism is a different
question — "does the same declared program execute the same way *every* time?" — and no single
run can answer it, because a single run has nothing to disagree with. Stage 5 reads N completed
run directories and compares six properties of the execution trace, plus a digest over all six:

`forwarding_path` · `behaviour_sequence` · `usid_sequence` (carrier or segment progression) ·
`da_evolution` · `srh_evolution` · `final_delivery` → `execution_trace`

Three rules keep the claim honest, each existing because the alternative would report determinism
that was never observed:

1. **A missing property is a divergence, not a match.** If Stage 3 never recorded the SRH
   evolution for a run, that run counts as inconsistent and is named.
2. **A run whose verification did not pass is counted, not dropped.** Silently analysing only the
   runs that passed would turn "8 of 20 runs executed as declared" into "100 % deterministic".
3. **The conditions are compared too** — mode, topology, policy, segment list, probe count. Runs
   produced under different conditions are not repeats of each other, and the claim is refused
   unless they match.

Every claim is bounded by "under the defined experimental conditions", and those conditions are
printed alongside it. This measures determinism *within the tested environment*; it cannot and
does not say a policy is universally deterministic.

### C · Scalability under a growing segment count

One logical forwarding program in two representations, with the number of programmed segments as
the sole independent variable. The progression is a **nested chain** — each case is the previous
one with one more explicitly programmed waypoint prepended, every consecutive pair directly
wired, so the programmed sequence *is* the path rather than a hint the IGP interprets:

```
2 segments   R6, edge4
3 segments   R3, R6, edge4
4 segments   R5, R3, R6, edge4
5 segments   R2, R5, R3, R6, edge4
6 segments   R4, R2, R5, R3, R6, edge4
```

Six is the largest nested chain this topology supports, so the progression stops there rather
than inventing routers to reach a rounder number. Ten configurations were executed; all ten
verified `PASS`.

| Segments | SRv6 SRH | uSID SRH | uSID saves | SRv6 eff. MTU | uSID eff. MTU |
|---:|---:|---:|---:|---:|---:|
| 2 | 40 B | 24 B | 16 B (40 %) | 9420 | 9436 |
| 3 | 56 B | 24 B | 32 B (57 %) | 9404 | 9436 |
| 4 | 72 B | 24 B | 48 B (67 %) | 9388 | 9436 |
| 5 | 88 B | 24 B | 64 B (73 %) | 9372 | 9436 |
| 6 | 104 B | 40 B | 64 B (62 %) | 9356 | 9420 |

The shapes differ, not merely the rates. SRv6 grows by one full 128-bit segment per added
waypoint — a straight line, 16 B per segment, no exceptions. uSID is flat while the program fits
one carrier and then **steps once**, at the carrier boundary rather than at any particular segment
count. Over a longer progression the pattern would be a sawtooth against a straight line, with
uSID ahead throughout.

Two independent measurements corroborate each other exactly: encapsulation overhead measured by
capture, and effective MTU measured by a one-way UDP size sweep, agreed to the byte in **10 of 10
configurations**. Every byte the representation adds is one byte taken off what the path can
carry — the header cost is absorbed nowhere.

### D · Performance

Delay (ICMPv6 RTT distributions), TCP throughput (iperf3, steady state after t > 1 s, three
repetitions), header and encapsulation overhead computed from a run's own captured evidence,
effective MTU by size sweep, and container CPU and memory. The methodological rule is that a
performance number belongs to the verified program that produced it and is never reported as an
isolated metric.

**Repetition, and two kinds of repeat statistic that must not be mixed.** Verdicts should be
*identical* across repeats of the same conditions — any variation is a defect in the methodology,
not a property of the technology. Performance metrics are legitimately variable and must be
reported with their dispersion. Design rules for the measurement classes: R ≥ 5 repetitions, the
first discarded as warm-up (neighbour discovery, route cache, ND), modes alternated rather than
run in blocks so host drift cannot align with the independent variable, and an idle control run
*with captures active* so the cost of capturing is inside the baseline.

---

## 10. Reproducibility apparatus

One command (`./run.sh`) runs an experiment end to end into one directory named
`runs/YYYY-MM-DD_NNN-<mode>`. The sequence number is the first free number that day, so an
interrupted run never silently reuses a directory, and **nothing is ever overwritten** — which is
precisely what makes two runs comparable. The mode is kept in the directory name because choosing
two runs to compare is the commonest reason to read the listing, and the alternative is opening
each plan to discover which arm it was.

| Artefact | Answers | Produced by |
|---|---|---|
| `preflight.yaml` | Was the lab worth observing? Under what environment? | Gate |
| `observation_plan.yaml` | What was declared? | Stage 1 |
| `evidence/` | What was observed? (package, pcaps, four evidence files) | Stage 2 |
| `<node>/{ControlPlane,DataPlane,Resource}.txt` | What did each router hold and do? | Stage 2 extension |
| `verification_report.yaml` | Did they match? | Stage 3 |
| `network_program_profile.yaml`, `characterization_report.md` | What network function was realised? | Stage 4 |

Boundary conditions are recorded as data rather than described in prose: host kernel and CPU,
Containerlab version, image digests, and the routing daemon version as the *running* router
reports it — not as the Dockerfile claims. Raw output is never edited and never discarded, so if a
parser is later found wrong the affected tables are regenerated from the archived text without
re-running the laboratory. That is the point of separating collection from derivation.

Reproducibility was also checked *against the framework itself*. During a structural refactor the
claim that nothing but structure had changed was verified by re-running every stage against a
committed run and comparing byte for byte: `observation_plan.yaml` came back byte-identical, and
the verification report, program profile and characterization report identical modulo their
generation timestamps — re-checked after each refactor step rather than only at the end.

---

## 11. Analysis procedure

**Qualitative analysis** attaches specification meaning to verified behaviour.
`stage1/behaviour_catalogue.yaml` records what RFC 8986 and RFC 9800 say each behaviour *is*,
together with the structural facts needed to read a SID without the specification to hand:
whether the behaviour forwards the carrier or terminates it, whether its output interface is part
of the forwarding decision, which compression flavour it carries (`none` / NEXT-CSID /
REPLACE-CSID), where in a segment list it may appear, and its IANA codepoint. The catalogue is
explicitly reference data and contains no judgement — nothing in it states whether a deployment
conforms, and nothing in it is compared against an observation. That comparison happens only in
Stage 3.

The result is a per-experiment characterization: the instruction chain, the forwarding path, the
destination-address progression hop by hop, and the network function realised — each line
traceable to a rule that passed.

**Quantitative analysis** derives header bytes, encapsulation overhead, carrier occupancy,
effective MTU, RTT and throughput. Two disciplines apply throughout:

1. **Corroboration over averaging.** Wherever two independent measurements of the same quantity
   exist they are reported against each other rather than averaged — capture-derived overhead
   against the MTU sweep; hop count derived from address evolution against the outer hop-limit
   decrement. Two independent measurements agreeing is a far stronger claim than one.
2. **Separation of transfer classes.** Results that are properties of the *encoding* are kept
   apart from results that are properties of *this laboratory*. Header size, SRH size, carrier
   occupancy and effective MTU transfer to any deployment of the same encoding; absolute RTT,
   throughput and CPU do not.

**Comparison** is a join over finished artefacts. It re-verifies nothing, and it begins only once
each arm has been observed, verified, analysed and characterized on its own.

---

## 12. Threats to validity

| Threat | Status | Treatment |
|---|---|---|
| Emulated software forwarding is not hardware forwarding | **Conceded** | CPU and latency results characterise Linux/FRR SRv6 processing, not ASIC behaviour. Header-size results are protocol properties and do generalise; the two claims are kept apart |
| Bandwidth is not modelled | **Conceded** | Links run at emulator wire speed; throughput characterises the emulator plus the delay/loss model |
| Path length co-varies with segment count | **Bounded** | Adding a waypoint lengthens the physical path — that is what source routing is, and it cannot be separated within one topology. RTT and throughput axes read as "what this program costs", not "what N segments cost". The comparison at any *fixed* segment count is unaffected: both arms traverse the same nodes |
| Two labs, not one | **Bounded** | Same wiring, same impairment model, but netem draws delay and loss independently per interface — the arms are statistically matched rather than identical |
| Capture affects timing | **Handled** | Idle control runs with captures active, so capture cost is inside the baseline; per-hop times reported as distributions and as upper bounds |
| Cross-node clock comparison | **Handled** | All containers share one host kernel clock, so pcap timestamps are directly comparable without NTP — an advantage of emulation a physical testbed would not have |
| Container CPU/memory caps distort resource results | **Handled** | Recorded in the run and reported as a condition of every resource figure |
| Path could be non-deterministic under ECMP | **Handled** | Nexthop group membership recorded; a single-member group permits the determinism claim, a multi-member one requires it be qualified |
| Comparing arms across different conditions | **Handled** | Conditions compared mechanically before any repeat or comparison claim; the claim is refused if they differ |
| Single-run results | **Handled** | Repetition with warm-up discarded and dispersion reported; determinism analysed over the run corpus rather than asserted |
| Framework bugs producing wrong evidence | **Partly handled** | Raw output retained so any derived table can be recomputed; one arithmetic implementation shared across stages. Residual risk conceded |

---

## 13. Scope and known limitations of the current instrument

These are properties of the framework as it stands, and each bounds what may be claimed from it.
They are recorded here rather than only in a defect list, because a methodology chapter that omits
them overstates its own reach.

- **The IPv6 baseline cannot run the workflow.** The pipeline is driven by declared SR policies.
  The native arm declares none, so Stage 1 emits zero experiments and Stages 2–4 have nothing to
  do. An identical workflow across all three arms is therefore not currently achievable; the
  baseline would need a synthesised native-forwarding experiment and a fourth verdict — on a
  native baseline, `srh_evolution` is *not applicable* rather than undecided, and reporting it as
  `INCOMPLETE` would make a correct baseline look under-observed.

- **The arms are unequally exercised.** 81 of 84 runs are on the uSID arm. Repeatability claims
  are correspondingly strong for uSID and thin for SRv6; the scalability class is the one place
  both arms were driven symmetrically.

- **The expected hop chain is derived twice.** Both Stage 2 and Stage 3 walk the carrier
  independently, and `verify_path` compares the two — so a disagreement between two framework
  modules currently reports as a network `FAIL`. Both now call the same shared arithmetic, which
  makes divergence unlikely, but nothing structurally prevents it.

- **Environment identity stops at the gate.** Kernel version, image digest and daemon version live
  only in `preflight.yaml` and are absent under `--skip-preflight`. A verdict and the conditions
  that produced it should travel together; today a cross-run comparison must reach into a
  different artefact to find them.

- **Not every artefact carries its technology.** Only the plan records the mode. Two verification
  reports from different arms are distinguishable only by the directory they sit in — sufficient
  for the present corpus, but a weak basis for automated comparison.

- **Expectation for uncompressed hops is incomplete.** `plan_loader.derive_expected_hops()`
  applies the NEXT-CSID shift to every carrier-forwarding hop. For uncompressed SRv6 the next
  destination comes from the segment list instead, so that branch is needed before the SRv6 arm
  produces meaningful *expectations*. The `srh_evolution` rule already handles both encodings
  correctly.

- **Performance tooling is not fully run-scoped.** `Throughput.py`, `Delay.py` and
  `resource_monitor.py` still write to shared folders rather than into `runs/<id>/`, so successive
  runs overwrite each other's performance output; only a minority of runs carry computed overhead.
  This is the single largest remaining reproducibility gap.

- **A per-node metric layer is specified but not built.** The catalogue of 46 control-plane,
  data-plane, overhead and system metrics in
  [`node_observation_framework_design.md`](node_observation_framework_design.md) — including
  per-packet cross-hop correlation, hop-limit gap analysis, and per-SID kernel execution counters
  — is designed in full but not implemented. Until it is, behaviour execution is *inferred* from
  destination-address change rather than *observed* at the executing entity, and per-hop analysis
  remains per-population rather than per-packet.

- **Convergence is not measured.** All results characterise steady state. The control-plane cost
  of the addressing scheme under change — time to withdraw, time to reinstall, packets lost — is
  designed as a distinct experiment class but has not been run.

---

## Sources

This chapter is derived from the repository itself: the topology, configuration and provisioning
definitions of the three arms; the pipeline source across `scripts/stage1`–`stage5`,
`scripts/setup/preflight.py` and `scripts/common/`; `stage1/behaviour_catalogue.yaml`; the 84
archived run directories under `runs/`; and `scalability/output/`. Figures quoted in §9 are read
from the campaign's recorded results, not restated from prose.

**Specifications.** RFC 8986, *SRv6 Network Programming* (February 2021) · RFC 9800, *Compressed
SRv6 Segment List Encoding* (June 2025).
