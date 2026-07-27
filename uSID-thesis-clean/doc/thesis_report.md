# Observing SRv6 Network Programming with Micro SID in an Emulated Network

**A methodology for observation, and its application to a uSID laboratory**

---

## Abstract

SRv6 network programming encodes a forwarding program into the IPv6 destination address, and
the Micro SID (uSID) compression scheme allows several instructions to be carried inside a
single 128-bit address. The mechanism is well specified, but it is difficult to *observe*: a
router executing a uSID instruction writes no log, and the only externally visible trace is a
difference between the packet that entered the node and the packet that left it.

This report addresses that difficulty. Its objective is to observe and analyse the programmable
capabilities of SRv6 network programming, with particular emphasis on Micro SID, in a simulated
network environment. Its contribution is a reproducible observation methodology — a definition of
what counts as an observable SRv6 behaviour, a lifecycle that separates recording from
interpretation, and an evidence chain that makes every claim traceable to a raw capture on a
qualified platform.

The methodology is demonstrated on a 23-node emulated laboratory running IS-IS with SRv6 uSID.
Two end-to-end network programs were executed and observed at 30 capture points; 180 probe
executions per program were reconstructed into 1 620 evidence records each. Across those
executions the uSID container advanced exactly as programmed — `0007 → 0006 → 0010` in the
destination address, with Segments Left constant at zero and the Segment Routing Header
unmodified — and all seven verification properties held in 180 of 180 executions for both
programs. The encapsulation cost 64 bytes per packet, against 144 bytes for an uncompressed
equivalent segment list.

The report states plainly what it does not establish: platform-level deployment determinism and
validation-framework fault sensitivity were specified but not executed, six of eight individual
behaviour experiments were defined but not run, and three of four impact categories were withheld
because the declared program objectives do not speak to them.

---

## 1. Introduction

### 1.1 Research objective

> **To observe and analyse the programmable capabilities of SRv6 Network Programming, with
> particular emphasis on Micro SID (uSID), in a simulated network environment.**

Every section of this report is written to serve that objective. Where the work required
software to be built, the software is described only to the extent that it explains how an
observation was produced or why it can be trusted.

### 1.2 The problem: a program that leaves no log

An SRv6 network program is executed by routers, one instruction at a time, as a packet
traverses them. Unlike a program running on a host, it produces no output stream, no return
value and no execution trace. A router that performs a uSID shift does not record that it did
so; it simply forwards a packet whose destination address differs from the one it received.

Observing such a program therefore means recording the packet at two points and attributing the
difference between them to the processing of a SID at an identified node. Both halves of that
sentence carry a precondition that the observation itself cannot supply:

- **The environment must be the one the experimenter believes it to be.** If a router did not
  hold the local SID assumed, or if the control plane had not converged when the probe was sent,
  the recorded difference belongs to a misconfiguration rather than to a behaviour. The
  observation is not wrong; it is *unattributable*.
- **The instruments must be trustworthy.** If the capture truncated frames, or the dissector
  decoded Segments Left incorrectly, the recorded difference belongs to the instrument rather
  than to the network. Again the observation is not wrong; it is *uninterpretable*.

A study of uSID programmability that does not remove both confounds first produces packet
captures, not evidence.

### 1.3 Contribution

The laboratory built for this work is a means, not an end. Laboratories are constructed
routinely, and observing a packet in one is not a research result.

The contribution claimed is a **reproducible methodology for observing and verifying SRv6
network programming behaviour in emulated environments**, consisting of five parts:

1. a definition of what counts as an *observable* SRv6 behaviour, applicable mechanically rather
   than by judgement (§3.1), and a taxonomy that derives the required observation points from the
   behaviour under study (§3.2);
2. an **observation lifecycle** that orders the work from environment qualification to research
   conclusion, with an enforced separation between recording and interpretation (§3.3–§3.4);
3. an **evidence chain** making every claim traceable backwards to the raw capture and the
   qualified platform that produced it (§3.5);
4. an **observation quality model** stating the properties an observation must have before it is
   admitted as evidence (§3.6);
5. a demonstration of the whole on a uSID laboratory (§4–§10).

The claim attached is deliberately bounded and is defended in §11.3: the methodology is reusable
for observing further SRv6 behaviours and comparable programmable forwarding mechanisms **in
controlled laboratory environments**. No claim is made about production networks, scale,
performance or security.

### 1.4 What this report does not claim

No new protocol, no new SRv6 behaviour and no modification to SRv6 semantics is proposed. Where
the methodology meets a limit of the platform — an unsupported behaviour, an uncollected item of
state — that limit is recorded as a finding about the *observation*, not presented as a property
of SRv6.

### 1.5 Structure

Section 2 introduces only as much SRv6 and uSID mechanism as the later analysis requires.
Section 3 states the methodology. Sections 4 to 9 apply it in order: qualification of the
environment, definition and execution of the network programs, observation and evidence
extraction, verification, interpretation and impact assessment. Section 10 reports the
per-behaviour conformance experiments. Sections 11 and 12 discuss and conclude. Appendix A is
the evidence index by which every number in this report can be located.

---

## 2. Background

### 2.1 SRv6 network programming

SRv6 encodes forwarding instructions as IPv6 addresses. A Segment Identifier (SID) is a 128-bit
address split into a **locator**, which routes the packet to the node that owns the SID, and a
**function**, which names the instruction that node executes on arrival. A node advertises its
locator in the IGP; ordinary IPv6 forwarding therefore delivers the packet to the node, and the
node then reads its own instruction from the address it received.

Two behaviours are central to this work:

| Behaviour | Executed at | Effect on the packet |
|---|---|---|
| Headend encapsulation | ingress edge | Adds an outer IPv6 header (and a Segment Routing Header) whose destination is the first SID of the program |
| Endpoint function | each programmed waypoint | Reads the function from the destination address and advances the program |

### 2.2 From segment lists to Micro SID

Classic SRv6 carries the program as a list of full 128-bit SIDs in a Segment Routing Header
(SRH), with a `Segments Left` pointer that decrements at each waypoint. The cost is header size:
each additional waypoint costs another 16 bytes.

Micro SID (uSID) compresses the program by packing several short identifiers into one address.
In the laboratory studied here the parameters are the mandatory ones: a 32-bit locator block and
16-bit uSID identifiers. An address such as

```
fcbb:3000:  7  :  6  : 10 : 300 ::
└─ block ─┘ └uSID┘ └uSID┘ └──┘ └──┘
  (32 bit)   0007   0006  0010  0300
```

carries a four-instruction program in a single 128-bit destination address. The `uN` behaviour
(*End with NEXT-CSID*) executes at each node: it consumes the active uSID and **shifts** the
container left by one position, so the next instruction becomes active and the address itself
carries the remainder of the program forward. The final identifier is a terminal behaviour that
removes the encapsulation and delivers the inner packet.

### 2.3 Why uSID is the interesting case for observation

The compression has a direct methodological consequence. Because the whole program travels in
the destination address, the SRH is not the thing that changes as the program advances — the
**address** is. Any observation apparatus built on the classical assumption that a program's
progress is visible in the `Segments Left` pointer will observe a constant field and conclude
nothing. This is precisely the behaviour recorded and explained in §6.3 and §8.3, and it is the
reason uSID rewards an observation methodology that reads measured field values rather than
expected ones.

---

## 3. The Observation Methodology

### 3.1 What counts as an observable behaviour

The methodology rests on one definition, stated so that it can be applied mechanically:

> **Observable SRv6 behaviour.** A change in packet state, forwarding state, or execution state
> that is (i) produced by the processing of a SID at an identified node, (ii) recordable from
> outside that node as a difference between two observation points or two points in time, and
> (iii) expressible as measured field values without appeal to the behaviour's specification.

Condition (iii) carries the methodological weight. It requires that an observation be recordable
by an observer who does not know what the behaviour is supposed to do:

| Statement | Admissible as an observation? |
|---|---|
| "The destination address at egress was `fcbb:3000:6:10:300::` where at ingress it was `fcbb:3000:7:6:10:300::`." | Yes — measured field values |
| "The node correctly performed the uN shift." | No — a verdict; it belongs to verification |

This single rule is what the rest of the methodology enforces structurally.

### 3.2 Taxonomy of behaviour classes, and where to observe them

Eight classes follow from the definition. Each is defined by the state it changes and by the
observation points required to record it — which determines where captures must be taken *before*
any capture is taken.

| # | Class | Observable change | Minimum observation points |
|---|---|---|---|
| 1 | Packet transformation | Any field difference in the same packet across a node | ingress + egress of one node |
| 2 | Header modification | SRH presence, Segments Left, Last Entry, segment list | ingress + egress of one node |
| 3 | SID execution | Destination address rewritten by SID processing | ingress + egress of one node |
| 4 | Locator transition | Destination address moves from one node's locator block to another's | ingress + egress of one node |
| 5 | Forwarding decision | Egress interface selected for a given destination | egress interfaces of one node |
| 6 | Encapsulation | Appearance of an outer IPv6 header and an inner packet | ingress + egress of headend |
| 7 | Decapsulation | Removal of the outer header; inner packet exposed | ingress + egress of tail node |
| 8 | Cross-node propagation | Same packet identity recorded at successive nodes | ≥ 2 nodes on the path |

Classes 1–7 are single-node observations. Class 8 is the only one requiring correlation across
nodes, and therefore the only one whose evidence depends on capture synchronisation.

The taxonomy is offered as a reusable instrument: it tells a later researcher which observation
points a given behaviour requires, without further analysis.

### 3.3 The observation lifecycle

The work is presented as one lifecycle rather than as independent scripts that happen to run in
sequence. Each step *licenses* the next, and each is forbidden from performing the work of a
later one.

| Phase | Question it answers | Output |
|---|---|---|
| 1 — Environment Qualification | Is the environment a trustworthy instrument? | qualification verdict |
| 2 — Network Program Execution | Was the intended program executed? | execution records |
| 3 — Execution Observation | What was observed while it executed? | captures, per-hop sightings |
| 4 — Evidence Extraction | What objective evidence can be derived? | evidence records |
| 5 — Execution Verification | Did it behave as expected? | verification ratios |
| 6 — Behaviour Interpretation | Why did that behaviour occur? | narratives |
| 7 — Impact Assessment | Was that behaviour appropriate to the objective? | assessments |

The lifecycle is shown in [Figure 1](../Picture/Pipeline.png).

### 3.4 The rule that makes the lifecycle falsifiable

Two constraints apply across the whole lifecycle and can be checked by a reader:

- **Downward** — no step may perform the work of a later step. Observation may not contain a
  verdict; extraction may not contain an interpretation.
- **Upward** — every element of a later step must name the earlier element it derives from.
  Every conclusion cites an analysis; every analysis cites an observation; every observation
  cites a capture.

These are properties of the framework, not aspirations, and they are enforced in three places
that a reader can inspect:

1. The module that describes how a packet evolved never reads the expected outcome. Expectation
   and observation are recorded independently.
2. The expectation is hand-written in a version-controlled file *before* execution and is read
   but never written by the toolchain, so it cannot be fitted to a result without leaving a trace
   in version control.
3. Phase 6 checks every generated interpretation against a lexicon of evaluative terms
   (*better, worse, efficient, optimal, acceptable, improve, degrade, benefit, penalty, should,
   recommend*) and raises an error rather than emitting an assessment. A boundary that is only
   documented drifts; one that fails the run does not.

### 3.5 The evidence chain

Every behavioural claim is required to be traceable along the following chain, each arrow being a
citation a reader can follow to a file in the repository:

```text
   Behaviour claim        "the uN function advanced the active uSID from 0007 to 0006 at R7"
          │
          ▼
      Interpretation      phase6/results/interpretation.json
          │
          ▼
      Verification        phase5/results/verification.json
          │
          ▼
      Evidence record     phase4/results/evidence/evidence.json
          │
          ▼
      Observation         phase3/results/observations/observations.json
          │
          ▼
      Raw capture         phase3/results/raw/<program>/pcaps/*.pcap
          │
          ▼
  Qualified environment   phase1/results/qualification/qualification_verdict.json
```

A thesis that reports "the behaviour was observed in Wireshark" gives an examiner nothing to
check. The chain converts each claim into an auditable path: an examiner may take any sentence in
Sections 6 to 9, follow it to a JSON record, follow that to a capture file, and open the capture.
The methodological value is that this is possible for *every* claim by construction, not for
selected examples.

### 3.6 Observation quality model

An observation may be correctly recorded and still be unfit as evidence. Each observation is
therefore classified against five attributes before admission.

| Attribute | Question | How established here | Status |
|---|---|---|---|
| Completeness | Were all fields the claim depends on present and decodable? | Field-exposure audit over every packet (§4.6) | Established |
| Traceability | Can the observation be followed back to a capture and forward to a claim? | Evidence chain, §3.5 | Established |
| Verifiability | Can a third party recompute the verdict from archived artefacts? | Archived captures + evidence + hand-written expectation | Established |
| Repeatability | Does re-execution produce the same observation? | 180 probe executions per program; 3 stability windows | Established at probe level |
| Determinism | Is variation between deployments confined to declared volatile fields? | Canonicalisation rules defined; comparison **not executed** | **Not established** (§13) |

An observation failing *Completeness* is evidence of nothing and is recorded as an invalid
observation rather than as a behaviour mismatch. That distinction is the practical payoff of the
model: it prevents a defective observation from being reported as a defective platform.

---

## 4. The Experimental Environment and Its Qualification

### 4.1 The laboratory

The environment is an emulated IPv6 network of 23 nodes and 34 point-to-point links, deployed
from a single declarative Containerlab topology
([`scripts/phase1/collected/topology.json`](../scripts/phase1/collected/topology.json)).

| Element | Count | Detail |
|---|---|---|
| Nodes | 23 | 15 routers, 6 hosts, 2 Layer-2 bridges |
| Links | 34 | point-to-point virtual Ethernet |
| Routers with SRv6 locators | 13 | `edge1`, `edge4`, `R1`–`R9`, `firewall`, `ids1` |
| Routers without SRv6 | 2 | `ce1`, `ce2` (customer edge) |
| Declared local SIDs | 13 | 11 × `uN`, 2 × `End.DX6` |
| Declared steering policies | 2 | both resolving to an identified egress |

Routing is IS-IS; the uSID locator block is `fcbb:3000::/32`
([`experiment.json`](../scripts/phase1/collected/experiment.json)). Every node uses the mandatory
uSID parameters — 32-bit locator block, 16-bit node identifier — so an address carries a
locator block plus a sequence of 16-bit instructions.

The forwarding plane is the Linux kernel. The routing daemon is FRRouting 10.6.0 built from a
pinned tag with one patch applied in-build
([`platform.json`](../scripts/phase1/collected/platform.json)).

### 4.2 Control-plane and data-plane separation

The FRR build carries a single deliberate modification: `isis_zebra.c` is patched so that IS-IS
continues to advertise SRv6 locators in its link-state database but no longer installs SRv6 SIDs
into the kernel
([`docker/frr-usid/patches/0001-isisd-no-srv6-sid-kernel-install.patch`](../docker/frr-usid/patches/0001-isisd-no-srv6-sid-kernel-install.patch)).
Local SIDs are instead installed exclusively by explicit `iproute2` commands in versioned
provisioning scripts.

This is not an engineering convenience; it is what makes the later observations attributable.
Because the kernel holds only the SIDs that a named script installed at a known time, a behaviour
observed at a node cannot have been produced by state the experimenter never recorded. The
separation is therefore itself a validation obligation, discharged in §4.5: the control plane
must be shown to advertise, and the data plane must be shown to contain *only* what was
deliberately installed.

### 4.3 The uSID programs under study

Two steering policies are declared, one in each direction
([`policies.json`](../scripts/phase1/collected/policies.json)):

| Program | Headend | Steered destination | Segment list | Decoded uSID path |
|---|---|---|---|---|
| `edge1-BASIC` | `edge1` | `fc00:1000:1213::10/128` | `fcbb:3000:7:6:10:300::` | `0007` → R7 (`uN`), `0006` → R6 (`uN`), `0010` → `edge4` (`End.DX6`) |
| `edge4-BASIC` | `edge4` | `fc00:1000:1101::/64` | `fcbb:3000:6:7:11:100::` | `0006` → R6 (`uN`), `0007` → R7 (`uN`), `0011` → `edge1` (`End.DX6`) |

Each program is a three-instruction uSID program carried in one 128-bit address: two transit
`uN` shifts and a terminal decapsulation. This is the object of observation for the remainder of
the report.

### 4.4 Qualification: the three activities

Qualification is achieved when three propositions hold simultaneously. They are not independent
claims that happen to be listed together — the second is meaningless without the first, because
conformance is conformance *to* something, and the third is worthless without the second, because
a trustworthy instrument pointed at the wrong environment records the wrong thing accurately.

| Proposition | Established by |
|---|---|
| The environment is correctly described | Environment Characterization |
| The deployed environment conforms to that description | Platform Validation |
| The observation infrastructure produces trustworthy evidence | Observation Qualification |

**Characterization** reads only static, version-controlled sources — the topology definition, the
FRR configurations, the provisioning scripts — and produces the structured description summarised
in §4.1 and §4.3. It queries nothing at runtime, and this is what allows the description to serve
as an independent reference: an environment cannot be validated against a description derived
from its own runtime state. Ten acceptance checks establish that the description exists, parses,
and is non-empty in the respects the other two activities depend upon; all ten passed.

### 4.5 Platform validation

Validation compares the live deployment against that description. Every query is read-only, so
validation observes the laboratory without perturbing it and may be repeated at any time.

| Stage | Object of validation | What is compared | Passed | Skipped |
|---|---|---|---:|---:|
| A | Infrastructure | Containers running; interfaces present and up; IPv6 addressing exact; link-local reachability both ways | 164 | 8 |
| B | Control plane | IS-IS adjacency on every enabled interface; every locator flooded to every vantage point; IS-IS RIB carrying every remote locator | 429 | 0 |
| C | SRv6 data plane | Local SID manifest (behaviour, `lblen`, `nflen`, `nh6`, `dev`); absence of surplus `seg6local` state; locator FIB | 209 | 3 |
| | **Total** | | **802** | **11** |

Source: [`infrastructure_validation.json`](../scripts/phase1/results/qualification/infrastructure_validation.json),
[`control_plane_validation.json`](../scripts/phase1/results/qualification/control_plane_validation.json),
[`srv6_validation.json`](../scripts/phase1/results/qualification/srv6_validation.json). No check failed
or errored in any stage.

Three design properties carry methodological weight, and each is visible in the numbers above.

**Locator flooding is checked from every vantage point, not a sample.** The 195 Stage B
flooding checks are every SRv6-capable node's locator seen from every IS-IS-participating router.
This requires no judgement about which routers are "topologically distant" — a judgement a reader
would otherwise have to accept on trust.

**Surplus state is a failure, not a curiosity.** The 15 Stage C surplus-state checks assert that
the kernel holds *only* the declared local SIDs. An undeclared `seg6local` entry would be a
divergence even though it breaks nothing, because a behaviour observed at that node could then be
produced by state the experimenter never recorded. This is the check that discharges the
separation obligation of §4.2.

**A skipped check is never a passed check.** All 11 skips are recorded with their reasons rather
than omitted, because an absent input must not read as a satisfied one:

| Skips | Reason |
|---:|---|
| 8 | Stage A link reachability on host-to-bridge ports, where neighbour discovery does not apply; substituted by interface state under Stage A.2, declared in advance |
| 1 | Stage C local SID on `ids1` (`fcbb:3000:82::/48`) found in neither `seg6local` nor nftables form; the provisioning script marks this install optional |
| 2 | Stage C SR-TE policy and sysctl checks — implemented, but the characterization step does not yet collect the corresponding declarations |

The `ids1` skip is a genuine limitation of coverage on the service-function node and is carried
forward as such (§13). It does not affect the transit and edge nodes on which the observations of
§6 are made.

### 4.6 Observation qualification: trusting the instruments

A conformant environment still yields no usable evidence if the instruments are unreliable. This
activity qualifies the instruments themselves. It captures nothing: it reads captures already
stored and establishes what they can and cannot support. Qualification proceeds at three levels
over 8 observation points, yielding 52 checks, all passing
([`observation_qualification.json`](../scripts/phase1/results/qualification/observation_qualification.json)).

| Level | Check | Count | What it establishes |
|---|---|---:|---|
| Capture | `O.1-probes-present` | 8 | Probes captured at every point in the expected volume |
| Capture | `O.1-no-truncation` | 8 | No frame truncated, so no header field can be lost |
| Capture | `O.2-timestamps` | 8 | Timestamps non-decreasing, so hop ordering is reconstructible |
| Dissection | `O.3-srh-present` | 6 | SRH present where the packet format implies it |
| Dissection | `O.3-srh-fields` | 6 | Routing type, Segments Left, Last Entry and segment list all decoded |
| Dissection | `O.3-segments-in-block` | 6 | Every observed segment lies inside `fcbb:3000::/32` |
| Control | `O.3-post-decap` | 2 | **Zero** SRH-bearing packets after decapsulation |
| Cross-check | `O.4-tools-agree` | 8 | Two independent parsers agree, field for field |

Two of these deserve emphasis.

**The dual-parser cross-check is the substantive one.** A single tool reporting that it decoded a
header correctly is a self-report. The audit therefore extracts every field twice — once with
`tshark`, once with an independently written pure-Python parser that shares no code with the
capture tooling — and requires agreement on every field of every packet. The field-exposure
matrix
([`observation_field_audit.csv`](../scripts/phase1/results/qualification/observation_field_audit.csv))
contains **1 240 rows: 620 from `tshark` and 620 from the Python parser**, over the same packets
at the same 8 points, and `O.4-tools-agree` passes at every point. A decoding error would require
two independent bugs coinciding exactly.

**The post-decapsulation checks are negative controls.** At `edge1:eth1` and `edge4:eth2` — the
host-facing interfaces beyond the decapsulating node — both tools are required to report the
*absence* of a routing header, and both observed zero. This establishes that the SRH fields
reported elsewhere are read from packets rather than manufactured by the toolchain.

### 4.7 The qualification verdict

The three activities leave three bodies of evidence, consolidated into the single artefact that
later phases cite
([`qualification_verdict.json`](../scripts/phase1/results/qualification/qualification_verdict.json)):

| Activity | PASS | FAIL | SKIP | ERROR | Accepted |
|---|---:|---:|---:|---:|---|
| Environment Characterization | 10 | 0 | 0 | 0 | yes |
| Platform Validation | 802 | 0 | 11 | 0 | yes |
| Observation Qualification | 52 | 0 | 0 | 0 | yes |
| **Verdict** | | | | | **QUALIFIED** |

The verdict exists for a methodological reason. Without it, a claim resting on the environment
being qualified would have to cite three separate evidence sets and combine them in prose, and a
reader checking the claim would have to repeat that combination and trust it was performed
identically each time. One artefact, generated by a rule rather than by an author, removes that
step. Disqualification blocks execution: an observation made on an unqualified environment is not
weak evidence for a behaviour, it is evidence for nothing.

### 4.8 What qualification does not establish

Qualification establishes that the environment matches a recorded description, that the
description is regenerable from version-controlled sources, and that the toolchain records and
decodes the fields the later analysis reasons about. Nothing more. It does not establish that any
SRv6 behaviour is correct — that is verification (§7) — and it does not establish that the
laboratory resembles a production network in scale, load or hardware forwarding. **A qualified
environment is a trustworthy instrument, not a representative one.**

---

## 5. Network Program Definition and Execution

### 5.1 What is executed, and how a false positive is prevented

Execution answers exactly one question — *was the intended network program executed?* — and
deliberately answers no other. It does not decode headers, judge forwarding or interpret
behaviour. Keeping those out is what allows a later section to say *that* a program ran without
having pre-judged *what it did*: if execution both ran a program and judged the result, a failure
would be ambiguous between "the program did not run" and "the program ran and behaved
unexpectedly".

Programs are not enumerated in code. They are discovered from the environment description, and
their traffic endpoints are resolved from the topology: the destination is a host inside the
policy's steered prefix, and the source is a host whose shortest path to that destination passes
through the headend — which is exactly what makes its traffic subject to the steering policy.

The ordering of configuration before execution is a correctness requirement rather than a
convention. Traffic sent to an unconfigured headend is forwarded by ordinary IS-IS routing and
will usually succeed; recording that as a successful program execution would be a false positive.
Execution is therefore gated on configuration, and refuses to send traffic when the gate fails.

### 5.2 Configuration and execution result

For `edge1-BASIC`, five configuration checks were satisfied against the live headend
([`edge1-BASIC.json`](../scripts/phase2/results/execution/edge1-BASIC.json)):

| Check | Expected | Observed |
|---|---|---|
| `headend-reachable` | `edge1` container running | running |
| `steering-policy-present` | `encap seg6` route for `fc00:1000:1213::10/128` | installed |
| `segment-list-matches` | `['fcbb:3000:7:6:10:300::']` | `['fcbb:3000:7:6:10:300::']` |
| `output-interface-matches` | `dev eth2` | `dev eth2` |
| `encap-mode-matches` | `mode encap` | `mode encap` |

The matched kernel route is recorded verbatim in the execution record:

```
fc00:1000:1213::10  encap seg6 mode encap segs 1 [ fcbb:3000:7:6:10:300:: ] dev eth2 metric 1024 pref medium
```

Both discovered programs were configured and executed
([`summary.json`](../scripts/phase2/results/execution/summary.json)):

| Program | Configured | Status | Sent | Received | Loss |
|---|---|---|---:|---:|---:|
| `edge1-BASIC` | yes | `EXECUTED` | 20 | 20 | 0.0 % |
| `edge4-BASIC` | yes | `EXECUTED` | 20 | 20 | 0.0 % |

The probe leaves the source host as **plain ICMPv6**. It is encapsulated because the network is
programmed to encapsulate it, not because the experiment crafted an SRv6 packet. Injecting a
pre-built SRv6 packet would bypass the very thing under observation — the headend's execution of
the policy — and is therefore excluded by design.

---

## 6. Observation and Evidence Extraction

### 6.1 Where observation was aimed, and what was recorded

Observation records evidence and does not analyse, verify, interpret or conclude. Captures were
armed before traffic and stopped after it, at **30 interface-level capture points** covering the
headend, every programmed waypoint, the transit nodes between waypoints and the egress
([`collection_manifest.json`](../scripts/phase3/results/raw/edge1-BASIC/collection_manifest.json)).
The capture points are derived from the taxonomy of §3.2: classes 3, 4, 6 and 7 each require the
ingress and egress of the node executing the behaviour, and class 8 requires successive nodes.

Per program, **180 probe executions** were captured — 30 baseline probes plus five packet-size
groups of 30 — and reconstructed into per-hop records
([`observations.json`](../scripts/phase3/results/observations/observations.json)). Each hop
record states, for one node and one probe: ingress and egress interface, ingress and egress
timestamps, destination address in and out, encapsulation state in and out, SRH contents in and
out, frame length in and out, and hop limit in and out. Nothing in the record is compared against
an expectation.

### 6.2 From sighting to evidence

Extraction transforms sightings into events. Observation records *that node R7 saw destination
`A` on ingress and destination `B` on egress*; extraction derives *that a SID transition occurred
at R7, advancing the active uSID from `0007` to `0006`*.

The admission test for an evidence record is strict and mirrors §3.1 one level up: **a record must
be derivable from the observations alone, by an analyst who has never seen the program
definition.** If producing it requires knowing what *should* have happened, it is not extraction.
Consequently an evidence record contains no `expected` field, no `match`, no verdict and no score
— only what was observed to occur, plus a `derived_from` pointer to the observation and the
captures that produced it.

For `edge1-BASIC`, 180 probes yielded **1 620 evidence records**
([`evidence_summary.json`](../scripts/phase4/results/evidence/evidence_summary.json)):

| Event | Count | Derived from |
|---|---:|---|
| `emission` | 180 | first sighting at the source host |
| `encapsulation` | 180 | `encap_in = false`, `encap_out = true` |
| `forwarding` | 540 | interfaces and hop limit change; no header change |
| `sid_transition` | 360 | encapsulated throughout, destination changed by exactly one uSID shift |
| `decapsulation` | 180 | `encap_in = true`, `encap_out = false` |
| `delivery` | 180 | terminal sighting at the destination host |

The counts are themselves evidence of regularity: 360 SID transitions over 180 probes is exactly
two transitions per probe, matching the two `uN` waypoints of the program — and this is observed,
not assumed.

### 6.3 The observed uSID execution path

This is the central observation of the report. The modal transition chain was identical in all
180 executions, with one distinct chain observed
([`evidence_summary.json`](../scripts/phase4/results/evidence/evidence_summary.json)):

**Table 1 — Observed packet evolution, `edge1-BASIC` (identical across 180 executions)**

| # | Node | Event | Outer destination address | Active uSID | Remaining container | Segments Left | Frame |
|---:|---|---|---|---|---|---:|---:|
| 1 | `client1` | emission | `fc00:1000:1213::10` | — | — | — | 118 B |
| 2 | `edge1` | encapsulation | `fcbb:3000:7:6:10:300::` | `0007` | `0007 0006 0010 0300` | 0 | 182 B |
| 3 | `ids1` | forwarding | `fcbb:3000:7:6:10:300::` | `0007` | `0007 0006 0010 0300` | 0 | 182 B |
| 4 | `R1` | forwarding | `fcbb:3000:7:6:10:300::` | `0007` | `0007 0006 0010 0300` | 0 | 182 B |
| 5 | `R7` | **SID transition** | `fcbb:3000:6:10:300::` | `0006` | `0006 0010 0300` | 0 | 182 B |
| 6 | `R6` | **SID transition** | `fcbb:3000:10:300::` | `0010` | `0010 0300` | 0 | 182 B |
| 7 | `firewall` | forwarding | `fcbb:3000:10:300::` | `0010` | `0010 0300` | 0 | 182 B |
| 8 | `edge4` | decapsulation | `fc00:1000:1213::10` | — | — | — | 118 B |
| 9 | `webserver` | delivery | `fc00:1000:1213::10` | — | — | — | 118 B |

Three facts are recorded here without interpretation, and each answers part of the research
objective directly.

1. **The program advanced in the destination address.** At `R7` and `R6` the destination address
   lost exactly one 16-bit uSID from the front of the container and the remainder shifted left.
   The active instruction at each waypoint is the one the node itself owns.
2. **The Segment Routing Header did not move.** `Segments Left` was 0 at every one of the six
   encapsulated hops, and the segment list was never rewritten.
3. **Transit nodes did not alter the program.** `ids1`, `R1` and `firewall` forwarded the packet
   with the destination address unchanged: they are not waypoints, and they executed nothing.

The same evolution rendered as an execution path is shown in
[Figure 2](../scripts/final/execution/edge1-BASIC_id32175_execution_path.png). The figure is
produced from an independent capture run at the eight qualification observation points, so the
nodes it shows are those instrumented in that run; the nine-node path of Table 1 comes from the
30-point collection. The two are consistent in every field they share.

The reverse program `edge4-BASIC` executed the mirror-image program — `0006 → 0007 → 0011` — with
the same structure, over its own 180 executions.

### 6.4 Measured encapsulation cost

The headend added a constant **64 bytes** per packet, with no dispersion whatsoever across 180
executions (median 64, first and third quartiles 64, minimum 64, maximum 64), taking the frame
from 118 to 182 bytes. This is a measurement of the uSID program's cost on the wire: the entire
three-instruction program travelled in the single 128-bit destination address plus the outer
header, without a multi-entry segment list.

### 6.5 Path and determinism evidence

| Property | Observed |
|---|---|
| Modal path | `client1 → edge1 → ids1 → R1 → R7 → R6 → firewall → edge4 → webserver` |
| Modal share | 1.0 |
| Distinct paths across 180 probes | 1 |
| Stability windows | 3 of 3 stable |

Timing was recorded but is carried with an explicit caveat, stated in the artefact itself:
capture-point deltas on a shared host clock under Containerlab are **not** router processing
time. Median one-way delay was 233.2 µs (n = 180, interquartile range 215.3–247.0 µs) and median
inter-hop delta 26.9 µs (n = 1 440). These are reported as measured effects; no performance
conclusion is drawn from them here (see §9).

---

## 7. Execution Verification

### 7.1 The expectation model, and why it is built separately

Verification asks whether the executed program behaved as expected. It owns its expectation
model, because the expected behaviour is not an observation, not evidence and not an execution —
it exists solely to answer the question verification asks.

The model is constructed from the program definition and the topology **before any evidence is
consulted**, so the comparison is between two independently produced descriptions: the waypoint
chain, the expected destination evolution derived by uSID arithmetic over the segment list, the
expected SID order, the expected transition count, and the set of acceptable forwarding paths.

Two modelling decisions matter, and both would produce false failures if taken naively.

**Equal-cost paths are all acceptable.** Where several paths have equal hop count, which one the
kernel selected is an observation, not a deviation. Treating it as one would report a correct
execution as incorrect.

**The expected path is not the shortest path.** A steered program leaves the shortest path
wherever its segment list says so. In this laboratory the unsteered shortest path traverses `R2`
while the program traverses `R7`; verifying against the shortest path would fail every program.
The expected path is therefore built from the waypoint chain and the equal-cost transit legs
between consecutive waypoints.

### 7.2 Results

Verification is performed **per probe**, because a probe is one execution of the program and 180
probes need not agree. Each property is reported as verified probes, total probes and the
resulting ratio
([`verification.json`](../scripts/phase5/results/verification.json)):

**Table 2 — Verification results, both programs, 180 probes each**

| Property | `edge1-BASIC` | `edge4-BASIC` |
|---|---|---|
| Forwarding Path | 180 / 180 — 1.0000 | 180 / 180 — 1.0000 |
| SID Order | 180 / 180 — 1.0000 | 180 / 180 — 1.0000 |
| SID Transition Count | 180 / 180 — 1.0000 | 180 / 180 — 1.0000 |
| Destination Evolution | 180 / 180 — 1.0000 | 180 / 180 — 1.0000 |
| Encapsulation | 180 / 180 — 1.0000 | 180 / 180 — 1.0000 |
| Decapsulation | 180 / 180 — 1.0000 | 180 / 180 — 1.0000 |
| Final Delivery | 180 / 180 — 1.0000 | 180 / 180 — 1.0000 |
| **Overall** | **1.0000** | **1.0000** |

Expected SID order was `['0007', '0006']` with two transitions for `edge1-BASIC` and
`['0006', '0007']` with two transitions for `edge4-BASIC`; both were observed in every probe.

> **No acceptance criterion is applied in this phase.** There is no `PASS` and no `FAIL`. A ratio
> is an objective verification result; declaring a ratio acceptable or unacceptable is a
> judgement against a threshold, and choosing that threshold is an assessment question. Embedding
> it here would reintroduce exactly the interpretation the earlier phases were separated to keep
> out.

### 7.3 Falsifiability of the verification instrument

A verification mechanism that only ever reports agreement has not been shown to be capable of
reporting disagreement. The methodology therefore imposes a validity criterion on itself:

> A verification mechanism shall detect intentionally introduced deviations while leaving
> unrelated verification properties unchanged.

The criterion was discharged by deliberate corruption. Twenty of 180 probes for one program were
altered — one SID transition removed, and the active SID of another replaced with a value absent
from the segment list — and verification was re-run
([`doc/phase5_execution_verification.md`](phase5_execution_verification.md) §5):

| Property | Verified | Ratio | |
|---|---:|---:|---|
| Forwarding Path | 160/180 | 0.8889 | affected |
| SID Order | 160/180 | 0.8889 | affected |
| SID Transition Count | 160/180 | 0.8889 | affected |
| Destination Evolution | 160/180 | 0.8889 | affected |
| Encapsulation | 180/180 | 1.0000 | unaffected |
| Decapsulation | 180/180 | 1.0000 | unaffected |
| Final Delivery | 180/180 | 1.0000 | unaffected |

This establishes three properties of the instrument: **sensitivity** — every corrupted probe was
detected and only those, 160 being exactly 180 − 20; **specificity** — properties whose evidence
was untouched remained at 1.0000, so the mechanism registers no collateral failure; and
**diagnostic capability** — the recorded variants named the cause, reporting an observed SID order
of `['9999']` against the expected `['0007', '0006']`.

The results in Table 2 come from the uncorrupted run; the corruption trial is a recorded
demonstration of instrument sensitivity and is retained in the Phase 5 documentation rather than
in the verification artefact.

### 7.4 A worked diagnostic: question the instrument before the subject

The first verification run reported `Forwarding Path` verified in **0 of 180 probes** for one
program. A systematic zero indicates the instrument, not the subject, and investigation found two
independent causes:

1. **A defect in the verifier.** It stripped traffic endpoints from the observed path using the
   *declared* host names rather than the observed ones. Which host actually emitted a probe is an
   observed fact, and the verifier was corrected to use it.
2. **A defect in the pipeline.** Two components independently derived the source host from
   identical inputs and disagreed — `backup-server` against `webserver` — because one iterated
   hosts in sorted order and the other in file order. Same input, different answer, and therefore
   evidence and program definition describing different executions.

The episode is retained because it illustrates the discipline the methodology depends on, and
because it shows why verification is worth building even when the earlier phases appear to agree:
the disagreement had existed since the observation phase was written and was invisible until two
independent descriptions of the same execution were compared. The single-derivation rule that
resolved it — a value is derived once and consumed as an artefact thereafter — is now a property
of the framework.

---

## 8. Behaviour Interpretation

Interpretation explains only behaviour that verification established, and explains *operational*
behaviour rather than research significance. It introduces no number that did not already exist
upstream; the causal clauses are its own contribution
([`interpretation.json`](../scripts/phase6/results/interpretation.json)).

### 8.1 Explicit path steering

The packet traversed `edge1`, `R7`, `R6`, `edge4` because the segment list named those nodes as
waypoints, so the path was determined by the program rather than by destination-based forwarding.
The remaining nodes (`ids1`, `R1`, `firewall`) were traversed as transit between consecutive
waypoints and executed no instruction.

### 8.2 uSID advancement

The outer destination address changed twice because each `uN` function consumed the active uSID
and advanced the container by one position, producing the sequence `0007 → 0006`. **The
destination address therefore carried the remaining program at every hop, and each router read
its own instruction from the address it received.** This held in all 180 observed executions.

This is the direct answer to the research objective at the mechanism level: uSID programmability
was observed as an address-carried program, not as a header-carried one.

### 8.3 Segment Routing Header invariance

Segments Left remained 0 at every one of the six encapsulated hops because the program was
carried as a single segment rather than as a list: with one entry in the SRH there is nothing
further for the pointer to advance to. The program instead advanced in the destination address,
which is why the header stayed constant while the destination changed.

This narrative is where an explanation that had been embedded in an extraction module found its
correct home. A field asserting *"the program advances in the DA, not the SRH"* is an
explanation, not a measurement, and the measurement/explanation split required it to move.

### 8.4 Encapsulation lifecycle

The headend added an outer IPv6 header with the program in its destination address; the tail node
removed it before delivery. The endpoint received an ordinary IPv6 packet and saw no evidence of
the program that carried it — confirmed independently by the post-decapsulation negative controls
of §4.6, which observed zero SRH-bearing packets on the host-facing interfaces.

### 8.5 A counterfactual that corrected the expected narrative

The canonical account of explicit steering is that it lengthens the path: a packet is diverted
through a waypoint, the hop count rises, and latency rises with it. Deriving the consequences
against a counterfactual — the unsteered shortest path, a property of the topology rather than of
the program — produced something different:

> The router hop count was **7**, the same as the shortest unsteered path. The program selected
> one of **12 equal-cost paths** rather than lengthening the route, and `R2`, `R3`, `R4`, `R8`
> were not traversed despite appearing in an equal-cost alternative. What the program removed is
> the forwarding system's freedom to choose among those alternatives: **1 distinct path** was
> observed across 180 executions.

This program did not lengthen the route. What it changed is **determinism**: without it the
forwarding system was free to choose among twelve paths; with it, exactly one was taken in every
execution.

The finding is methodologically significant beyond its content. A narrative generator written to
*expect* a hop-count increase would have reported a false consequence with entirely correct
verification behind it. The consequence is visible only because the interpretation stage compares
against a counterfactual instead of assuming one.

---

## 9. Impact Assessment

### 9.1 The admission rule

Assessment is the only stage permitted to judge, and its judgement is always *relative*:

> **If a conclusion cannot relate a measured network effect to the declared design objective, it
> is not an impact assessment.**

This follows from a simpler principle: no metric is meaningful without its design objective. The
same measurement supports opposite assessments under different objectives — an increase in
latency conflicts with an objective of minimum latency and is a predictable consequence of an
objective of explicit path steering.

The rule is mechanical, not editorial. Every category records the declared objective it was
assessed against, the objective terms that placed it in scope, a relation (`consistent`,
`conflicts`, `independent`, `indeterminate`) and an admissibility flag. Where no declared
objective speaks to a category, the relation is forced to `indeterminate`, the conclusion is
**withheld**, and the reason is recorded. Measured effects are still reported — the facts are
real — but no conclusion is drawn from them. Objectives are never inferred.

### 9.2 Result

The objectives declared in the provisioning scripts are `client → Site B servers` and
`server → Site A clients`. Against these, the rule admits one category of four
([`assessment.json`](../scripts/phase7/results/assessment.json)):

**Table 3 — Impact assessment, `edge1-BASIC`**

| Category | Measured effects | Terms matched | Relation | Outcome |
|---|---|---|---|---|
| Routing | 7 observed router hops; 7 unsteered shortest hops; delta 0; 12 equal-cost alternatives; 1 observed path; determinism 1.0 | — | indeterminate | **withheld** |
| Protocol | 64 B added at headend; 6 hops carrying encapsulation; Segments Left ∈ {0}; 144 B uncompressed equivalent; 80 B saving | — | indeterminate | **withheld** |
| Service | 180 probes observed; 180 completed; completion ratio 1.0; probe loss 0 % | `client`, `servers`, `site` | consistent | **admitted** |
| Performance | RTT min 0.321 / avg 0.384 / max 0.428 ms, mdev 0.023 ms; loss 0 %; capture-derived one-way median 233.2 µs; throughput not measured | — | indeterminate | **withheld** |

The single admitted conclusion:

> **Service impact.** The service the objective describes was delivered without exception: all
> 180 observed executions completed end to end, and the encapsulation was removed before delivery
> so the endpoint received an ordinary IPv6 packet. Relative to a declared objective of carrying
> this traffic between the named endpoints, the program achieved what it was for, and the SRv6
> steering was transparent to the service it carried.

**The three withheld categories are the rule working, not a defect.** The declared objectives
state a *traffic relationship* — which endpoints should communicate — and say nothing about
routing, protocol overhead or performance goals. There is therefore nothing to assess those
measurements against, and asserting a conclusion anyway would be precisely the unfounded
judgement the rule exists to prevent.

The measured effects nonetheless stand as reported facts, and two are directly relevant to the
research objective: the uSID container cost 64 bytes where an uncompressed equivalent segment
list would have cost 144 bytes, and the observed path was one of twelve equal-cost alternatives
rather than a lengthened detour.

Round-trip time measured from the client to two destinations is shown in
[Figure 3](../scripts/final/Delay/icmpv6_rtt_comparison.png). It is reproduced as a measured
effect only; under the admission rule no conclusion is drawn from it.

### 9.3 What a fuller objective would unlock

The mechanism was exercised by enriching one objective and re-running with no other change. With
an objective naming explicit waypoint steering, deterministic path control and header overhead,
all four categories became admissible and produced qualified conclusions — for example that
explicit steering was achieved at no routing cost *because the programmed chain coincided with one
of twelve equal-cost paths*, a conclusion that names the condition it depends on so a reader
cannot generalise it to a topology where that does not hold.

This is an editorial task, not an implementation one: only the experimenter knows what each
program was actually for, and the objective is read from the label comment in the provisioning
script.

---

## 10. Individual Behaviour Evaluation

The programs of §5–§9 are end-to-end steering policies. A complementary experiment evaluates
**one behaviour at a time on a dedicated device under test**, asking a different question: does
this behaviour conform to its specification?

### 10.1 Predefined experimental specification

Each behaviour is defined by one hand-written file that fixes, before execution: the behaviour
and flavour under evaluation, the specification clause the expectation is drawn from, the
experimental objective, the topology, source and destination, the SID the program is bound to,
the exact packet transmitted and its count, and the expected transformation — written in the same
measurable terms as the observation it will be compared against (destination address, hop-limit
delta, SRH presence, Segments Left delta, payload disposition).

The property that makes this a methodological contribution rather than a configuration step is
temporal: **the expectation is written before the execution, in a file that execution reads but
never writes.** An expectation adjusted after seeing a capture would require an edit to a
version-controlled source file, which leaves a trace. Consequently a negative result remains a
result — three of the eight defined behaviours declare in advance that the routing daemon cannot
express them, and that declaration turns "this could not be installed" into a recorded property
of the platform rather than an anomaly to be explained away.

A definition is not executed merely because it exists. It is first admitted by a static validator
that checks it against specification constraints — the locator lies inside the uSID block, the
locator length equals locator + function length, the flavour is defined for the behaviour, CSID
`0000` is not claimed as a function, unused argument bits are zero, Segments Left does not exceed
Last Entry, the laboratory uses the mandatory 32/16 parameters — and against completeness
constraints. Admission requires no root, no deployed laboratory and no transmitted packet: it is
a property of the specification alone, decided without touching the system it will be evaluated
against.

### 10.2 Executed

Two of eight defined behaviours have been executed
([`results/summary.json`](../scripts/Individual%20Network%20Program%20Evaluation/results/summary.json)):

| ID | Behaviour | Expressible in FRR | Kernel installed | Forwarding correct | Verdict | Kernel | Date |
|---|---|---|---|---|---|---|---|
| BH001 | End with NEXT-CSID (`uN`) | yes | yes | yes | **VERIFIED** | 7.0.0-28-generic | 2026-07-22 |
| BH002 | End.X with NEXT-CSID | yes | yes | yes | **VERIFIED** | 7.0.0-28-generic | 2026-07-22 |

BH001 is the behaviour that Table 1 shows executing twice per probe in the end-to-end programs;
the two experiments therefore corroborate each other from different directions — one on an
isolated device under test against the specification, one in situ across a full topology.

### 10.3 Defined but not executed

BH003 (End.T), BH004 (End.DT6), BH005 (End.DX6 terminal CSID), BH006 (End, uncompressed
baseline), BH007 (H.Encaps) and BH008 (argument-zero fallback) are fully specified and admitted
but **have not been executed**. No packet evidence exists for them, and no conformance claim is
made about them anywhere in this report.

This gap is material to the coverage of the study and is carried into §13. It is worth noting
what it costs: BH006 is the uncompressed baseline against which the compressed behaviours were to
be read, so the comparison between uSID and classic SRv6 rests here on the measured 64-byte
encapsulation and its 144-byte uncompressed equivalent (§9.2), not on an executed side-by-side
experiment.

---

## 11. Discussion

### 11.1 What was observed about uSID programmability

The observations support four statements about SRv6 network programming with uSID in this
environment, each traceable to Table 1, Table 2 or §6.4.

**The program is carried by the address, and the address alone.** A three-instruction program
travelled in one 128-bit destination address. Each waypoint read its own instruction from the
address it received, consumed it, and shifted the remainder forward. This is programmability
realised without per-hop signalling state and without a multi-entry header.

**The Segment Routing Header is inert under uSID.** Segments Left was 0 at every encapsulated
hop, and the segment list was never rewritten. An observation methodology inherited from classic
SRv6 — one that watches the SRH pointer for progress — would have recorded a constant field
across the entire path and concluded that nothing happened. Observing uSID correctly requires
watching the destination address.

**Transit nodes are transparent to the program.** `ids1`, `R1` and `firewall` forwarded
encapsulated packets without altering the destination address. The program's waypoints are the
only nodes that execute; every other node performs ordinary IPv6 forwarding toward a locator.
This is what allows a uSID program to be deployed without every node participating in it.

**The cost of the program is bounded and measurable.** 64 bytes, invariant across 180 executions,
against 144 bytes for the uncompressed equivalent of the same six-hop program.

### 11.2 Strengths of the observation methodology

**Recording and interpretation are separated structurally, not by intention.** The module that
describes how a packet evolved never reads the expected outcome; the expectation is written
before execution in a file the toolchain cannot modify; and evaluative language is rejected at
runtime in the interpretation stage. A reader can verify each of these from the artefacts rather
than accepting them on assurance.

**The instrument is qualified before it is used, and is shown to be capable of failing.** The
dual-parser cross-check over 1 240 audit rows establishes that decoded fields are read rather
than manufactured; the negative controls establish the same for the absence of fields; and the
deliberate-corruption trial establishes that verification detects deviations it was not told to
expect, with sensitivity and specificity measured rather than assumed.

**Duplicate derivation is treated as a defect.** The `webserver`/`backup-server` divergence of
§7.4 produced two descriptions of the same execution from identical inputs. It was invisible to
every phase individually and became visible only when two of them were compared. The rule adopted
in response — derive once, consume as an artefact thereafter — is a transferable finding for
anyone building a multi-stage observation pipeline.

**Withholding is a first-class outcome.** Three of four impact categories produced no conclusion
because no declared objective spoke to them (§9.2). A framework that always produces a conclusion
is a framework whose conclusions cannot be trusted.

### 11.3 Limitations supported by the evidence

**No claim of deployment determinism.** The canonicalisation and hashing procedure that would
establish identical platform state across repeated deployments is specified but was not executed.
No measured claim of platform-level determinism is made anywhere in this report. Repeatability is
established at probe level (180 executions, one distinct path, 3 of 3 stable windows), which is a
narrower property and is not a substitute.

**The validation framework has not been fault-injected.** The 802 platform checks and 52
observation checks are, at present, *unfalsified reports rather than results from an instrument of
demonstrated sensitivity*. Nothing yet rules out a vacuous check among them. This is the most
significant open item in the study, and it is stated plainly because the argument for fault
injection is the same argument §7.3 makes for verification — which *was* discharged. The
asymmetry is a gap, not a defence.

**Coverage of individual behaviours is one quarter of what was specified.** Two of eight
behaviours executed (§10.3).

**Two intended data-plane checks could not be evaluated,** because the characterization step does
not collect SR-TE policy or sysctl declarations; both are recorded as skips with reasons rather
than passing vacuously. One optional local SID on the service-function node was absent.

**The environment is emulated.** Observations were made on the Linux kernel data plane and a
single patched FRR build; they characterise *that* implementation on *that* platform. Nothing
here supports a claim about hardware forwarding planes, production deployments, or behaviour at
scale. Checks are issued per node and per link through individual container executions, which is
appropriate at 23 nodes and would dominate cost at hundreds.

**No performance claim is made.** Throughput, latency, jitter and loss were measured but are
reported only as effects; the admission rule withheld every performance conclusion because no
declared objective spoke to performance. The timing figures carry the Containerlab shared-clock
caveat in the artefact itself.

### 11.4 Reusability

The claim made is bounded deliberately:

> The methodology can be applied to observe additional SRv6 behaviours, future SRv6 extensions,
> and comparable programmable networking mechanisms in controlled laboratory environments.

Three properties support it. The taxonomy of §3.2 determines the observation points a new
behaviour requires without further analysis. The behaviour definition format allows a new
behaviour to be added as data rather than as code, and admitted by a static validator before it
runs. The evidence chain of §3.5 applies unchanged to any behaviour expressible in that format.

The claim is restricted to controlled laboratory environments because that is the only setting in
which the methodology has been exercised, and because the qualification step it depends upon
presumes an environment the researcher can deploy, tear down and instrument at will.

---

## 12. Conclusion

The research objective was to observe and analyse the programmable capabilities of SRv6 network
programming, with particular emphasis on Micro SID, in a simulated network environment. Each part
of that objective is answered below by evidence already presented.

**Was SRv6 network programming observed?** Yes. Two declared network programs were executed on a
qualified environment and observed at 30 capture points, yielding 180 reconstructed executions
per program and 1 620 evidence records each (§6). The complete packet evolution from emission
through encapsulation, two SID transitions, decapsulation and delivery was recorded as measured
field values at every hop (Table 1).

**Was Micro SID behaviour specifically observed?** Yes, and it is the central result. The `uN`
(End with NEXT-CSID) function was observed executing at each programmed waypoint, consuming the
active 16-bit identifier and shifting the container: `fcbb:3000:7:6:10:300::` →
`fcbb:3000:6:10:300::` → `fcbb:3000:10:300::`, with the active instruction advancing
`0007 → 0006 → 0010` and Segments Left constant at 0 throughout. The same behaviour was
independently verified against its specification on an isolated device under test as BH001
(§10.2). The observation that distinguishes uSID from classic SRv6 — that the program advances in
the destination address while the Segment Routing Header remains inert — was recorded, verified
in 180 of 180 executions, and explained (§6.3, §7.2, §8.3).

**What evidence supports these observations?** A qualification verdict of `QUALIFIED` resting on
864 passing checks with none failed (§4.7); a dual-parser field audit of 1 240 rows establishing
that every field the analysis depends on was captured losslessly and decoded identically by two
independent implementations (§4.6); seven verification properties at ratio 1.0000 over 180 probes
for each of two programs (Table 2); and a deliberate-corruption trial demonstrating that the
verification instrument detects deviations with measured sensitivity and specificity (§7.3).

**How does the methodology contribute to understanding programmable SRv6 networks?** By making
the observation itself the object of engineering. The definition of an observable behaviour
(§3.1) determines what may be recorded; the taxonomy (§3.2) determines where to record it; the
lifecycle and its downward and upward constraints (§3.3–§3.4) keep verdicts out of observations
and force every conclusion to name its evidence; and the evidence chain (§3.5) makes every
sentence in Sections 6 to 9 checkable against a capture file. The framework's counterfactual
stage produced a result that the textbook narrative would have got wrong — explicit uSID steering
in this topology did not lengthen the path, it removed the forwarding system's freedom to choose
among twelve equal-cost alternatives (§8.5) — and the framework's admission rule withheld three of
four impact conclusions rather than assert them without a declared objective (§9.2). Both outcomes
are evidence that the methodology constrains its own conclusions.

The work does not propose a new protocol or behaviour, and it makes no claim about production
networks, scale, hardware forwarding or performance. Within the environment described and the
limitations recorded in §11.3 and §13, it establishes that specified SRv6 uSID behaviours can be
observed, that the observations are traceable to raw captures on a qualified platform, and that
the resulting verifications are repeatable and falsifiable.

---

## 13. Open Items and Further Work

Recorded as open rather than resolved, so that the boundary of what has been established is
explicit.

| # | Open item | Consequence | Cost |
|---|---|---|---|
| 1 | Validation-framework fault injection not executed | The 864 passing checks are unfalsified reports rather than results from an instrument of demonstrated sensitivity | Substantial |
| 2 | Multi-deployment canonical-state hashing not executed | No measured claim of platform-level deployment determinism | Substantial |
| 3 | BH003–BH008 defined but not executed | Six of eight specified behaviours carry no packet evidence; no executed uncompressed baseline for the uSID comparison | Moderate |
| 4 | Characterization does not collect SR-TE policy or sysctl declarations | Two intended data-plane checks cannot be evaluated; recorded as skips | Low |
| 5 | Optional local SID on `ids1` absent | Service-function node outside local SID coverage | Low |
| 6 | Program objectives declared minimally | Three of four impact categories withheld; enriching the declared objective admits all four (§9.3) | Low, editorial |
| 7 | [`Picture/phase1.png`](../Picture/phase1.png) omits the Platform Validation activity and its arrows do not follow the dependency order of §4.4 | The figure understates the qualification activities it depicts; do not cite it as authoritative until redrawn | Low |

Items 1 and 2 are the substantive remaining work; item 3 is the most direct extension of the
research objective, since executing BH006 would supply the measured uncompressed baseline that
§9.2 currently supplies only by calculation.

---

## Appendix A — Evidence Index

Every claim in this report resolves to one of the following artefacts.

| Artefact | Establishes | Cited in |
|---|---|---|
| [`phase1/collected/topology.json`](../scripts/phase1/collected/topology.json) | Nodes, roles, interfaces, links | §4.1 |
| [`phase1/collected/routers.json`](../scripts/phase1/collected/routers.json) | IS-IS identity, loopback, SRv6 locator per router | §4.1 |
| [`phase1/collected/localsids.json`](../scripts/phase1/collected/localsids.json) | 13 declared local SIDs with behaviour and interface | §4.1, §6.3 |
| [`phase1/collected/policies.json`](../scripts/phase1/collected/policies.json) | The two network programs, with decoded uSID paths | §4.3 |
| [`phase1/collected/platform.json`](../scripts/phase1/collected/platform.json) | FRR 10.6.0-usid, patch list, host kernel | §4.1 |
| [`docker/frr-usid/patches/0001-…patch`](../docker/frr-usid/patches/0001-isisd-no-srv6-sid-kernel-install.patch) | Control/data-plane separation | §4.2 |
| [`phase1/…/infrastructure_validation.json`](../scripts/phase1/results/qualification/infrastructure_validation.json) | Stage A: 164 passed, 8 skipped | §4.5 |
| [`phase1/…/control_plane_validation.json`](../scripts/phase1/results/qualification/control_plane_validation.json) | Stage B: 429 passed | §4.5 |
| [`phase1/…/srv6_validation.json`](../scripts/phase1/results/qualification/srv6_validation.json) | Stage C: 209 passed, 3 skipped | §4.5 |
| [`phase1/…/observation_qualification.json`](../scripts/phase1/results/qualification/observation_qualification.json) | 52 instrument checks over 8 points | §4.6 |
| [`phase1/…/observation_field_audit.csv`](../scripts/phase1/results/qualification/observation_field_audit.csv) | 1 240 dual-parser field rows | §4.6 |
| [`phase1/…/qualification_verdict.json`](../scripts/phase1/results/qualification/qualification_verdict.json) | Verdict `QUALIFIED` | §4.7 |
| [`phase2/results/execution/edge1-BASIC.json`](../scripts/phase2/results/execution/edge1-BASIC.json) | Configuration checks, matched route, execution status | §5.2 |
| [`phase2/results/execution/summary.json`](../scripts/phase2/results/execution/summary.json) | 2 programs discovered, both executed | §5.2 |
| [`phase3/results/raw/*/collection_manifest.json`](../scripts/phase3/results/raw/edge1-BASIC/collection_manifest.json) | 30 capture points, probe counts, RTT series | §6.1, §9.2 |
| [`phase3/results/observations/observations.json`](../scripts/phase3/results/observations/observations.json) | 180 per-probe hop records per program | §6.1 |
| [`phase4/results/evidence/evidence.json`](../scripts/phase4/results/evidence/evidence.json) | Per-event evidence records with `derived_from` | §6.2 |
| [`phase4/results/evidence/evidence_summary.json`](../scripts/phase4/results/evidence/evidence_summary.json) | Event counts, header evolution, overhead, path set, timing | §6.2–§6.5 |
| [`phase5/results/verification.json`](../scripts/phase5/results/verification.json) | Seven properties, ratios, expectation model | §7.1–§7.2 |
| [`phase6/results/interpretation.json`](../scripts/phase6/results/interpretation.json) | Four behaviour narratives with consequences | §8 |
| [`phase7/results/assessment.json`](../scripts/phase7/results/assessment.json) | Four impact categories, admission decisions | §9.2 |
| [`Individual Network Program Evaluation/results/summary.json`](../scripts/Individual%20Network%20Program%20Evaluation/results/summary.json) | BH001, BH002 verified | §10.2 |

### Figures

| Figure | Source | Purpose |
|---|---|---|
| 1 — Observation lifecycle | [`Picture/Pipeline.png`](../Picture/Pipeline.png) | The seven-stage lifecycle of §3.3 |
| 2 — uSID execution path | [`scripts/final/execution/edge1-BASIC_id32175_execution_path.png`](../scripts/final/execution/edge1-BASIC_id32175_execution_path.png) | Observed per-step behaviour and address evolution (§6.3) |
| 3 — ICMPv6 RTT | [`scripts/final/Delay/icmpv6_rtt_comparison.png`](../scripts/final/Delay/icmpv6_rtt_comparison.png) | Measured effect only; conclusion withheld (§9.2) |

### Tables

| Table | Content | Section |
|---|---|---|
| 1 | Observed packet evolution across 180 executions | §6.3 |
| 2 | Verification results, both programs | §7.2 |
| 3 | Impact assessment and admission decisions | §9.2 |

---

## Appendix B — Relationship to the Source Chapters

This report consolidates and supersedes the following working documents, which remain in
[`doc/`](.) as the detailed record of each stage. Content that documented software architecture
— module inventories, line counts, refactoring decisions and keep/move tables — has been omitted
as outside the research objective.

| Source document | Contributed to |
|---|---|
| `observation_methodology_chapter.md` | §3 |
| `platform_validation_chapter.md`, `phase1_environment_qualification_chapter.md` | §4 |
| `phase1_information_collection_chapter.md`, `phase1_qualification_migration.md` | §4.4 |
| `phase2_program_definition_section.md` | §10.1 |
| `phase2_network_program_execution_chapter.md` | §5 |
| `phase3_execution_observation_review.md` | §6.1, §7.4 |
| `phase4_evidence_extraction_review.md` | §6.2 |
| `phase5_execution_verification.md` | §7 |
| `phase6_behaviour_interpretation.md` | §8 |
| `phase7_impact_assessment.md` | §9 |

Where a source document and a current artefact disagreed on a figure, **the artefact was taken as
authoritative** and the report states the artefact's value. Two such corrections were applied: the
field audit contains 1 240 rows rather than the 1 201 recorded in an earlier draft, and the
current verification run reports Final Delivery at 180/180 rather than the 179/180 of an earlier
run.
