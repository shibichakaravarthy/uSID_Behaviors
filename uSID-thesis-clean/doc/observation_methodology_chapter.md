# Chapter W — Observation Methodology

> Chapter letter is a placeholder, consistent with Chapter X (Platform Validation) and
> Chapter Y (Phase 1). This chapter is written to precede both.

## W.1 The Contribution of This Work

The laboratory built for this thesis is a means, not an end. A reader could reasonably
summarise the practical work as "an SRv6 laboratory was constructed and packets were
observed on it", and that summary would be accurate without describing any research
contribution. Laboratories are built routinely; observing a packet in one is not a result.

The contribution claimed here is therefore not the laboratory and not any individual SRv6
behaviour. It is a **reproducible methodology for observing and verifying SRv6 Network
Programming behaviour in emulated laboratory environments**. The laboratory is the instance
on which the methodology is demonstrated.

Concretely, the methodology consists of five parts, each developed in this chapter and
exercised in the chapters that follow:

1. A definition of what counts as an **observable** SRv6 behaviour, and a taxonomy of the
   behaviour classes that definition admits (§W.2).
2. An **observation lifecycle** that orders the work from platform validation to research
   conclusion, with a stated separation between recording and interpretation (§W.3).
3. An **integrated observation framework** — validation, information collection, capture,
   extraction, verification — rather than a collection of independent scripts (§W.4).
4. An **evidence chain** that makes every claim traceable backwards to the raw capture and
   the validated platform that produced it (§W.5).
5. An **observation quality model** that describes the properties an observation must have
   before it is admitted as evidence (§W.6).

The claim attached to this contribution is deliberately modest and is defended in §W.9: the
methodology is reusable for observing further SRv6 behaviours and comparable programmable
forwarding mechanisms **in controlled laboratory environments**. No claim is made about
production networks, scale, performance, or security.

### W.1.1 What this chapter does not claim

This chapter proposes no new protocol, no new SRv6 behaviour, and no modification to SRv6
semantics. Where the methodology encounters a limit of the platform — an unsupported
behaviour, an uncollected item of state — that limit is recorded as a finding about the
observation, not presented as a property of SRv6.

---

## W.2 Observable SRv6 Behaviour

### W.2.1 Definition

The methodology rests on a single definition, stated so that it can be applied
mechanically rather than by judgement:

> **Observable SRv6 behaviour.** A change in packet state, forwarding state, or execution
> state that is (i) produced by the processing of a SID at an identified node, (ii)
> recordable from outside that node as a difference between two observation points or two
> points in time, and (iii) expressible as measured field values without appeal to the
> behaviour's specification.

Condition (iii) carries the methodological weight. It requires that an observation be
recordable by an observer who does not know what the behaviour is supposed to do. "The
Destination Address at egress was `fcbb:3000:2::` where at ingress it was
`fcbb:3000:1:2::`" satisfies the definition. "The node correctly performed the uN shift"
does not: it is a verification verdict, and it belongs to a later stage of the lifecycle.

This is why the Phase 2 toolkit separates `characterize.py` from `verify.py`, the former
describing packet evolution *without knowledge of the expected behaviour*
(`scripts/Individual Network Program Evaluation/README.md`). The definition above is the reason that separation exists.

### W.2.2 Taxonomy of observable behaviour classes

Eight classes follow from the definition. Each is defined by the state it changes and by
the observation points needed to record it — which determines where captures must be taken.

| # | Class | Observable change | Minimum observation points |
|---|-------|-------------------|----------------------------|
| 1 | Packet transformation | Any field difference in the same packet across a node | ingress + egress of one node |
| 2 | Header modification | SRH presence, Segments Left, Last Entry, segment list | ingress + egress of one node |
| 3 | SID execution | Destination Address rewritten by SID processing | ingress + egress of one node |
| 4 | Locator transition | Destination Address moves from one node's locator block to another's | ingress + egress of one node |
| 5 | Forwarding decision | Egress interface selected for a given DA | egress interfaces of one node |
| 6 | Encapsulation | Appearance of an outer IPv6 header and inner packet | ingress + egress of headend |
| 7 | Decapsulation | Removal of outer header; inner packet exposed | ingress + egress of tail node |
| 8 | Cross-node propagation | Same packet identity recorded at successive nodes | ≥ 2 nodes on the path |

Classes 1–7 are single-node observations; class 8 is the only one requiring correlation
across nodes, and is therefore the only one whose evidence depends on capture
synchronisation.

**Coverage in this work.** The behaviours catalogued in Phase 2 map to these classes as
follows: BH001 (End, NEXT-CSID) → 3, 4; BH002 (End.X) → 3, 4, 5; BH003 (End.T) → 3, 5;
BH004 (End.DT6) → 7; BH005 (End.DX6) → 5, 7; BH006 (End, uncompressed) → 2, 3;
BH007 (H.Encaps) → 6; BH008 (argument-zero fallback) → 1, 3.

The taxonomy is offered as a reusable instrument: it tells a later researcher which
observation points a given behaviour requires before any capture is taken.

---

## W.3 The Observation Lifecycle

The work is presented as one lifecycle rather than as three phases that happen to run in
sequence. The lifecycle names each transition and states what may and may not be done at
each step.

```text
                  Research Question
                          │
                          ▼
              Environment Qualification      Phase 1 — is the instrument trustworthy?
                          │
                          ▼
        Qualified Experimental Environment
                          │
                          ▼
                 Experiment Execution        Phase 2 / 3 — run scenario, transmit probes
                          │
                          ▼
                   Raw Observation           PCAP + kernel state, no interpretation
                          │
                          ▼
                 Evidence Extraction         pcap_parser.py — fields, still no verdict
                          │
                          ▼
               Behaviour Verification        verify.py — observed vs RFC expectation
                          │
                          ▼
             Behaviour Characterisation      what the behaviour does on this platform
                          │
                          ▼
             Evidence-Based Analysis         interpretation, bound to recorded evidence
                          │
                          ▼
                Research Conclusions
```

### W.3.1 The rule that makes the lifecycle falsifiable

Two constraints apply across the whole lifecycle and can be checked by a reader:

- **Downward:** no step may perform the work of a later step. Raw Observation may not
  contain a verdict; Evidence Extraction may not contain an interpretation.
- **Upward:** every element of a later step must name the earlier element it derives from.
  Every conclusion cites an analysis; every analysis cites an observation; every
  observation cites a capture.

These are stated as claims about the thesis, not as aspirations. They are the properties
§W.5 makes auditable.

### W.3.2 Why this is a lifecycle and not a pipeline

The steps are not merely ordered — each *licenses* the next. Environment Qualification
licenses the attribution of an observed transformation to a behaviour rather than to a
misconfiguration or to an unreliable instrument. Evidence Extraction licenses verification,
because a verdict computed from fields that were never shown to be decodable is unfounded.
This licensing relation is the same argument Phase 1 makes for its three activities,
applied one level up.

---

## W.4 The Observation Framework

The software developed for this thesis is presented as one framework with five layers, not
as a set of utilities. Each layer consumes the output of the layer above and produces a
structured artefact for the layer below.

| Layer | Component | Purpose | Structured output |
|-------|-----------|---------|-------------------|
| 1. Environment characterization | `scripts/phase1/info_collector.py` | Describes the prepared environment from version-controlled sources, without judging it | environment description under `scripts/phase1/collected/` |
| 2. Platform validation | `scripts/phase1/validator.py` | Establishes that the deployed laboratory conforms to that description | `{infrastructure,control_plane,srv6}_validation.json`, `platform_validation.json` |
| 3. Observation | `scripts/phase1/observer.py`, `scripts/phase3/observe.py`, Phase 2 `traffic.py` | Qualifies the observation infrastructure, then captures packets and extracts measured field values at defined observation points | `*.pcap`, `observation_field_audit.csv`, `observation_qualification.json` |
| 4. Behaviour knowledge | `scripts/phase3/knowledge.py`, Phase 2 `behaviors/*/behavior.yaml` | Holds the RFC-defined expectation for each behaviour, separately from any observation | behaviour definitions (input, not output) |
| 5. Verification and analysis | Phase 2 `verify.py` / `checks.py`, `scripts/phase3/pcap_parser.py`, report generators | Compares observation against expectation and produces evidence-backed interpretation | `observation.json`, `report.md`, `summary.md` |

Two properties of this architecture are methodological rather than engineering choices:

- **Layer 4 is an input, not a computation.** The expected behaviour is written by hand in
  a YAML file before the experiment runs. It cannot be adjusted after seeing the result
  without leaving a trace in version control.
- **Layers 3 and 5 are separated deliberately.** Layer 3 does not know what the behaviour
  should do. This is the definition of §W.2.1 realised in the code structure.

---

## W.5 The Evidence Chain

### W.5.1 The chain

Every behavioural claim in this thesis is required to be traceable along the following
chain, and each arrow is a citation that a reader can follow to a file in the repository:

```text
   Behaviour Claim         "End with NEXT-CSID shifts the next CSID into the
          │                 Function field without changing Segments Left"
          ▼
      Analysis             results/BH001/report.md
          │
          ▼
     Observation           results/BH001/observation.json
          │
          ▼
      Raw PCAP             results/BH001/run-0N/*.pcap
          │
          ▼
      Experiment           behaviors/BH001_End_NEXT_CSID/behavior.yaml
          │                (expectation, install command, probe definition)
          ▼
  Qualified Environment    qualification_verdict.json  →  platform_validation.json,
                                                          observation_qualification.json
```

### W.5.2 Why this is a contribution and not bookkeeping

A thesis that reports "the behaviour was observed in Wireshark" gives an examiner nothing
to check. The chain above converts each claim into an auditable path: an examiner may take
any sentence in the results chapters, follow it to a JSON record, follow that to a capture
file, and open the capture. The methodology's value is that this is possible for *every*
claim, by construction, rather than for selected examples.

### W.5.3 Integrity of the chain

The chain is only as strong as the guarantee that the artefacts named in it are the
artefacts that were produced. Phase 2 addresses this with `evidence_manifest.json`, which
records a SHA-256 digest for each run artefact and for the behaviour configuration
fragments used to produce it (`scripts/Individual Network Program Evaluation/FINDINGS.md`, F006). A reader can verify that
the capture cited by a report is the capture the report was computed from.

Phase 1 anchors the chain at its base. `qualification_verdict.json` is the single artefact a
behavioural claim cites when it rests on the environment having been qualified, and it names
the evidence of all three qualification activities that produced it (§Y.8).

One gap in the chain is recorded here rather than concealed:

- The `containerlab` version field in `evidence_manifest.json` captured the tool's banner
  graphic rather than its version string.

It is a defect of the chain, not of the platform, and is cheap to close. It is stated
because an evidence chain that hides its own gaps is not an evidence chain.

---

## W.6 Observation Quality Model

An observation may be correctly recorded and still be unfit as evidence. The methodology
therefore classifies each observation against five attributes before admitting it. The
model gives the thesis a vocabulary for discussing the quality of observations, not only
their content.

| Attribute | Question it answers | How it is established in this work |
|-----------|---------------------|-------------------------------------|
| **Completeness** | Were all fields the claim depends on present and decodable? | Field-exposure audit, `field_audit.csv`; Chapter X Stage D |
| **Repeatability** | Does re-execution produce the same observation? | Repeated runs per behaviour, `run-01…run-0N`, `aggregate.json` |
| **Traceability** | Can the observation be followed back to a raw capture and forward to a claim? | Evidence chain, §W.5; `evidence_manifest.json` |
| **Verifiability** | Can an independent party recompute the verdict from the archived artefacts? | Archived PCAP + `observation.json` + hand-written expectation |
| **Determinism** | Is variation between runs confined to declared volatile fields? | Canonicalisation and comparison of repeated runs, §W.7 |

An observation that fails **Completeness** is not evidence of anything and is recorded as
`INVALID_OBSERVATION` rather than as a behaviour mismatch — a distinction the Phase 2
verdict vocabulary makes explicitly (`FINDINGS.md`, F004). This is the practical payoff of
the model: it prevents a defective observation from being reported as a defective platform.

**Current status.** Completeness, Traceability and Verifiability are established for the
behaviours executed to date. Repeatability is established for BH001 (five runs) and
partially for BH002 (one run). Determinism at platform level is defined but not yet
measured; see §W.7 and Chapter X.

---

## W.7 Deterministic Execution

Reproducibility is claimed as a measured property, not as an aspiration. It is achieved by
fixing each source of variation and recording what was fixed:

| Source of variation | Control applied | Where recorded |
|---------------------|-----------------|----------------|
| Topology | Single declarative Containerlab file, version controlled | `topology/uSID.yml` |
| Node configuration | Per-node FRR configs committed alongside the topology | `configs/uSID/*.conf` |
| SRv6 data-plane state | Installed only by explicit provisioning scripts | `deployment/usid/*.sh` |
| Software versions | FRR built from a pinned tag with an in-build patch; version string asserted at build time | `docker/frr-usid/Dockerfile` |
| Deployment | Automated teardown and redeployment, fixed convergence settling period | Chapter X, Stage E |
| Validation | Automated, structured pass/fail records | `stageA/B/C_report.json` |
| Observation | Fixed observation points and probe definitions | `behaviors/*/behavior.yaml`, `lab.yaml` |
| Output | Structured JSON and CSV rather than console text | `observation.json`, `field_audit.csv` |

The distinction from an ad hoc laboratory demonstration is that each row is enforced by an
artefact in the repository rather than by the operator's memory of what was done.

**Volatile state.** Not all variation is meaningful. Timestamps, uptimes, protocol timers,
and kernel-assigned interface indices differ between deployments without indicating any
difference in platform state. The methodology therefore compares *canonical* forms from
which these are removed, and states the removal rules explicitly, so that what is claimed
to be reproducible is precisely defined. The canonicalisation rules and the comparison
across repeated deployments are specified in Chapter X, Stage E.

---

## W.8 Behaviour Description Schema

Every catalogued behaviour is described using the same nine headings. Uniformity is what
makes behaviours comparable and what allows a later researcher to add a behaviour without
reinventing the presentation.

| # | Heading | Content |
|---|---------|---------|
| 1 | Objective | The single question the experiment answers |
| 2 | RFC expectation | The specified behaviour, with clause-level citation |
| 3 | Laboratory setup | Topology subset, nodes, observation points |
| 4 | Execution | Install command and probe definition |
| 5 | Observation | Measured packet evolution, no verdict |
| 6 | Evidence collected | The artefact files produced |
| 7 | Verification | Observed compared against expectation; verdict |
| 8 | Characterisation | What the behaviour does on this platform |
| 9 | Limitations | What this experiment does not establish |

Headings 5 and 7 are kept apart for the reason given in §W.2.1: heading 5 must be
writable by an observer who has not read heading 2.

This schema is applied to BH001–BH008 in `scripts/Individual Network Program Evaluation/behaviors/*/README.md`, and the
blank form is available at `scripts/Individual Network Program Evaluation/behaviors/BEHAVIOR_TEMPLATE.md`.

---

## W.9 Scope, Limitations and Reusability

### W.9.1 What the methodology establishes

Applied to this laboratory, the methodology establishes that specified SRv6 uSID behaviours
can be observed, that the observations are traceable to raw captures on a validated
platform, and that the resulting verifications are repeatable within the environment
described.

### W.9.2 What it does not establish

The methodology does not measure throughput, latency, packet loss, or scalability, and no
such measurement is reported. It does not compare vendor implementations. Observations are
made on an emulated laboratory using the Linux kernel data plane and a single patched FRR
build; they characterise **that** implementation on **that** platform. Nothing here
supports a claim about hardware forwarding planes, production deployments, or behaviour at
scale.

### W.9.3 Reusability

The claim made in the conclusion of this thesis is the following, and it is bounded
deliberately:

> The proposed methodology can be applied to observe additional SRv6 behaviours, future
> SRv6 extensions, and comparable programmable networking mechanisms in controlled
> laboratory environments.

Three properties support that claim. The taxonomy of §W.2.2 determines the observation
points a new behaviour requires without further analysis. The behaviour schema of §W.8 and
the `behavior.yaml` format allow a new behaviour to be added as data rather than as code.
The evidence chain of §W.5 applies unchanged to any behaviour expressible in that format.

The claim is restricted to controlled laboratory environments because that is the only
setting in which the methodology has been exercised, and because the platform-validation
step it depends on presumes an environment the researcher can deploy, tear down, and
instrument at will.
