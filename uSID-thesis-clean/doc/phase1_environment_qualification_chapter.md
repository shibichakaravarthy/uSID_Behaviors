# Chapter Y — Phase 1: Environment Qualification

## Y.1 Purpose of the Phase

The purpose of Phase 1 is:

> To establish a qualified experimental environment capable of producing trustworthy and reproducible evidence for SRv6 network program observation.

An SRv6 network program is executed by a router that processes a SID. Observing that execution means recording what the packet looked like before and after, and attributing the difference to the SID. Both halves of that sentence carry a precondition that the observation itself cannot supply.

The first precondition concerns the environment. If the router did not hold the LocalSID the experimenter believes it held, or if the control plane had not converged when the probe was sent, then the recorded difference belongs to a misconfiguration rather than to a behaviour. The observation is not wrong; it is unattributable.

The second precondition concerns the instruments. If the capture truncated frames, or if the dissector decoded Segments Left incorrectly, then the recorded difference belongs to the instrument rather than to the network. Again the observation is not wrong; it is uninterpretable.

Phase 1 removes both confounds before any network program is executed. It is not part of the experiment. It is the argument that the experiment is capable of producing evidence at all, and it is conducted in the same spirit as the calibration of a physical instrument: performed first, recorded in full, and cited by every measurement that follows.

---

## Y.2 The Research Question

Phase 1 answers one question:

> **Is the experimental environment sufficiently qualified to execute and observe SRv6 network programs while producing reliable and reproducible evidence?**

The question is deliberately not "is the platform ready?". Readiness is a property of a deployment and is established by inspection. Qualification is a property of an *environment considered as an instrument*: it requires that the environment be described, that the deployment conform to that description, and that the observation infrastructure be demonstrably trustworthy. A deployment can be ready and still be unqualified — for example when it works correctly but no record exists of what it was supposed to be, so no later reader can tell whether it was the environment intended.

The phase produces one outcome:

> **Qualified Experimental Environment**

---

## Y.3 What Qualification Establishes

Qualification is achieved when three propositions hold simultaneously:

| Proposition | Established by |
|---|---|
| The experimental environment is correctly described | Environment Characterization |
| The deployed environment conforms to that description | Platform Validation |
| The observation infrastructure produces trustworthy evidence | Observation Qualification |

The three are not independent claims that happen to be listed together. The second is meaningless without the first, because conformance is conformance *to* something; and the third is worthless without the second, because a trustworthy instrument pointed at an environment that is not the one intended records the wrong thing accurately. Qualification is the conjunction, and it is asserted as a single verdict for that reason.

---

## Y.4 The Three Activities

Environment Qualification is achieved through three activities. They are activities and not phases: they belong to one phase, answer one question between them, and produce one outcome.

```text
Phase 1 — Environment Qualification
│
├── Environment Characterization      What experimental environment
│      info_collector.py              has been prepared?
│
├── Platform Validation               Does the deployed environment match
│      validator.py                   the intended design?
│
└── Observation Qualification         Can the observation infrastructure
       observer.py                    be trusted?
                    │
                    ▼
         qualification_verdict.json
                    │
                    ▼
      Qualified Experimental Environment
```

Each activity is realised by one module, and each module is independently executable and re-executable. They exchange information through files rather than through function calls, so every intermediate result is a durable record rather than a transient value.

The activities are ordered by dependency, not by convenience. Platform Validation cannot compare a deployment against a description that does not yet exist. Observation Qualification classifies each capture point — SRv6 or negative control, post-decapsulation or not — from the same description. The single shared reference is what makes the three activities speak about one environment rather than three.

---

## Y.5 Activity 1 — Environment Characterization

**Question.** What experimental environment has been prepared?

**Module.** `scripts/phase1/info_collector.py`

Characterization reads the static, version-controlled sources that define the laboratory — the Containerlab topology, the FRR configurations, and the uSID provisioning scripts — and produces a structured description of the *declared* environment. It queries nothing at runtime and can therefore be performed before the laboratory is deployed at all.

The description is deliberately a reading rather than a computation. The collector performs no routing calculation and no traffic simulation; where it decodes a uSID carrier into a path, it resolves each hop only against LocalSIDs and locators that were themselves declared in the same sources. Nothing in the description originates from the running network. This is what allows the description to serve as an independent reference: an environment cannot be validated against a description derived from its own runtime state.

The activity produces six sections:

| Section | What it describes |
|---|---|
| `experiment.json` | Routing protocol and locator block |
| `topology.json` | Nodes, roles, interfaces, and links |
| `routers.json` | IS-IS identity, loopback, SRv6 locator, IS-IS interfaces |
| `localsids.json` | Declared LocalSIDs: SID, behaviour, interface, installation method |
| `policies.json` | Declared steering policies, with the uSID path decoded to an egress |
| `hosts.json` | Endpoint addressing |

For the uSID laboratory this description covers 23 nodes, 34 links, 15 routers of which 13 declare an SRv6 locator, 13 declared LocalSIDs, and 2 steering policies, both of which resolve to an identified egress.

**Acceptance.** The description must exist, be parseable, and be non-empty in the respects the other two activities depend upon: a topology with nodes and links, at least one declared SRv6 locator, at least one declared LocalSID, and a derivable locator block. Ten checks establish this, and they are recorded in the qualification verdict alongside the other two activities.

---

## Y.6 Activity 2 — Platform Validation

**Question.** Does the deployed environment conform to its intended design?

**Module.** `scripts/phase1/validator.py`

Validation compares the live deployment against the description produced by characterization. Every query is read-only and issued through `docker exec`, so validation observes the laboratory without perturbing it and can be repeated at any point without affecting the experiment. Crucially, each comparison is made against the declared description and never against the running network itself; a check that compared the network to itself would pass regardless of whether the environment was the one intended.

Validation is organised in three stages, lettered so as not to be confused with the research phases:

| Stage | Objective | What is compared |
|---|---|---|
| A | Infrastructure conforms | Containers running, interfaces present and up, IPv6 addressing exact, link-local reachability in both directions |
| B | Control plane conforms | IS-IS adjacencies up on every enabled interface, every locator flooded to every vantage point, IS-IS RIB carrying every remote locator |
| C | SRv6 data plane conforms | LocalSID manifest (behaviour, `lblen`, `nflen`, `nh6`, `dev`), absence of surplus `seg6local` state, SR-TE policies, locator FIB, sysctls |

Three properties of this design carry methodological weight.

**Locator flooding is checked from every vantage point, not a sample.** Every IS-IS-participating router must hold every locator in its database. This requires no assumption about which nodes are "topologically distant" and therefore no judgement that a later reader would have to accept on trust.

**Surplus state is a failure, not a curiosity.** Stage C asserts that the kernel holds *only* the LocalSIDs the description declares. An undeclared `seg6local` entry is a divergence even though it breaks nothing, because a behaviour observed at that node could then be produced by state the experimenter never recorded.

**A skipped check is never a passed check.** Where the description does not carry the information a check needs — SR-TE policies and sysctls are declared but not currently characterized — the check records `SKIP` together with the reason. The alternative, emitting no check at all, would let an absent input read as a satisfied one.

Stages B and C may be retried on failure, because IS-IS convergence is a temporal condition rather than a divergence. Only the current stage is repeated, and its cached view of the laboratory is discarded first.

**Acceptance.** A stage is accepted only when every check belonging to it passes. The activity is accepted only when every executed stage is accepted. In the recorded reference run of 2026-07-24, all three stages were accepted with 802 checks passing and 11 recorded as skipped with reasons.

---

## Y.7 Activity 3 — Observation Qualification

**Question.** Can the observation infrastructure be trusted?

**Module.** `scripts/phase1/observer.py`

A conformant environment still yields no usable evidence if the instruments recording it are unreliable. This activity qualifies the instruments themselves. It captures nothing: it reads packet captures already stored by the capture stage and establishes what those captures can and cannot support.

Qualification proceeds at three levels:

| Level | What is established |
|---|---|
| Capture | Probe packets are present in the expected volume, no frame is truncated, timestamps are non-decreasing |
| Dissection | `tshark` decodes the SRH fields that later phases reason about — routing type 4, Segments Left, Last Entry, and the segment list — and the segments lie inside the declared locator block |
| Programmatic | An independently written pure-Python parser agrees with `tshark`, field for field, over every packet both tools saw |

The third level is the substantive one. A single tool reporting that it decoded a header correctly is a self-report. Two implementations that share no code and agree on every field of every packet make a decoding error require two independent bugs that coincide exactly. The Python parser is written with the standard library alone and deliberately imports nothing from the capture code, so the agreement is a genuine cross-check rather than a comparison of one implementation with itself.

Two classes of point are treated as controls rather than as measurements. Capture points outside the SRv6 domain are **negative controls**: both tools must report the *absence* of a routing header, which establishes that the SRH fields reported elsewhere are being read from packets rather than invented by the toolchain. Points that sit on parallel ECMP branches are recorded as `SKIP` when empty, because a probe traverses one branch and not the other; absence of traffic there is a forwarding decision and not a failed capture. Both classifications are derived from the characterization rather than hard-coded, so they follow the topology instead of a maintained list.

**Acceptance.** The activity is accepted when no check fails or errors. In the recorded run of 2026-07-25, 52 checks over 8 observation points were accepted with no failures.

---

## Y.8 The Qualification Verdict

**Module.** `scripts/phase1/qualify.py`

The three activities leave three bodies of evidence. The verdict consolidates them into the single artefact that later phases cite:

```text
Environment Characterization ──┐
                               │
Platform Validation ───────────┼──►  qualification_verdict.json
                               │            │
Observation Qualification ─────┘            ▼
                              Qualified Experimental Environment
```

`qualify.py` runs no checks against the laboratory. It reads what the activities recorded, establishes acceptance for characterization, aggregates the other two, and states one verdict:

```json
{
  "phase": "Phase 1 — Environment Qualification",
  "question": "Is the experimental environment sufficiently qualified ...",
  "environment_qualified": true,
  "verdict": "QUALIFIED",
  "generated_utc": "2026-07-25T21:13:52+00:00",
  "activities": [ ... one entry per activity, with its checks ... ],
  "disqualifying_findings": [],
  "next_phase": "Phase 2 — Network Program Execution"
}
```

The verdict exists for a methodological reason and not an engineering one. Without it, a claim in a later chapter that rests on the environment being qualified would have to cite three separate evidence sets and combine them in prose, and a reader checking the claim would have to repeat that combination and trust that it was performed identically each time. One artefact, generated by a rule rather than by an author, removes that step.

---

## Y.9 Acceptance and Disqualification

Acceptance is uniform across the phase: a check passes, fails, is skipped with a recorded reason, or errors. An activity is accepted when no check under it fails or errors. The environment is qualified when all three activities are accepted.

Two conditions disqualify the environment:

1. **Divergence.** A check failed: the description is incomplete, the deployment does not match it, or the toolchain did not decode what it must decode.
2. **Missing evidence.** An activity produced no evidence file. This is a disqualification and not an omission, because an unqualified environment and an unexamined one license exactly the same conclusions — none.

Every disqualifying finding is recorded with the check, the node, and the expected and observed values that produced it. The verdict is therefore falsifiable in the direction that matters: a reader who doubts it can locate the specific comparison that produced it and repeat that comparison by hand.

Disqualification blocks Phase 2. This is the licensing relation on which the whole thesis rests — an observation made on an unqualified environment is not weak evidence for a behaviour, it is evidence for nothing, exactly as a measurement from an uncalibrated instrument is uninformative however carefully it was recorded.

---

## Y.10 Qualification Evidence

| Artefact | Activity | Content |
|---|---|---|
| `collected/experiment.json` | Characterization | Routing protocol, locator block |
| `collected/topology.json` | Characterization | Nodes, roles, interfaces, links |
| `collected/routers.json` | Characterization | IS-IS identity, loopback, locator, IS-IS interfaces |
| `collected/localsids.json` | Characterization | Declared LocalSIDs |
| `collected/policies.json` | Characterization | Declared steering policies with decoded uSID paths |
| `collected/hosts.json` | Characterization | Endpoint addressing |
| `results/qualification/infrastructure_validation.json` | Platform Validation | Stage A checks, expected vs observed |
| `results/qualification/control_plane_validation.json` | Platform Validation | Stage B checks, expected vs observed |
| `results/qualification/srv6_validation.json` | Platform Validation | Stage C checks, expected vs observed |
| `results/qualification/platform_validation.json` | Platform Validation | This activity's verdict across all stages |
| `results/qualification/observation_qualification.json` | Observation Qualification | This activity's verdict and all toolchain checks |
| `results/qualification/observation_field_audit.csv` | Observation Qualification | Every field extracted by both parsers, per packet |
| `results/qualification/qualification_verdict.json` | **Phase verdict** | **The single artefact later phases cite** |

The six characterization files serve a second role beyond qualification: they are the declared-state reference that Phases 2 through 7 read when interpreting what they observe. This is why they are named for what they describe rather than for the activity that produced them.

**Execution.**

```bash
python3 info_collector.py                 # Environment Characterization
python3 validator.py                      # Platform Validation
python3 observer.py                       # Observation Qualification
python3 qualify.py                        # Environment Qualification verdict
```

Each returns a non-zero exit status when its activity is not accepted, so the sequence can gate an automated run as well as an interactive one.

---

## Y.11 Reproducibility and Determinism

Three properties make a qualification repeatable rather than a one-off observation.

**Characterization is a pure function of its sources.** It reads static configuration files and queries nothing at runtime. Re-running it against the same sources produces the same description, byte for byte. The description is therefore reconstructible at any time from the laboratory definition itself, rather than being a record that must be preserved because it could not be regenerated.

**Validation is deterministic.** Every check applies a fixed rule to an expected and an observed value, and records both. There is no sampling and no probabilistic judgement, so a reader who repeats a check by hand obtains the same verdict or has found a real discrepancy. The single temporal element is the convergence retry, which repeats a stage rather than relaxing a criterion.

**Qualification is non-destructive.** Every live query is read-only, and no activity modifies the laboratory. The phase can therefore be re-executed after any change — a redeployed topology, an edited provisioning script, an upgraded dissector — as often as required, and the environment it qualifies is the same environment afterwards as before.

Together these mean that a qualification is not a claim the reader must accept on the authority of a recorded result. It is a procedure the reader can run again.

---

## Y.12 Position in the Research Framework

```text
Phase 1   Environment Qualification      ← this chapter
              │
              ▼
     Qualified Experimental Environment
              │
              ▼
Phase 2   Network Program Execution
              │
              ▼
Phase 3   Execution Observation
              │
              ▼
Phase 4   Evidence Extraction
              │
              ▼
Phase 5   Execution Verification
              │
              ▼
Phase 6   Behaviour Interpretation
              │
              ▼
Phase 7   Impact Assessment
```

Phase 1 requires no input from any earlier phase and hands two things forward: the qualification verdict, which licenses everything after it, and the environment description, which later phases read to interpret what they observe. Each subsequent phase has one purpose and one output, and Phase 1's outcome — a qualified environment — is the first link in that chain.

---

## Y.13 Design Decisions

**Three activities rather than one tool.** Separating characterization, validation, and observation qualification keeps the failure of each unambiguous. A divergence found by validation is a fact about the deployment; a failure found by observation qualification is a fact about the instruments. A single combined tool would report both as "Phase 1 failed" and leave the reader to determine which premise had collapsed.

**The description may not validate itself.** Characterization reads only static sources; validation compares those against live state. Had the description been derived from the running network, every check would compare the network with itself and pass unconditionally. This separation is the reason the qualification is informative at all.

**Derived rather than declared.** Node interfaces are derived from the link list, the locator block from the declared locators, and the observation controls from the topology and LocalSID declarations. Every value a human would otherwise maintain by hand is one that could drift out of agreement with the environment it describes.

**Fail-closed throughout.** A missing input halts an activity; an unsatisfiable check records `SKIP` with its reason; a missing evidence file disqualifies the environment. In every case the design refuses to let an absence read as a success.

**Two independent parsers.** The observation toolchain is qualified by agreement between implementations that share no code, rather than by either tool's own report.

**Read-only interaction with the laboratory.** All live queries are `docker exec` commands that a reader can reproduce by hand. Neither validation nor observation qualification modifies the environment, so the phase can be repeated after any redeployment without perturbing the experiment.

---

## Y.14 Scope and Limitations

**What qualification establishes.** That the environment matches a recorded description, that the description is reproducible from version-controlled sources, and that the observation toolchain records and decodes the fields later phases reason about. Nothing more.

**What it does not establish.** It does not establish that any SRv6 behaviour is correct — that is Phase 5. It does not establish that the laboratory resembles a production network in scale, load, or hardware forwarding behaviour. A qualified environment is a trustworthy instrument, not a representative one.

**Known gaps in coverage.** Two Stage C checks — SR-TE policies and sysctls — are implemented but are not currently exercised, because characterization does not yet collect the corresponding declarations. They record `SKIP` with that reason rather than passing vacuously, so the gap is visible in the evidence rather than hidden by it. Extending characterization to collect both would activate the existing checks without any change to the validation logic.

**Assumptions.** Qualification assumes that provisioning scripts install LocalSIDs in the `ip -6 route add ... encap seg6local` form, that FRR configurations follow the current block structure, and that each router carries one relevant global loopback address. These are properties of the laboratory as constructed; a different construction would require the corresponding parsers to be revised.

**Scale.** Checks are issued per node and per link through individual `docker exec` calls. This is appropriate for a 23-node laboratory and would become the dominant cost in a deployment of hundreds of nodes.
