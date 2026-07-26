# Phase 2 — Individual Network Program Evaluation
## Section 1: Program Definition (Experimental Specification)

> Section numbering is provisional. This subsection is written to open Phase 2 and to
> precede Program Admission, Policy Configuration, Network Program Execution, and
> Execution Evidence.

---

## 1.1 Objective of the Section

**Program Definition (Experimental Specification)** is the first step of Phase 2. The
parenthetical is used at this first mention to distinguish it from configuration: what is
produced here is the specification of an experiment, not a device setting. The remainder
of the thesis refers to it simply as Program Definition.

The objective of Program Definition is:

> To specify, completely and in advance, the individual SRv6 network program that will be evaluated — so that what is executed, and what would count as the expected outcome, are both fixed before the program runs.

The section defines the experiment. It does not perform it. Nothing in Program Definition installs a route, transmits a packet, records a capture, or reaches a verdict; those belong to the three sections that follow and to the phases after them.

---

## 1.2 The Research Question

Program Definition answers:

> **What exactly is being evaluated, and by what criteria was that fixed before execution?**

The second half of the question carries the methodological weight. It is not enough that an experiment be described; it must be describable *without reference to its outcome*. A specification written after the packets have been seen can always be made to fit them, and an evaluation against such a specification establishes nothing. Program Definition therefore exists to place the description before the execution and to make that ordering checkable rather than merely claimed.

---

## 1.3 What Constitutes an Individual SRv6 Network Program

An SRv6 network program, for the purposes of this phase, is a **single behaviour instantiated at a single node under stated conditions, together with the outcome its specification requires**. It is not a behaviour in the abstract: RFC 8986 defines `End.DT6`, but `End.DT6 reached as a terminal CSID on this DUT, entered by a packet with a zero Argument and a one-segment SRH, expected to decapsulate and forward via the associated VRF table` is a network program. The distinction matters because the abstract behaviour cannot be executed and therefore cannot be evaluated; only the instantiation can.

A program is defined by ten elements. Each is declared, not inferred:

| # | Element | What it fixes | Where declared |
|---|---|---|---|
| 1 | Program identifier | The label under which this program's evidence is filed | `id` |
| 2 | SRv6 behaviour under evaluation | The specified behaviour and its flavour | `behavior.rfc_name`, `behavior.flavor` |
| 3 | Specification reference | The clause the expectation is drawn from | `rfc` |
| 4 | Experimental objective | The single question this program answers | `program.objective` |
| 5 | Network topology | The rig the program is instantiated on | `program.topology` |
| 6 | Source node | Where the probe enters the network | `program.source` |
| 7 | Destination node | Where the program is expected to forward it | `program.destination` |
| 8 | Segment list / SRv6 policy | The SID the program is bound to, and the segments the probe carries | `locator`, `usid.function`, `install`, `probes[].packet` |
| 9 | Traffic characteristics | The exact packet transmitted, and how many | `probes[].packet`, `probes[].count` |
| 10 | Expected forwarding behaviour and outcome | The transformation the specification requires | `probes[].expect` |

Elements 8 to 10 deserve a remark. The segment list is not stated once but at two levels that must agree: the SID the program is *bound* to (its locator and function, and the install action that realises it) and the destination the probe actually *carries*. A program whose probe does not resolve to its own SID would install correctly and forward nothing, and the disagreement is a defect of the definition rather than a finding about the platform. §1.5 describes how such a disagreement is caught.

Element 10 is the expectation, and it is written in the same terms as the observation that will later be compared against it — destination address, hop-limit delta, SRH presence at ingress and egress, Segments Left delta, payload disposition, whether the packet was forwarded at all. It is deliberately not written as a verdict. "The next CSID is shifted into the Function field and the resulting Destination Address is `fcbb:3000:2::`" is an expectation; "the behaviour works correctly" is not, because it cannot be compared against a measurement.

### The definition is the authoritative artefact

Each program is defined by one hand-written file, `behaviors/<id>/behavior.yaml`. That file *is* the program definition — not a description of one held elsewhere. It is version-controlled, human-authored, and read directly by the sections that follow: Policy Configuration reads its `install` block, Network Program Execution reads its `probes` block, and the later verification phase reads its `expect` block. Nothing regenerates or derives it, so there is no second copy that could disagree with it.

Eight programs are defined for this work, BH001 to BH008. They are not a survey of SRv6; they are a set chosen so that each isolates one processing decision, with BH006 as the uncompressed baseline against which the compressed programs are read and BH008 as the complementary branch of the same test BH001 exercises.

---

## 1.4 The Definition as a Predefined Experimental Specification

The property that makes Program Definition a methodological contribution rather than a configuration step is **temporal**: the expectation is written before the execution, in a file that execution reads but never writes.

Three consequences follow, and each is checkable by a reader.

**The expectation cannot be fitted to the result.** `behavior.yaml` is an input to the toolchain at every stage. No module writes to it. An expectation adjusted after seeing a capture would therefore require an edit to a version-controlled source file, which leaves a trace, rather than a silent adjustment inside a computation.

**The observation cannot be contaminated by the expectation.** The execution path is arranged so that the module which describes how the packet evolved does not read the `expect` block at all; comparison against it happens later and separately. What the packet did and what it was supposed to do are therefore recorded independently, and a reader can confirm this from the module boundaries.

**A negative result remains a result.** Because the expectation is fixed in advance, a program that installs but does not behave as specified, or that cannot be installed on this platform at all, produces a finding rather than an anomaly to be explained away. Three of the eight programs declare `frr.installable: false` with a stated reason — that declaration is part of the specification, made before the attempt, and it is what turns "FRR could not do this" into a recorded property of the platform.

The term *predefined experimental specification* is used deliberately in preference to *pre-registration*, which in clinical and psychological research denotes deposit with an external public registry. No such deposit is claimed here. What is claimed is narrower and fully demonstrable from the repository: the specification precedes the execution, and the execution cannot modify it.

---

## 1.5 Program Admission

A definition is not executed simply because it exists. It is first checked by a **specification validator** (`srv6observe/validate.py`), and only a well-formed definition is admitted. This step is **Program Admission**, and it is the entry point to Phase 2:

```text
$ make validate
Phase 2 validation passed
```

The validator runs before any deployment and reports every problem it finds rather than stopping at the first, so a definition is corrected once rather than through repeated rejections.

Admission requires neither root privileges, nor a deployed laboratory, nor a transmitted packet. It is a static check over version-controlled files. That is not merely convenient: it means the admission decision is a property of the specification alone, reached without touching the system the specification will later be evaluated against.

Well-formedness has two independent senses, and they fail for different reasons.

**Specification constraints** — is the program expressible under the standards?

| Constraint | Source |
|---|---|
| The locator lies inside the laboratory's uSID block | RFC 9800 §5.3 |
| The locator length equals the Locator+Function length | RFC 9800 §5.3 |
| The flavour is defined for the behaviour it is applied to | RFC 9800 §4.1, §4.2 |
| CSID value `0000` is not claimed as a function | RFC 9800 §5 |
| Unused Argument bits are zero | RFC 9800 §6.3 rule 4 |
| No non-zero CSID appears after the end-of-container marker | RFC 9800 §5 |
| Segments Left does not exceed Last Entry | RFC 8754 §4.3.1.1 |
| A shift expectation does not accompany a zero Argument, and a fallback expectation does not accompany a non-zero one | RFC 9800 §4.1.1 |
| The lab uses the mandatory LBL=32, LNFL=16 | RFC 9800 §4.1 |
| Where FRR is declared as the install path, the behaviour is one FRR can express, with the VRF or interface it requires | Platform constraint |
| The `frr.conf` locator, block length and uSID format agree with the declared locator and lab parameters | Internal consistency |

The last two rules are what catch the two-level disagreement described in §1.3: a definition whose configuration fragment and whose declared SID describe different things is rejected before it can produce a misleading execution.

**Experiment completeness** — does the definition state what experiment it defines?

| Constraint |
|---|
| `program.objective`, `program.topology`, `program.source` and `program.destination` are all present and non-empty |
| The declared source node is the node the probe is actually injected from, per `lab.yaml` |

The second is a consistency rule rather than a presence rule. A program may name any source node it likes and still be legal SRv6; if that name disagrees with where the probe is really injected, the definition describes a different experiment from the one that will run, and the evidence would afterwards be filed under a false description.

Identifiers are additionally required to be unique across the catalogue, since evidence is filed by identifier and a collision would overwrite one program's results with another's.

### The admission criterion is objective

Admission is not a judgement. The validator's exit status *is* the decision:

| Exit status | Meaning | Consequence |
|---|---|---|
| `0` | **Admitted** — every constraint satisfied | The program may proceed to Policy Configuration |
| `1` | **Rejected** — at least one constraint violated | Every violation is printed with the program identifier and the field at fault; nothing is deployed |

Because the criterion is an exit status rather than a reviewer's opinion, admission can be — and is — enforced mechanically: `make run` executes the validator before the experiment and refuses to proceed on a non-zero status. A rejected definition therefore cannot be executed by accident.

The methodological statement is therefore:

> Before any experiment is permitted to execute, its program definition is statically validated against both SRv6 specification constraints and experiment completeness constraints. Only admitted program definitions proceed to deployment and execution.

This is what allows a later chapter to say that a result concerns a well-formed program: the claim is backed by a check that ran before the program did, not by inspection after the fact.

---

## 1.6 Position Within the Phase

```text
        Program Definition          §1 — specify the experiment
                 │                  behaviors/<id>/behavior.yaml
                 ▼
         Program Admission          §1.5 — statically validate the
                 │                  specification; exit 0 admits it
                 ▼                  ── no root, no lab, no packets ──
        Policy Configuration        install the program on the DUT and
                 │                  confirm it is present and reachable
                 ▼
   Network Program Execution        transmit the defined probe and capture
                 │                  the packet at ingress and egress
                 ▼
        Execution Evidence          what the execution produced
```

The pipeline mirrors the shape of an experiment in any empirical discipline: define the experiment, check the experiment, prepare the experiment, execute it, record what happened. The dividing line drawn above is the first two steps: they are static, and they complete before the laboratory is touched at all.

Each step is licensed by the one above it and is forbidden from doing its work.

**Program Definition → Program Admission.** Admission checks the specification; it does not write one. It cannot repair an incomplete definition, only reject it.

**Program Admission → Policy Configuration.** Only an admitted definition is deployed. The definition states which program is to be installed and by what command; configuration realises exactly that and confirms the result, without choosing what to install.

**Policy Configuration → Network Program Execution.** Execution transmits the probe the definition specifies. Its role is to exercise the installed program, not to select or adapt the traffic; the packet was fixed in §1.3, element 9.

**Network Program Execution → Execution Evidence.** The step is named for evidence rather than logs because what it produces is not uniform in kind, and the distinction matters when a later chapter cites it:

| Tier | Artefacts | Character |
|---|---|---|
| Raw execution evidence | `run-NN/injected.pcap`, `ingress.pcap`, `egress.pcap` | What was transmitted and what crossed each observation point. No interpretation of any kind. |
| Execution record | `evidence_manifest.json` | Which artefacts the run produced, with their digests and the environment they were produced in. |
| Processed evidence | `observation.json`, `aggregate.json`, `report.md`, `summary.{json,md}` | Derived from the raw evidence — packet evolution, per-run and across-run outcomes, consistency across repetitions. |

Only the first tier is a record of the execution in the strict sense. `aggregate.json` in particular is not a log: it already summarises five executions into a single across-run outcome and a consistency score, which is a computation over evidence rather than evidence itself. Calling the whole tier "logs" would flatten that difference and invite a reader to treat a derived summary as a primary record.

The raw tier is what the later phases — evidence extraction, execution verification, behaviour interpretation, impact assessment — draw on, and it is preserved per run precisely so that any derived artefact can be recomputed from it and checked.

**What this section does not do.** It performs no packet analysis, no behavioural interpretation, no verification, no performance measurement and no evidence extraction. It ends where the specification ends. A reader who wants to know whether a program behaved as specified will not find the answer in Program Definition, and that is by design: the answer must be computed against this section's output, not written into it.

**What this section does not do.** It performs no packet analysis, no behavioural interpretation, no verification, no performance measurement and no evidence extraction. It ends where the specification ends. A reader who wants to know whether a program behaved as specified will not find the answer in Program Definition, and that is by design: the answer must be computed against this section's output, not written into it.

---

## Appendix A — Mapping to the Existing Implementation

The methodology is a reinterpretation of what the implementation already does. Nothing in the execution path changed.

| Methodological concept | Existing implementation | Status |
|---|---|---|
| The program definition | `behaviors/<id>/behavior.yaml` (8 files) | Unchanged in role; extended with a `program:` block |
| Program identifier | `id` | Unchanged |
| Behaviour under evaluation | `behavior.rfc_name`, `behavior.flavor` | Unchanged |
| Specification reference | `rfc` | Unchanged |
| Experimental objective | `program.objective` | **Added** (previously prose only, in `README.md` §1) |
| Network topology | `program.topology` | **Added** (previously only global, in `lab.yaml`) |
| Source node | `program.source` | **Added** (previously only `lab.yaml inject.node`) |
| Destination node | `program.destination` | **Added** |
| Segment list / policy | `locator`, `usid`, `install`, `probes[].packet` | Unchanged |
| Traffic characteristics | `probes[].packet`, `probes[].count` | Unchanged |
| Expected outcome | `probes[].expect` | Unchanged |
| Specification validator | `srv6observe/validate.py` | Unchanged rules; **extended** with completeness checks |
| Program Admission | `make validate` → `python3 -m srv6observe.validate behaviors` | Unchanged; previously unnamed as a methodological step |
| The rig | `lab.yaml`, `lab.clab.yml` | Unchanged |
| Policy Configuration | `srv6observe/deploy.py` | Unchanged |
| Network Program Execution | `srv6observe/traffic.py` | Unchanged |
| Execution Evidence — raw | `results/<id>/run-NN/{injected,ingress,egress}.pcap` | Unchanged |
| Execution Evidence — record | `results/<id>/evidence_manifest.json` | Unchanged |
| Execution Evidence — processed | `results/<id>/{observation,aggregate}.json`, `report.md`, `results/summary.*` | Unchanged |

**Code changed:** one function and one docstring in `validate.py`. **Data changed:** a four-field `program:` block in each of the eight `behavior.yaml` files. **Untouched:** `deploy.py`, `traffic.py`, `characterize.py`, `verify.py`, `checks.py`, `report.py`, `run_experiment.py`, `lab.py`, `_send.py`, `catalog.py`, and every result format.

---

## Appendix B — What to Keep, What to Rewrite

| Item | Recommendation | Reasoning |
|---|---|---|
| `behavior.yaml` as the authoritative definition | **Keep and cite directly** | It already *is* the program definition. A derived JSON restatement would duplicate it with no downstream consumer and no unique evidence, and would introduce a second copy that could disagree with the first. |
| `validate.py` | **Keep the rules; rewrite how it is presented** | Its rules were already a specification gate; only the framing was missing. Presenting it as "a validation script" understated the strongest asset in this section. |
| The `program:` block | **Added** | Objective, topology, source and destination are part of the experiment, not commentary on it. Declaring them makes each definition self-contained and completes the ten elements of §1.3. Four lines per file, no code depends on them, nothing can break. |
| Completeness checks in `validate.py` | **Added** | Without them the new fields would be a convention rather than a requirement, and a definition could be executed while silently failing to say what it evaluates. |
| The nine-heading `README.md` per behaviour | **Keep unchanged** | It documents the *whole* experiment through to characterisation and limitations. Program Definition supplies its headings 1 to 4; headings 5 to 9 belong to later phases and must stay outside this section. |
| Workflow order | **Keep as implemented** | Policy Configuration precedes Execution, matching `run_experiment._run_single`. |
| Naming the admission step | **Adopted** | The check already existed and already gated `make run`; naming it Program Admission makes the gate visible in the methodology rather than buried in a Makefile dependency. |
| "Execution Logs" as a name | **Renamed to Execution Evidence** | The step produces raw captures, an integrity record, and derived summaries. Only the first is a log, and `aggregate.json` is a computation over five runs. One name for all three would mislead. |
| Execution evidence and downstream processing | **Keep unchanged** | Explicitly out of scope. Phase 2 records; later phases interpret. |
| A generated `program_definitions.json` | **Rejected** | It would restate `behavior.yaml` without enabling a later phase or carrying unique evidence. |
