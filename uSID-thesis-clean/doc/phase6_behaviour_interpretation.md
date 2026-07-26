# Phase 6 — Behaviour Interpretation

> Follows Phase 5 (Execution Verification) and precedes Phase 7 (Impact Assessment).

---

## 1. Research Question

> **Why did the verified behaviour occur, and what operational behaviour does it reveal about the executed SRv6 network program?**

Two words carry the phase. **Verified** — only behaviour Phase 5 established is interpreted.
**Operational** — the phase explains network behaviour, not research significance.

Phase 6 no longer discusses correctness; that was settled in Phase 5. It explains.

---

## 2. Why Interpretation Cannot Be Merged Into Verification

Consider two programs producing an identical measurement.

| | Objective | Observed | Interpretation |
|---|---|---|---|
| Policy A | Lowest latency | Latency increased | The behaviour contradicts the objective |
| Policy B | Explicit service path | Latency increased | The increase follows from selecting a non-shortest explicit path |

Same measurement, opposite explanations. Verification cannot distinguish them, because
verification does not know what the program was *for*. This is why interpretation is a separate
phase rather than a column in the verification table, and why the program's objective is an input
here that Phase 5 never needed.

---

## 3. The Interpretation Model

```text
   Program Objective        (Phase 2)
           ↓
   Verified Behaviour       (Phase 5)
           ↓
   Operational Consequences (derived here)
           ↓
   Behaviour Interpretation (derived here)
```

| Stage | Source | Question |
|---|---|---|
| Program Objective | Phase 2 program definition | What was this program for? |
| Verified Behaviour | Phase 5 `verification.json` | What did it do, that verification established? |
| Operational Consequences | Derived in Phase 6 from Phase 4 evidence and the Phase 5 counterfactual | What happened **because** it did that? |
| Behaviour Interpretation | Derived in Phase 6 | Why do those consequences follow from the objective? |

The third stage is what separates this phase from a restatement of Phase 5. Verification
establishes that the forwarding path matched; it says nothing about what using that path *cost*.
Consequences answer *what happened because of the program* — which nodes were not traversed, how
the hop count compared, how many bytes the encapsulation added.

**Consequences require a counterfactual.** "Node R2 was bypassed" and "the hop count increased"
are only meaningful against what would have happened without the program. That baseline is the
unsteered shortest path, and it is a property of the topology rather than of the program.

Phase 5 publishes it as `unsteered_reference`, explicitly marked as *not verified against*: a
program following its segment list has no obligation to match the shortest path, and comparing
the two during verification would report correct steering as a deviation. Phase 6 consumes that
artefact rather than re-deriving it, because a second implementation of shortest-path selection
over the same topology is precisely the duplication that produced the source-host defect recorded
in the Phase 3 review.

**What consequences exclude.** Latency, jitter and throughput consequences require the
performance measurement channel, which belongs to Phase 7. Phase 6 derives only consequences
visible in the evidence and the topology: path composition, hop count, and measured header
overhead.

Narratives are written per behavioural pattern rather than per verification property, because a
property in isolation explains nothing: the path, the SID sequence and the header state are one
behaviour seen from three angles.

---

## 4. The Prohibition on Judgement, and How It Is Enforced

> **No evaluative vocabulary is permitted in this phase.**

Whether an operational effect is desirable is a research conclusion. "The path is longer" is an
operational effect; "the longer path is an acceptable trade-off" is an assessment, and belongs to
Phase 7.

The rule is enforced rather than merely stated. Every generated interpretation is checked against
a lexicon of evaluative terms — *better, worse, efficient, optimal, acceptable, improve, degrade,
benefit, penalty, should, recommend* and others — and a match raises `JudgementError` instead of
being written. A boundary that is only documented drifts; one that fails the run does not.

**Verified.** The guard accepts explanatory prose and rejects assessment:

| Sentence | Result |
|---|---|
| "The packet traversed R7 because the segment list named it as a waypoint." | accepted |
| "The longer path is an **acceptable** trade-off for path control." | rejected |
| "This **improves** scalability compared to classic SRv6." | rejected |
| "uSID is more **efficient** than an uncompressed segment list." | rejected |

---

## 5. Interpreting Only Verified Behaviour

Each narrative names the properties it rests on and carries the lowest verification ratio among
them — the lowest, because a narrative is only as established as its weakest supporting property.

The ratio qualifies the claim rather than gating it. A narrative supported at 1.0 is stated to
have held *in all 180 observed executions*; one supported at 0.9944 is stated to have held *in 179
of 180*. No threshold is applied, so Phase 6 introduces no acceptance criterion of its own — it
inherits Phase 5's discipline rather than repairing it.

---

## 6. The Narratives Produced

| Narrative | Rests on | Explains |
|---|---|---|
| Explicit path steering | Forwarding Path | Why the packet took the path it took |
| uSID advancement | SID Order, SID Transition Count, Destination Evolution | Why the destination address changed as it did |
| Segment Routing Header invariance | Destination Evolution | Why Segments Left never moved |
| Encapsulation lifecycle | Encapsulation, Decapsulation, Final Delivery | Why the packet was encapsulated, and why the endpoint saw none of it |

The third of these is where an interpretation that had been sitting in the wrong phase finds its
home. The Phase 4 review flagged `analysis/packet.py`'s `sl_evolution.note` — *"the program
advances in the DA, not the SRH"* — as an explanation embedded in an extraction module. It is an
explanation, and this is the phase for it.

### Example output

> **Segment Routing Header invariance** (verified 1.0000)
>
> Segments Left remained 0 at every one of the 6 encapsulated hops because the program was
> carried as a single segment rather than as a list of 6 of them: with one entry in the Segment
> Routing Header there is nothing further for the pointer to advance to. The program instead
> advanced in the destination address, which is why the header stayed constant while the
> destination changed. This held in all 180 observed executions.

Every number is Phase 4's or Phase 5's; the causal clause is Phase 6's, and nothing in it says
whether the arrangement is good.

### A consequence that contradicted the expected narrative

The canonical illustration of explicit steering is that it lengthens the path — a packet is
diverted through a waypoint, the hop count rises, and latency rises with it. Deriving the
consequences for this laboratory produced something different:

> As a consequence the router hop count was 7, the same as the shortest unsteered path — the
> program selected one of 12 equal-cost paths rather than lengthening the route, and R2, R3, R4,
> R8 were not traversed despite appearing in an equal-cost alternative. What the program removed
> is the forwarding system's freedom to choose among those alternatives: 1 distinct path was
> observed across 180 executions.

The steered path is **7 hops**; the shortest unsteered path is also **7 hops**, and the observed
path is itself one of the twelve equal-cost alternatives. This program did not lengthen the
route. What it changed is *determinism*: without it the forwarding system was free to choose
among twelve paths, and with it exactly one was taken in every execution.

That is a more precise account of what uSID steering did here than the textbook narrative would
have been, and it is only visible because the consequence stage compares against a counterfactual
instead of assuming one. A narrative generator that had been written to expect a hop-count
increase would have reported a false consequence with entirely correct verification behind it.

---

## 7. Open Gap: the Program Objective

The interpretation model requires the program's objective, and **it is not currently available**.

The intent is declared in the deployment scripts:

```bash
# [BASIC]  client → Site B servers
```

Phase 1's policy parser matches that comment, captures both the tag and the description, uses the
description only to detect a stale prefix width, and then **discards it**. Only the name reaches
`policies.json`, so Phase 2 has no objective to publish and Phase 6 has none to read.

**Current behaviour.** Where no objective is declared, Phase 6 restates the program in its own
terms and labels the statement `structural`, with a note recording that it is a restatement and
not an inference about intent:

> Objective (structural): steer traffic destined to `fc00:1000:1213::10/128` from `edge1`
> through the segment list `fcbb:3000:7:6:10:300::`

This keeps the phase honest and functional, and the structural narratives above are unaffected —
they explain mechanism, which does not depend on intent. What is not currently possible is the
Policy A / Policy B distinction of §2, which needs a declared objective to be meaningful.

**The fix, should it be wanted.** Retain the description Phase 1 already parses, surface it
through Phase 2's program definition, and Phase 6 will report `declared` instead of `structural`
with no change to this phase. It is small and additive.

**Whether it meets the bar for changing a settled phase** is a separate question. By the standard
adopted in the Phase 3 review — *the test is not whether a change would improve the architecture,
but whether leaving it produces a wrong result* — discarding the description produces an
incomplete result rather than a wrong one. The structural fallback is labelled, so nothing false
is asserted. This is recorded as a gap for decision, not applied unilaterally.

---

## 8. Boundary With Phase 7

| Phase 6 says | Phase 7 says |
|---|---|
| The path was determined by the segment list rather than by destination-based forwarding | SRv6 enables explicit path control |
| The destination address carried the remaining program at every hop | uSID provides deterministic waypoint steering |
| The packet traversed three transit nodes between programmed waypoints | The trade-off between path control and latency is acceptable for service chaining |

The left column explains what happened. The right column judges what it means, and every entry in
it contains something Phase 6 is forbidden to say.

---

## 9. Module Structure

```text
scripts/phase6/
    narratives.py   behaviour narratives + the evaluative-language guard
    run.py          controller and CLI
    results/interpretation.json
```

Inputs are Phase 2's program definitions, Phase 5's `verification.json` and Phase 4's
`evidence_summary.json`. Phase 6 touches no laboratory, re-derives nothing, and produces no
number that did not already exist upstream.

```bash
python3 run.py                        # write interpretation.json
python3 run.py --narrative            # print the narratives as prose
python3 run.py --program edge1-BASIC
```
