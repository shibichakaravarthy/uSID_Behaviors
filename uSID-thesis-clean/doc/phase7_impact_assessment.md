# Phase 7 — Impact Assessment

> The final phase. Follows Phase 6 (Behaviour Interpretation).

---

## 1. Research Question

> **What impact did the verified and interpreted SRv6 network program have on network operation relative to its declared design objective?**

| Phase | Question |
|---|---|
| 5 | Was it executed correctly? |
| 6 | Why did it behave this way? |
| **7** | **Was that behaviour appropriate for what the program was trying to achieve?** |

Phase 7 is the only phase permitted to judge, and its judgement is always *relative*. It is also
the first phase that legitimately reads from every earlier one at once, because an assessment is
by definition a statement about a measurement in the light of an intent, and needs both ends of
the methodology.

---

## 2. The Admission Rule

> **If a conclusion cannot relate a measured network effect to the declared design objective, it is not an impact assessment.**

This is the governing principle, and it follows from a simpler one: **no metric is meaningful
without its design objective.**

| Not an impact assessment | Why |
|---|---|
| "Latency increased by 1.4 ms." | A measurement. Phase 4 produced it. |
| "Hop count was 7." | A measurement. Phase 6 already explained it. |

| An impact assessment |
|---|
| "Forwarding latency remained effectively unchanged despite explicit SRv6 steering because the selected waypoint chain coincided with an equal-cost shortest path. Deterministic path selection was achieved without increasing forwarding distance, aligning with the declared objective of explicit path control." |

The same measurement supports opposite assessments under different objectives:

| Objective | Measured | Assessment |
|---|---|---|
| Minimum latency | Latency increased | Conflicts with the declared objective |
| Explicit path steering | Latency increased | A predictable consequence of the declared objective |

### How the rule is enforced

The rule is mechanical, not editorial. Every category records:

- the **declared objective** it was assessed against;
- the **objective terms matched** that placed the category in scope;
- a **relation** — `consistent`, `conflicts`, `independent` or `indeterminate`;
- an **`admissible`** flag.

A category is admissible only when an objective is declared *and* speaks to that category. Where
it does not, the relation is forced to `indeterminate`, the conclusion is **withheld**, and the
reason is recorded. The measured effects are still reported — the facts are real — but no
conclusion is drawn from them.

**Objectives are never inferred.** The basis for holding an objective relevant to a category is a
published set of matched terms, emitted with every assessment so a reader can check the basis
rather than trust it.

---

## 3. The Assessment Model

```text
   Design Objective          (Phase 2, declared)
           ↓
   Verified Behaviour        (Phase 5)
           ↓
   Operational Consequences  (Phase 6)
           ↓
   Measured Network Effects  (Phase 4 evidence + Phase 3 performance)
           ↓
   Impact Assessment         (this phase)
```

Performance is not evaluated first, and never alone. It enters at the fourth step, by which point
the objective and the behaviour it produced are already established.

**The performance channel lands here.** RTT, jitter, loss, the packet-size sweep and throughput
are read from Phase 3's collection manifests. The Phase 3 review identified these as measurements
that do not belong to an observation phase; Phase 7 is their destination. Phase 3 remains their
producer, and nothing was moved — the dependency is on the artefact.

---

## 4. Impact Categories

| Category | Effects assessed |
|---|---|
| **Routing** | Path length, hop count, hop-count delta against the unsteered reference, ECMP alternatives available, observed distinct paths, determinism |
| **Protocol** | Header overhead in bytes, hops carrying encapsulation, Segments Left behaviour, uncompressed-equivalent cost, compression saving |
| **Service** | Delivery success, completion ratio, probe loss, where incomplete probes were last seen |
| **Performance** | Steered RTT against the unsteered baseline, jitter, packet loss, capture-derived one-way delay, throughput |

These are not raw metrics. Each is reported *and then read against the objective*, or withheld.

---

## 5. Result for the Evaluated Laboratory

With the objectives as currently declared in the deployment scripts — `client → Site B servers`
and `server → Site A clients` — the rule admits one category of four:

| Category | Relation | |
|---|---|---|
| Routing | indeterminate | **withheld** |
| Protocol | indeterminate | **withheld** |
| Service | consistent | **admitted** |
| Performance | indeterminate | **withheld** |

> **Service impact** — matched objective terms: `client`, `servers`, `site`
>
> The service the objective describes was delivered without exception: all 180 observed
> executions completed end to end, and the encapsulation was removed before delivery so the
> endpoint received an ordinary IPv6 packet. Relative to a declared objective of carrying this
> traffic between the named endpoints, the program achieved what it was for, and the SRv6
> steering was transparent to the service it carried.

The three withheld categories are the rule working, not a defect. The declared objectives state a
**traffic relationship** — which endpoints should communicate — and say nothing about routing,
protocol overhead or performance goals. There is therefore nothing to assess those measurements
against, and asserting a conclusion anyway would be exactly the unfounded judgement the rule
exists to prevent.

### What declaring a fuller objective unlocks

The mechanism was verified by enriching one objective and re-running with no other change:

```
explicit waypoint steering with deterministic path control and low header
overhead; client → Site B servers, latency not prioritised
```

All four categories then became admissible, and produced:

> **Routing impact** — matched: `deterministic`, `explicit`, `path`, `steering`, `waypoint`
>
> Explicit steering was achieved without increasing forwarding distance: the programmed waypoint
> chain traversed 7 router hops, the same as the shortest unsteered path, because the chain
> coincided with one of 12 equal-cost paths the topology already offered. The program's effect was
> on determinism rather than distance — where the forwarding system could have used any of 12
> paths, 1 was taken in every execution. Relative to an objective of explicit path control this is
> the intended outcome achieved at no routing cost, and it holds only because the topology
> admitted an equal-cost chain; a waypoint set outside the shortest-path set would not share this
> property.

> **Protocol impact** — matched: `header`, `overhead`
>
> The program cost 64 bytes of encapsulation per packet, carried over 6 hops. Expressing the same
> 6-hop program as an uncompressed SRv6 segment list would have required 144 bytes, so the uSID
> container saved 80 bytes per packet — the compression is what allows a multi-hop program to
> travel in a single segment, leaving Segments Left untouched throughout.

Both conclusions are qualified rather than absolute. The routing conclusion names the condition it
depends on — that the topology admitted an equal-cost waypoint chain — so a reader cannot
generalise it to a topology where that does not hold.

**This is an editorial task, not an implementation one.** The objective is read from the label
comment in the deployment script, so declaring a fuller one requires editing that comment and
re-running Phase 1; only the experimenter knows what each program was actually for.

---

## 6. Where the Objective Comes From

The intent is declared alongside the policy it describes:

```bash
# [BASIC]  client → Site B servers
ip -6 route replace fc00:1000:1213::10/128 encap seg6 mode encap \
    segs fcbb:3000:7:6:10:300:: dev eth2
```

Phase 1 parses that comment, retains the description as `policy.description`, and Phase 2 carries
it forward as the program's `objective`. Phase 6 reports it as `declared` rather than
`structural`, and Phase 7 assesses against it.

Until this was wired, Phase 1 parsed the description and discarded it. That was tolerable through
Phase 6, whose narratives explain mechanism and do not depend on intent. It became blocking at
Phase 7, whose admission rule is unsatisfiable without a declared objective — which is what
justified the change under the standard adopted in the Phase 3 review: *the test is not whether a
change would improve the architecture, but whether leaving it produces a wrong result.* Leaving it
would have produced no admissible conclusion for any program.

---

## 7. Boundary With Phase 6

| Phase 6 says | Phase 7 says |
|---|---|
| The path was determined by the segment list rather than by destination-based forwarding | Explicit steering was achieved at no routing cost, consistent with an objective of path control |
| The program was carried as a single segment, so Segments Left never moved | The uSID container saved 80 bytes per packet against an uncompressed segment list |
| All 180 executions completed end to end | The program achieved what it was declared to do, transparently to the service |

Phase 6 is forbidden the right-hand column; Phase 7 is the only phase permitted it, and only in
relation to a declared objective.

---

## 8. Module Structure

```text
scripts/phase7/
    assess.py   the four impact categories and the admission rule
    run.py      controller and CLI
    results/assessment.json
```

```bash
python3 run.py                    # write assessment.json
python3 run.py --assessment       # print the assessment as prose
python3 run.py --program edge1-BASIC
```

Inputs: Phase 2 program definitions (objective), Phase 6 `interpretation.json`, Phase 4
`evidence_summary.json`, Phase 3 collection manifests (performance). Phase 7 touches no
laboratory and takes no measurement of its own.
