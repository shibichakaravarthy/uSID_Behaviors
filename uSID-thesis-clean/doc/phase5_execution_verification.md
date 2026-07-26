# Phase 5 — Execution Verification

> Follows Phase 4 (Evidence Extraction) and precedes Phase 6 (Behaviour Interpretation).

---

## 1. Research Question

> **Did the executed SRv6 network program behave as expected according to the extracted evidence?**

Phase 5 verifies **execution correctness, not network quality**. That single distinction
determines everything the phase contains. Whether a program executed the SIDs it was
programmed with, along an acceptable path, with the expected header transformations, is a
question about correctness. How fast it did so, how much overhead it carried, and what that
implies are different questions, and they belong to Phases 6 and 7.

---

## 2. What Belongs Here, and What Does Not

| In scope | Out of scope |
|---|---|
| Program execution completed | Latency, RTT, jitter |
| Packet reached its destination | Throughput |
| Expected forwarding path followed (any accepted ECMP alternative) | Packet loss rate |
| Expected SID sequence observed | Header-overhead efficiency |
| Expected header updates occurred | Behaviour diversity |
| Expected encapsulation occurred | Composite indicators |
| Expected decapsulation occurred | Scalability |
| Expected number of SID transitions occurred | Why a deviation occurred |

The right-hand column is not excluded because it is unimportant. It is excluded because it
answers a different research question, and mixing the two would make a verification result
depend on a performance judgement.

---

## 3. Inputs and the Expectation Model

```text
   Phase 2 program definition ┐
   Phase 1 topology           ├─► Expectation Model ─┐
                              ┘                      ├─► verification.json
   Phase 4 evidence.json ────────────────────────────┘
```

**Phase 5 owns the expectation model.** The expected behaviour is not an observation, not
evidence and not an execution; it exists solely to answer the question verification asks —
*what should this program have done?* — which makes it a responsibility of the phase that asks.

The model is built from the program definition and the topology, before any evidence is
consulted, so the comparison is between two independently produced descriptions. It provides:

| Element | Derived from |
|---|---|
| Waypoint chain (headend encapsulation, each uN, the terminal behaviour) | Phase 2 segment list and uSID path |
| Expected destination evolution per waypoint | uSID arithmetic over the segment list |
| Expected SID order | The active micro-SID on arrival at each uN |
| Expected SID transition count | Number of uN waypoints |
| Acceptable forwarding paths | Waypoint chain × equal-cost transit legs from the Phase 1 topology |

**On equal-cost paths.** Where several paths have equal hop count, all are acceptable. Which one
the kernel selected is an observation, not a deviation, and treating it as one would report a
correct execution as incorrect.

**On the forwarding path specifically.** Phase 2's program record carries a `traffic.path`, but
that is a shortest-path walk used to choose a source host — not an expectation about SRv6
forwarding. A steered program leaves the shortest path wherever its segment list says so; in
this laboratory the shortest path traverses `R2` while the program traverses `R7`. Verifying
against it would fail every program, so the expected path is built from the waypoint chain
instead.

---

## 4. Verification is Per Probe, and Reports Ratios

Verification is performed **per probe**, because a probe is one execution of the program and
180 probes need not agree.

> **No acceptance criterion is applied in this phase.**

Each property is reported as verified probes, total probes, and the resulting ratio:

| Property | Verified | Total | Ratio |
|---|---:|---:|---:|
| Forwarding Path | 180 | 180 | 1.0000 |
| SID Order | 180 | 180 | 1.0000 |
| SID Transition Count | 180 | 180 | 1.0000 |
| Destination Evolution | 180 | 180 | 1.0000 |
| Encapsulation | 180 | 180 | 1.0000 |
| Decapsulation | 180 | 180 | 1.0000 |
| Final Delivery | 179 | 180 | 0.9944 |

There is no `PASS` and no `FAIL`. A ratio is an objective verification result; declaring 0.9944
acceptable or unacceptable is a judgement against a threshold, and choosing that threshold is an
assessment question. Embedding it here would reintroduce into Phase 5 exactly the interpretation
that Phases 3 and 4 were separated to keep out.

`overall_verification_ratio` is emitted as a convenience, explicitly labelled a derived mean of
the property ratios. It remains a measurement.

Where probes disagree, the distinct observed variants are recorded with their counts, so a later
phase can interpret *what* differed rather than only learning *that* something did.

---

## 5. Internal Validation Criterion

A verification mechanism that only ever reports agreement has not been shown to be capable of
reporting disagreement. Phase 5 therefore carries its own validity criterion:

> **A verification mechanism shall detect intentionally introduced deviations while leaving
> unrelated verification properties unchanged.**

This is a falsifiability requirement on the instrument, discharged by deliberately corrupting
evidence and confirming that the verifier responds correctly.

**Demonstration.** Twenty of 180 probes for one program were altered: one SID transition removed,
and the active SID of another replaced with a value not in the segment list. Re-running
verification produced:

| Property | Verified | Ratio | |
|---|---:|---:|---|
| Forwarding Path | 160/180 | 0.8889 | affected |
| SID Order | 160/180 | 0.8889 | affected |
| SID Transition Count | 160/180 | 0.8889 | affected |
| Destination Evolution | 160/180 | 0.8889 | affected |
| Encapsulation | 180/180 | 1.0000 | unaffected |
| Decapsulation | 180/180 | 1.0000 | unaffected |
| Final Delivery | 180/180 | 1.0000 | unaffected |

The result establishes three properties of the instrument:

- **Sensitivity** — every corrupted probe was detected, and only those: 160 = 180 − 20 exactly.
- **Specificity** — properties whose evidence was untouched remained at 1.0000, so the mechanism
  does not register collateral failures.
- **Diagnostic capability** — the recorded variants named the cause, reporting an observed SID
  order of `['9999']` against an expected `['0007', '0006']`, and the shortened path that
  resulted from the removed transition.

A verification phase that reports only successful runs offers a reader no way to judge whether it
could have reported anything else. This criterion supplies that evidence.

---

## 6. A Worked Diagnostic

The first verification run reported `Forwarding Path` verified in **0 of 180 probes** for one
program. A systematic zero indicates the instrument rather than the subject, and investigation
found two independent causes:

1. **A defect in the verifier.** It removed traffic endpoints from the observed path using the
   *declared* host names. Corrected to use the endpoints named by the evidence itself, since
   which host actually emitted a probe is an observed fact.
2. **A defect in the pipeline.** Phase 2 and Phase 3 independently derived the source host from
   identical Phase 1 inputs and disagreed — `backup-server` against `webserver` — because one
   iterated hosts in sorted order and the other in file order. Recorded and fixed as a
   correctness defect; see the Phase 3 review, §8.3.

The episode is retained here because it illustrates the discipline the methodology depends on:
**question the instrument before questioning the subject.** It also shows why verification is
worth building even when the earlier phases appear to agree — the disagreement had existed since
Phase 3 was written and was invisible until two descriptions of the same execution were compared.

Where evidence was collected before that fix, Phase 5 reports a `traffic_note` recording that the
evidence and the program definition describe different executions. Verification proceeds
regardless, because the properties concern the router path and the SRv6 operations rather than
which host sent the probe.

---

## 7. Output

`scripts/phase5/results/verification.json`

```json
{
  "phase": "Phase 5 — Execution Verification",
  "question": "Did the executed SRv6 network program behave as expected ...",
  "note": "verification ratios are factual outcomes; no acceptance criterion is applied in this phase",
  "programs": {
    "<program_id>": {
      "expectation": { "waypoints": [...], "acceptable_paths": [...],
                       "sid_order": [...], "sid_transitions": 2 },
      "total_probes": 180,
      "traffic_note": null,
      "properties": [
        {"property": "SID Order",
         "expected": ["0007", "0006"],
         "verified_probes": 180, "total_probes": 180,
         "verification_ratio": 1.0,
         "observed_variants": []}
      ],
      "overall_verification_ratio": 1.0,
      "probes": [{"probe_id": "878:1", "verified": {"SID Order": true, ...}}]
    }
  }
}
```

Per-probe results are retained so that a later phase can locate which executions differed, rather
than inferring it from a ratio.

---

## 8. Module Structure

```text
scripts/phase5/
    expectation.py   builds the expectation model from Phase 2 + Phase 1
    verify.py        compares evidence against expectation, per probe
    run.py           controller and CLI
    results/verification.json
```

`expectation.py` ports four previously working components — the bridge-transparent topology
graph, equal-cost transit-leg enumeration, waypoint construction, and acceptable-path expansion —
from Phase 3's `synthesize.py` and Phase 4's `validate.py`. The algorithms are unchanged; only
their home is. Phase 5 touches no laboratory and re-measures nothing.

```bash
python3 run.py                       # verify every program with evidence
python3 run.py --program edge1-BASIC
```
