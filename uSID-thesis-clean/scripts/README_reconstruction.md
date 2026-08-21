# Packet-state reconstruction layer

Rebuilds the per-packet execution record of a run from evidence the run already
contains. Nothing here requires a laboratory, so it applies to archived runs as
readily as to fresh ones.

```
./scripts/reconstruct.py runs/2026-08-09_063-usid
./scripts/reconstruct.py runs/2026-08-09_063-usid --packet-report
python3 -m unittest discover -s tests
```

## Why this layer exists

Stage 2 already wrote the per-packet evidence: `evidence/Packet_Evidence.txt`
carries one JSON Lines record per packet per capture point, and
`evidence/SRv6_Evidence.txt` carries the parallel routing-header record. What did
not exist was anything that joined them, followed one packet across the nodes
that processed it, or said how well each field was known.

Stage 3 reads `evidence_package.yaml`, which is aggregated — packets grouped into
distinct header shapes with counts. That supports a population claim (twenty
packets left with one address, twenty arrived with another) but not the claim the
research question makes, which is that *this* packet was transformed by *that*
node in the way the specification requires.

This layer closes that gap without collecting anything new.

## What it produces

Everything lands in `<run>/derived/`, which is regenerable by definition: raw
evidence is read and never modified.

| File | One row per | Carries |
|---|---|---|
| `observations.jsonl` | packet per capture point | every parsed field, with its evidence class |
| `journeys.jsonl` | packet | ordered path, hop-limit span, correlation confidence |
| `executions.jsonl` | node execution | the per-field expected-vs-observed table and derived verdict |
| `traversals.jsonl` | link crossing | whether the packet was preserved on the wire |
| `observability.json` | attribute | how often it was decidable from evidence |
| `summary.json` | run | counts, verdicts, correlation quality |

## The model

**Evidence classes.** Every field carries one of `DIRECT` (read from captured
bytes), `CORRELATED` (established by joining observations), `INFERRED` (derived
from bytes plus declared configuration), `MISSING` (should exist, does not), or
`NOT_APPLICABLE` (cannot exist here, and its absence is correct). The last two
are never conflated: a decapsulated packet has `NOT_APPLICABLE` Segments Left,
and reporting that as `MISSING` would make correct evidence read as an
instrumentation failure.

**Two event types.** A *node execution* is ingress → egress at one node, where
the packet state may change and the behaviour is what changed it. A *link
traversal* is egress at one node → ingress at the next, where the state must not
change. The second is a free negative control: nothing on a virtual link is
entitled to rewrite a header.

**Field-level comparison.** Each field yields `MATCH`, `MISMATCH`,
`UNDETERMINED` or `NOT_APPLICABLE`; the node verdict is the worst outcome over
its fields. `PASS`/`FAIL`/`INCOMPLETE` is therefore *derived from* the field
table and never printed in place of it — an unobserved field can never produce a
FAIL, and a contradicted one can never soften into an INCOMPLETE.

**Correlation.** The flow label is set by the source and must not change in
transit, so `(source, flow label)` identifies a flow across capture points.
Within a flow, packets are separated by ordinal position. That assumption is
checked rather than trusted: when every capture point reports the same count the
join is `HIGH`, otherwise `DEGRADED`, and the confidence travels with the packet.

**Policy-generic behaviour resolution.** The behaviour applying to an execution
is resolved by matching the address the packet carried *into* the node against
the declared local SIDs, using the shared longest-prefix index in
`common/sids.py`. A new policy needs a new declaration, not new analysis code.

## Two things the corpus showed

**The correlation confidence predicts its own errors.** Across 81 reconstructed
runs and 60,326 link traversals, every single invariant violation occurred in a
journey already flagged `DEGRADED`. All 31,132 `HIGH`-confidence traversals
preserved the packet exactly. The confidence measure is not decorative — it
identifies precisely where the ordinal join broke.

**NEXT-CSID has two branches, and modelling one is not enough.** RFC 9800 4.1.1:
when the Argument is non-zero the endpoint shifts the carrier and leaves the
routing header alone; when the Argument is zero the container is spent and the
endpoint takes the next SRH segment and decrements Segments Left. A model
carrying only the shift branch reports a correct carrier-boundary hop as a
contradiction. Both branches are implemented, dispatched on the carrier entering
the node, and both are covered by tests.

## Layout

```
scripts/models/observation.py    the canonical observation, with evidence classes
scripts/models/transition.py     what each behaviour is required to do
scripts/correlation/packet_join.py  journeys, node executions, link traversals
scripts/analysis/compare.py      field-level comparison and derived verdicts
scripts/reconstruct.py           the entry point
tests/test_reconstruction.py     25 tests, including six mutation cases
```

Nothing in the existing pipeline was modified. This layer reads its output.
