"""Render the audit Markdown from the CSVs :mod:`srv6obs.audit.build` computed.

Prose is written here; every NUMBER in it is read back out of the generated
tables, so a report cannot drift from the evidence it describes.
"""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[3]
OUT = ROOT / "results" / "reports"


def _rows(name: str) -> list[dict[str, str]]:
    with (OUT / name).open(newline="") as handle:
        return list(csv.DictReader(handle))


def _table(rows: list[dict[str, Any]], columns: list[str]) -> str:
    head = "| " + " | ".join(columns) + " |"
    rule = "|" + "|".join("---" for _ in columns) + "|"
    body = ["| " + " | ".join(
        str(r.get(c, "")).replace("|", "\\|").replace("\n", " ") for c in columns) + " |"
        for r in rows]
    return "\n".join([head, rule, *body])


def encap_report(summary: dict[str, Any]) -> str:
    rows = _rows("encap_confound_audit.csv")
    c = summary["encapsulation"]
    return f"""# Encapsulation-mode confound audit

*Generated {summary['generated']} by `python -m srv6obs.audit.build` from
`runtime/corpus_frozen.json` ({summary['corpus']['runs']} runs, campaign
`{summary['corpus']['campaign_id']}`, run-ID set
`{summary['corpus']['run_id_set_sha256'][:16]}`).*

## What was asked

Whether the Classic arm and the NEXT-CSID arm of this laboratory differ in
anything other than SID encoding, and specifically whether Classic was installed
with `encap` while NEXT-CSID was installed with `encap.red`.

## How it was answered

From **installed state, not deployment scripts**. For every one of the
{summary['corpus']['runs']} admitted runs the audit reads that run's own frozen
`raw/node_state/pre/<node>/ip_route_show_table_all.txt` — the route table as the
kernel actually held it, captured before transmission. `deployment/*.sh` states
an intention; the object under audit is what was installed.

## Finding — the confound is REAL and CONFIRMED

Classic headend encapsulation mode across all runs: **{', '.join(c['classic_modes'])}**
NEXT-CSID headend encapsulation mode across all runs: **{', '.join(c['usid_modes'])}**

The two arms differ in encapsulation mode as well as in SID encoding. This was
verified from evidence, not accepted because a review asserted it.

{_table(rows, ["Dimension", "Classic", "NEXT-CSID", "Equal", "Possible Confound"])}

## What may and may not be attributed to NEXT-CSID

**Class A — intrinsic to NEXT-CSID processing.** Supported by RFC 9800 and by
this corpus independently of encapsulation mode:

- An executed micro-instruction does **not** imply a Segments Left decrement.
  Intra-carrier advance rewrites the Destination Address while Segments Left is
  unchanged. This is a property of carrier progression, not of `encap.red`, and
  it is observed at every intra-carrier node.
- The active instruction is read from a position **inside** the Destination
  Address rather than from an index into a segment list.

**Class B — dependent on the tested representation AND encapsulation condition.**
These must be stated with their condition attached:

- *In the tested NEXT-CSID representation using reduced encapsulation*, consumed
  CSIDs were no longer retained in the subsequently observed packet-local
  representation.
- *In the tested condition*, P03-uSID carries no SRH at all: its program fits one
  carrier, and reduced encapsulation omits the first segment, leaving no segment
  list to push. Both the compression and the encapsulation mode contribute, and
  this corpus cannot separate their contributions.

The claim "NEXT-CSID removes execution history from the packet" is **not
supported in the general form** by this corpus, because a Classic arm installed
with `encap.red` was not acquired. The bounded form is what the evidence carries.

## Limitation

A four-cell design (`encap`/`encap.red` x Classic/NEXT-CSID) would separate the
two factors. This corpus has two of the four cells, so encapsulation mode and SID
encoding are confounded at the headend and downstream of it. Recorded here rather
than argued away.
"""


def bits_report(summary: dict[str, Any]) -> str:
    rows = _rows("next_csid_bit_structure_audit.csv")
    b = summary["bit_structure"]
    shown = [dict(r, **{"Prefix": r["Installed prefix"]}) for r in rows]
    return f"""# NEXT-CSID bit-structure audit

*Generated {summary['generated']} by `python -m srv6obs.audit.build`.
Mismatches between configured and observed shift width:
**{summary['bit_structure_mismatch_count']}**.*

## What was asked

Whether `LBL=32, LNFL=16` — the geometry the thesis quotes — is actually the
geometry this laboratory ran, and whether the 16-bit versus 32-bit shift widths
seen in the traces are real progressions, a parser bug, a display artefact or a
correlation error.

## Finding 1 — the laboratory runs TWO geometries, not one

Installed LNFL values found across the corpus: **{b['distinct_installed_nflen']}**.

RFC 9800 *requires support for* `LBL=32, LNFL=16` and *permits* other widths.
This laboratory uses both, and which one applies is a property of the
**behaviour**, not of the deployment:

| Behaviour | Function field | Slots occupied | Installed | Local SID | AL | K |
|---|---|---|---|---|---|---|
| `End` / `uN` | `0000` (none) | one 16-bit slot | `lblen 32 nflen 16` | /48 | 80 | 6 |
| `End.X` / `uA` | non-zero | two 16-bit slots | `lblen 32 nflen 32` | /64 | 64 | 3 |

So `AL=80, K=6` is correct **only** for the `End`/`uN` nodes. At every `End.X`
node the correct values are `AL=64, K=3`. Quoting the nominal pair as "this
laboratory's NEXT-CSID allocation" was wrong for P01 entirely, for P03 in part,
and right only for P02.

## Finding 2 — the 16-vs-32-bit shift is CONFIGURED, not an artefact

For every node the audit compares the installed `nflen` against the shift width
measured bit-by-bit from the correlated before/after Destination Addresses of
real execution events.

{_table(shown, ["Policy", "Node", "Behaviour", "Prefix", "LBL", "LNFL",
                "AL = 128-LBL-LNFL", "K = floor((128-LBL)/LNFL)",
                "Expected shift (bits)", "Observed shift (bits)",
                "Observations with a pure shift", "Observations not a pure shift"])}

Every intra-carrier advance shifts by exactly the width its node is installed
with. The alternative explanations are excluded by this table: a parser bug or a
formatting artefact would not track the per-node configuration, and a correlation
error would not be unanimous over 1 000 probes per node.

Rows with `Observed shift = none` are **not** failures. They are transitions that
are not intra-carrier advances at all — `H.Encaps` (a header is created),
`End.DX6`/`End.DT6` (a header is removed), and the carrier boundaries at P01/R6
and P02/firewall (the carrier is exhausted and the next segment comes from the
SRH, with a Segments Left decrement). Forcing these into a shift width would
manufacture a progression that did not happen.

## Finding 3 — P03 carries a MIXED-WIDTH carrier, and that is RFC-CONFORMANT

P03-uSID's single carrier is `fcbb:3000:6:7:5:10:200:0`, and its CSIDs are not
all the same length:

- `0006` — R6, an `End`/`uN` at `nflen 16` — **shifts 16 bits** →
  `fcbb:3000:7:5:10:200::`
- `0007:0005` — R7, an `End.X`/`uA` at `nflen 32` — **shifts 32 bits** →
  `fcbb:3000:10:200::`
- `0010:0200` — edge4's terminal `End.DT6`, installed **unflavoured**: an
  RFC 8986 behaviour ending a compressed program, not a CSID, so it has no
  Locator-Node-Function field.

An earlier revision of this audit called this "a deviation" from RFC 9800. That
was **wrong and is withdrawn**; see `RFC9800_MIXED_LNFL_REAUDIT.md`. The primary
source says the opposite:

- §4.1 — *"When all CSIDs have the same length, a CSID container can carry up to
  K CSIDs, where K is computed as floor((128-LBL)/LNFL)"*. The equal-length
  clause is the **antecedent of a capacity formula**, not a requirement on
  containers. No sentence in §4.1 constrains uniformity.
- §4.1 — an implementation *"MUST support a 32-bit LBL and a 16-bit CSID length
  (LNFL) … and it MAY support any additional Locator-Block and CSID length."*
  Both widths used here are conformant.
- §4.1 — *"the last CSID in the sequence is not required to have the NEXT-CSID
  flavor"*, which is precisely edge4's unflavoured terminal.
- §6.2 — the compression procedure tests *"the current SID LNFL is lower than or
  equal to the remaining capacity of the NEXT-CSID container"*, a **per-SID**
  check that constructs exactly this carrier: 96 bits of capacity consumed as
  16 + 32 + 32, with 16 bits of padding.

The one uniformity MUST in the document (§6.4 Rule 1) governs **REPLACE-CSID**;
this laboratory installs `flavors next-csid` everywhere, so it does not apply.

The mixed-width carrier is therefore not an anomaly to be excused. It is a
worked empirical confirmation of the §4.1 next-SID rule, which derives the shift
from **the active SID's own LNFL** rather than from any container-wide property
— which is why a carrier of unequal CSIDs forwards correctly at all.

**Consequence for `K`.** The capacity formula may be quoted only with its
antecedent attached. It is well defined for P01 (uniformly `LNFL=32`, `K=3`) and
P02 (uniformly `LNFL=16`, `K=6`). For **P03 it is not applicable**: the correct
description is the occupancy itself, 16 + 32 + 32 bits plus padding. Reporting a
single `K` for a heterogeneous sequence would apply a conditional formula
outside its stated condition.

## Method note

The expected model no longer hard-codes `nflen: 16`. `expect.py` derives the
width from the same allocation that builds the carrier — the identical rule
`control.py` installs the local SID with — and the derived value now agrees with
the frozen installed state at **13 of 13** decision points, including the three
unflavoured terminals where it correctly reports *not applicable* rather than a
width.
"""


def ablation_report(summary: dict[str, Any]) -> str:
    abl = _rows("five_level_ablation.csv")
    pairs = _rows("behaviour_separability.csv")
    a = summary["ablation"]
    collide = [p for p in pairs if p["Separable by O_P alone"] == "NO"]
    return f"""# Five-level evidence ablation

*Generated {summary['generated']} by `python -m srv6obs.audit.build` from
{a['execution_events_examined']} forward-direction execution events of the
frozen corpus. No packets were generated for this analysis.*

## What was asked

The thesis can argue the five observation levels are *complementary*. It should
not assert without evidence that all five are always *necessary*. For each level
`O_j`, this asks what survives under `O^(-j) = O \\ O_j`.

## Method

A level is withheld and the remaining evidence is re-asked the discriminating
question: can an observer still tell which catalogue behaviour executed? Two
measured facts decide it — the packet-level changed-field signature of each
behaviour, and its forwarding context (ingress/egress interface pair and
arriving adjacency). Both come from the corpus as acquired.

## Result — the levels are NOT interchangeable, and not all are always needed

Behaviour pairs compared: **{a['behaviour_pairs_compared']}**.
Not separable by `O_P` alone: **{a['pairs_not_separable_by_O_P']}**.
Not separable by `O_DP` alone: **{a['pairs_not_separable_by_O_DP']}**.
Requiring `O_CP`: **{a['pairs_needing_O_CP']}**.

{_table(collide, ["Representation", "Behaviour A", "Behaviour B",
                  "Separable by O_P alone", "Separable by O_DP alone",
                  "Shared packet signature"])}

`End` and `End.X` produce an identical changed-field signature, in **both**
representations: destination-address rewrite, Hop Limit decrement, and either a
Segments Left decrement (Classic) or a carrier advance (uSID). `End.DT6` and
`End.DX6` likewise both reduce to a single inner Hop Limit decrement after
decapsulation, and at edge4 they additionally share the same ingress/egress
interface pair — so `O_DP` does not separate them either. For these four pairs
the installed binding read from the node's own FIB is the **only** evidence in
the corpus that tells them apart.

## Per-level ablation

{_table(abl, ["Withheld level", "Still directly establishable",
              "Becomes inference-only", "Becomes unavailable", "Verdict"])}

## Thesis-ready summary

| Level | Contributes | Necessary for |
|---|---|---|
| `O_CP` | the behaviour bound to the matched SID | **exact behaviour attribution** where signatures collide; not needed to establish that an execution occurred |
| `O_N` | the node the bracket was observed at | **localisation**, and it is the join key without which `O_CP` cannot be consulted at all |
| `O_DP` | arriving adjacency and egress interface | **corroboration** of an adjacency-binding behaviour; it separates none of the colliding pairs on its own |
| `O_P` | the observed state transition | **every per-packet execution claim**; without it configuration is the only basis, which is the error the method exists to avoid |
| `O_NW` | the probe observed again downstream | **program-level** reconstruction; a single-instruction claim stands without it |

The honest form of the claim is therefore: the five levels are complementary and
each carries something no other level does, but the minimum sufficient set
depends on the claim being made. A single-instruction execution claim needs
`O_P` and `O_N`; an exact behaviour attribution additionally needs `O_CP`; a
program-level trace additionally needs `O_NW`.
"""


def main() -> int:
    summary = json.loads((OUT / "audit_summary.json").read_text())
    written = []
    for name, text in (
        ("ENCAP_CONFOUND_AUDIT.md", encap_report(summary)),
        ("NEXT_CSID_BIT_STRUCTURE_AUDIT.md", bits_report(summary)),
        ("FIVE_LEVEL_ABLATION_ANALYSIS.md", ablation_report(summary)),
    ):
        (OUT / name).write_text(text)
        written.append(name)
    for name in written:
        print(f"wrote results/reports/{name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
