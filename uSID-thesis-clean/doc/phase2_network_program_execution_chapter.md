# Phase 2 — Network Program Execution

> Section numbering is provisional. This phase follows Phase 1 (Environment Qualification)
> and precedes Phase 3 (Execution Observation).

---

## 1. Purpose and Research Question

Phase 2 answers exactly one question:

> **Was the intended network program successfully executed?**

It establishes that a declared SRv6 network program was present on its headend and was
actually invoked by traffic. It does not analyse packets, decode the Segment Routing
Header, verify forwarding correctness, or interpret behaviour. Those are the concerns of
Phases 3 to 7, and keeping them out of this phase is what allows a later chapter to say
*that* a program ran without having pre-judged *what it did*.

The distinction is not stylistic. If Phase 2 both executed a program and judged the result,
a failure would be ambiguous: the reader could not tell whether the program had not run or
had run and behaved unexpectedly. Separating execution from observation makes those two
outcomes distinguishable, and it is the reason a claim in Phase 5 can cite a Phase 2 record
as an independent premise.

---

## 2. Definition of a Network Program

For this phase, a **network program** is an end-to-end SRv6 steering policy:

> a headend, a segment list, an ingress node, an egress node, and the traffic that exercises them.

It is not an individual LocalSID behaviour. A single `uN` or `End.DX6` instance is a
component that a program executes at one hop; the program is the whole steered path.
Individual behaviours are evaluated separately, on a dedicated four-node rig, and Phase 2
does not duplicate that work.

The two units are complementary and answer different questions:

| | Unit of study | Question |
|---|---|---|
| Individual behaviour evaluation | one behaviour on one device under test | does this behaviour conform to its RFC? |
| **Phase 2** | one end-to-end steering policy across the real topology | was this program executed? |

---

## 3. Methodology

```text
        Program Definition          discover every declared program and
                 │                  resolve it into an executable experiment
                 ▼
        Policy Configuration        confirm the program is installed on its
                 │                  headend as declared
                 ▼
   Execute Network Program          drive ordinary traffic so the headend
                 │                  invokes the program
                 ▼
         Execution Record           what was executed, when, where, and
                                    whether it succeeded
```

Each step licenses the next and is forbidden from doing its work.

**Program Definition → Policy Configuration.** The definition states which program should be
present and where; configuration confirms it. Configuration installs nothing: the steering
policies are provisioned by the deployment scripts, and a phase that installed what it then
verified would be checking its own work.

**Policy Configuration → Execution.** Only a configured program is executed. This ordering is
a correctness requirement, not a convention: traffic sent to an unconfigured headend is
forwarded by ordinary IS-IS routing and will usually succeed, and recording that as a
successful program execution would be a false positive. The implementation enforces the
ordering by refusing to send traffic when configuration fails, and records the reason
instead.

**Execution → Execution Record.** The record states that the program ran and with what
result. It contains no packet analysis, no verification and no interpretation.

---

## 4. Dynamic Discovery

Nothing about the laboratory is written into the source. No program identifier, router name,
policy name, node name, address, segment list, topology size, program count or output
filename appears in any module. Every one of those is read from Phase 1's artefacts at run
time.

**Programs are discovered, not enumerated.** `collected/policies.json` declares which nodes
steer traffic and how. Phase 2 iterates whatever it finds there. Two programs, twenty or two
hundred are handled identically, and a policy added to the lab appears on the next run with
no code change.

**Identifiers are derived.** A program is identified as `<headend>-<policy name>`. A policy
that declares no name falls back to its position on that headend (`<headend>-policyN`), so
every program is identifiable without requiring the environment to name them.

**Endpoints are resolved from the topology.** A policy declares which destination it steers,
but not who sends to it — so the traffic endpoints cannot be read and must be derived:

1. The **destination** is a host whose address lies inside the policy's steered destination.
   A `/128` matches one host; a `/64` may match several, in which case all candidates are
   recorded and the first in sorted order is used.
2. The **source** is a host whose shortest path to that destination passes through the
   headend — which is exactly what makes its traffic subject to the steering policy. Again
   the first in sorted order is used, and the full node path is recorded.

Shortest paths are computed by breadth-first search over the collected link list, visiting
neighbours in sorted order so that ties between equal-length paths always resolve the same
way.

**Unexercisable programs are recorded, not dropped.** A program whose steered destination
matches no host in the environment cannot be given traffic. It still appears in the output,
marked `executable: false` with the reason stated. Silently omitting it would understate how
many programs the environment declares.

---

## 5. Architecture

```text
   scripts/phase1/collected/          Phase 1 — the authoritative environment
     experiment │ topology │ routers   description. Phase 2 never re-parses
     localsids  │ policies │ hosts     topology YAML, FRR configs or scripts.
              │
              ▼
   ┌──────────────────────┐
   │     programs.py      │   Program Definition
   │  discover + resolve  │   policies.json + topology + hosts → programs
   └──────────┬───────────┘
              ▼
   ┌──────────────────────┐   Policy Configuration
   │     configure.py     │◄── docker exec (read-only)
   │  verify on headend   │
   └──────────┬───────────┘
              ▼
   ┌──────────────────────┐   Execute Network Program
   │     execute.py       │◄── docker exec (ordinary ICMPv6)
   │  drive traffic       │
   └──────────┬───────────┘
              ▼
   ┌──────────────────────┐
   │        run.py        │   controller — orchestrate and record
   └──────────┬───────────┘
              ▼
   results/execution/<program_id>.json
   results/execution/summary.json
```

### Directory structure

```text
scripts/phase2/
    lab.py          Phase 1 artefact loading; read-only container access
    programs.py     Program Definition — discovery and endpoint resolution
    configure.py    Policy Configuration — headend verification
    execute.py      Execute Network Program — traffic generation
    run.py          controller, CLI, record writing
    results/
        execution/
            <program_id>.json    one execution record per program
            summary.json         index across all programs
```

### Module responsibilities

| Module | Responsibility | Knows about the lab? |
|---|---|---|
| `lab.py` | Loads the six Phase 1 sections, fail-closed; derives the containerlab prefix from the topology's own name; wraps `docker exec` | No — every name comes from the artefacts |
| `programs.py` | Discovers every declared program; builds the adjacency and shortest paths; resolves traffic endpoints; assigns identifiers | No |
| `configure.py` | Finds the `encap seg6` route on the headend for the program's steered destination; compares segment list, output interface and encapsulation mode against the declaration | No |
| `execute.py` | Sends ordinary ICMPv6 from the resolved source to the resolved destination; parses sent/received; classifies the outcome | No |
| `run.py` | Orchestrates the four steps, enforces the configuration gate, writes records and the summary, sets the exit status | No |

Five modules, roughly 600 lines total. No classes beyond a single exception, no framework, no
plugin system, no configuration file of its own.

---

## 6. Data Flow

| Stage | Input | Output |
|---|---|---|
| Program Definition | `policies.json`, `topology.json`, `hosts.json` | program definitions (in memory) |
| Policy Configuration | program definition + live headend | per-check results, the matched route |
| Execution | program definition + live source host | status, packet counts, duration, errors |
| Execution Record | all of the above | `<program_id>.json`, `summary.json` |

### Input artefacts

All produced by Phase 1; none re-derived here.

| Artefact | Used for |
|---|---|
| `policies.json` | **The declaration of every network program** — headend, steered destination, segment list, mode, output interface, decoded uSID path, egress |
| `topology.json` | Node/link graph for path computation; the topology name yields the container prefix |
| `hosts.json` | Host addresses, for resolving traffic endpoints |
| `experiment.json` | Locator block, recorded as environment context |
| `routers.json`, `localsids.json` | Loaded for completeness of the environment description |

> Note: an earlier draft of this design referred to `collected/routing_information.json`.
> No such artefact exists. Phase 1 produces the six sections above, and Phase 2 reads those.

### Output artefacts

**`results/execution/<program_id>.json`** — one self-contained record per program, carrying
the definition that was executed alongside the outcome, so a reader knows what ran without
reassembling it from Phase 1:

```json
{
  "phase": "Phase 2 — Network Program Execution",
  "question": "Was the intended network program successfully executed?",
  "program": {
    "program_id": "edge1-BASIC",
    "headend": "edge1", "ingress_node": "edge1", "egress_node": "edge4",
    "steered_destination": "fc00:1000:1213::10/128",
    "encapsulation_mode": "encap",
    "segment_list": ["fcbb:3000:7:6:10:300::"],
    "output_interface": "eth2",
    "usid_path": [ {"usid": "0007", "node": "R7", "behavior": "uN"}, … ],
    "traffic": {
      "source": "client1", "source_address": "fc00:1000:1101::10",
      "destination": "webserver", "destination_address": "fc00:1000:1213::10",
      "destination_candidates": ["webserver"],
      "path": ["client1", "sw1", "ce1", "edge1", …, "webserver"]
    },
    "executable": true
  },
  "policy_configuration": {
    "configured": true,
    "checks": [ {"check": "segment-list-matches", "ok": true, …}, … ],
    "route": "fc00:1000:1213::10  encap seg6 mode encap segs 1 [ … ] dev eth2 …"
  },
  "execution": {
    "status": "EXECUTED", "started_utc": "…", "duration_s": 4.01,
    "source": "client1", "destination_address": "fc00:1000:1213::10",
    "traffic_type": "ICMPv6 echo",
    "packets_sent": 20, "packets_received": 20, "loss_percent": 0.0,
    "exit_code": 0, "errors": []
  },
  "recorded_utc": "…"
}
```

**`results/execution/summary.json`** — the index: topology, number of programs discovered,
outcome totals, an `all_executed` flag, and one row per program pointing at its record. One
file per program plus one index scales to any number of programs without changing shape.

### Execution status values

| Status | Meaning |
|---|---|
| `EXECUTED` | Traffic was sent and replies returned — the program was invoked |
| `NO_RESPONSE` | Traffic was sent, nothing returned |
| `FAILED` | Traffic could not be sent at all |
| `NOT_EXECUTED` | Not attempted — unconfigured policy, unresolvable traffic, or `--skip-execution` |

`NOT_EXECUTED` always carries the reason. The distinction between it and `NO_RESPONSE`
matters: one means the program was never invoked, the other that it was invoked and nothing
came back — and only the second is evidence about the network.

---

## 7. Execution Workflow

```bash
cd scripts/phase2

python3 run.py --list              # Program Definition only — needs no lab
python3 run.py                     # all four steps, every discovered program
python3 run.py --program edge1-BASIC
python3 run.py --skip-execution    # definition + configuration only
python3 run.py --count 50
```

Exit status is `0` when every discovered program executed, `1` otherwise, `2` on a usage or
input error — so the phase can gate an automated run.

`--list` requires no containers, no root and no traffic: Program Definition is a pure
function of Phase 1's artefacts. That the first step is statically checkable is a property of
the design, not a convenience.

---

## 8. Validation Strategy

The phase was validated on four axes.

**Correct discovery on the real environment.** Both declared programs are found, their
endpoints resolved through their own headends, and their uSID paths carried through from
Phase 1.

**Adaptation to an unrelated environment.** A synthetic environment sharing nothing with the
uSID lab — topology named `other-lab`, ten routers named `pe1…pe5`/`core1…core5`, five hosts,
six policies — was discovered correctly **with no source change**. It exercised, in one run:
a different topology name and container prefix; different node and host naming; three times
as many programs; two policies declaring no name, which received positional identifiers
(`pe2-policy1`, `pe4-policy1`); and one program steering a destination matched by no host,
recorded as unexercisable with its reason rather than dropped.

**Determinism.** Repeated runs against identical input produce identical definitions —
program ordering, endpoint selection and path computation are all sorted or otherwise
tie-broken deterministically.

**Failure paths.** Each fails closed with a distinct, actionable message:

| Condition | Behaviour |
|---|---|
| Missing Phase 1 artefact | Names the file and the command that produces it; exit 2 |
| `policies.json` empty | Reports that the environment declares no programs; exit 1 |
| Unknown `--program` id | Lists the discovered identifiers; exit 2 |
| Headend unreachable / policy absent | Program recorded `NOT_EXECUTED`; **no traffic sent**; exit 1 |

The last is the important one. Running the full phase against the synthetic environment —
whose containers do not exist — produced six `NOT_EXECUTED` records with `packets_sent: null`
and a per-program reason. The configuration gate demonstrably prevents the false positive
described in §3.

---

## 9. How the Design Scales to Any Number of Programs

The phase contains no per-program logic. Its shape is:

```text
for every policy declared in collected/policies.json:
    resolve endpoints from the topology
    verify the policy on its headend
    execute it
    write one record
```

Consequently:

| Change to the environment | Change required to Phase 2 |
|---|---|
| A policy is added or removed | None — it appears or disappears on the next run |
| A router or host is renamed | None — names are read, never written |
| Addresses or segment lists change | None |
| The topology grows | None — paths are computed from the collected link list |
| A headend declares several policies | None — each becomes its own program |
| A policy has no name | None — a positional identifier is derived |
| An entirely different lab is used | None — only `--collected-dir` changes |

The output scales in the same way: one record file per program plus one index. Nothing
aggregates into a fixed-width structure that would need widening, and no filename is fixed
other than `summary.json`.

The one genuine limit is honest to state: endpoint resolution requires that the environment
contain a host inside the steered destination and a host reaching it through the headend. A
program steering traffic toward a destination with no host behind it cannot be exercised by
this phase. That is a property of the environment rather than of the implementation, and it
is recorded per program rather than being allowed to fail the run.

---

## 10. Why This Does Not Duplicate Phase 3

Phase 3 already performs packet observation on the same topology, and its traffic generation
and capture are deliberately coupled — the captures must bracket the probe window. The
separation between the phases is therefore drawn by **what is recorded**, not by which
commands are issued.

| | Phase 2 | Phase 3 |
|---|---|---|
| Question | Was the program executed? | What happened to the packets? |
| Instruments | `docker exec`: route inspection, ordinary ping | tcpdump sidecars, pcap parsing |
| Output | Execution records (JSON) | pcaps, reconstructed observations |
| Produces captures | **No** | Yes |
| Decodes headers | **No** | Yes |

Phase 2 contains no `tcpdump`, no `tshark`, no pcap handling and no header decoding, and it
never crafts an SRv6 packet — the probe leaves the source as plain ICMPv6 and is encapsulated
because the network is programmed to encapsulate it. Injecting a pre-built SRv6 packet would
bypass the very thing being executed.

What Phase 2 contributes that did not previously exist is the **execution record**: a
per-program statement that the policy was present as declared and that traffic invoked it,
with counts, duration, status and reasons. Phase 3's manifests describe captures; nothing
before this recorded whether the program itself ran. It also closes a real gap in Phase 1,
whose Stage C SR-TE policy check is skipped because the validator's input does not carry
policies — Phase 2 performs that comparison against `policies.json`, which does.

For reproducibility, the two phases are independent: Phase 2 can be re-run without Phase 3,
and Phase 3 does not consume Phase 2's records. They share only their input, the Phase 1
environment description, which is what keeps them describing the same environment without
coupling them to each other.
