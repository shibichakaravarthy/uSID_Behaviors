# Per-Node Observation (Stage 2 extension)

**What it adds.** Stage 2 observed the network as a *path*: it ran traffic, captured at the
points a journey crosses, and read the kernel state of the SRv6-capable nodes. This extension
adds the missing view — the network as a *set of nodes*. Every router in the topology becomes an
observation point and gets its own folder of evidence.

**What it does not change.** `evidence_package.yaml`, the pcaps and the four `*_Evidence.txt`
files are produced exactly as before. Stage 3 and Stage 4 read the same inputs and reach the same
verdicts. The extension writes only its own text files and is skippable with
`--skip-node-evidence`.

---

## 1. What Stage 2 already collected, and what was missing

| Concern | Before | Now |
| --- | --- | --- |
| Packets on the wire | `evidence_collector.py` — pcaps, DA histogram, SRH shapes per capture point | reused unchanged |
| Kernel forwarding tables | `kernel_collector.py` — FIB, `seg6local` local SIDs, `seg6` policy routes, rules, nexthops, `ip sr` config, `ip -6 route get` | reused unchanged, now also rendered per node |
| Traffic generation | `experiment_runner.py` | reused unchanged |
| Hop model (declared path) | `journey_builder.py` | reused unchanged |
| **Routing daemon state** | **not collected at all** — only `show isis neighbor` in preflight, as pass/fail | **new**: RIB, protocol adjacencies and interfaces, SRv6 locators, SID table, daemon version |
| **Interface counters** | **not collected** | **new**: `ip -s -d link show` bracketing the traffic, differenced |
| **Container resources** | collected by `performance/resource_monitor.py`, but not scoped to a run | **new**: `docker stats` sampled before and after, written into the run |
| **Evidence organised by node** | **did not exist** — evidence is keyed by journey and capture point | **new**: one folder per node |

Three modules were added. Nothing was rewritten, and no collection is performed twice: the local
SID tables, policy routes and address resolutions in `ControlPlane.txt` are the records
`kernel_collector` already produced, and the packet tables in `DataPlane.txt` are the
`CaptureRecord` objects `evidence_collector` already produced. Asking the lab the same question
twice would give two answers that could differ, with no way to say which one the packets were
forwarded under.

---

## 2. The new modules

### `scripts/stage2/node_profile.py` — what each node is

Reads Stage 1's observation plan and the journeys Stage 2 built, and produces one `NodeProfile`
per node: its interfaces, routing protocols, SRv6 capability, locator geometry, declared local
SIDs and policies, its role in each journey, and the capture points on it.

No node name, interface name, behaviour name, SID value, locator or topology size appears in this
file. Everything is read from the plan, which is why a new experiment needs only a new topology
and configuration.

| Function | Purpose |
| --- | --- |
| `lab_profile(plan)` | Experiment-wide facts: mode, encoding, locator block, block/node lengths, carrier capacity, protocols, behaviours in play |
| `carrier_capacity(encoding, block_len, node_len)` | `floor((128 − LBL) / LNFL)` per RFC 9800; `None` for an uncompressed encoding or an unstated geometry |
| `observed_nodes(plan, journeys)` | Every node worth questioning, path nodes first in traffic order |
| `build_node_profiles(plan, journeys)` | One profile per node, joining the declared view with the journey view |

The node set is the union of four sources — nodes the topology calls routers, nodes with a
routing configuration, nodes carrying SRv6 state, and nodes a journey crosses — so a node any one
of them knows about is still observed.

### `scripts/stage2/node_collector.py` — asking each node

Runs the questions each profile justifies. Built on `experiment_runner.run_command`, the
subprocess wrapper the rest of Stage 2 already uses.

| Function | Purpose |
| --- | --- |
| `control_plane_questions(profile)` | The question set for one node, derived from its profile |
| `ask(container, argv)` | One command in one container; never raises |
| `ask_frr(container, cli)` | One command through `vtysh`, detecting the complaints it prints with a zero exit code |
| `parse_interface_stats(text)` | `ip -s -d link show` as one record per interface, columns read by name |
| `counter_delta(before, after, field)` | A difference, or `None` when it cannot be justified |
| `collect_baseline(lab_prefix, profiles)` | Pre-traffic counters and container statistics |
| `collect_node_state(lab_prefix, profiles, baseline)` | Post-traffic counters, statistics, and the control-plane answers |

Two behaviours are worth stating because they are easy to get wrong:

- **`vtysh` exits 0 for a command it did not understand**, printing `% Unknown command` on
  stdout. A build without a given command is a real difference between laboratories, so the reply
  text is inspected and the question is recorded as unanswered rather than as an empty success.
- **Interface counters are cumulative since the container started.** A single reading afterwards
  says what the container has ever forwarded, not what this experiment put across the link. They
  are therefore read once before the traffic and once after, and the difference is what appears
  in the evidence.

### `scripts/stage2/node_exporter.py` — writing the folders

Renders three text files per node using `common.markdown.table` / `bullets` and
`common.documents.write_text`. Text rather than YAML on purpose: nothing downstream reads these
files, so their only audience is a person, and they are written to be quoted directly in a thesis
appendix.

Where a declared value and an observed one both appear, they are placed side by side and left
that way. Forming a verdict from them is Stage 3's work, and each file says so.

### Changes to `scripts/stage2/observer.py`

Roughly thirty lines: build the profiles, take the baseline immediately before traffic, collect
node state immediately after the captures stop, write the folders after the evidence package.
Every call goes through `guarded()`, which logs and continues — the extension may cost a run its
per-node folders, never its primary evidence.

---

## 3. Output structure

```
runs/2026-08-07_003-srv6/
    observation_plan.yaml          Stage 1        ─┐
    preflight.yaml                 Preflight       │  unchanged
    evidence/                      Stage 2         │
        evidence_package.yaml                      │
        pcaps/*.pcap                               │
        {Packet,SRv6,Kernel,Capture_Metadata}_Evidence.txt
    verification_report.yaml       Stage 3         │
    network_program_profile.yaml   Stage 4         │
    characterization_report.md                    ─┘
    edge1/                                        ─┐
        ControlPlane.txt                           │
        DataPlane.txt                              │  new
        Resource.txt                               │
    R1/ … R9/ firewall/ ids1/ ce1/ ce2/ edge4/    ─┘
```

Run with `./run.sh` as before. Options on `scripts/stage2/observer.py`:
`--nodes-dir DIR` (default: beside the evidence directory) and `--skip-node-evidence`.

---

## 4. Collected metrics

### 4.1 Control plane → `ControlPlane.txt`

| # | Metric | Why it matters for SRv6 uSID | Collected with | Where |
| --- | --- | --- | --- | --- |
| C1 | Declared programme: protocols, SRv6 capability, locator prefix, block/node length, behaviour | The locator geometry is the premise of every compression claim. `lblen 32 / nflen 16` is what makes six uSIDs fit in one address | observation plan (no lab read) | every node |
| C2 | Declared local SIDs and policies | The instruction set this node was *meant* to hold, against which the kernel table below is read | observation plan | every node |
| C3 | Routing daemon version and build | uSID behaviour depends on the FRR SRv6 support level; the result must be pinned to a build | `vtysh -c "show version"` | every FRR node |
| C4 | Full IPv6 RIB | Explains *why* the rewritten destination address leaves by a particular interface. Without it, forwarding is observed but unexplained | `vtysh -c "show ipv6 route"` | every FRR node |
| C5 | RIB size by source | The control-plane state cost of the addressing scheme — the state half of the SRv6-vs-uSID comparison | `vtysh -c "show ipv6 route summary"` | every FRR node |
| C6 | Protocol adjacencies | Adjacency is the precondition for locator flooding. A locator that is configured but not advertised produces exactly this evidence | `vtysh -c "show <proto> neighbor"` | every node running that protocol |
| C7 | Protocol interfaces and summary | Circuit types, levels, metrics and PDU counters behind the adjacency | `vtysh -c "show <proto> interface"`, `"show <proto> summary"` | as above |
| C8 | Routes learned from each protocol | Separates IGP-distributed locators from locally configured ones — the difference between a routed SRv6 domain and a set of static tunnels | `vtysh -c "show ipv6 route <proto>"` | as above |
| C9 | SRv6 locators | The locator as the daemon holds it: prefix, id, status. Compared against C1 it shows whether the declaration was accepted | `vtysh -c "show segment-routing srv6 locator"` | SRv6 nodes |
| C10 | SRv6 manager parameters | Encapsulation source address and formatting parameters — explains the outer source address in every capture | `vtysh -c "show segment-routing srv6 manager"` | SRv6 nodes |
| C11 | SRv6 SID table | Each SID the daemon owns, its behaviour and its owner. Compared against C12 it shows control plane and data plane agreeing | `vtysh -c "show segment-routing srv6 sid"` | SRv6 nodes |
| C12 | Kernel local SIDs (`seg6local`) | The instruction as the *forwarding* plane holds it: `action`, `flavors next-csid`, `lblen`, `nflen`. This is the mechanism of the uSID shift | reused from `kernel_collector` | SRv6 nodes |
| C13 | Kernel SRv6 policy routes (`seg6 encap`) | The headend's steering instruction — which traffic enters the program, with which segment list | reused from `kernel_collector` | headends |
| C14 | SRv6 kernel configuration | `ip -6 sr tunsrc` / `hmac`; HMAC presence changes SRH size and processing cost | reused from `kernel_collector` | SRv6 nodes |
| C15 | Policy routing rules and nexthop objects | Whether steering is destination- or policy-based; whether an ECMP group makes the observed path one of several | reused from `kernel_collector` | SRv6 nodes |
| C16 | Address resolution (`ip -6 route get`) | The path this node *would* choose for each address the journey carries — independent confirmation of the data-plane path from the forwarding table alone | reused from `kernel_collector` | instrumented nodes |
| C17 | Audit of questions asked | Lets an absent observation be told apart from one never requested — the same distinction Stage 3 makes between `INCOMPLETE` and `FAIL` | recorded by the collector | every node |

The protocol commands in C6–C8 are spelled from the protocol names the plan records, so a
laboratory running a different IGP asks about that IGP without the code changing. A protocol
whose command spelling differs is recorded as unanswered rather than guessed at.

### 4.2 Data plane → `DataPlane.txt`

| # | Metric | Why it matters for SRv6 uSID | Collected with | Where |
| --- | --- | --- | --- | --- |
| D1 | Declared part in each journey: hop index, role, behaviour, DA in/out, active SID in/out, next node | The prediction the observed packets below are read against, without opening another file | reused from `journey_builder` | path nodes |
| D2 | Capture points, files and packet counts | Which interfaces were watched here and whether a file came back | reused from `evidence_collector` | instrumented nodes |
| D3 | Observed destination addresses per interface | **In a compressed encoding the DA is the program counter.** One address in, a different one out, is the observation that a behaviour executed | reused from `evidence_collector` | instrumented nodes |
| D4 | Observed SRH: presence, type, Segments Left, Last Entry, segment list, next header | **The clearest single contrast between the encodings.** Classic SRv6 decrements Segments Left per endpoint; uSID leaves it constant and shifts the DA instead | reused from `evidence_collector` | instrumented nodes |
| D5 | Interface counter deltas: RX/TX packets and bytes, errors, dropped | The denominator. A capture shows what arrived; counters show what was offered and what was lost. Without them "5 of 5 replies" is a statement about the ping, not the network | `ip -s -d link show` before and after | every node |
| D6 | Cumulative interface totals and MTU | Reference values, and the MTU that encapsulation overhead consumes | as above | every node |

A row in D4 with `SRH: no` is a packet that carried no routing header at that point — which is
what an exposed packet after a decapsulation looks like, and is a finding in its own right.

### 4.3 Resource → `Resource.txt`

| # | Metric | Why it matters for SRv6 uSID | Collected with | Where |
| --- | --- | --- | --- | --- |
| R1 | CPU percentage, before and after | Whether uSID's simpler per-hop operation (a DA rewrite) costs less than SRH processing. The expected effect in software forwarding is small; stating that in advance is good methodology | `docker stats --no-stream` | every node |
| R2 | Memory used, limit, percentage | The control-plane state cost of C5 and C11, in bytes | as above | every node |
| R3 | Process count, block I/O, Docker network I/O | Container-level context | as above | every node |
| R4 | Observation window, and RX/TX bytes and bit/s per interface | Network utilisation attributable to this run rather than to the container's lifetime | interface counter deltas ÷ window | every node |
| R5 | Stated measurement limits | Keeps the header-size results (which generalise) apart from the CPU and latency results (which do not — this is emulated software forwarding) | written into the file | every node |

Two limits are stated in the file itself because they are easy to misread: the CPU and memory
figures are **single samples**, not a time series over the traffic; and Docker's network I/O
covers the container's Docker-managed interface only, not the laboratory's point-to-point links —
those are D5.

---

## 5. Example output

From `runs/2026-08-07_003-srv6/R1/DataPlane.txt`, a transit node in the **uncompressed** SRv6
lab. Note the empty active-SID columns and the Segments Left decrement — the framework reports
what the encoding actually does, rather than assuming uSID:

```
==============================================================================
R1 - Data Plane Observation
==============================================================================
Node                : R1
Roles in this run   : transit
Journeys            : OBS-001, OBS-002
Mode                : srv6
SID encoding        : uncompressed

------------------------------------------------------------------------------
1. Declared part in each journey
------------------------------------------------------------------------------
| Journey | Hop | Role    | Behaviour | DA in         | DA out              | Active SID in | Active SID out | Next node |
| OBS-001 | 2/5 | transit | End.X     | fcbb:2000:1:: | fcbb:2000:7::       | -             | -              | R7        |
| OBS-002 | 4/5 | transit | End.X     | fcbb:2000:1:: | fcbb:2000:11:100::  | -             | -              | edge1     |

An empty active-SID column means the encoding carries no compressed SID
in the destination address; the segment list travels in the SRH instead.

------------------------------------------------------------------------------
4. Observed segment routing headers
------------------------------------------------------------------------------
| Interface | Destination address | SRH | Type | Segments left | Last entry | Segment list                                                        | Packets |
| eth1      | fcbb:2000:1::       | yes | 4    | 3             | 3          | fcbb:2000:10:100::, fcbb:2000:8::, fcbb:2000:7::, fcbb:2000:1::     | 5       |
| eth4      | fcbb:2000:7::       | yes | 4    | 2             | 3          | fcbb:2000:10:100::, fcbb:2000:8::, fcbb:2000:7::, fcbb:2000:1::     | 5       |

------------------------------------------------------------------------------
5. Interface packet counters over the observation window
------------------------------------------------------------------------------
| Interface | State | RX packets | RX bytes | TX packets | TX bytes | RX errors | RX dropped | TX dropped |
| eth1      | UP    | 12         | 30508    | 8          | 29590    | 0         | 0          | 0          |
| eth4      | UP    | 7          | 29006    | 22         | 42254    | 0         | 0          | 0          |
```

The same node in the uSID lab produces the same table with `Active SID in/out` populated and
`Segments left` constant — the contrast between the two files is a thesis figure in itself.

From `runs/2026-08-07_003-srv6/edge1/ControlPlane.txt`:

```
------------------------------------------------------------------------------
1. Declared programme for this node
------------------------------------------------------------------------------
  Configuration source      : configs/SRv6/edge1.conf
  Routing protocols         : isis
  SRv6 capable              : yes
  Locator prefix            : fcbb:2000:11::/48

Declared SRv6 policies (from the observation plan)
| Policy   | Steers                  | Mode  | Segment list                                                      | Interface |
| Explicit | fc00:1000:1213::10/128  | encap | fcbb:2000:1::, fcbb:2000:7::, fcbb:2000:8::, fcbb:2000:10:100::   | eth2      |

------------------------------------------------------------------------------
5. SRv6 control plane
------------------------------------------------------------------------------
Locators
Command: vtysh -c 'show segment-routing srv6 locator'

    Locator:
    Name                 ID      Prefix                   Status
    -------------------- ------- ------------------------ -------
    loc11                      1 fcbb:2000:11::/48        Up

------------------------------------------------------------------------------
6. Kernel forwarding state
------------------------------------------------------------------------------
Kernel local SIDs (seg6local routes - the behaviours this node executes)
| Prefix                 | Action  | Flavors | Device | Next hop            |
| fcbb:2000:11:100::     | End.DX6 | -       | eth1   | fc00:1000:c111::2   |
```

A node no journey reaches still gets a folder, and says so:

```
------------------------------------------------------------------------------
1. Declared part in each journey
------------------------------------------------------------------------------
  No journey in this run traverses this node.
  It is questioned anyway: state that was installed but never exercised
  is a different observation from state that was never installed.
```

---

## 6. How it adapts to a different experiment

Nothing in the three modules names a router, an interface, a behaviour, a policy, a SID or a
locator. The discovery was checked against all three labs in this repository:

| Lab | Mode | Encoding | Block / node length | Carrier capacity | Questions per SRv6 node |
| --- | --- | --- | --- | --- | --- |
| `topology/uSID.yml` | `usid` | NEXT-CSID | 32 / 16 | 6 | 10 |
| `topology/SRv6_lab.yml` | `srv6` | uncompressed | 48 / — | none (correctly) | 10 |
| `topology/IPv6 only.yml` | `ipv6` | — | — | none | 7 — the SRv6 block is not asked |

Adding an experiment means adding a topology and its configuration. The plan changes, and with it
the node set, the roles, the locator geometry, the question set and the evidence — without this
code being edited.

---

## 7. Validation performed

| Check | Result |
| --- | --- |
| Syntax | `python3 -m py_compile` on all four changed/new modules — clean |
| Imports | each module imports standalone and in several orders |
| Circular imports | none: `node_profile` → `common` only; `node_collector` → `experiment_runner`; `node_exporter` → `node_collector` + `common`; `observer` → all three |
| Exception handling | every lab command runs with `check=False` and catches `TimeoutExpired`/`OSError`/`SubprocessError`; every step in `observer.py` is wrapped in `guarded()` |
| Existing test suite | 86 → **113 tests, all passing** (27 added in `scripts/tests/test_node_observation.py`, all lab-free) |
| End-to-end run | `./run.sh -t topology/SRv6_lab.yml` against the live lab: 15 node folders, 15/15 nodes reachable, 144/144 questions answered |
| **Stage 3 unaffected** | Stage 2 re-run with `--skip-node-evidence` on the same lab produced **identical Stage 3 verdicts** (`FAIL`, `OBS-002/srh_evolution`) — the extension does not perturb the primary evidence |
| Stage 4 unaffected | re-run standalone from the run's artefacts; wrote `network_program_profile.yaml` and `characterization_report.md` |

The `OBS-002/srh_evolution` FAIL is a genuine property of the laboratory's return-path policy,
present with and without the extension.

One defect was found and fixed by the new tests: `parse_interface_stats` accepted any
non-indented line as an interface, so an error message such as `command not found` became a
phantom interface with no counters. It now requires the `<index>: <name>:` shape `ip` actually
prints.
