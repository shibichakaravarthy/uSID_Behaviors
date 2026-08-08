# Per-Node Observation Framework — Design

**Status:** design only. No implementation in this document.
**Scope:** extends the existing Stage 1–4 spine with a per-node, per-hop evidence layer.
**Read after:** [architecture.md](architecture.md), [data_flow.md](data_flow.md),
[why_observation_and_verification_are_separate.md](why_observation_and_verification_are_separate.md).

---

## 0. Summary of the argument

The repository already observes the network **as a path**: it declares an intended program,
runs traffic, captures at chosen points, and verifies that the observed SID evolution matched
the declared one. What it does not yet do is observe the network **as a set of nodes**. There
is no artefact that answers "what was the complete control-plane, data-plane and resource state
of R7 at the moment this packet crossed it, and how did that differ from R1?"

That per-node dimension is what a Master's thesis on *observation* needs, because the claim
being defended is not "the packet arrived" but "the network executed a program, and here is
each processor's state while it executed its instruction."

This document specifies:

1. what the existing artefacts already prove (§1) and what they cannot (§2);
2. a metric catalogue of 46 metrics across control plane, data plane, and overhead/system,
   each with an identifier that can be cited from the thesis text (§4–§6);
3. the collection workflow, including the phase model that makes measurements comparable (§7);
4. the architecture of the Python tool that performs the collection (§8);
5. the on-disk data model and CSV schemas (§9);
6. the tables and figures the framework produces, and the thesis chapter each supports (§10);
7. threats to validity that the design deliberately handles or deliberately concedes (§11).

---

## 1. What the existing artefacts already provide

Audited from `scripts/` and `runs/2026-08-07_*` on the current branch.

| Artefact | Produced by | Contains | Granularity |
| --- | --- | --- | --- |
| `observation_plan.yaml` | `stage1/info_collector.py` | Declared topology, routers, locators, local SIDs, policies, per-journey expected hop list with `da_in/da_out` and `active_usid_in/out` | Per journey, per hop — **declared** |
| `preflight.yaml` | `setup/preflight.py` | Deployment check, image identity, IS-IS adjacency check, local-SID installation check, policy check, mode classification | Per node — **but pass/fail only** |
| `evidence/evidence_package.yaml` | `stage2/observer.py` | `journeys` (planned path + traffic result), `captures` (per capture point: packet count, DA histogram, distinct SRH shapes), `routing_state` (per node: `seg6local` table, `ip -6 route get` resolutions) | Per capture point and per node — **observed** |
| `evidence/pcaps/*.pcap` | `stage2/evidence_collector.py` | Raw frames per node/interface | Per interface |
| `evidence/{SRv6,Packet,Kernel,Capture_Metadata}_Evidence.txt` | `stage2/evidence_exporter.py` | JSON-Lines flattening of the above | Per packet (SRv6), per node (Kernel) |
| `verification_report.yaml` | `stage3/verifier.py` | Rule verdicts: `path`, `destination_address`, `srh_evolution`, `behaviour_execution`, `observation_coverage`, `evidence_completeness` | Per journey, per rule |
| `network_program_profile.yaml`, `characterization_report.md` | `stage4/main.py` | Behaviour characterisation bounded by Stage 3's verdict | Per journey |
| `performance/{Throughput,Delay}/*` | standalone | iperf3 JSON, ping RTT, PNGs | Per host pair — **no run identity** |
| `performance/resource/resource_<id>.{txt,csv}` | `resource_monitor.py` | Sampled `docker stats`: CPU%, memory, net I/O, block I/O | Per container, time series |
| `runs/<id>/overhead*` | `performance/overhead.py` | SRH bytes and per-packet trace, computed from a run's own evidence | Per packet |

**Two corrections to `architecture.md` §8, confirmed by reading the current source:**

- `overhead.py` is **no longer broken**. It now reads `runs/<id>/observation_plan.yaml` and
  `runs/<id>/evidence/evidence_package.yaml`, resolves pcaps relative to the run, and imports
  `common.usid.active_usid_in_block`. The `phase1/` and `packet_capture` imports are gone.
  It does now depend on **scapy**, which the Stage 2 parser deliberately avoids — that
  inconsistency is addressed in §8.4.
- `resource_monitor.py` and `Throughput.py`/`Delay.py` remain outside the spine and still write
  to shared folders rather than to `runs/<id>/`, so two runs overwrite each other. This is the
  single largest reproducibility defect in the repository today.

**One substantive finding already latent in the evidence, which the framework should surface.**
In `runs/2026-08-07_005-usid/evidence/evidence_package.yaml` every uSID capture shows
`srh_present: true`, `hdr_ext_len: 2`, `last_entry: 0`, `segments_left: 0`, with a single-entry
segment list identical to the destination address. That is a 24-byte SRH carrying exactly the
information the DA already carries — the signature of **non-reduced `H.Encaps`**. A reduced
encapsulation (`H.Encaps.Red`) would omit the SRH entirely when the carrier fits in the DA,
saving 24 bytes per packet on every hop. This is a measurable, defensible thesis result and it
falls directly out of metrics OV-01, OV-05 and DP-04 below.

---

## 2. Gap analysis — what cannot currently be claimed

| # | Gap | Consequence for the thesis |
| --- | --- | --- |
| G1 | **No FRR control-plane state is recorded.** Only `show isis neighbor` in preflight, and only as pass/fail. No locator table, no SID table, no LSDB, no RIB. | Cannot show *how* the control plane produced the forwarding state. The uSID locator is asserted from config, never observed as advertised and received. |
| G2 | **No interface or protocol counters.** No `ip -s link`, no `/proc/net/snmp6`, no `seg6local` counters. | Cannot distinguish "packet was forwarded" from "packet was forwarded and nothing else was dropped." No denominator for loss. |
| G3 | **No Hop Limit, frame length, or ICMP identity per packet.** `evidence_collector.parse_srh` records DA, SRH fields and payload length only. | Cannot correlate the *same* packet across hops (only aggregate DA histograms), cannot measure per-hop latency, cannot measure true frame overhead. |
| G4 | **Resource and performance data are not run-scoped.** | Cannot state "CPU on R7 during OBS-001 was X" — only "CPU on R7 at some time was X." |
| G5 | **No convergence measurement.** | Cannot characterise control-plane cost of the uSID locator, only steady state. |
| G6 | **No per-node summary artefact and no per-hop comparison table.** Evidence is organised by journey and by capture point, never by node. | The thesis has no table that says "here are all 13 routers, and here is what each one held and did." |
| G7 | **No cross-run comparison layer.** `runs/` keeps runs apart but nothing joins them. | SRv6-vs-uSID comparison is done by hand. |

Every metric in §4–§6 exists to close one of G1–G7.

---

## 3. Node inventory and observation roles

The uSID lab (`topology/uSID.yml`) has 22 nodes. Not all deserve the same collection.

| Class | Nodes | Role in observation |
| --- | --- | --- |
| **Headend (encap)** | `edge1` | Executes `H.Encaps`. The only place the carrier is *created*. Full control plane + data plane + overhead. |
| **Transit (uA / End.X)** | `R1`–`R9` | Execute `uA` — shift the carrier, rewrite the DA. Full control plane + data plane + overhead. The core of the thesis. |
| **Service (SFC)** | `firewall`, `ids1` | Execute `End.DX*`/`End.DT*` or act as L3 service hops. Same as transit, plus service-specific state (nftables, Suricata). |
| **Tailend (decap)** | `edge4` | Executes `End.DX6`. The only place the carrier is *consumed*. Full collection, plus inner-packet capture proving decapsulation. |
| **Customer edge** | `ce1`, `ce2` | Boundary of the SRv6 domain. Confirms the domain is opaque to the customer. Reduced collection. |
| **Hosts** | `client1–3`, `webserver`, `cloudserver` | Traffic sources/sinks. Performance metrics only (RTT, throughput). No SRv6 state. |
| **Switches** | `sw1`, `sw2` | L2. Interface counters only. |

**Role assignment must be derived, not hard-coded.** Stage 1 already computes
`observation_point_roles` and per-hop `role` (`encap`/`transit`/`decap`) in the plan. The
collector reads roles from `observation_plan.yaml`, so adding a router to the topology
automatically adds it to collection. Nodes not on any journey path are collected at a reduced
profile — they are the *control group* that proves the program was confined to the intended path.

---

## 4. Control-plane metric catalogue

Notation for each entry: **Represents / Why / Where / How / Output / Evidence value**.
`$C` = container name (`clab-uSID-lab-<node>`). All commands run via `docker exec`.

### CP-01 — Routing daemon identity and build
- **Represents:** FRR version, build flags, enabled daemons.
- **Why:** uSID behaviour depends on FRR's SRv6 support level; the thesis must pin the exact software under observation.
- **Where:** every FRR node.
- **How:** `vtysh -c "show version"`; `cat /etc/frr/daemons`.
- **Output:** version string, daemon on/off list.
- **Evidence value:** environment qualification chapter; makes the result reproducible and bounds its generality.

### CP-02 — Running configuration as accepted by the daemon
- **Represents:** what FRR actually parsed, versus what the `.conf` file declared.
- **Why:** silently rejected lines are the most common cause of a lab that looks configured but is not. Stage 1 reads the *file*; this reads the *daemon*.
- **Where:** every FRR node.
- **How:** `vtysh -c "show running-config"`.
- **Output:** full config text.
- **Evidence value:** closes the gap between declared and admitted state — a distinct claim from "the route is installed."

### CP-03 — SRv6 locator definition and allocation
- **Represents:** locator name, prefix, block length, node length, function length, argument length; SIDs allocated from it.
- **Why:** the locator *is* the uSID block. `lblen 32 / nflen 16` is what makes six uSIDs fit in one 128-bit DA. This metric is the numerical premise of every compression claim in the thesis.
- **Where:** every SRv6 node.
- **How:** `vtysh -c "show segment-routing srv6 locator detail"`; `vtysh -c "show segment-routing srv6 manager"`.
- **Output:** per-locator record: prefix, block/node/func/arg bit lengths, behaviour flavour (`usid-f3216`/`next-csid`), allocated SID count.
- **Evidence value:** lets the thesis state carrier capacity as *observed* (`(128 − 32) / 16 = 6` slots) rather than assumed. Feeds OV-06 directly.

### CP-04 — SRv6 SID table (control plane view)
- **Represents:** each SID FRR owns, its behaviour (`uN`, `uA`, `End.DX6`, …), its owner daemon, its context.
- **Why:** the authoritative statement of what instruction this node is prepared to execute. Compared against CP-08 (kernel view) it proves control-plane→data-plane consistency.
- **Where:** every SRv6 node.
- **How:** `vtysh -c "show segment-routing srv6 sid"` (FRR ≥ 10.1). Fall back to `show segment-routing srv6 locator detail` on older builds; record which was used.
- **Output:** table of SID, behaviour, context, owner.
- **Evidence value:** per-node instruction inventory — the "program listing" for each processor in the network program.

### CP-05 — IS-IS adjacency state and interface parameters
- **Represents:** neighbour system ID, circuit type, adjacency state, hold time, interface metric, MTU.
- **Why:** adjacency is the precondition for locator flooding. An `Up` adjacency with a mismatched MTU produces a path that works for small packets and fails for encapsulated ones — a failure mode uSID makes *less* likely and the thesis should quantify.
- **Where:** every FRR node.
- **How:** `vtysh -c "show isis neighbor detail"`; `vtysh -c "show isis interface detail"`.
- **Output:** per-adjacency record; per-interface metric and MTU.
- **Evidence value:** topology-as-observed versus topology-as-declared; upgrades preflight's pass/fail into recorded state.

### CP-06 — IS-IS link-state database, SRv6 TLVs
- **Represents:** LSPs received, including the SRv6 Locator TLV and End SID sub-TLVs advertised by each node.
- **Why:** **this is the only metric that observes the locator being *distributed*.** It shows that R7 learned R8's locator from IS-IS rather than from local configuration — the difference between a routed SRv6 domain and a set of static tunnels.
- **Where:** every IS-IS node; at minimum every transit node.
- **How:** `vtysh -c "show isis database detail"`.
- **Output:** LSP list with locator prefixes, algorithm, flags, End SID behaviours and their originators.
- **Evidence value:** supports the control-plane chapter's core claim — SRv6 uSID is an IGP-distributed, not statically provisioned, forwarding program. Also gives LSDB size, an input to CP-14.

### CP-07 — IPv6 RIB entries for locator prefixes
- **Represents:** for each remote locator, the best route: protocol, metric, next-hop, egress interface, selected/installed flags.
- **Why:** shows *why* the DA rewritten by `uA` at R1 leaves via a particular interface. Without it, per-hop forwarding is observed but unexplained.
- **Where:** every transit node, for every locator in the domain.
- **How:** `vtysh -c "show ipv6 route <locator-prefix>"` per locator; plus `vtysh -c "show ipv6 route summary"` for RIB size.
- **Output:** per-prefix route record; RIB totals by protocol.
- **Evidence value:** the causal link between control plane and data plane, per hop. Its per-hop diff is a headline table (§10, T3).

### CP-08 — Kernel local SID table (`seg6local`)
- **Represents:** the FIB entries that actually execute behaviours: prefix, `action`, `flavors`, `lblen`, `nflen`, `nh6`, `dev`.
- **Why:** the instruction as the *forwarding* plane holds it. `flavors next-csid` with `lblen 32 nflen 16` is the mechanism of uSID shifting.
- **Where:** every SRv6 node.
- **How:** `ip -6 route show table all` (already implemented in `stage2/kernel_collector.py`).
- **Output:** parsed local-SID table, one record per SID. *Already collected — retain the existing parser.*
- **Evidence value:** paired with CP-04 it proves control plane and data plane agree; a mismatch is itself a publishable finding.

### CP-09 — SRv6 steering policy / encapsulation routes
- **Represents:** routes with `encap seg6 mode encap segs <list>` — the headend's steering instruction.
- **Why:** defines which traffic enters the program and with which carrier. The one place the SID list is chosen.
- **Where:** headend (`edge1`), any node performing `H.Encaps`.
- **How:** `ip -6 route show table all`, filtered on `encap seg6`.
- **Output:** per-policy record: match prefix, mode, segment list, dev. *Already collected.*
- **Evidence value:** the "source code" of the network program; Stage 3 compares the observed DA against it.

### CP-10 — Policy routing rules
- **Represents:** `ip -6 rule` priorities, selectors, table actions.
- **Why:** determines whether steering is destination-based or policy-based; changes the interpretation of *why* a packet was encapsulated.
- **Where:** headend and any node with multiple tables.
- **How:** `ip -6 rule show`.
- **Output:** ordered rule list. *Already collected.*
- **Evidence value:** completeness of the steering explanation.

### CP-11 — Nexthop groups
- **Represents:** kernel nexthop objects and groups referenced by routes.
- **Why:** ECMP over nexthop groups makes per-packet paths non-deterministic; the thesis must either observe a single-member group or account for the variance.
- **Where:** every transit node.
- **How:** `ip nexthop show` (note: no `-6` filter — the existing collector already handles this).
- **Output:** nexthop id → gateway/dev, group membership and weights. *Already collected.*
- **Evidence value:** justifies or qualifies the claim that the observed path is *the* path.

### CP-12 — SRv6 tunnel source and HMAC policy
- **Represents:** `ip -6 sr tunsrc` (source address applied to encapsulated packets) and configured HMAC keys.
- **Why:** explains the outer source address seen in every capture; HMAC presence changes SRH size and processing cost.
- **Where:** headend; any encapsulating node.
- **How:** `ip -6 sr tunsrc show`; `ip -6 sr hmac show`.
- **Output:** address; HMAC key table. *Already collected.*
- **Evidence value:** completes the outer-header explanation; documents that HMAC overhead is excluded from OV measurements.

### CP-13 — SRv6 kernel enablement per interface
- **Represents:** `seg6_enabled`, `seg6_require_hmac`, `forwarding` sysctls, actual values inside the container.
- **Why:** declared in `topology/uSID.yml` but never observed. A container that failed to apply `seg6_enabled` silently drops SRH packets on ingress — indistinguishable from a routing failure without this metric.
- **Where:** every SRv6 node, every interface.
- **How:** `sysctl -a | grep -E 'seg6|forwarding'` or read `/proc/sys/net/ipv6/conf/*/seg6_enabled`.
- **Output:** per-interface enablement matrix.
- **Evidence value:** environment qualification; converts a class of confusing failures into a named, checkable precondition.

### CP-14 — Control-plane scale counters
- **Represents:** RIB entry count by protocol, LSDB LSP count, number of local SIDs, FRR memory by daemon.
- **Why:** the *state cost* of the addressing scheme. A central uSID claim is that compression reduces state; this measures state.
- **Where:** every FRR node.
- **How:** `vtysh -c "show ipv6 route summary"`; `vtysh -c "show isis database"` (count); `vtysh -c "show memory"`.
- **Output:** integer counters and byte totals per daemon.
- **Evidence value:** the control-plane half of the SRv6-vs-uSID comparison, complementing the data-plane half (OV-05).

### CP-15 — Route resolution for journey addresses
- **Represents:** `ip -6 route get` for each address the journey will use, resolved at each node.
- **Why:** predicts the egress interface before traffic runs; when it disagrees with the observed capture, the disagreement is the finding.
- **Where:** every node on the path.
- **How:** `ip -6 route get <addr>` per journey address. *Already collected.*
- **Output:** resolution record with via/dev/proto/src. *Already collected.*
- **Evidence value:** independent confirmation of the data-plane path from the forwarding table alone.

### CP-16 — Convergence time after a link event
- **Represents:** elapsed time from interface down/up to reinstalled locator route and restored forwarding.
- **Why:** the only *dynamic* control-plane metric. Distinguishes a lab that merely works from one whose behaviour under change has been characterised.
- **Where:** transit nodes adjacent to and downstream of the perturbed link.
- **How:** timestamped loop of `ip -6 route show <locator>` and `vtysh -c "show isis neighbor"` at ≤100 ms while `ip link set ethX down/up` is issued; cross-checked against loss in a concurrent ping stream.
- **Output:** time series → time-to-withdraw, time-to-reinstall, packets lost.
- **Evidence value:** an optional but high-value chapter; makes the thesis a characterisation rather than a demonstration. **Recommended as a distinct experiment class, not part of the default run.**

---

## 5. Data-plane metric catalogue

Capture points are per **node and interface**. Stage 2 already opens tcpdump sidecars on every
interface of every node on a journey path; these metrics are mostly extensions to what the
existing parser extracts, not new capture machinery.

### DP-01 — Packet capture per interface
- **Represents:** raw frames at each node/interface.
- **Why:** the ground truth from which every other data-plane metric is derived; independently re-analysable years later.
- **Where:** every interface of every path node, plus one off-path control interface.
- **How:** `docker exec -d $C tcpdump -i <if> -w /tmp/<node>_<if>.pcap -s 0 -U ip6`, started before traffic, stopped after; copied out with `docker cp`. *Already implemented.*
- **Output:** `pcaps/<node>_<if>.pcap`. *Already produced.*
- **Evidence value:** the primary evidence artefact. Everything else is a derived view.

### DP-02 — Destination address per packet per capture point
- **Represents:** the outer IPv6 DA as seen entering and leaving each node.
- **Why:** in uSID the DA **is** the program counter. Its change across a node is the observable proof that an instruction executed.
- **Where:** every path node, ingress and egress interface.
- **How:** existing PCAP parser (`evidence_collector.read_ipv6_packet`).
- **Output:** DA per packet; DA histogram per capture point. *Already produced.*
- **Evidence value:** the central data-plane evidence of the thesis.

### DP-03 — Active uSID and carrier progression
- **Represents:** the leading uSID extracted from the DA, and the shifted remainder.
- **Why:** decodes the DA into the instruction actually being executed at this hop and the ones still pending.
- **Where:** every path node.
- **How:** `common/usid.py` (`active_usid_in_block`, `shift_carrier`, `walk_carrier`) applied to DP-02, using the block/node lengths observed in CP-03.
- **Output:** `active_usid_in`, `active_usid_out`, remaining carrier, slot index. *Already produced for the plan; needs to be produced for observed packets uniformly.*
- **Evidence value:** turns hex addresses into a readable execution trace — the figure most readers will remember.

### DP-04 — SRH presence, type, length
- **Represents:** whether an SRH is present, its routing type, and `Hdr Ext Len`.
- **Why:** presence/absence is the fundamental structural difference between classic SRv6 and uSID. In this lab it also exposes the `H.Encaps` vs `H.Encaps.Red` distinction identified in §1.
- **Where:** every path node.
- **How:** existing `parse_srh`.
- **Output:** boolean, type (4), `hdr_ext_len`, derived `srh_bytes = (hdr_ext_len + 1) × 8`. *Already produced.*
- **Evidence value:** direct input to OV-01/OV-05; the single strongest visual contrast between the two modes.

### DP-05 — Segments Left evolution
- **Represents:** the SRH `Segments Left` field at each hop.
- **Why:** in classic SRv6 it decrements once per segment endpoint — a monotonic, checkable invariant. In uSID it stays constant (0 here) while the DA changes instead. **The contrast between "SL decrements" and "DA shifts" is the clearest single-sentence statement of what compression changed.**
- **Where:** every path node, both modes.
- **How:** existing `parse_srh`.
- **Output:** integer per packet. *Already produced.*
- **Evidence value:** the SRv6-vs-uSID comparison table (§10, T6) is built on DP-05 against DP-03.

### DP-06 — Segment list and Last Entry
- **Represents:** the full SID list carried in the SRH and its index bound.
- **Why:** in classic SRv6 its length drives overhead linearly; in uSID it is either absent or a single redundant carrier.
- **Where:** every path node.
- **How:** existing `parse_srh`.
- **Output:** ordered segment list, `last_entry`. *Already produced.*
- **Evidence value:** the `N` in the analytic overhead model `8 + 16N`.

### DP-07 — SRH flags and tag
- **Represents:** SRH flag byte and tag field.
- **Why:** completeness of the header record; non-zero values would indicate O-bit/OAM or HMAC TLVs affecting size.
- **Where:** every path node.
- **How:** existing `parse_srh`.
- **Output:** integers. *Already produced.*
- **Evidence value:** lets the thesis state that overhead was measured with no optional TLVs present.

### DP-08 — Next Header and encapsulation type
- **Represents:** the protocol following the outer header — 41 (IPv6-in-IPv6), 43 (routing), 58 (ICMPv6), 4 (IPv4-in-IPv6).
- **Why:** distinguishes `H.Encaps` (outer IPv6 + inner IPv6) from `H.Insert`; identifies exactly where the inner packet begins, which is required for OV-04.
- **Where:** every path node; decisive at headend and tailend.
- **How:** existing parser, walking the extension-header chain.
- **Output:** header chain, e.g. `IPv6 → SRH → IPv6 → ICMPv6`. *Partly produced (`srh_next_header`); should be recorded as a full chain.*
- **Evidence value:** proves encapsulation rather than header insertion — an RFC 8986 conformance statement.

### DP-09 — Hop Limit at each capture point  🆕
- **Represents:** the outer IPv6 Hop Limit, and separately the inner packet's.
- **Why:** **outer HL decrements at every IPv6 router; inner HL decrements only at endpoints.** Their divergence is direct evidence that the transit routers routed on the outer header and never inspected the payload — i.e. that the SRv6 domain is transparent to the customer packet. It is also the cheapest way to detect a hop the capture plan missed: a HL gap of 2 between adjacent capture points means an uninstrumented device forwarded the packet.
- **Where:** every path node, both interfaces.
- **How:** extend the existing parser to record byte offset 7 of the IPv6 header; same for the inner header after the chain walk.
- **Output:** `hop_limit_outer`, `hop_limit_inner` per packet.
- **Evidence value:** independent corroboration of the hop count derived from DA evolution, from a completely different field. Two independent measurements agreeing is a much stronger claim than one.

### DP-10 — Frame length and payload length  🆕
- **Represents:** total captured frame bytes; IPv6 `Payload Length`.
- **Why:** the measured basis for all overhead arithmetic. Currently `payload_length` is parsed but frame length is not recorded per packet.
- **Where:** every capture point.
- **How:** PCAP per-record `orig_len` (not `caplen`); IPv6 header bytes 4–5.
- **Output:** `frame_len`, `payload_len` per packet.
- **Evidence value:** OV-01 through OV-04 depend on it; also proves no truncation occurred (`caplen == orig_len`).

### DP-11 — Packet identity for cross-node correlation  🆕
- **Represents:** a key that identifies the *same* packet at different capture points — ICMPv6 echo identifier + sequence number, or IPv6 flow label, or a hash of the inner payload.
- **Why:** **this is the enabling metric for per-hop analysis.** Today captures are compared as aggregate DA histograms. With a correlation key, one row per packet per hop can be joined into a single trace, which is what makes per-hop latency (SY-05), per-hop overhead delta (OV-03) and per-hop DA evolution (DP-03) *per-packet* rather than *per-population*.
- **Where:** every capture point.
- **How:** extend the parser to walk to the inner ICMPv6 header and read `identifier`/`sequence`; for TCP/UDP traffic, use (inner src, inner dst, ports, IPv6 flow label). Fall back to a SHA-1 of the inner packet's first 64 bytes.
- **Output:** `flow_key`, `packet_key` per packet.
- **Evidence value:** upgrades every per-hop claim from statistical to per-packet. Directly closes gap G3.

### DP-12 — Capture timestamp  🆕 (recorded, but must be used)
- **Represents:** the PCAP record timestamp at each capture point.
- **Why:** with DP-11 it yields per-hop transit time. **Critically: all Containerlab nodes share one host kernel, so timestamps taken in different network namespaces come from the same clock source.** No NTP synchronisation is required and no clock-skew correction is needed — an advantage of the emulated environment that a physical testbed does not have, and which should be stated explicitly in the methodology chapter.
- **Where:** every capture point.
- **How:** PCAP record header, µs or ns resolution depending on magic number (existing parser already distinguishes them).
- **Output:** `t_capture` epoch float.
- **Evidence value:** per-hop latency (SY-05) and event ordering.

### DP-13 — Interface packet and byte counters  🆕
- **Represents:** per-interface RX/TX packets, bytes, errors, dropped, overruns.
- **Why:** the denominator. A capture shows what arrived; counters show what was *offered* and what was lost. Without them, "5 of 5 replies received" is a statement about the ping, not about the network.
- **Where:** every interface of every node.
- **How:** `ip -s -d link show` before and after traffic; delta.
- **Output:** per-interface counter delta over the traffic window.
- **Evidence value:** loss accounting per hop; detects silent drops that the path verification would otherwise attribute to a capture gap.

### DP-14 — `seg6local` per-SID counters  🆕
- **Represents:** packets and bytes processed by each local SID.
- **Why:** the *most direct possible* evidence that a behaviour executed. Not "a packet with this DA was seen near this node" but "this node's End/uA entry processed N packets."
- **Where:** every SRv6 node.
- **How:** requires the `count` attribute on the `seg6local` route (Linux ≥ 5.16, iproute2 ≥ 5.16): add `count` to the `ip -6 route add ... action ...` lines in `deployment/usid/*.sh`, then read with `ip -s -6 route show table all`. Record kernel version (CP-01) to document availability.
- **Output:** per-SID `packets`, `bytes` delta over the traffic window.
- **Evidence value:** **the strongest single piece of behaviour-execution evidence in the whole framework.** Stage 3's `behaviour_execution` rule currently infers execution from DA change; DP-14 lets it be observed at the executing entity. *This requires a one-line change per SID in the deployment scripts — a deliberate, documented recommendation.*

### DP-15 — IPv6 protocol error counters  🆕
- **Represents:** `Ip6InHdrErrors`, `Ip6InAddrErrors`, `Ip6InTruncatedPkts`, `Ip6OutNoRoutes`, `Ip6InTooBigErrors`, `Icmp6InParmProblems`, `Icmp6InTimeExcds`.
- **Why:** names the failure. `Ip6InAddrErrors` rising at R7 means R7 had no route for the rewritten DA — a control-plane failure. `Ip6InHdrErrors` means the SRH was malformed. Without these, both present identically as "no packet at the next capture point."
- **Where:** every node.
- **How:** `cat /proc/net/snmp6` (preferred, complete) or `nstat -az`; before/after delta.
- **Output:** counter delta table.
- **Evidence value:** turns negative results into diagnosable findings — essential for a thesis that will inevitably have some.

### DP-16 — ICMPv6 error packets on the wire
- **Represents:** Time Exceeded, Destination Unreachable, Parameter Problem, Packet Too Big frames.
- **Why:** the network's own account of what went wrong, with the offending packet quoted inside.
- **Where:** all capture points (the existing `ip6` capture filter already includes them).
- **How:** classify by ICMPv6 type in the existing parser.
- **Output:** count and decode per capture point.
- **Evidence value:** MTU and TTL findings; corroborates DP-15.

### DP-17 — Decapsulated inner traffic at the tailend
- **Represents:** frames on `edge4`'s customer-facing interface, which must carry **no** SRH and the original inner DA.
- **Why:** the terminal proof that `End.DX6` executed. Everything upstream shows the carrier being consumed; only this shows the original packet emerging intact.
- **Where:** `edge4` egress interface toward the destination; symmetric point at `edge1`.
- **How:** existing capture; assert `srh_present == false` and DA equals the journey's inner destination.
- **Output:** capture record. *Already captured; needs to be surfaced as a named check.*
- **Evidence value:** end-to-end transparency claim; also gives the inner reference size for OV-04.

### DP-18 — Off-path negative control
- **Represents:** captures on a node **not** on the intended path.
- **Why:** proves the program was confined. Observing the packet where it should be is weaker evidence than also observing its absence where it should not be.
- **Where:** at least one transit router not on the journey path (e.g. `R5` for a path through R1→R7→R8).
- **How:** same capture mechanism, node selected by the plan's path complement.
- **Output:** expected packet count 0.
- **Evidence value:** experimental control. Rare in networking theses; a genuine methodological strength.

---

## 6. Overhead, resource and performance metric catalogue

### OV-01 — SRH bytes on the wire
- **Represents:** `(hdr_ext_len + 1) × 8` when SRH present, else 0.
- **Why:** the direct cost of segment routing per packet per hop.
- **Where:** every capture point.
- **How:** derived from DP-04.
- **Output:** integer bytes per packet per hop.
- **Evidence value:** the primary overhead figure; already computed by `overhead.py` and should be moved into the standard pipeline.

### OV-02 — Outer IPv6 header bytes
- **Represents:** 40 bytes fixed for the encapsulating header.
- **Why:** in `H.Encaps` the outer header is unavoidable cost, independent of the number of segments. Separating it from OV-01 shows that uSID reduces the *variable* part, not the fixed part — an honest framing the thesis should adopt.
- **Where:** headend onward.
- **How:** constant, confirmed by the parsed header chain (DP-08).
- **Output:** 40.
- **Evidence value:** prevents overstating the compression benefit.

### OV-03 — Total encapsulation overhead per hop
- **Represents:** `frame_len(encapsulated) − frame_len(inner)` = OV-01 + OV-02.
- **Why:** the number a network operator cares about.
- **Where:** every path node, contrasted against DP-17's inner frame.
- **How:** DP-10 arithmetic across capture points joined on DP-11.
- **Output:** bytes per packet per hop.
- **Evidence value:** headline quantitative result; per-hop constancy is itself a finding (uSID overhead does not grow along the path, whereas an SRH-based path carries its full segment list to the end).

### OV-04 — Overhead ratio
- **Represents:** OV-03 ÷ inner packet size, as a percentage.
- **Why:** absolute bytes are meaningless without a payload reference; the ratio is what changes the engineering conclusion (severe for 64-byte VoIP, negligible for 1400-byte bulk).
- **Where:** derived.
- **How:** run the same journey at several inner payload sizes (`ping -s 56 / 512 / 1372`).
- **Output:** ratio curve over payload size.
- **Evidence value:** turns one number into a figure with an argument (§10, F3).

### OV-05 — uSID compression gain
- **Represents:** bytes saved relative to a classic SRv6 SRH encoding the same path: `saving = (8 + 16N) − observed_srh_bytes`, where `N` = hop count from the plan.
- **Why:** **the central quantitative claim of the thesis.** For the five-hop `OBS-001` path: classic SRv6 needs `8 + 16×4 = 72` bytes of SRH; uSID as currently deployed uses 24 (non-reduced), and 0 with `H.Encaps.Red` — a 67 % or 100 % reduction respectively.
- **Where:** derived per journey; ideally corroborated by running the *same* topology and journey in `topology/SRv6_lab.yml` and measuring both.
- **How:** measure both modes; compare measured against the analytic model.
- **Output:** bytes saved, percentage, and measured-vs-model agreement.
- **Evidence value:** the result the thesis is named after. Measuring both modes on the same topology rather than comparing to a formula is what makes it experimental rather than arithmetic.

### OV-06 — Carrier occupancy
- **Represents:** uSIDs present in the carrier ÷ available slots (`(128 − lblen) / nflen`, = 6 here), per hop.
- **Why:** quantifies headroom. It also establishes the boundary condition: at more than 6 uSIDs the carrier no longer fits and an SRH reappears, restoring linear overhead. Showing where the benefit *stops* is more convincing than showing only where it holds.
- **Where:** every path node.
- **How:** count non-`END_OF_CARRIER` slots in the DA using CP-03's lengths.
- **Output:** occupancy per hop, 0–6.
- **Evidence value:** scope and limits of the compression claim (§10, F4).

### OV-07 — MTU and effective payload
- **Represents:** interface MTU per link; largest inner packet that traverses without fragmentation.
- **Why:** encapsulation overhead consumes MTU; the effective customer MTU is the operationally meaningful consequence.
- **Where:** every interface; validated end to end.
- **How:** `ip link show` for MTU; binary search with `ping -M do -s <n>`.
- **Output:** MTU table; measured maximum unfragmented inner payload; comparison against `MTU − OV-03`.
- **Evidence value:** links the byte-level result to an operational limit — good thesis discussion material.

### OV-08 — Fragmentation and Packet Too Big events
- **Represents:** fragment headers observed; ICMPv6 PTB messages.
- **Why:** the observable failure mode when OV-07 is exceeded.
- **Where:** all capture points.
- **How:** DP-08 header chain (next header 44) and DP-16.
- **Output:** counts.
- **Evidence value:** empirical confirmation of the OV-07 boundary.

### SY-01 — Per-container CPU
- **Represents:** CPU percentage per container, sampled, aligned to the traffic window.
- **Why:** tests whether uSID's simpler per-hop operation (DA rewrite) costs less than SRH processing (SL decrement + segment-list read). Expected effect is small in software forwarding — **stating an expected-null result in advance is good methodology**, and finding one is a legitimate result.
- **Where:** every node.
- **How:** `resource_monitor.py` (already exists and is well built); must be scoped to `runs/<id>/`.
- **Output:** time series + window statistics (mean, p95, max).
- **Evidence value:** resource chapter; must be reported with the caveat that emulated software forwarding is not evidence about hardware ASICs.

### SY-02 — Per-container memory
- **Represents:** working-set memory per container; per-daemon RSS.
- **Why:** the control-plane state cost of CP-14, in bytes.
- **Where:** every FRR node.
- **How:** `resource_monitor.py`; plus `vtysh -c "show memory"` and `ps -o rss,comm` inside the container.
- **Output:** MB per container and per daemon.
- **Evidence value:** state-cost comparison between modes.

### SY-03 — Container network I/O
- **Represents:** aggregate RX/TX bytes and packets per container.
- **Why:** cross-check on DP-13 from an independent source (cgroup vs. netdev).
- **Where:** every node.
- **How:** `docker stats` (already collected).
- **Output:** byte/packet totals.
- **Evidence value:** measurement corroboration; two independent counters agreeing strengthens the loss accounting.

### SY-04 — FRR daemon CPU by task
- **Represents:** per-thread/event CPU time inside FRR.
- **Why:** attributes control-plane cost to IS-IS versus zebra versus the SRv6 manager — far more informative than whole-container CPU.
- **Where:** FRR nodes, especially during CP-16 convergence tests.
- **How:** `vtysh -c "show event cpu"` (FRR ≥ 9.1; `show thread cpu` on older builds — record which).
- **Output:** per-task CPU time and invocation counts.
- **Evidence value:** explains *why* convergence took as long as it did.

### SY-05 — Latency: end-to-end and per-hop
- **Represents:** end-to-end RTT; and per-hop transit time from DP-11 + DP-12.
- **Why:** end-to-end RTT is what `Delay.py` measures today. **Per-hop transit time is new and is the more interesting result**, because it localises delay to a node and lets encapsulation, transit and decapsulation costs be separated.
- **Where:** hosts (end-to-end); every consecutive capture-point pair (per-hop).
- **How:** `ping -c N -i <interval>` for RTT; timestamp differencing on the joined per-packet trace for per-hop.
- **Output:** RTT distribution (min/mean/p50/p95/max/stddev); per-hop Δt distribution.
- **Evidence value:** decomposes end-to-end latency into a per-hop budget — a figure with genuine explanatory power (§10, F5). **Caveat to state: the measurement includes tcpdump's own capture path and container scheduling jitter, so per-hop values are upper bounds and should be reported as distributions, never as single means.**

### SY-06 — Throughput
- **Represents:** achieved TCP/UDP goodput across the SRv6 path.
- **Why:** overhead's effect on useful capacity; the practical consequence of OV-04.
- **Where:** host pairs across the domain.
- **How:** `Throughput.py` / iperf3 with fixed duration and parallelism; must be scoped to `runs/<id>/` and parameterised rather than hard-coded to uSID hosts.
- **Output:** Mbit/s, retransmits, per-interval series.
- **Evidence value:** performance chapter; only comparable across modes if the same host pair, duration and link shaping are used.

### SY-07 — Loss and jitter
- **Represents:** packet loss percentage and delay variation.
- **Why:** required to state whether a throughput or latency difference is meaningful or noise.
- **Where:** end to end; per hop via DP-13.
- **How:** ping statistics; iperf3 UDP mode; interface counter deltas.
- **Output:** loss %, jitter ms.
- **Evidence value:** the error bars. A comparison reported without them is not a result.

### SY-08 — Host environment
- **Represents:** host kernel version, CPU model, core count, load average, Docker and Containerlab versions, container CPU/memory limits.
- **Why:** every performance number is conditional on it. `topology/uSID.yml` pins `cpu: 0.5, memory: 256Mi` per node — that limit is part of the result.
- **Where:** the host, once per run.
- **How:** `common/environment.py` (already implemented for preflight).
- **Output:** environment block in the run manifest.
- **Evidence value:** reproducibility; the first thing an examiner will ask for.

---

## 7. Collection workflow

### 7.1 Phase model

Measurements are only comparable if taken at defined points relative to the traffic. Five phases:

| Phase | Name | When | Collects | Rationale |
| --- | --- | --- | --- | --- |
| **P0** | Environment | Once per run, before anything | SY-08, CP-01 | Pins the software and hardware the result is conditional on |
| **P1** | Steady-state control plane | After convergence, before traffic | CP-02…CP-15 | The forwarding program as it stands *before* being exercised; this is the "declared vs. installed" comparison point |
| **P2** | Counter baseline | Immediately before traffic | DP-13, DP-14, DP-15, SY-03 (absolute reads) | Baseline for every delta; must be as close to traffic start as possible |
| **P3** | Traffic window | During traffic | DP-01 (captures), SY-01/02/03 (sampling), SY-05/06/07 | The only phase requiring concurrency |
| **P4** | Counter delta + post-state | Immediately after traffic | DP-13/14/15, SY-03 (second read), CP-08/CP-15 re-read | Deltas attributable to the traffic; re-read of forwarding state proves it did not change mid-experiment |

**Ordering constraints that must be enforced:**

- Captures start in P3 **before** traffic and stop **after** — Stage 2 already does this.
- P2 and P4 counter reads must bracket traffic as tightly as possible; any control-plane
  collection between them contaminates the delta. Therefore **all of P1 happens before P2**,
  never interleaved.
- P1 collection is read-only and parallelisable across nodes. P2/P4 must be as near-simultaneous
  across nodes as possible — issue them concurrently, and record each read's own timestamp so
  skew is measurable rather than assumed.
- Re-reading CP-08 in P4 and finding it unchanged is a *positive result*: it establishes that the
  observed data-plane behaviour is attributable to the state recorded in P1.

### 7.2 Repetition and statistical validity

- **Repetitions:** each journey runs `R ≥ 5` times per experiment; each run gets its own
  experiment ID. Report distributions, never single values, for every SY metric.
- **Warm-up:** discard the first repetition (neighbour discovery, route cache population, ARP/ND).
  State this explicitly in the methodology.
- **Randomised ordering:** when comparing SRv6 and uSID, alternate modes rather than running all
  of one then all of the other, so host-level drift does not align with the independent variable.
- **Payload sweep:** OV-04 and OV-07 require the same journey at ≥3 inner sizes.
- **Idle control:** one experiment with no traffic, to establish the baseline for SY-01/SY-02.

### 7.3 Failure handling

A collector failing must never abort the run and must never be silently omitted.
Every collector produces a record with an explicit status:

`ok` · `unsupported` (command absent on this image/kernel — e.g. DP-14 below Linux 5.16) ·
`timeout` · `error` (with stderr retained) · `not_applicable` (role does not have this metric).

`unsupported` and `not_applicable` are **not** failures and must be distinguished from `error` in
every summary. This mirrors the repository's existing and correct decision to separate
`INCOMPLETE` from `FAIL` — absence of evidence and evidence of absence are different claims, and
the framework must not conflate them.

---

## 8. Architecture of the Python tool

### 8.1 Where it sits

```
topology + configs + deployment + Dockerfile
        ▼
Stage 1   info_collector.py        → observation_plan.yaml
        ▼
Preflight preflight.py             → preflight.yaml
        ▼
Stage 2   observer.py              → evidence_package.yaml, pcaps/, *_Evidence.txt
   ├────▶ nodeobs/                 → nodes/<node>/…, tables/*.csv     ◀── NEW
        ▼
Stage 3   verifier.py              → verification_report.yaml
        ▼
Stage 4   main.py                  → network_program_profile.yaml, characterization_report.md
        ▼
   ├────▶ analysis/                → tables/*.csv, figures/*.png       ◀── NEW
```

Two new packages, each obeying the spine's existing contract — **every arrow is a file**:

- **`scripts/nodeobs/`** — collection. Runs during Stage 2's window, writes per-node evidence.
  Reaches no verdict, exactly as Stage 2 does not.
- **`scripts/analysis/`** — derivation. Reads a run directory (or several), writes tables and
  figures. Requires no laboratory, so every table in the thesis can be regenerated from the
  archived evidence years later.

**Design rule inherited from the existing framework and to be preserved:** `nodeobs` never
interprets and never compares against expectation. Comparison of observed against declared stays
in Stage 3. `analysis` derives and presents; where it must state a verdict it cites Stage 3's.

### 8.2 Module design (`scripts/nodeobs/`)

| Module | Responsibility | Inputs | Outputs |
| --- | --- | --- | --- |
| `inventory.py` | Build the node inventory: name → container, interfaces, links, role, capability flags | `topology/*.yml`, `topology/clab-*/topology-data.json`, `observation_plan.yaml` | `NodeInventory` |
| `registry.py` | The metric catalogue as data: one `Collector` descriptor per metric in §4–§6 | `collectors.yaml` | `Registry` |
| `transport.py` | Execute one command in one container with timeout, retry, and full stdout/stderr/rc capture | inventory | `CommandResult` |
| `scheduler.py` | Run collectors by phase, with a thread pool bounded by node count; enforce P0–P4 ordering | registry, inventory | `CollectionResult` |
| `parsers/` | One pure function per output format: raw text → records. No I/O, no subprocess | raw text | typed records |
| `capability.py` | Probe each node once for optional features (kernel version, iproute2 version, FRR command availability); mark collectors `unsupported` rather than failing them | node | capability map |
| `store.py` | Write raw and parsed artefacts into `runs/<id>/nodes/…` with a manifest | results | files |
| `cli.py` | `python -m nodeobs --run-dir runs/<id> --phase P1` | — | exit code |

**Collector descriptors are data, not code.** Each metric becomes an entry like:

```yaml
- id: CP-03
  layer: control_plane
  name: srv6_locator
  phase: [P1]
  roles: [headend, transit, tailend, service]
  transport: vtysh
  command: "show segment-routing srv6 locator detail"
  parser: srv6_locator
  requires: {frr_min: "8.1"}
  raw_file: "srv6_locator.txt"
```

This matters for three reasons: adding a metric requires no new code path; the catalogue in this
document and the catalogue the tool executes are the same artefact and cannot drift; and the
descriptor file itself is citable evidence in the thesis of exactly what was collected.

**Parsers are pure functions with golden fixtures.** Each parser gets a directory of real captured
outputs and expected records under `tests/fixtures/nodeobs/`. This follows the existing
`test_srh_evolution.py` pattern (mutate real evidence, assert the rule reacts) and means parser
correctness is testable without a running lab — preserving the property that 79 of the
repository's tests need no laboratory.

**Transport isolation.** Every command goes through `transport.py`. Consequences: a single place
to enforce timeouts; a single place to record the exact argv (so the thesis can state precisely
what was executed); and a mock transport that replays fixtures, making the whole scheduler
testable offline.

### 8.3 Module design (`scripts/analysis/`)

| Module | Responsibility |
| --- | --- |
| `load.py` | Read one or more run directories into dataframes. Tolerant of missing files; records what was missing rather than raising |
| `correlate.py` | Join per-packet observations across capture points on DP-11's key → the **packet trace table**, the framework's central derived artefact |
| `hops.py` | Collapse the packet trace into the per-hop table: one row per (journey, hop, node) with in/out DA, uSID, SL, SRH bytes, frame length, hop limit, Δt |
| `overhead.py` | OV-01…OV-08. **Absorbs the existing `performance/overhead.py`**, dropping its scapy dependency in favour of the Stage 2 parser |
| `resources.py` | Align SY-01…SY-04 series to each journey's traffic window; compute window statistics |
| `summaries.py` | Per-node summary and per-path summary documents |
| `compare.py` | Cross-run and cross-mode comparison: SRv6 vs uSID, payload sweep, repetition aggregation |
| `tables.py` | Emit CSV + Markdown for every table in §10 |
| `figures.py` | Emit PNG/SVG for every figure in §10 |
| `cli.py` | `python -m analysis --runs runs/<id> [runs/<id2> …] --out runs/<id>/analysis` |

### 8.4 Consolidation decisions

These reduce the framework rather than growing it, and should be part of the same work:

1. **One packet parser.** `stage2/evidence_collector.py`'s hand-written parser is the single
   source of truth. `performance/overhead.py`'s scapy path is removed and it becomes
   `analysis/overhead.py` reading Stage 2's records. Two parsers that can disagree about SRH size
   is the same hazard `common/usid.py` was created to eliminate for uSID arithmetic.
2. **Extend the parser once**, to add DP-09 (hop limit), DP-10 (frame length), DP-11 (correlation
   key), DP-12 (timestamp, already available), and the full DP-08 header chain. These are five
   fields in an existing struct walk, and they unlock the entire per-hop analysis layer.
3. **Run-scope the performance tools.** `resource_monitor.py`, `Throughput.py`, `Delay.py` take a
   `--run-dir` and write into `runs/<id>/`. This alone closes gap G4 and is the highest
   value-per-effort change in the list.
4. **Move `analysis/` output into the run directory**, so a run directory remains the complete,
   self-contained unit of reproducibility the repository already committed to.
5. **Add `count` to `seg6local` routes** in `deployment/usid/*.sh` and `deployment/srv6_bash/*.sh`
   to enable DP-14. One keyword per SID, gated on kernel ≥ 5.16.

### 8.5 Concurrency and measurement disturbance

The framework measures a system it also perturbs. This must be designed for, not discovered.

- **Observer effect on CPU.** `docker exec` costs CPU on the node being measured. Therefore: no
  control-plane collection during P3; SY-01 sampling uses the Docker stats **stream** (one host-side
  connection per container, no exec) rather than repeated `docker exec`.
- **tcpdump cost.** Capturing on every interface of every node is itself load. The idle control
  experiment (§7.2) must be run *with captures active*, so the capture cost is inside the baseline.
- **Bounded parallelism.** P1 fan-out is limited to a configurable worker count (default: host core
  count) so collection does not itself become the CPU event being measured.
- **Every record carries its own timestamp**, so the skew across a fan-out is measurable and can be
  reported rather than assumed negligible.

---

## 9. Data model and storage

### 9.1 Run directory layout

Extends the existing `runs/<id>/` structure; nothing existing moves.

```
runs/2026-08-07_005-usid/
  manifest.yaml                     ← run identity, environment, tool versions, git commit
  preflight.yaml                    ─┐
  observation_plan.yaml              │ existing
  evidence/                          │
    evidence_package.yaml            │
    pcaps/*.pcap                     │
    {SRv6,Packet,Kernel,Capture_Metadata}_Evidence.txt
  verification_report.yaml           │
  network_program_profile.yaml       │
  characterization_report.md        ─┘
  nodes/                            ← NEW
    R7/
      manifest.yaml                 status of every collector for this node
      raw/
        P1/srv6_locator.txt         verbatim stdout, never edited
        P1/isis_database.txt
        P2/link_stats.txt
        P4/link_stats.txt
      parsed/
        srv6_locator.json
        link_stats_delta.json
    edge1/…
  performance/                      ← NEW (run-scoped)
    resource.csv
    throughput.json
    delay.txt
  analysis/                         ← NEW
    tables/*.csv
    tables/*.md
    figures/*.png
```

**Raw output is never edited and never discarded.** Parsers are versioned and re-runnable against
the raw text. If a parser is found wrong after the fact, the affected tables are regenerated
without re-running the laboratory — which is the entire point of separating collection from
derivation, and is what makes the archived runs usable for the duration of the thesis.

### 9.2 Experiment identity

`manifest.yaml` carries: experiment ID (`YYYY-MM-DD_NNN-<mode>`, matching the existing `run.sh`
scheme), UTC start/end, mode (`usid`/`srv6`/`ipv6`), topology file and its SHA-256, git commit and
dirty flag, repetition index and group ID, host environment (SY-08), image digest, tool versions,
and the collector-registry version. Two runs are comparable if and only if their manifests differ
only in the intended independent variable — and the framework can check that mechanically.

### 9.3 Core CSV schemas

Five tables carry the analysis. All are long-format (one observation per row) so they load
directly into pandas, R, or a spreadsheet.

**`packet_trace.csv`** — one row per packet per capture point. The atomic table.

```
experiment_id, repetition, journey_id, packet_key, node, interface, direction,
t_capture, frame_len, ipv6_plen, src, dst, hop_limit_outer,
srh_present, srh_type, srh_bytes, segments_left, last_entry, segment_list,
srh_flags, srh_tag, next_header_chain, active_usid, carrier_remaining,
carrier_occupancy, inner_src, inner_dst, inner_hop_limit, icmp_id, icmp_seq
```

**`hop_evolution.csv`** — one row per packet per hop. Derived by joining `packet_trace` on
`packet_key` across the ingress and egress capture points of each node. **This is the table the
thesis's central argument rests on.**

```
experiment_id, journey_id, hop_index, node, role,
behaviour_declared, behaviour_observed,
if_in, if_out, t_in, t_out, transit_us,
da_in, da_out, active_usid_in, active_usid_out,
sl_in, sl_out, srh_bytes_in, srh_bytes_out,
frame_len_in, frame_len_out, hop_limit_in, hop_limit_out,
carrier_occupancy_in, carrier_occupancy_out,
overhead_bytes, packets_matched
```

**`control_plane.csv`** — one row per node per control-plane fact.

```
experiment_id, phase, node, metric_id, metric_name, key, value, unit, status, collected_at
```

A long/EAV shape rather than one wide table, because control-plane facts are heterogeneous
(a locator, an adjacency, a counter). It pivots to whatever shape a given table needs, and adding
a metric never changes the schema.

**`counters.csv`** — one row per node per interface per counter, with baseline and delta.

```
experiment_id, journey_id, node, interface, counter_name, value_p2, value_p4, delta, status
```

**`resources.csv`** — time series aligned to journeys.

```
experiment_id, journey_id, t, node, cpu_pct, mem_used_mb, mem_pct,
net_rx_bytes, net_tx_bytes, in_traffic_window
```

Plus `sid_table.csv` (CP-04/CP-08 joined, control-plane vs kernel view per SID),
`overhead_summary.csv` (per journey per payload size), and `run_index.csv` (one row per run,
for cross-run comparison).

---

## 10. Outputs and their thesis role

### Tables

| ID | Table | Content | Thesis chapter |
| --- | --- | --- | --- |
| **T1** | Node inventory and roles | Every node, container, interfaces, role, collection profile, collector success rate | Methodology — what was observed and what was not |
| **T2** | Per-node control-plane summary | One row per node: locator, block/node lengths, local SID count, adjacency count, RIB size, LSDB size, policies | Control plane — the per-node state table the framework currently lacks (closes G6) |
| **T3** | SID consistency matrix | Per SID: declared (Stage 1) · FRR (CP-04) · kernel (CP-08) · executed (DP-14) | Verification — four independent views of one instruction. Disagreement in any column is a finding |
| **T4** | Per-hop execution table | From `hop_evolution.csv`: node, behaviour, DA in/out, active uSID in/out, SL, SRH bytes, frame length, hop limit, transit time | **The central table of the thesis** |
| **T5** | Per-hop overhead table | SRH bytes, outer header bytes, total overhead, overhead ratio, carrier occupancy, at each hop | Overhead analysis |
| **T6** | SRv6 vs uSID comparison | Same topology, same journey, both modes: SRH bytes, SL behaviour, DA behaviour, total overhead, RTT, throughput, CPU, RIB size | **The comparative result the thesis is named after** |
| **T7** | Counter and loss accounting | Per hop: offered, forwarded, dropped, errors by type | Verification — the denominator for every path claim |
| **T8** | Resource summary | Per node: mean/p95/max CPU and memory inside the traffic window, versus idle control | Resource impact |
| **T9** | Collection completeness | Per collector per node: ok / unsupported / error / not_applicable | Methodology — states the limits of the evidence honestly |

### Figures

| ID | Figure | Form | Shows |
| --- | --- | --- | --- |
| **F1** | Execution ladder | Horizontal hop axis; DA and active uSID annotated at each node; carrier slots drawn as boxes with the consumed slot shaded | The network program executing. `performance/Execution graph.py` already does a version of this from Stage 3 — extend it to draw carrier slots |
| **F2** | Overhead by hop | Stacked bars per hop: outer IPv6 (40 B) + SRH bytes; uSID and SRv6 side by side | Overhead is constant along a uSID path and constant-but-larger along an SRv6 one |
| **F3** | Overhead ratio vs payload size | Line, one series per mode, log-x | Where the compression benefit matters and where it is negligible |
| **F4** | Overhead vs segment count | Measured points over the analytic curves `8 + 16N` (SRv6) and the uSID step function that jumps when the carrier overflows at 6 | Model validation *and* the boundary where the benefit ends |
| **F5** | Per-hop latency decomposition | Box plots per hop, ordered along the path | Where time is spent; separates encap, transit and decap cost |
| **F6** | Control-plane state by node | Grouped bars: RIB entries, LSDB LSPs, local SIDs, FRR memory, per node, per mode | Control-plane state cost |
| **F7** | CPU during the traffic window | Small multiples, one panel per node, traffic window shaded, idle baseline dashed | Resource impact attributable to the traffic, not to the run |
| **F8** | Topology with the observed path | Graph layout; path edges highlighted; capture points marked; off-path control node marked | Orientation figure, and it makes the negative control (DP-18) visible |
| **F9** | Convergence timeline | Event timeline: link down → adjacency down → route withdrawn → route reinstalled → forwarding restored, with the loss window shaded | CP-16, if that experiment class is run |

**All figures are generated from the CSVs, never from live state.** The thesis figures and the
thesis tables therefore come from the same numbers by construction, and both are regenerable from
the archived run directories.

---

## 11. Threats to validity

Stating these in the thesis is a strength, not a concession. Each is either handled by the design
or explicitly conceded.

| Threat | Status | Treatment |
| --- | --- | --- |
| Emulated software forwarding is not hardware forwarding | **Conceded** | CPU and latency results characterise Linux/FRR SRv6 processing, not ASIC behaviour. Header-size results (OV-01…OV-06) are protocol properties and *do* generalise — the thesis must keep these two claims apart |
| Capture affects timing | **Handled** | Idle control runs with captures active; per-hop times reported as distributions and as upper bounds (SY-05) |
| Cross-node clock comparison | **Handled** | All containers share one host kernel clock, so pcap timestamps are directly comparable without NTP. Stated explicitly as an advantage of the emulated environment (DP-12) |
| Container CPU limits (`cpu: 0.5`) distort resource results | **Handled** | Limits recorded in the manifest and reported as a condition of every SY result |
| A missing capture point could hide a hop | **Handled** | Hop Limit gap analysis (DP-09) detects uninstrumented forwarders independently of the capture plan |
| Aggregate DA histograms cannot prove *which* packet took the path | **Handled** | Per-packet correlation (DP-11) replaces population comparison with per-packet tracing |
| Single-run results | **Handled** | R ≥ 5 repetitions, warm-up discarded, distributions reported (§7.2) |
| Behaviour execution inferred rather than observed | **Handled** | DP-14 `seg6local` counters observe execution at the executing entity; T3 cross-checks four independent views |
| Path could be non-deterministic under ECMP | **Handled** | CP-11 records nexthop group membership; single-member groups permit the determinism claim, multi-member groups require it be qualified |
| Comparing SRv6 and uSID across different topologies | **Handled** | T6 requires the same topology, journey, host pair and payload; the manifest comparison check (§9.2) enforces it mechanically |
| Framework bugs producing wrong evidence | **Partly handled** | Pure parsers with golden fixtures; raw output retained so any table can be recomputed. Residual risk is conceded |

---

## 12. Implementation order

Sequenced by evidence unlocked per unit of effort, not by architectural tidiness.

| Step | Work | Unlocks | Effort |
| --- | --- | --- | --- |
| 1 | Extend the Stage 2 packet parser with DP-09/10/11/12 and the full DP-08 chain | The entire per-hop analysis layer (T4, T5, F2, F5) | Small |
| 2 | Run-scope `resource_monitor.py`, `Throughput.py`, `Delay.py` into `runs/<id>/` | G4; SY-01…SY-07 become citable per experiment | Small |
| 3 | `nodeobs` skeleton: inventory, transport, registry, store; implement CP-01…CP-07 and CP-13 | G1; T2, T3, F6 | Medium |
| 4 | `analysis/correlate.py` + `hops.py` + `tables.py` → `packet_trace.csv`, `hop_evolution.csv` | **T4 — the central table** | Medium |
| 5 | Counter collectors DP-13/15 and `counters.csv` | G2; T7 loss accounting | Small |
| 6 | Absorb `performance/overhead.py` into `analysis/`, drop scapy | T5, F2, F3, F4; removes the second packet parser | Small |
| 7 | Add `count` to `seg6local` routes; DP-14 | T3's fourth column — execution observed at the executing node | Small |
| 8 | `compare.py` + cross-run index | **T6 — the SRv6 vs uSID result** | Medium |
| 9 | `figures.py` | F1…F8 | Medium |
| 10 | CP-16 convergence experiment class | F9; the dynamic-behaviour chapter | Medium |
| 11 | DP-18 off-path negative control | Experimental control | Small |

Steps 1, 2 and 4 alone produce the thesis's central table and close three of the seven gaps.
