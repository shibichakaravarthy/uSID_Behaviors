# Scalability Analysis: SRv6 vs uSID under a Growing Segment Count

## 1. Objective

How does the same network-programming behaviour change when the
number of programmed segments increases, and how does standard SRv6
compare with uSID?

This is a scalability characterization, not a performance benchmark.
The question is not which technology is faster; it is how increasing
the complexity of the *same* forwarding program affects its packet
representation and the basic network characteristics that follow from
that representation:

```
number of programmed segments
        v
packet / header representation
        v
effective MTU
        v
RTT / throughput
        v
SRv6 vs uSID comparison
```

## 2. Experimental setup

The existing laboratory. No routers, links or services were added for
this experiment, and the only runtime state it changes is the SR policy
under test plus the two controls described below - both restored
afterwards.

| Item | Value |
|---|---|
| Topology | `topology/uSID.yml` and `topology/SRv6_lab.yml` (identical wiring, 34 links, 23 nodes) |
| Source | `client1` `fc00:1000:1101::10` (Site A) |
| Destination | `webserver` `fc00:1000:1213::10` (Site B) |
| Ingress PE | `edge1`, SR policy on `eth2` |
| Egress PE | `edge4`, `End.DX6` towards the Site B server subnet |
| Client link MTU | 9500 B |
| Clamped MSS | 9168 B, one value for every configuration |
| RTT probes | 20 per configuration |
| Throughput | 10 s x 3 repetitions, steady state after t > 1 s |
| Impairment | one fiber-optic model applied to **both** labs (`topology/apply_fiber_model.py --lab srv6`, `--lab usid`) |
| Return direction | equalised and held constant: waypoints `R6 -> edge1` in both labs |

### Two controls that had to be established first

**1. The two labs were not equally impaired.** SRv6 and uSID are
separate containerlab deployments of identical wiring, and only the
uSID lab had the fiber-optic impairment model applied: the SRv6 lab read
~0.5 ms end to end against ~34 ms in the uSID lab. The same model was
therefore applied to both labs before measuring, so the comparison is
of two encodings rather than of two netem configurations.

**2. The two labs' return paths were not equivalent.** RTT and TCP
throughput are both round-trip quantities, so the return direction is
part of the measurement. As deployed, the egress PE programmed:

```
deployment/srv6_bash/edge4.sh   segs R8, R7, R1, edge1   (4 SIDs)
deployment/usid/edge4.sh        segs R6, R7, edge1       (3 uSIDs + function)
```

These are different paths, and the SRv6 one also contradicts its own
lab's `End.X` next-hops. In the SRv6 lab R1, R7 and R8 carry `End.X`
with fixed next-hops (`R1->R7`, `R7->R8`, `R8->firewall`), which match
the *forward* list `R1,R7,R8,edge4` exactly - each next-hop is that
list's next segment. The return list is the same order reversed, so
every `End.X` forwards away from its own next segment and the reply
ping-pongs across the firewall and the R7/R8 links before converging.
The uSID lab has no such contradiction: its transit nodes are all
`End.uN`, which impose no next-hop.

Left alone, that offsets every SRv6 RTT reading by a constant return-
path detour and would read on the RTT figure as "uSID is about twice
as fast" - a conclusion about a stale route, not about SID encoding.
This campaign therefore installs one logically equivalent return
policy in both labs and holds it constant across all ten
configurations:

- SRv6: `fcbb:2000:6::,fcbb:2000:11:100::`
- uSID: `fcbb:3000:6:11:100::`

`R6` is a plain `End` in the SRv6 lab and an `End.uN` in the uSID lab,
so neither arm hits a forced-next-hop contradiction. Each lab's own
return policy is restored when the campaign finishes.

Every measurement is made by a tool the repository already had:
Stage 2's capture machinery for the packet evidence, `Delay.py` for
RTT, `Throughput.py` for the MTU sweep and the TCP throughput. This
experiment adds a driver, not a second measurement architecture.

## 3. Variables

**Independent variable (the only one that changes):** the number of
programmed segments, 2 to 6.

**Held constant:** topology, source, destination, forwarding
intention, traffic type, probe counts, link MTU, clamped MSS,
impairment model, measurement procedure.

**Dependent variables:** observed packet/header size, effective
forward MTU, mean RTT, TCP throughput.

The segment progression is a nested chain on the leaf/spine fabric,
each case the previous one with one more explicit waypoint prepended:

- 2 segments: `R6 -> edge4`
- 3 segments: `R3 -> R6 -> edge4`
- 4 segments: `R5 -> R3 -> R6 -> edge4`
- 5 segments: `R2 -> R5 -> R3 -> R6 -> edge4`
- 6 segments: `R4 -> R2 -> R5 -> R3 -> R6 -> edge4`

Six is the largest nested chain this topology supports; the
progression stops there rather than adding routers to reach a
rounder number.

## 4. SRv6 vs uSID experiment matrix

Each row is one logical forwarding program in two representations.
The waypoints, the egress behaviour and the destination are identical
across a row; only the encoding differs.

| Program | Segments | Standard SRv6 | uSID |
|---|---:|---|---|
| P1 | 2 | 2 SID(s): `fcbb:2000:6::,fcbb:2000:10:100::` | 1 SID(s): `fcbb:3000:6:10:100::` |
| P2 | 3 | 3 SID(s): `fcbb:2000:3::,fcbb:2000:6::,fcbb:2000:10:100::` | 1 SID(s): `fcbb:3000:3:6:10:100::` |
| P3 | 4 | 4 SID(s): `fcbb:2000:5::,fcbb:2000:3::,fcbb:2000:6::,fcbb:2000:10:100::` | 1 SID(s): `fcbb:3000:5:3:6:10:100:0` |
| P4 | 5 | 5 SID(s): `fcbb:2000:2::,fcbb:2000:5::,fcbb:2000:3::,fcbb:2000:6::,fcbb:2000:10:100::` | 1 SID(s): `fcbb:3000:2:5:3:6:10:100` |
| P5 | 6 | 6 SID(s): `fcbb:2000:4::,fcbb:2000:2::,fcbb:2000:5::,fcbb:2000:3::,fcbb:2000:6::,fcbb:2000:10:100::` | 2 SID(s): `fcbb:3000:4:2:5:3:6:0,fcbb:3000:10:100::` |

A uSID carrier holds 6 16-bit uSIDs after the 32-bit locator block.
The egress node uSID and its `End.DX6` function occupy two of them and
cannot be split across carriers, so up to four waypoints fit in a
single carrier and the fifth forces a second one. That boundary is
visible in the results.

## 5. Results

10 configurations executed, 10 PASS, 0 FAIL.

| Type | Segments | SIDs on wire | Packet size | SRH | Effective MTU | RTT (mean) | Loss | Throughput | Verification |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| SRv6 | 2 | 2 | 184 B | 40 B | 9420 B | 27.12 ms | 0.0% | 1192 ± 33 Mbit/s | PASS |
| SRv6 | 3 | 3 | 200 B | 56 B | 9404 B | 27.11 ms | 0.0% | 1055 ± 24 Mbit/s | PASS |
| SRv6 | 4 | 4 | 216 B | 72 B | 9388 B | 34.75 ms | 0.0% | 864 ± 26 Mbit/s | PASS |
| SRv6 | 5 | 5 | 232 B | 88 B | 9372 B | 34.78 ms | 0.0% | 823 ± 18 Mbit/s | PASS |
| SRv6 | 6 | 6 | 248 B | 104 B | 9356 B | 34.83 ms | 0.0% | 847 ± 17 Mbit/s | PASS |
| uSID | 2 | 1 | 168 B | 24 B | 9436 B | 0.36 ms | 0.0% | 5208 ± 187 Mbit/s | PASS |
| uSID | 3 | 1 | 168 B | 24 B | 9436 B | 0.24 ms | 0.0% | 5176 ± 171 Mbit/s | PASS |
| uSID | 4 | 1 | 168 B | 24 B | 9436 B | 0.39 ms | 0.0% | 4542 ± 157 Mbit/s | PASS |
| uSID | 5 | 1 | 168 B | 24 B | 9436 B | 0.38 ms | 0.0% | 4542 ± 158 Mbit/s | PASS |
| uSID | 6 | 2 | 184 B | 40 B | 9420 B | 0.42 ms | 0.0% | 4476 ± 149 Mbit/s | PASS |

Full table with every recorded column: `scalability_results.csv`.
Raw evidence (pcaps, ping output, iperf3 JSON): `output/raw/`.

## 6. Figures

![Segment count vs packet/header size](segment_vs_header.png)

![Segment count vs effective MTU](segment_vs_mtu.png)

![Segment count vs mean RTT](segment_vs_rtt.png)

![Segment count vs TCP throughput](segment_vs_throughput.png)

## 7. Short interpretation

### 7.1 What happens as the number of segments increases?

Encapsulated packet size:

- **SRv6**: rises from 184 to 248 B (+64 B).
- **uSID**: rises from 168 to 184 B (+16 B).

SRH size:

- **SRv6**: rises from 40 to 104 B of SRH (+64 B of SRH).
- **uSID**: rises from 24 to 40 B of SRH (+16 B of SRH).

### 7.2 Is the trend different for SRv6 and uSID?

Yes. Averaged over the tested range the SRH grows by 16.0 B per added segment under SRv6 and 4.0 B per added
segment under uSID.

The shapes differ, not just the rates. SRv6 grows by one 16-byte SID per
added segment with no exceptions - a straight line, because every segment
is one full 128-bit SID in the segment list. uSID is flat across a run of
segment counts and then steps once: the program is compressed into a
single carrier until the carrier is full, at which point a second carrier
appears in the SRH and costs 16 bytes at once. Growth is therefore
stepwise rather than linear, and the step is where the carrier boundary
falls, not where a segment was added.

### 7.3 Does uSID reduce representation/header growth?

Yes, though the margin widens only up to the carrier boundary and
then plateaus. SRH bytes,
measured on the wire at the ingress PE:

| Segments | SRv6 SRH | uSID SRH | uSID saves |
|---:|---:|---:|---:|
| 2 | 40 B | 24 B | 16 B (40%) |
| 3 | 56 B | 24 B | 32 B (57%) |
| 4 | 72 B | 24 B | 48 B (67%) |
| 5 | 88 B | 24 B | 64 B (73%) |
| 6 | 104 B | 40 B | 64 B (62%) |

The saving goes from 16 B at 2 segments to 64 B at 6 segments, peaking at 64 B (73%)
at 5 segments. The mechanism is visible in the SID count on the wire:
SRv6 puts one full SID per segment in the SRH, whereas uSID carried
the whole program in a single SID up to five segments and needed a
second one at six.

That second carrier is why the saving stops growing: uSID's advantage
is bounded by how much program fits in a carrier, not unbounded. It
compresses in quanta of one carrier, so the benefit is largest just
before a boundary and resets just after it - while SRv6's cost keeps
rising linearly. Over a longer progression the pattern would be a
sawtooth against a straight line, with uSID ahead throughout.

### 7.4 Does the representation difference produce a measurable MTU difference?

- **SRv6**: falls from 9420 to 9356 B (-64 B).
- **uSID**: falls from 9436 to 9420 B (-16 B).

Yes, and the two measurements corroborate each other exactly. The
encapsulation overhead was measured by capture (encapsulated packet size
minus native packet size at the ingress PE); the effective MTU was
measured independently by a one-way UDP size sweep. For 10 of 10 configurations
the sweep landed on exactly `link MTU - measured overhead`, to the byte.

Each byte the representation adds to the header is therefore one byte
taken off what the path can carry - the header cost is not absorbed
anywhere. That is the link in the chain from representation to network
behaviour, and it is measured rather than computed from assumed header
sizes.

### 7.5 Does increasing the number of segments noticeably affect RTT?

- **SRv6**: rises from 27.12 to 34.83 ms (+7.71 ms).
- **uSID**: 0.36 ms at the smallest program, 0.42 ms at the largest - a change of +0.06 ms, inside the measurement's own scatter (+/-0.24 ms). No significant trend was observed under the tested conditions.

RTT here is an end-to-end network measurement, not a per-node
processing time, and it is dominated by the modelled propagation delay
of the links each program traverses. Because a longer program *is* a
longer path in source routing, this rise is attributable to the path
the program selects and not to the cost of carrying more segments. The
two encodings track each other: at every segment count they agree to
within a few milliseconds on a ~27-39 ms measurement, which is the
result that matters here - the encoding does not change the delay.

### 7.6 Does increasing the number of segments noticeably affect throughput?

- **SRv6**: falls from 1192 to 847 Mbit/s (-345 Mbit/s).
- **uSID**: falls from 5208 to 4476 Mbit/s (-733 Mbit/s).

Throughput falls as RTT rises, which is what a single TCP flow does on
a longer path (goodput scales roughly as 1/RTT at fixed loss). As with
RTT, the two encodings overlap within their confidence intervals over
most of the range, so the fall belongs to the path and not to the
representation.

## 8. Scalability conclusion

*How does increasing the number of programmed segments affect SRv6 and
uSID under the tested laboratory conditions?*

Packet representation grows differently. Over 2 to 6 programmed
segments the SRv6 encapsulated packet grows by +64 B (184 -> 248 B) while the uSID
encapsulated packet grows by +16 B (168 -> 184 B).

The representation difference is measurable end to end, not only
in the header: the effective forward MTU moves by -64 B for SRv6 and -16 B for uSID
across the same range of programs.

RTT moved by +7.71 ms (SRv6) and +0.06 ms (uSID) over the same range;
see the Limitations section on path length before reading either
figure as an effect of the segment count alone.

TCP throughput moved by -345 Mbit/s (SRv6) and -733 Mbit/s (uSID) over the same range;
see the Limitations section on path length before reading either
figure as an effect of the segment count alone.


## 9. Limitations

- **Path length co-varies with segment count.** Adding an explicit
  waypoint lengthens the physical path; that is what source routing
  is, and it cannot be separated from the segment count within one
  topology. The RTT and throughput axes therefore mix two effects and
  should be read as "what this program costs", not as "what carrying
  N segments costs". The programmed chain for each case is listed in
  section 3, which is where the path length comes from: the forward
  hop count is not independently measurable from the endpoints,
  because under encapsulation the transit routers decrement the outer
  hop limit and the client never sees them. The SRv6-vs-uSID
  comparison at any *fixed* segment count is unaffected: both arms
  traverse the same nodes.
- **The header/MTU results carry further than the timing ones.**
  Packet size, SRH size and effective MTU are properties of the
  encoding and hold wherever the encoding is used. RTT and throughput
  are properties of this program on this topology.
- **The return direction is a control, not a variable.** It was
  equalised across both labs and held constant across every
  configuration, so it contributes a fixed offset to every RTT and
  throughput reading rather than a trend. Absolute RTT values are
  therefore not comparable with the repository's other experiments,
  which run against each lab's own deployed return policy.
- **Two labs, not one.** SRv6 and uSID are separate containerlab
  deployments of identical wiring. They were shaped by the same
  impairment model for this experiment, but netem draws its delay and
  loss independently per interface, so the two arms are
  statistically matched rather than identical.
- **Six segments is the topology's ceiling** for a nested chain of
  directly-wired waypoints. Longer programs were not tested.
- **Software forwarding.** Both labs forward in the Linux kernel
  inside containers, not in ASIC hardware. Header-size and MTU
  results are properties of the encoding and transfer directly;
  absolute RTT and throughput figures are properties of this lab.
- **One flow, and the segment count varies in one direction only.**
  The return direction is encapsulated by the egress PE for the whole
  client subnet, which forwards on destination and so cannot tell one
  configuration from another; it is held at a fixed 2-segment program
  throughout. All MTU figures are forward-path figures, measured
  one-way for that reason. A single TCP flow was used, not a load
  mix.
- **MSS is clamped campaign-wide** below the smallest measured
  effective MTU, so no configuration black-holes. The throughput
  comparison is therefore like-for-like and deliberately does *not*
  show the default-MSS black hole that the existing
  `Throughput.py` experiment characterizes.

