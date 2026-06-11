[[Problem Analyzing Methods in Network]]


many simulators:

- model bandwidth,
- queues,
- propagation delay,

but often **ignore processing delay inside routers**. And that missing detail can make simulations unrealistic — especially under congestion.

main idea is:

> Add realistic router processing delay into the simulation and calibrate the simulator against a real testbed.

The paper says:

> If you want realistic network simulation results, especially for End-to-End delay, you must model router processing delay correctly.


|Delay Type|Meaning|
|---|---|
|Transmission delay|time to put bits on wire|
|Propagation delay|signal travel time|
|Queueing delay|waiting in queue|
|Processing delay|router internal processing time|
> Simulators usually simplify or ignore processing delay.

But modern routers:

- reading headers,
- routing lookup,
- QoS classification,
- filtering,
- checksum validation,
- encryption,
- forwarding decisions.

so processing delay is no longer negligible.

# The Most Important Concept

The paper revolves around:

# End-to-End Delay

They define it as:

D_total=D_trans+D_prop+D_proc+D_queue

Meaning total delay is:

- transmission
- propagation
- processing
- queueing

Most simulators already model:

- transmission,
- propagation,
- queues,

but not:

- realistic processing delay.

That’s the missing piece.


Linux forwarding inside containers:

- is extremely fast,
- has minimal hardware limitations,
- does not behave like real Cisco routers.

So:

your SRv6 forwarding latency may be unrealistically low.

especially under load.


Low load:

everything looked realistic.

High load:

simulation diverged from reality.

This is extremely important for you.

**Packet Size Matters A LOT**

> Larger packets create larger processing delay.

This is important for your SRv6 work because:

- SRH adds header overhead,
- encapsulation increases packet size,
- MTU effects appear,
- forwarding cost increases.

We should test:

- 64-byte packets,
- 300-byte packets,
- 1500-byte packets.
SRv6 overhead affects different packet sizes differently.

This would make your evaluation much stronger.


We could:

- measure RTT,
- queue delay,
- throughput,
- jitter,
- loss,

under:

- no impairment,
- light congestion,
- heavy congestion.

Then tune:

- RED thresholds,
- TBF rate,
- NETEM delay,
- queue limits.

until behavior becomes believable.

That is basically what this paper did.