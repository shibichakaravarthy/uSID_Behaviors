[[Tools for testing and Ideas]]

This tool generates the traffic like TCP and UDP. we can analyse the throughput by this tool.

We can use it to learn:

- Maximum bandwidth
- TCP vs UDP behavior
- Packet loss
- Jitter
- Retransmissions
- Congestion effects
- Parallel flow behavior
- Buffer limitations
- MTU effects
- CPU bottlenecks
- Latency impact on throughput
- QoS/shaping effects
- Wi-Fi vs Ethernet differences
- IPv4 vs IPv6 performance


# What is “throughput”?

Think of a highway.

- **Bandwidth** = number of lanes
- **Latency** = road length
- **Throughput** = how many cars actually arrive per second

Even if a road has 8 lanes (10 Gbps link), traffic jams, accidents, TCP control, buffers, or CPU can reduce actual delivered traffic.

`iperf3` measures the **actual delivered rate**.



## Minimal Test

Server:

```
iperf3 -s
```

Client:

```
iperf3 -c fc00:1000:1213::10
```

Example result:

```
[  5]   0.00-10.00 sec  11.2 GBytes  9.62 Gbits/sec
```

Meaning:

|Field|Meaning|
|---|---|
|0.00-10.00|test duration|
|11.2 GBytes|total transferred|
|9.62 Gbits/sec|achieved throughput|


# 1. Single TCP Stream Test

```
iperf3 -c fc00:1000:1213::10
```

## What it teaches

- Real application-like TCP behavior
- Congestion control
- RTT impact
- Window scaling behavior

## Learn from it

If throughput is low:

- latency may be high
- TCP window too small
- packet loss exists
- CPU bottleneck
- shaping/policing active

# 2. Multiple Parallel Streams

```
iperf3 -c fc00:1000:1213::10 -P 10
```

`-P 10` = 10 parallel TCP streams

---

## Why this matters

One TCP stream often cannot fully utilize a fast network.

Imagine:

```
1 truck carrying goods
vs
10 trucks carrying goods
```

Parallel flows fill the pipe better.

---

## What we learn

- Maximum achievable throughput
- TCP fairness
- Flow balancing
- ECMP/LAG behavior
- Router queue performance

# 3. UDP Test

```
iperf3 -c fc00:1000:1213::10 -u -b 1G
```

TCP adapts automatically.

UDP does NOT.

You force the rate.

---

## What UDP reveals

UDP is amazing for discovering:

- packet loss
- jitter
- queue drops
- shaping
- policers
- congestion thresholds

---

Example:

```
Lost/Total Datagrams: 120/100000 (0.12%)Jitter: 0.352 ms
```

---

# Real-life Analogy

TCP:

```
"Can I send faster?""Did packet arrive?""Slow down."
```

UDP:

```
"I DON'T CARE. TAKE ALL PACKETS."
```

UDP exposes the network’s raw behavior.


# 4. Reverse Direction Test

```
iperf3 -c fc00:1000:1213::10 -R
```

Server sends traffic back.

---

## Why useful?

Sometimes download is fast but upload is slow.

This reveals:

- asymmetric routing
- ISP shaping
- bad NIC offload
- duplex mismatch
- Wi-Fi upload problems

---

# 5. Long Duration Stability Test

```
iperf3 -c fc00:1000:1213::10 -t 300
```

Run for 5 minutes.

---

## What this reveals

Short tests can lie.

Long tests reveal:

- thermal throttling
- queue buildup
- memory issues
- CPU saturation
- congestion over time
- packet drops after buffers fill

---

# 6. Small Packet Tests

```
iperf3 -c fc00:1000:1213::10 -l 64
```

`-l` = payload size

---

## Why important?

Networks behave differently for:

- 64-byte packets
- 1500-byte packets
- jumbo frames

Small packets stress:

- PPS (packets per second)
- router CPU
- ASIC forwarding limits

---

# 7. Jumbo Frame Test

MTU 9000 environment:

```
iperf3 -c fc00:1000:1213::10 -M 9000
```

---

## Learn from this

- MTU mismatches
- fragmentation
- NIC efficiency
- data center optimization



# 8. IPv6 Testing

```
iperf3 -c fc00:1::1
```

Useful for:

- SRv6 labs
- IPv6 forwarding
- extension header effects
- IPv6 MTU behavior

---

# 9. Bidirectional Test

```
iperf3 -c 10.0.0.1 --bidir
```

Traffic both ways simultaneously.

---

## Reveals

- full duplex issues
- switch buffer contention
- QoS asymmetry
- contention under load

---

# Understanding Important Metrics

# Throughput

```
9.62 Gbits/sec
```

Actual delivered rate.

---

# Retransmissions (TCP)

```
Retr: 152
```

TCP resent packets.

This usually means:

- packet loss
- congestion
- bad cable
- overloaded switch
- queue drops

High retransmissions = unhealthy network.

---

# Jitter (UDP)

Variation in delay.

Low jitter:

```
0.1 ms
```

Bad jitter:

```
20 ms
```

Important for:

- VoIP
- gaming
- live video

---

# Packet Loss

```
0.5%
```

Even tiny loss can hurt TCP badly.

---

# Bitrate Fluctuation

Per-second output:

```
0-1 sec   9.2 Gbps1-2 sec   7.8 Gbps2-3 sec   9.5 Gbps
```

This reveals:

- congestion
- CPU spikes
- queue instability

---

# Walk One Packet Through the Network

Imagine:

```
iperf3 -c 10.0.0.1 -P 4
```

Process:

```
Application 
  ↓
TCP creates segments
   ↓
Kernel socket buffers
   ↓NIC driver   ↓
Ethernet frames
   ↓
Switch queues
   ↓
Router forwarding
   ↓
Receiver buffers
   ↓
TCP ACK returns
```

If ANY stage is slow:

- throughput drops
- retransmissions rise
- jitter increases

---

# VERY Important Concept:

# Bandwidth Delay Product (BDP)

High latency hurts TCP throughput.

Formula:

$$
BDP = Bandwidth \times RTT
$$

Example:

```
10 Gbps link
100 ms RTT
```

TCP needs HUGE window sizes to fill the pipe.

Otherwise throughput collapses.

This is why:

- local tests get 9 Gbps
- long-distance WAN gets 1 Gbps

even on same bandwidth.

---

# Things You Can Experiment With

|Experiment|What You Learn|
|---|---|
|TCP vs UDP|congestion behavior|
|-P 1 vs -P 20|parallelism|
|Wi-Fi vs Ethernet|wireless overhead|
|IPv4 vs IPv6|stack efficiency|
|MTU 1500 vs 9000|jumbo frame impact|
|RTT increase|TCP collapse|
|RED/TBF/netem|QoS and shaping|
|packet loss injection|TCP sensitivity|
|long-duration tests|stability|
|reverse tests|asymmetric paths|

---

# PERFECT Testing Methodology

This is how professionals test.

---

## Step 1 — Verify clean baseline

```
ping
```

Check:

- RTT
- packet loss

---

## Step 2 — Single TCP flow

```
iperf3 -c SERVER
```

---

## Step 3 — Parallel streams

```
iperf3 -c SERVER -P 10
```

---

## Step 4 — Reverse

```
iperf3 -c SERVER -R
```

---

## Step 5 — UDP stress

```
iperf3 -c SERVER -u -b 1G
```

Increase gradually:

- 1G
- 2G
- 5G

Find where packet loss begins.

That point is VERY important.

---

## Step 6 — Long stability test

```
iperf3 -c SERVER -t 300
```

---

## Step 7 — Capture packets

Use:

- Wireshark
- Termshark
- tcpdump

Now correlate:

- retransmissions
- RTT
- window size
- queue behavior

This is where real networking research starts.

---

# Beginner Mistakes

|Mistake|Why wrong|
|---|---|
|Testing over Wi-Fi|wireless variability|
|Short tests only|hides instability|
|Ignoring CPU usage|CPU can bottleneck|
|Assuming no loss|tiny loss matters|
|Using only TCP|hides raw network behavior|
|Using one stream only|underutilizes fast links|
|Forgetting MTU|fragmentation issues|
|Ignoring RTT|TCP heavily depends on RTT|

---

# One Extremely Important Insight

Throughput problems are often NOT link-speed problems.

Usually they are:

- TCP window issues
- latency
- queues
- packet loss
- CPU bottlenecks
- NIC offload settings
- congestion control algorithms

That’s why iperf3 is so valuable.

It teaches how the network actually behaves under load.