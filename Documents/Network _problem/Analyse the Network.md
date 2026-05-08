[[Thesis_Planning]]

# SRv6 Network Analysis Framework (Thesis-Oriented)

## 1. What “Analyzing an SRv6 Network” Means

In the context of an SRv6 + uSID lab environment, network analysis involves evaluating:

### Core Dimensions
1. **Performance**
2. **Correctness (Routing Behavior)**
3. **Scalability / Efficiency**

This aligns with SRv6 design principles:
- Source routing reduces per-flow state in the core
- Paths are encoded in the Segment Routing Header (SRH)
- Trade-off between reduced state and increased header overhead

---

## 2. Step-by-Step Analysis Framework

### Step 1 — Define Measurable Parameters

You must define quantifiable metrics.

#### A. Performance Metrics
- Round Trip Time (RTT) — using ping 
- Throughput — using iperf3 -- data successfully delivered
- End-to-End delay
- Packet loss
- Jitter (delay variation)
- Queue length / buffer usage

#### B. SRv6-Specific Metrics
- SRH size (in bytes)
- Number of segments (SID list length)
- uSID compression efficiency

#### Why this matters
- SRH size grows with segment list length → affects MTU and latency
- uSID reduces overhead and is central to your thesis

---

### Step 2 — Path Correctness Analysis

You must verify that:
> Packets follow the intended SR policy path

#### Methods
- traceroute (basic validation)
- tcpdump / Wireshark (detailed packet inspection)

#### Key SRH Fields to Check
- Segment List
- Segments Left

#### Concept
- SRv6 forwarding uses:
  - Destination Address (active segment)
  - SRH pointer (Segments Left) to move across segments

---

### Step 3 — Scenario Comparison (Critical)

Your thesis should include comparative analysis:

| Scenario | Description |
|----------|------------|
| Normal IPv6 routing | No SRv6 |
| SRv6 without uSID | Full SID list |
| SRv6 with uSID | Compressed segments |

---

### Step 4 — Overhead Analysis

#### Packet Structure Impact

- IPv6 header = 40 bytes
- Each SID = 128 bits = 16 bytes

#### Formula

Total Overhead = 40 + (16 × number_of_SIDs)

#### Example
- 4 SIDs → 40 + 64 = 104 bytes overhead

---

### Step 5 — uSID Efficiency Analysis (Key Thesis Contribution)

#### uSID Characteristics
- Multiple micro-segments packed into a single IPv6 address
- Reduces SRH usage

#### Observations
- Up to 6 uSIDs can fit into one address
- Significant header size reduction

#### Metrics to Analyze
- Header size reduction
- Performance improvement (if any)
- FIB lookup simplification

---

## 3. Identifying Existing Problems

### Problem 1 — No Observable Performance Difference

Observation:
- ping and iperf results appear similar with and without SRv6

Reason:
- Small lab topology
- No congestion
- Short paths

Conclusion:
- SRv6 does not show performance gains in small-scale environments

This is a valid research finding.

---

### Problem 2 — Header Overhead

- SRH introduces additional bytes
- Large SID lists increase packet size
- Risk of fragmentation

---

### Problem 3 — Scalability Issues

Without uSID:
- Long segment lists increase header size
- Not efficient for large-scale deployments

Solution:
- uSID / CSID compression mechanisms

---

### Problem 4 — Debugging Complexity

- Difficult to trace packet path
- Requires packet-level inspection

---

### Problem 5 — Control Plane Complexity

- Manual SR policy configuration
- Requires understanding of:
  - Prefix-SID
  - Adjacency-SID

---

## 4. Recommended Experiments

### Experiment 1 — Path Enforcement
- Force traffic through a non-shortest path
- Measure latency difference

---

### Experiment 2 — Segment Scaling
- Increase number of SIDs
- Measure:
  - RTT
  - Packet size

---

### Experiment 3 — uSID vs Standard SRv6
Compare:
- Header size
- Throughput
- CPU usage (if measurable)

---

### Experiment 4 — MTU Stress Test
- Send large packets
- Observe:
  - Fragmentation
  - Packet drops

---

## 5. Thesis Structure for Analysis Section

### Suggested Section: Network Analysis

1. Methodology  
2. Metrics Used  
3. Experimental Setup  
4. Results  
5. Observations  
6. Identified Problems  
7. Improvements Using uSID  

---

## 6. Key Insight for Thesis Positioning

The objective is not to prove:
> SRv6 improves performance

The objective is to demonstrate:
> Understanding, behavior, limitations, and optimization of SRv6 (especially uSID) in controlled environments

This constitutes valid research work.


**Network Conditions we Created**

| Layer              | What we simulated   |
| ------------------ | ------------------- |
| Delay              | `netem delay`       |
| Jitter             | `0.2ms, 1ms, etc.`  |
| Bandwidth          | `tbf rate`          |
| Packet drops       | `RED queue`         |
| Processing delay   | extra netem         |
| Dynamic congestion | R3 & R7 oscillation |

