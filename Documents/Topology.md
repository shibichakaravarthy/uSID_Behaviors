[[Thesis_Planning]]

# **Network Topology and Experimental Setup**

The network topology used in this study consists of multiple interconnected components, including client devices, edge routers, core routers, switches, and servers. The architecture follows a layered design to reflect a structured forwarding model.

The topology is organized into the following layers:

- **Ingress layer** – serves as the entry point for incoming traffic
- **Leaf layer (R1, R4)** – performs initial traffic distribution
- **Spine layer (R2, R3, R7)** – represents the core network
- **Exit layer (R6, R8)** – acts as a bottleneck before reaching the destination
- **Egress layer** – delivers traffic to the final destination

This layered approach helps model traffic flow across different stages of the network, allowing controlled experimentation on how packets traverse from source to destination.

---

# **Emulation Environment**

The network environment is implemented using **ContainerLab**, **Docker**, and **FRRouting (FRR)**. These tools enable the creation of a fully virtualized and controllable network.

Docker provides lightweight container-based virtualization, where each container functions as an independent network node. Instead of physical routers, Linux-based containers emulate routing devices.

ContainerLab is used to interconnect these containers and construct the overall topology, including the Segment Routing (SR) domain. Within each container, FRRouting operates as the routing software, offering a command-line interface for configuration and management.

This setup allows flexible deployment, easy modification of topology, and repeatable experiments.

---

# **Initial Network Configuration**

The lab environment has been fully configured with **IPv6 addressing** and the **IS-IS routing protocol**, ensuring full connectivity across all nodes. As a result, any node in the topology can successfully reach any other node, enabling end-to-end communication.

Although the network is functionally complete, it operates under ideal conditions. There are no delays, congestion, packet loss, or processing limitations. Consequently, routing protocols behave unrealistically. For example, when a link failure occurs, route recalculation happens almost instantly, and traffic is redirected with negligible packet loss. Even under simultaneous traffic from multiple clients, congestion does not appear.

This behavior does not accurately represent real-world networks, where delays, queuing, and resource limitations significantly affect performance.

---

# **Routing Protocol Selection**

IS-IS is used as the routing protocol instead of OSPF. OSPF is relatively rigid and required a redesign (OSPFv3) to support IPv6. Extending OSPFv3 for SRv6 introduces additional complexity.

In contrast, IS-IS uses a flexible **Type-Length-Value (TLV)** structure, allowing new information such as SRv6 Segment Identifiers (SIDs) to be added without modifying the core protocol. This makes IS-IS more suitable for SRv6 deployments.

The network operates in a **Level-2-only IS-IS configuration**, which provides full topology visibility and acts as the backbone. This configuration aligns well with the flat Clos topology used in this study.

---

# **Realistic Network Impairment Model**

To overcome the limitations of idealized behavior, a network impairment model was introduced. The objective is to simulate realistic network conditions, including delay, congestion, and packet loss.

Traffic control (**tc**) mechanisms are applied within each container using layered queuing disciplines:

- **Token Bucket Filter (TBF)** limits bandwidth to model transmission delay
- **NETEM** introduces propagation delay and jitter with variable latency
- **Random Early Detection (RED)** simulates congestion by probabilistically dropping packets
- Additional NETEM stages model **processing delay**, which contributes to overall latency

This approach reflects the classical delay components: transmission, propagation, queuing, and processing delays.

To further enhance realism, link bandwidth is dynamically varied on selected nodes. This introduces time-dependent network conditions and creates traffic fluctuations similar to real networks. Although explicit mathematical loss models are not used, the combination of RED and dynamic variation naturally produces bursty packet loss patterns.

---

# **Delay and Jitter Distribution**

Network performance varies across layers. The delay and jitter model is designed accordingly:

|Layer|Delay|Jitter|Description|
|---|---|---|---|
|Ingress|2–3 ms|Low|Close to clients|
|Leaf|1.5–3.5 ms|Medium|Aggregation layer|
|Spine|4–6 ms|High|Core congestion|
|Exit|5–6 ms|High|Bottleneck region|

This distribution reflects real-world behavior, where delay and variability increase toward the core and near congestion points.

---

# **Comparative Routing Setup**

An additional server setup is introduced to compare routing behaviors:

- **Web server** → uses **SRv6 routing**
- **Backup server** → uses **traditional IPv6 routing**

Both servers exist within the same network, ensuring identical operating conditions.

In traditional routing, packets follow the shortest path determined by the IGP. In SRv6, packets are encapsulated at the ingress node using a Segment Routing Header and follow a predefined path based on SIDs.

This setup allows direct comparison of:

- Latency
- Throughput
- Packet loss
- Path behavior
- SRv6 overhead

---

# **SRv6 Deployment Status**

The network is fully **SR-capable**, but no SR policies have been applied yet. As a result, traffic forwarding still relies on the **Shortest Path First (SPF)** algorithm.

SRv6 has been enabled on all routers, and SID information is distributed using IS-IS. The control plane successfully advertises:

- SRv6 locators
- End SIDs (node-level reachability)
- End.X SIDs (adjacency-based forwarding)

The locator prefix `fc00:1000:100::/48` is consistently used across the network.

Each SID is structured based on defined fields, including locator, node identifier, and function. This aligns with SRv6 SID representation, where an IPv6 address encodes both location and behavior .

All advertised routes currently use SPF with a metric of zero, confirming that no traffic engineering policies are active.

---

# **SRv6 Capabilities and Constraints**

The SRv6 implementation in FRRouting (version 10.6.0 and later) provides basic functionality with certain limitations:

- Maximum of **3 SIDs per packet**
- Support for **up to 3 End behaviors with POP operations**
- Maximum of **2 encapsulation operations**
- Support for **up to 5 End.D behaviors**

Each SID is 128 bits (16 bytes). Using three SIDs results in additional header overhead. To improve efficiency, **micro SIDs (uSIDs)** can be used to encode multiple segments within a smaller space.

**Clos architecture**

The implemented topology follows a **Clos architecture**, which is a multi-stage switching design widely used in modern data centers to provide high scalability and redundancy. In this structure, the network is organized into hierarchical layers—ingress (access), leaf, spine, and exit/egress—where each leaf router connects to multiple spine routers, and spine routers interconnect the entire fabric. This creates multiple equal-cost paths between any two endpoints, enabling efficient load balancing through ECMP and improving fault tolerance. Unlike traditional hierarchical networks, the Clos topology avoids bottlenecks by distributing traffic across parallel paths, ensuring consistent performance as the network scales. In this study, the Clos model aligns with the IS-IS Level-2 configuration, providing full network visibility and supporting flexible traffic steering required for SRv6 experimentation.



[INFO] Applying impairments...
[INFO] ===== INGRESS → LEAF =====
[INFO] ingress::eth2 → rate=100mbit delay=2ms
RED: set bandwidth to 10Mbit
[INFO] ingress::eth3 → rate=90mbit delay=3ms
RED: set bandwidth to 10Mbit
[INFO] ===== LEAF → SPINE =====
[INFO] R1::eth2 → rate=200mbit delay=2ms
RED: set bandwidth to 10Mbit
[INFO] R1::eth3 → rate=150mbit delay=3ms
RED: set bandwidth to 10Mbit
[INFO] R1::eth4 → rate=180mbit delay=1.5ms
RED: set bandwidth to 10Mbit
[INFO] R4::eth2 → rate=170mbit delay=2.5ms
RED: set bandwidth to 10Mbit
[INFO] R4::eth3 → rate=140mbit delay=3.5ms
RED: set bandwidth to 10Mbit
[INFO] R4::eth4 → rate=160mbit delay=2ms
RED: set bandwidth to 10Mbit
[INFO] ===== SPINE → LEAF =====
[INFO] R2::eth3 → rate=120mbit delay=4ms
RED: set bandwidth to 10Mbit
[INFO] R2::eth4 → rate=110mbit delay=5ms
RED: set bandwidth to 10Mbit
[INFO] R2::eth5 → rate=100mbit delay=5ms
RED: set bandwidth to 10Mbit
[INFO] R2::eth6 → rate=90mbit delay=6ms
RED: set bandwidth to 10Mbit
[INFO] R3::eth3 → rate=150mbit delay=3ms
RED: set bandwidth to 10Mbit
[INFO] R3::eth4 → rate=140mbit delay=3ms
RED: set bandwidth to 10Mbit
[INFO] R3::eth5 → rate=130mbit delay=3.5ms
RED: set bandwidth to 10Mbit
[INFO] R3::eth6 → rate=120mbit delay=4ms
RED: set bandwidth to 10Mbit
[INFO] R7::eth3 → rate=180mbit delay=2ms
RED: set bandwidth to 10Mbit
[INFO] R7::eth4 → rate=170mbit delay=2ms
RED: set bandwidth to 10Mbit
[INFO] R7::eth5 → rate=160mbit delay=2.5ms
RED: set bandwidth to 10Mbit
[INFO] R7::eth6 → rate=150mbit delay=3ms
RED: set bandwidth to 10Mbit
[INFO] ===== EXIT PATH =====
[INFO] R6::eth4 → rate=60mbit delay=6ms
RED: set bandwidth to 10Mbit
[INFO] R8::eth4 → rate=80mbit delay=5ms
RED: set bandwidth to 10Mbit

[INFO] Starting dynamic cycling...
[INFO] Starting dynamic on R3::eth5
[INFO] Dynamic started on R3::eth5
[INFO] Starting dynamic on R7::eth5
[INFO] Dynamic started on R7::eth5



## 1. Ingress Layer

| Node    | Interface | Bandwidth | Delay | Jitter | RED Min/Max | Proc Delay | Rank   |
| ------- | --------- | --------- | ----- | ------ | ----------- | ---------- | ------ |
| ingress | eth2      | 100 Mbps  | 2 ms  | 0.5 ms | 30k / 90k   | 0.3 ms     | Best   |
| ingress | eth3      | 90 Mbps   | 3 ms  | 1 ms   | 25k / 80k   | 0.4 ms     | Second |

---

# 2. Leaf → Spine Layer

## R1

| Interface | Capacity | Delay  | Jitter | Notes          | Rank   |
| --------- | -------- | ------ | ------ | -------------- | ------ |
| eth2      | 200 Mbps | 2 ms   | 0.5 ms | Strongest      | Second |
| eth3      | 150 Mbps | 3 ms   | 1 ms   | Medium         | Third  |
| eth4      | 180 Mbps | 1.5 ms | 0.3 ms | Lowest latency | BEST   |

## R4

| Interface | Capacity | Delay  | Jitter | Rank   |
| --------- | -------- | ------ | ------ | ------ |
| eth2      | 170 Mbps | 2.5 ms | 0.7 ms | Second |
| eth3      | 140 Mbps | 3.5 ms | 1.2 ms | Worst  |
| eth4      | 160 Mbps | 2 ms   | 0.5 ms | BEST   |

---

# 3. Spine Layer

## R2

| Interface | Capacity | Delay | Jitter | Proc | Rank   |
| --------- | -------- | ----- | ------ | ---- | ------ |
| eth3      | 120 Mbps | 4 ms  | 1.5 ms | 0.6  | BEST   |
| eth4      | 110 Mbps | 5 ms  | 2 ms   | 0.7  | Second |
| eth5      | 100 Mbps | 5 ms  | 2 ms   | 0.8  | Third  |
| eth6      | 90 Mbps  | 6 ms  | 2.5 ms | 0.9  | Worst  |

## R3 (Dynamic Node)

| Interface | Capacity       | Delay  | Jitter | Dynamic | Rank              |
| --------- | -------------- | ------ | ------ | ------- | ----------------- |
| eth3      | 150 Mbps       | 3 ms   | 1 ms   | No      | BEST              |
| eth4      | 140 Mbps       | 3 ms   | 1 ms   | No      | Very close second |
| eth5      | 130 ↔ 100 Mbps | 3.5 ms | 1.2 ms | YES     | Third             |
| eth6      | 120 Mbps       | 4 ms   | 1.5 ms | No      | Fourth            |

## R7 (Dynamic Node)

| Interface | Capacity       | Delay  | Jitter | Dynamic | Rank             |
| --------- | -------------- | ------ | ------ | ------- | ---------------- |
| eth3      | 180 Mbps       | 2 ms   | 0.5 ms | No      | BEST             |
| eth4      | 170 Mbps       | 2 ms   | 0.5 ms | No      | Almost identical |
| eth5      | 160 ↔ 100 Mbps | 2.5 ms | 0.7 ms | YES     | Third            |
| eth6      | 150 Mbps       | 3 ms   | 1 ms   | No      | Fourth           |

---

# 4. Exit Layer

| Node | Interface | Capacity | Delay | Jitter | Proc | Rank      |
| ---- | --------- | -------- | ----- | ------ | ---- | --------- |
| R6   | eth4      | 60 Mbps  | 6 ms  | 2 ms   | 1.0  | Only path |
| R8   | eth4      | 80 Mbps  | 5 ms  | 1.5 ms | 0.8  | BEST exit |



## 1. Lowest cumulative delay

Approx:

|Segment|Delay|
|---|---|
|ingress|2 ms|
|R1|1.5 ms|
|R7|2 ms|
|R8|5 ms|

Total:

```
~10.5 ms base latency
```

Very good for simulated WAN.


## 2. Highest stable throughput

Bottleneck:

```
80 Mbps at R8
```

Still much better than R6 path:

```
60 Mbps
```

---

## 3. Lowest jitter accumulation

Total jitter much lower than R2 path.

Better for:

- VoIP
- video
- interactive traffic

---

# Most Realistic ISP Interpretation

| Router  | Real-world Role     |
| ------- | ------------------- |
| ingress | Customer edge       |
| R1      | Metro aggregation   |
| R7      | Tier-1 backbone     |
| R8      | Peering/exit router |
| egress  | Service edge        |