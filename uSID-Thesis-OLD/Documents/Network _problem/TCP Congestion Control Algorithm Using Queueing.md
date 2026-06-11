[[Problem Analyzing Methods in Network]]

# Comparison Between TCP QtColFair Paper and Our SRv6 Network Model


# Paper Information

## Title
TCP Congestion Control Algorithm Using Queueing Theory-Based Optimality Equation

## Main Goal of the Paper

The paper proposes a new TCP congestion control algorithm called:

- TCP QtColFair

The goal is to:

- reduce queueing delay
- reduce packet loss
- improve network utilization
- stabilize RTT
- reduce oscillations
- optimize congestion control mathematically

The algorithm is based on:

- Queueing Theory
- Little’s Law
- RTT dynamics
- Queue occupancy behavior

---

# Main Problem Identified in the Paper

The paper says most TCP congestion control algorithms are:

- reactive
- heuristic-based
- oscillatory

Examples:

## TCP CUBIC
- waits for packet loss
- causes queue buildup
- creates high RTT
- causes oscillations

## TCP BBR
- estimates bandwidth
- probes aggressively
- can become unstable
- suffers under RTT variability

The paper argues that both approaches fail to achieve an optimal steady-state network condition.

---

# Main Idea of the Paper

Instead of:

- waiting for packet loss
- or aggressively probing bandwidth

The paper continuously computes the optimal sending behavior using queueing theory.

The paper models the network as a queueing system.

---

# Queueing Theory Model

The paper uses Little’s Law:

```math
L = λR
```

Where:

- L = occupancy (packets in flight)
- λ = sending rate
- R = RTT

The idea is:

- if queue occupancy increases,
- RTT increases,
- congestion starts forming.

Therefore:

> controlling queue occupancy controls congestion.

---

# RTT Target Concept

The paper defines a target RTT:

```math
R_target = α × R_min
```

Where:

- R_min = minimum observed RTT
- α ≈ 1.2

Meaning:

- keep RTT slightly above minimum
- avoid empty links
- avoid large queues
- maintain stable throughput

---

# How the Paper Controls Congestion

The sender continuously measures:

- RTT
- congestion window (cwnd)
- packets in flight
- minimum RTT

The algorithm predicts:

- future queue occupancy
- future RTT

Then dynamically updates cwnd.

---

# Core Equations Used in the Paper

## Future Queue Prediction

```math
L_predict = L + W - (R/R_target)W
```

Where:

- L = current packets in flight
- W = congestion window
- R = RTT

---

## Congestion Window Update

```math
W_new = W + (R_min/R)(L_predict - L)
```

This allows:

- smoother congestion control
- reduced oscillation
- stable queue behavior

---

# Network Realism in the Paper

The paper implemented the algorithm in:

- ns-3.41

The practical implementation includes:

- varying bandwidth
- varying propagation delay
- multiple competing flows
- fairness analysis
- RTT variation
- dynamic network behavior

---

# What the Paper Focuses On

The paper mainly focuses on:

## 1. TCP Sender Optimization
- congestion window control
- RTT stability
- queue occupancy optimization

## 2. Queue Dynamics
- queue buildup
- delay growth
- bottleneck effects

## 3. Mathematical Optimization
- queueing theory
- differential equations
- predictive congestion control

---

# What the Paper Does NOT Focus On

The paper does not implement:

- SRv6
- Linux TC
- TBF
- RED
- NETEM
- real Linux qdisc behavior
- real router CPU behavior
- traffic shaping
- Linux kernel networking

The realism is mainly transport-level realism.

---

# Our SRv6 Network Model

Our network model focuses on:

- SRv6 traffic engineering
- Linux Traffic Control
- realistic queue behavior
- dynamic impairment injection
- congestion simulation
- packet scheduling
- real Linux networking behavior

---

# Technologies Used in Our Network

## SRv6
- SRv6 path steering
- SRv6 forwarding
- segment routing

## Linux Traffic Control
- TBF
- RED
- NETEM

## Dynamic Impairments
- changing bandwidth
- changing delay
- jitter
- packet loss
- queue oscillation
- burst behavior

## Container-Based Networking
- Linux containers
- FRRouting
- real Linux TCP stack

---

# Similarities Between the Paper and Our Network

| Feature | Paper | Our Network |
|---|---|---|
| Queue-aware networking | Yes | Yes |
| RTT sensitivity | Yes | Yes |
| Congestion modeling | Yes | Yes |
| Dynamic network behavior | Yes | Yes |
| Multiple competing flows | Yes | Yes |
| Bottleneck simulation | Yes | Yes |
| Queue occupancy importance | Yes | Yes |
| Packet-level networking | Yes | Yes |
| Delay-focused behavior | Yes | Yes |

---

# How the Paper and Our Network are Similar

## 1. Queue-Centric Philosophy

Both systems believe:

> queues define network performance.

Both focus heavily on:

- queue buildup
- queue delay
- bottleneck effects
- RTT growth

---

## 2. RTT as a Congestion Indicator

The paper:
- uses RTT to adjust cwnd.

Our network:
- manipulates RTT using NETEM and queue behavior.

Both systems treat RTT as a critical network metric.

---

## 3. Bottleneck Simulation

The paper:
- models bottleneck bandwidth mathematically.

Our network:
- creates bottlenecks using TBF and Linux TC.

Both simulate congestion formation around bottlenecks.

---

## 4. Dynamic Network Conditions

The paper includes:
- varying delay
- varying bandwidth
- competing flows

Our network includes:
- dynamic tc qdisc changes
- changing delay
- dynamic shaping
- fluctuating congestion

---

## 5. Multiple Flow Interaction

The paper studies:
- fairness
- competing TCP flows

Our network supports:
- multiple traffic streams
- shared bottlenecks
- SRv6 traffic engineering

---

# What We Already Implemented From the Paper

Even without directly implementing QtColFair, many concepts already exist in our network.

---

# Implemented Concept 1 — Queue-Aware Congestion

Implemented Using:
- RED
- TBF
- NETEM

Effect:
- queue buildup simulation
- congestion formation
- RTT increase

Same concept used by the paper.

---

# Implemented Concept 2 — RTT-Based Network Behavior

Implemented Using:
- NETEM delay
- jitter injection
- dynamic delay variation

The paper also focuses on RTT stability.

---

# Implemented Concept 3 — Bottleneck Modeling

Implemented Using:
- TBF bandwidth limiting
- shaping
- constrained links

Equivalent to:
- bottleneck bandwidth in the paper.

---

# Implemented Concept 4 — Dynamic Congestion

Implemented Using:
- runtime tc changes
- changing queue conditions
- dynamic impairments

Equivalent to:
- dynamic network scenarios in the paper.

---

# Implemented Concept 5 — Competing Flows

Implemented Using:
- multiple streams
- ingress/egress traffic
- shared queue behavior

Equivalent to:
- fairness and competing-flow analysis in the paper.

---

# What the Paper Does Better

## 1. Mathematical Congestion Optimization

The paper directly modifies:
- congestion window
- sender-side TCP logic

Our network:
- shapes congestion externally.

---

## 2. Predictive Congestion Control

The paper predicts:
- future queue occupancy
- future RTT

Our network currently:
- reacts using queue policies.

---

## 3. Formal Queueing-Theory Foundation

The paper formally derives equations using:
- Little’s Law
- differential equations
- optimization models

Our system is more engineering-focused.

---

# What Our Network Does Better

## 1. Real Linux Networking Stack

Our network uses:
- real Linux kernel networking
- real TCP stack
- real qdisc behavior

The paper uses:
- ns-3 simulation only.

---

## 2. Real Queue Disciplines

Our network implements:
- TBF
- RED
- NETEM

The paper does not implement Linux queue disciplines.

---

## 3. Realistic Traffic Shaping

Our system supports:
- traffic shaping
- queue scheduling
- bandwidth limiting
- dynamic impairments

The paper mainly focuses on congestion control logic.

---

## 4. SRv6 Traffic Engineering

Our network includes:
- SRv6 routing
- policy steering
- segment routing

The paper has no SRv6 implementation.

---

## 5. Operational Realism

Our network models:
- practical Linux router behavior
- queue manipulation
- real scheduling effects

This is closer to real deployments.

---

# Realism Comparison

| Realism Feature | Paper | Our Network |
|---|---|---|
| ns-3 simulation | Yes | No |
| Real Linux kernel | No | Yes |
| Real TCP stack | No | Yes |
| Linux qdisc behavior | No | Yes |
| RED | No | Yes |
| TBF | No | Yes |
| NETEM | No | Yes |
| SRv6 | No | Yes |
| Dynamic impairments | Limited | Yes |
| Containerized routers | No | Yes |
| Real packet scheduling | Limited | Yes |

---

# Most Important Shared Idea

The strongest common idea between the paper and our network is:

> Network performance is controlled mainly by queue behavior and RTT dynamics, not only by bandwidth.

Both systems strongly focus on:

- queue occupancy
- RTT growth
- congestion formation
- bottleneck effects
- stable traffic behavior

---

# Final Conclusion

The TCP QtColFair paper and our SRv6 network model approach congestion from different layers of the network stack.

The paper focuses on:

- sender-side TCP optimization
- mathematical congestion control
- queue prediction

Our network focuses on:

- realistic network impairments
- Linux traffic control
- queue discipline behavior
- SRv6 traffic engineering

Despite these differences, both systems share the same core philosophy:

- congestion is fundamentally a queueing problem
- RTT stability is critical
- bottleneck behavior defines performance
- dynamic conditions must be simulated realistically

Our network already implements many practical concepts aligned with the paper, especially:

- realistic queue behavior
- congestion shaping
- dynamic impairment modeling
- RTT-sensitive network conditions

The paper is stronger in:
- mathematical congestion optimization

Our network is stronger in:
- practical Linux-based networking realism
- traffic engineering realism
- operational deployment realism