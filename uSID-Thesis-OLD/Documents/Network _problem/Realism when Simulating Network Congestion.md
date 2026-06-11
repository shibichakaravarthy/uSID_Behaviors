
[[Problem Analyzing Methods in Network]]

Simulations are mostly too ideal and that are not possible in reality. If we apply policies or configuration or mechanisms it shows extreme efficient outputs that are not possible in real network. It happens because of below factors.

**Abstract model** - Simplified theoretical simulation

- all routers have same speed
- packets injected randomly
- no TCP congestion control -- congestion window -- throughput
- infinite buffers
- simple graphs instead of real ISP topologies


The authors built a simulator called **FxNS**.

It can behave like:

- a simple academic model
- a realistic ISP/TCP network
- or something in between

Then they tested:

- congestion spread
- connectivity breakdown
- packet delivery
- packet latency

while enabling/disabling realistic features.

**Real networks DO NOT behave like abstract congestion models.**

### 1. Variable Router Speeds (VERY IMPORTANT)

Core routers are much **faster than** edge routers.

This prevents congestion from spreading everywhere.


### 2. TCP Congestion Control (VERY IMPORTANT)

TCP **slows down traffic** when congestion appears.

So the network self-regulates instead of collapsing immediately.


### 3. Finite Buffers + Packet Drops

Dropping packets actually helps stabilize latency.

Without packet drops:

- queues grow forever
- latency becomes massive

## A) Congestion Spread

How much congestion expands through the network.

If many routers become overloaded:

- congestion “spreads”

The paper measures this using connected congested regions.

## B) Connectivity Breakdown

Even if congestion is local,  
parts of the network may become disconnected.

So:

- congestion spread ≠ connectivity loss

Interesting insight.

## C) Packet Delivery Effectiveness (π)

How many injected packets successfully arrive.

High π = good delivery ratio.


## D) Packet Delivery Efficiency (δ)

Measures latency/delay.

Lower delay = higher efficiency.

# The Two Models Compared

## Abstract Model (EGM)

Very simplified:

- packets injected randomly
- all routers same speed
- infinite queues
- no TCP
- shortest-path routing

Result:

- congestion spreads rapidly
- network collapses easily

## Realistic Model (MesoNet-style)

More Internet-like:

- hierarchical ISP topology
- fast core routers
- slow edge routers
- TCP congestion control
- finite buffers
- packet drops
- flow-based traffic

Result:

- congestion stays mostly near edges
- core remains stable
- network survives much better


# The Seven “Realism Elements”

This is one of the MOST IMPORTANT parts of the paper.

The authors added these realism features one by one:


|Element|Meaning|Important?|
|---|---|---|
|PD|Packet dropping|Yes|
|NC|Node classes (core/edge)|Moderate|
|VS|Variable router speeds|VERY important|
|DE|Propagation delays|Less important|
|SR|Realistic source/sink placement|Moderate|
|FL|Flow-based traffic|Important|
|TCP|TCP congestion control|VERY important|


## What They Found

## Variable Speeds (VS)

This was HUGE.

Real ISP networks use:

- very fast cores
- slower edges

So congestion stays near the edge.

Without VS:

- core congests
- congestion spreads everywhere

## TCP

Another huge factor.

TCP:

- detects congestion
- reduces sending rate

Without TCP:

- queues explode
- congestion spreads uncontrollably

## Packet Dropping (PD)

Counter-intuitive insight:

Dropping packets can improve latency.

Why?

Because otherwise queues become infinite.

## Propagation Delay (DE)

Not very important for normal terrestrial Internet simulations.

But would matter in:

- satellite networks
- space networks
- interplanetary networking

Interesting practical point.


What I have understood.

1. All routers must not have same speed. So use different speed routers. Core routers usually faster than edge routers. So we need know what are the factors affect the router speed (maybe RAM, CPU or other components?).  This shows behavior of Congestion Spread.

2. Apply TCP congestion control.

3. Change buffer from infinite to finite.

4. Build topology like real ISP models.

