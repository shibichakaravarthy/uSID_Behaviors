[[Topology]]

A **Token Bucket Filter (TBF)** is a **traffic shaping mechanism** used in networking. It controls **how fast packets are allowed to leave the interface**.

- Control the rate at which packets are sent
- Allow bursts, but limit long-term bandwidth

### Core idea:

- Tokens are added to the bucket at a **fixed rate** (e.g., 10 Mbps)
- Each packet **consumes tokens** (based on its size)
- If tokens are available → packet is sent
- If not → packet is **delayed (queued)** or dropped

TBF introduces:
### 1. Controlled Bandwidth

- Mimics real link capacity

### 2. Bursty Traffic Behavior

- Real apps (video, TCP) send bursts

### 3. Queue Formation

- Leads to delay + jitter

### 4. Congestion Effects

- Causes packet drops when overloaded


**TBF vs Real Network Physics**

|Real Network Concept|TBF Equivalent|
|---|---|
|Link bandwidth|Token rate (r)|
|Buffer size|Bucket size (B)|
|Congestion|Token shortage|
|Burst traffic|Full bucket usage|
|Queueing delay|Waiting for tokens|



`apply_profile()`:

```
tc qdisc add dev $iface parent 1:1 handle 10: tbf \  rate $rate burst 1mbit latency 300ms
```

## 1. Rate (r) → Bandwidth

defined **different rates per link**.

| Link                 | Rate                     |
| -------------------- | ------------------------ |
| ingress → R1         | 100 mbit                 |
| ingress → R?         | 90 mbit                  |
| R1 links             | 150–200 mbit             |
| R2 links             | 90–120 mbit              |
| R6 (exit bottleneck) | **60 mbit  (important)** |
| R8                   | 80 mbit                  |

- modeling **heterogeneous network links**
- Lower rates (like 60mbit) create **bottlenecks → congestion**


## 2. Burst (B) → Bucket Size

burst 1mbit

Same for **all links**

Max burst allowed = **1 Megabit (~125 KB)**   Why this value?

- Small bursts allowed → controlled traffic
- Prevents unrealistic infinite bursts


## Insight

For high-speed links (**200 Mbit/s**):

- A **1 Mbit burst** is **very small**

### Burst Duration

$$
\frac{1\ \text{Mbit}}{200\ \text{Mbit/s}}
=
0.005s
=
5ms
$$

So, bursts last only **~5 ms**.

### Effect on the Network

This makes the network:

- More **strict / controlled**
- Less **TCP-friendly bursty**
- Better at preventing sudden traffic spikes
- More predictable for traffic shaping

## 3. Latency → Max Queue Delay

```
latency 300ms
```

Same everywhere

### Meaning:

- Max time a packet can wait in TBF queue = **300 ms**

### Interpretation:

- Large value → **big queue allowed**
- Leads to:
    - Buffering
    - Delay buildup
    - Potential bufferbloat

This is **realistic under congestion scenarios**

## 4. Implicit Queue Behavior (Shaping)

This comes from **TBF + RED + NETEM combination**

## Dynamic TBF


```
tc qdisc change dev '$iface' parent 1:1 handle 10: tbf rate 130mbitsleep 60tc qdisc change dev '$iface' parent 1:1 handle 10: tbf rate 100mbit
```

**rate is time-varying**

- 130mbit → 100mbit → repeat


TBF Parameters

|Factor|Value|
|---|---|
|**Rate (r)**|60–200 mbit (varies per link)|
|**Burst (B)**|1 mbit|
|**Latency**|300 ms|
|**Queue Behavior**|TBF + RED + NETEM chain|


### What you can improve:

#### 1. Burst size is too small for high-speed links

Suggest:

```
burst 5mbit or 10mbit
```

---

#### 2. Same latency everywhere (300ms)

Real networks vary:

- Core: 50–100ms
- Edge: 100–300ms

---

#### 3. No queue size control (limit via RED only)

Could refine RED tuning


