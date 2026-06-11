[[Analyse the Network]]


## Step 1: Define Performance Metrics

We cannot debug what we don’t measure.

Typical metrics:

- **Throughput** → data successfully delivered
- **Packet loss**
- **End-to-End delay**
- **Jitter (delay variation)**
- **Queue length / buffer usage**

## Step 2: Collect Data (Real or Simulated)

- Packet captures (tcpdump, Wireshark)
- Flow stats (iperf, telemetry)
- Queue stats (tc, RED, etc.)
- SRv6 path tracing

Research shows real measurements + simulation comparison is essential for accuracy.

## Step 3: Identify Abnormal Behavior

Instead of guessing, correlate variables:

Example:

- High delay + high queue → congestion
- High loss + low SNR → physical issue
- High loss + high load → buffer overflow

Research shows **cross-layer correlation (PHY + MAC + network)** is essential.

## Step 5: Model & Validate

- Compare observed behavior vs simulation
- Adjust parameters (delay, rate, buffers)
Model validation is critical because abstract models can mislead results

## A. Physical Layer Factors

- Signal strength / SNR
- Interference
- Link quality
But for us this one don't need because we are using emulated environment to analyse the Network.

## B. MAC Layer Factors

- Channel contention
- Collisions
- Channel occupancy

 This can be omitted because we are focusing Network Layer.

## C. Network Layer Factors

- Routing path efficiency
- SRv6 segment selection
- Link cost / delay

## D. Congestion & Queueing Factors

- Buffer size
- Queue discipline (RED, FIFO)
- Traffic load vs capacity

Congestion causes:

- packet drops
- delay increase
- throughput degradation

## E. Delay Components (VERY IMPORTANT)

End-to-End delay 

- Transmission delay
- Propagation delay
- Queueing delay
- Processing delay

## F. Traffic Characteristics

- Flow size (small vs large)
- Burstiness
- Number of active flows

## G. Dynamic Behavior

- Time-varying load
- Traffic spikes
- Routing changes

Real networks are **not static**, and ignoring this leads to wrong conclusions

# Practical Example (Your SRv6 Lab)

Let’s map this to your lab setup:

### If you see high delay:

- Check:
    - queue length (tc)
    - traffic rate vs bandwidth
    - RED drops

### If you see packet loss:

- Check:
    - buffer overflow
    - RED configuration
    - link capacity mismatch

### If SRv6 path is bad:

- Check:
    - segment list
    - link cost
    - alternate paths

# Research-Backed Key Insights (Use in Report!)

Here are strong points you can directly write:

---

## ✅ 1. Network Problems Are Multi-Layer

> Packet loss can originate from PHY, MAC, or congestion layers  

---

## ✅ 2. Single Metrics Are Not Enough

> Delay, loss, and throughput must be analyzed together  

---

## ✅ 3. Realism Matters in Analysis

> Simplified models fail to represent real congestion behavior  

---

## ✅ 4. Correlation-Based Analysis Is Essential

> Variables like SNR and channel usage must be jointly analyzed  

---

## ✅ 5. Congestion Has Threshold Effects

> Networks behave normally → then suddenly collapse



Problems happen when:

- traffic > capacity
- buffers overflow
- routing is inefficient
- physical link is weak