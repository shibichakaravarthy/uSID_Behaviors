[[Topology]]

# Random Early Detection (RED)

## 1. Core Idea
RED is a congestion avoidance algorithm used in routers.

- Detects congestion before the queue becomes full  
- Randomly drops or marks packets  
- Signals senders (e.g., TCP) to reduce their transmission rate  

---

## 2. Mechanism (Step-by-Step)

### Step 1 — Compute Average Queue Size (EWMA)

\[
\text{avg} = (1 - w_q)\cdot \text{avg} + w_q \cdot q
\]

- avg: average queue size  
- q: instantaneous queue size  
- w_q: weight parameter (typically small, e.g., 0.002)

---

### Step 2 — Threshold Comparison

| Condition | Action |
|----------|--------|
| avg < min_th | Accept packet |
| min_th ≤ avg < max_th | Drop/mark with probability |
| avg ≥ max_th | Drop all packets |

---

### Step 3 — Compute Drop Probability
$$
[
p_b = \text{max}_p \cdot \frac{\text{avg} - \text{min\_th}}{\text{max\_th} - \text{min\_th}}
]

Adjusted probability:

[
p_a = \frac{p_b}{1 - \text{count} \cdot p_b}
]
$$
- max_p: maximum drop probability  
- count: number of packets since last drop  

---

### Step 4 — Random Decision

- Generate random number \( r \in [0,1] \)
- If \( r < p_a \) → drop packet  
- Else → accept packet  

---

## 3. Packet Flow Example

### Parameters
min_th = 5  
max_th = 15  
max_p = 0.1  
w_q = 0.002

---

### Case 1: Low Traffic
q = 3  
avg ≈ 3


- avg < min_th → packet accepted  

---

### Case 2: Moderate Traffic
q = 10  
avg = 8


$$[
p_b = 0.1 \cdot \frac{8 - 5}{15 - 5} = 0.03
]$$

Assume:
count = 5


$$[
p_a = \frac{0.03}{1 - (5 \cdot 0.03)} = \frac{0.03}{0.85} \approx 0.035
]$$

- Approximately 3.5% probability of dropping the packet  

---

### Case 3: Heavy Traffic
q = 20  
avg = 16


- avg ≥ max_th → all packets dropped  

---

## 4. Packet Flow Process
Incoming packet  
↓  
Compute average queue size (avg)  
↓  
Check thresholds  
↓  
If avg < min_th → accept  
If min_th ≤ avg < max_th → drop with probability (pa)  
If avg ≥ max_th → drop all  
↓  
Forward or drop packet

---

## 5. Mathematical Intuition

### Exponential Weighted Moving Average (EWMA)

$$[
\text{avg}_{new} = (1 - w_q)\cdot \text{avg}_{old} + w_q \cdot q
]$$

- Small w_q → slow, stable response  
- Large w_q → fast, sensitive response  

---

### Linear Drop Probability

$$[
p_b \propto (\text{avg} - \text{min\_th})
]$$

- Drop probability increases linearly with congestion  

---

### Drop Spacing Adjustment

$$[
p_a = \frac{p_b}{1 - \text{count} \cdot p_b}
]$$

- Ensures drops are evenly spaced  
- Avoids clustering of drops  
- Reduces global synchronization  

---

## 6. Key Properties

- Detects congestion early  
- Maintains low average queue size  
- Avoids global synchronization  
- Fair across flows  
- Handles bursty traffic  

---

## 7. Summary

RED monitors the average queue size and probabilistically drops packets before the queue overflows, thereby maintaining high throughput and low delay while preventing synchronized congestion.