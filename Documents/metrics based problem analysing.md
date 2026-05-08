
[[Analyse the Network]]


| Tool           | Purpose          |
| -------------- | ---------------- |
| ping           | delay            |
| traceroute     | path             |
| iperf3         | throughput       |
| tcpdump        | packet structure |
| routing tables | control plane    |


| Metric       | Normal | SRv6 | uSID |
| ------------ | ------ | ---- | ---- |
| Latency      | X      | Y    | Z    |
| Overhead     | Low    | High | Low  |
| Path control | No     | Yes  | Yes  |

### 1. Idle Network (No Load)

- Only ping traffic
- No iperf

 Purpose:

- Measure **pure RTT, delay, jitter baseline**


### 2. Moderate Load

- iperf3 with medium bandwidth (e.g., 10–50 Mbps)
- plus ping

Purpose:

- See how network behaves under normal load

### 3. High Load (Stress Test)

- iperf3 with max bandwidth (e.g., 100 Mbps or more)
- plus ping

Purpose:

- Detect:
    - congestion
    - packet loss
    - jitter increase


**5 metrics**:


| Metric      | Tool         | How        |
| ----------- | ------------ | ---------- |
| RTT         | ping         | avg time   |
| Delay       | ping         | per packet |
| Packet Loss | ping         | % loss     |
| Throughput  | iperf3       | Mbps       |
| Jitter      | iperf3 (UDP) | ms         |

Table 1: RTT & Delay

| Test Case | Load Level | Min RTT (ms) | Avg RTT (ms) | Max RTT (ms) |
| --------- | ---------- | ------------ | ------------ | ------------ |
| Test 1    | Idle       |              |              |              |
| Test 2    | Moderate   |              |              |              |
| Test 3    | High       |              |              |              |


Table 2: Throughput

|Test Case|Load Level|Throughput (Mbps)|
|---|---|---|
|Test 1|Idle||
|Test 2|Moderate||
|Test 3|High||

Table 3: Packet Loss

| Test Case | Load Level | Packet Loss (%) |
| --------- | ---------- | --------------- |
| Test 1    | Idle       |                 |
| Test 2    | Moderate   |                 |
| Test 3    | High       |                 |


Table 4: **Jitter**

|Test Case|Load Level|Jitter (ms)|
|---|---|---|
|Test 1|Idle||
|Test 2|Moderate||
|Test 3|High||





