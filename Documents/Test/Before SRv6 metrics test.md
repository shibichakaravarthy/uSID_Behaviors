
[[metrics based problem analysing]]


# 1. RTT + Delay + Packet Loss Test


- `client1 → webserver`
- `client2 → backup-server`


### **to web server**


| Test Case | Load Level        | Min RTT (ms) | Avg RTT (ms) | Max RTT (ms) |
| --------- | ----------------- | ------------ | ------------ | ------------ |
| Test 1    | Idle (Simulation) | 0.129        | 0.151        | 0.563        |
| Test 2    | Moderate          | 8.173        | 13.371       | 18.030       |
| Test 3    | High              |              |              |              |

**Test 1**

SPF ==> client 1 --> ingress --> R1 --> R7 --> R6 --> egress --> web-server

![[ping_graph.png]]

64 bytes 100 sequences.


**Test 2**

SPF => client 1 --> ingress --> R1 --> R7 --> R6 --> egress --> web server

![[ping_graph3.png]]


### to backup server

| Test Case | Load Level        | Min RTT (ms) | Avg RTT (ms) | Max RTT (ms) |
| --------- | ----------------- | ------------ | ------------ | ------------ |
| Test 1    | Idle (Simulation) | 0.054        | 0.128        | 0.268        |
| Test 2    | Moderate          | 8.661        | 13.662       | 19.755       |
| Test 3    | High              |              |              |              |

**Test 1**

SPF => client 2 --> ingress --> R1 --> R8 --> egress --> backup-server

![[ping_graph1.png]]


64 bytes 100 sequences.


**Test 2**

 SPF => client 2 --> ingress --> R1 --> R7 --> R6 --> egress --> backup server

![[ping_graph4.png]]


Idle - no restriction applied

Moderate - restriction with dynamic but only ping command 

High - **client 1** to **web server** or **client 2** to **backup server** anyone streams hardly and check ping on other.



# 2. **Throughput**

| Test Case | Load Level        | Throughput (Mbps) |
| --------- | ----------------- | ----------------- |
| Test 1    | Idle (Simulation) |                   |
| Test 2    | Moderate          |                   |
| Test 3    | High              |                   |


# 3. Packet Loss

| Test Case | Load Level        | Packet Loss (%) |
| --------- | ----------------- | --------------- |
| Test 1    | Idle (Simulation) | 0               |
| Test 2    | Moderate          |                 |
| Test 3    | High              |                 |

# 4. Jitter

| Test Case | Load Level        | Jitter (ms) |
| --------- | ----------------- | ----------- |
| Test 1    | Idle (Simulation) |             |
| Test 2    | Moderate          |             |
| Test 3    | High              |             |

