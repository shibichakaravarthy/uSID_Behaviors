
[[Before SRv6 metrics test]]


# 2. **Throughput**

Short time and single stream test

| Test Case | Load Level        | Throughput (Mbps) | Time (ms) | Size        | Retransmission | Protocol |
| --------- | ----------------- | ----------------- | --------- | ----------- | -------------- | -------- |
| Test 1    | Idle (Simulation) | 17.3 Gbits/sec    | 20        | 40.4 GBytes | 46             | TCP      |
| Test 2    | Moderate          | 274.65 Mbits/sec  | 20        | 655 MBytes  | 228            | TCP      |
| Test 3    | High              |                   |           |             |                |          |


**Test 1**
![[tp1.png]]

**Test 2**

![[tpparallel1 1.png]]


Short time and parallel stream test

| Test Case | Load Level        | Throughput (Mbps) | Time (ms) | Size        | Retransmission | Protocol | stream |     |
| --------- | ----------------- | ----------------- | --------- | ----------- | -------------- | -------- | ------ | --- |
| Test 1    | Idle (Simulation) | 94.22 Gbits/sec   | 20        | 221 GBytes  | ?              | TCP      | 10     |     |
| Test 2    | Moderate          | 1.06 Gbits/sec    | 20        | 2.42 GBytes | 2.339%         | TCP      | 20     |     |
| Test 3    | High              |                   |           |             |                |          |        |     |



**Test 1**
![[tpparallel1.png]]

**Test 2**
![[throughput_graph2.png]]