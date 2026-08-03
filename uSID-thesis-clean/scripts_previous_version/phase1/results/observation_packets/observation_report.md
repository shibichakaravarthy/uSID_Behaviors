# SRv6 uSID Observation Report

## Journey `edge1-Explicit`

- Source `client1` -> destination `fc00:1000:1213::10`
- Hops observed: 5/5 (3 DA-shifts verified from packets)
- Traversal: **completed**

| # | Node | Behavior | active uSID (in->out) | DA (in->out) | next | verified |
|---|------|----------|-----------------------|--------------|------|:--------:|
| 0 | edge1 | H.Encaps | — -> 0001 | `—` -> `fcbb:3000:1:7:8:10:100:0` | R1 | 🟢 endpoint-verified |
| 1 | R1 | End.X | 0001 -> 0007 | `fcbb:3000:1:7:8:10:100:0` -> `fcbb:3000:7:8:10:100::` | R7 | 🟢 shift-verified |
| 2 | R7 | End.X | 0007 -> 0008 | `fcbb:3000:7:8:10:100::` -> `fcbb:3000:8:10:100::` | R8 | 🟢 shift-verified |
| 3 | R8 | End.X | 0008 -> 0010 | `fcbb:3000:8:10:100::` -> `fcbb:3000:10:100::` | edge4 | 🟢 shift-verified |
| 4 | edge4 | End.DX6 | 0010 -> decap | `fcbb:3000:10:100::` -> `decap` | webserver | 🟢 endpoint-verified |

```mermaid
flowchart LR
    src(["client1"])
    h0["edge1<br/>H.Encaps"]
    src --> h0
    h1["R1<br/>End.X"]
    h0 -->|0001| h1
    h2["R7<br/>End.X"]
    h1 -->|0007| h2
    h3["R8<br/>End.X"]
    h2 -->|0008| h3
    h4["edge4<br/>End.DX6"]
    h3 -->|0010| h4
    dst(["fc00:1000:1213::10"])
    h4 --> dst
    classDef observed fill:#c6f6d5,stroke:#2f855a,color:#22543d;
    classDef partial fill:#fefcbf,stroke:#b7791f,color:#744210;
    classDef missing fill:#fed7d7,stroke:#c53030,color:#742a2a;
    class h0,h1,h2,h3,h4 observed
```

## Journey `edge4-Explicit`

- Source `webserver` -> destination `fc00:1000:1101::10`
- Hops observed: 5/5 (3 DA-shifts verified from packets)
- Traversal: **completed**

| # | Node | Behavior | active uSID (in->out) | DA (in->out) | next | verified |
|---|------|----------|-----------------------|--------------|------|:--------:|
| 0 | edge4 | H.Encaps | — -> 0008 | `—` -> `fcbb:3000:8:7:1:11:100:0` | R8 | 🟢 endpoint-verified |
| 1 | R8 | End.X | 0008 -> 0007 | `fcbb:3000:8:7:1:11:100:0` -> `fcbb:3000:7:1:11:100::` | R7 | 🟢 shift-verified |
| 2 | R7 | End.X | 0007 -> 0001 | `fcbb:3000:7:1:11:100::` -> `fcbb:3000:1:11:100::` | R1 | 🟢 shift-verified |
| 3 | R1 | End.X | 0001 -> 0011 | `fcbb:3000:1:11:100::` -> `fcbb:3000:11:100::` | edge1 | 🟢 shift-verified |
| 4 | edge1 | End.DX6 | 0011 -> decap | `fcbb:3000:11:100::` -> `decap` | client1 | 🟢 endpoint-verified |

```mermaid
flowchart LR
    src(["webserver"])
    h0["edge4<br/>H.Encaps"]
    src --> h0
    h1["R8<br/>End.X"]
    h0 -->|0008| h1
    h2["R7<br/>End.X"]
    h1 -->|0007| h2
    h3["R1<br/>End.X"]
    h2 -->|0001| h3
    h4["edge1<br/>End.DX6"]
    h3 -->|0011| h4
    dst(["fc00:1000:1101::10"])
    h4 --> dst
    classDef observed fill:#c6f6d5,stroke:#2f855a,color:#22543d;
    classDef partial fill:#fefcbf,stroke:#b7791f,color:#744210;
    classDef missing fill:#fed7d7,stroke:#c53030,color:#742a2a;
    class h0,h1,h2,h3,h4 observed
```

---
🟢 `shift-verified` — both DAs seen — the carrier shift is proven
🟢 `endpoint-verified` — the one relevant DA seen (encap / decap)
🟡 `partial` — only one of the two expected DAs seen
🔵 `packets-only` — DA parsing unavailable; node carried traffic
🔴 `not-observed` — neither expected DA seen

