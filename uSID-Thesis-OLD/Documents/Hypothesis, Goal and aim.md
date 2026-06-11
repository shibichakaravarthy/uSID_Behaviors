
**Hypothesis**

The network programming paradigm known as Segment Routing using IPv6 (SRv6) and especially micro-segment identifiers (uSID) is more efficient, scalable, and deterministic when it comes to packet forwarding because it enables execution instructions to be embedded into the packets. This makes the SRv6 less complex on a hop-by-hop basis than normal IP forwarding.

**Aim**

This thesis aims to design and analyse an SRv6-based network that incorporates micro-segment identifiers (uSID) within an emulated laboratory environment. The study focuses on evaluating forwarding behaviour, packet processing mechanisms, segment routing operations, and header efficiency. The resulting framework and findings are intended to support further research, experimentation, and educational applications in SRv6-based network environments.

**Goals**

1. Design and deploy an **SRv6-based network topology in an emulated environment using container-based tools.**
    
2. Implement and validate SRv6 routing using both **standard SID and micro-SID** (uSID) approaches.
    
3. **Analyse** uSID-based forwarding **behaviour** during packet processing, including SID execution and path progression.
    
4. Examine **segment list compression** mechanisms and quantify their **impact** on **packet header structure and size**.
    
5. Investigate the **support of uSID for programmable network functions**, such as **traffic steering and service chaining**.
    
6. Perform a **comparative** evaluation of standard SRv6 and uSID in terms of **header overhead, scalability, and operational behavior**.

connected to [[Thesis_Planning]]