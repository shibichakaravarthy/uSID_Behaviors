The experiment was conducted in a simulated environment using Cisco Packet Tracer,
where an IPv6-based multipath topology was designed to emulate SRv6-like behaviour. The
network consisted of routers R1 to R6, end devices, and a server, all interconnected using a
predefined IPv6 addressing scheme. The topology followed a dual-path structure, allowing
traffic to traverse multiple routes between the client and the server.
Initially, an intra-domain routing setup was established using OSPFv3 as the control plane
and IPv6 CEF for packet forwarding. R1 was configured as the ingress router, R2 to R5 as
transit routers, and R6 as the egress router. In the first scenario, OSPFv3 with equal-cost
multipath (ECMP) was enabled. Traffic was distributed across multiple available paths,
resulting in load balancing. However, the forwarding behaviour was non-deterministic, as
the path selection varied depending on the hashing mechanism.
In the second scenario, OSPF cost values were manually adjusted to create a preferred
primary path and a secondary backup path. Under normal conditions, traffic consistently
followed the lower-cost path. Then one of the link from SPF (Shortest Path First) has
been disabled, traffic was successfully redirected to the backup path after convergence.
This approach improved determinism compared to ECMP but still depended on OSPF
convergence time.
In the third scenario, a static route was configured at the ingress router (R1) to override
OSPF decisions and enforce a specific forwarding path. As a result, traffic consistently
followed the predefined route regardless of the underlying OSPF topology. This behaviour
closely resembled SRv6-style path steering, where forwarding decisions are defined at the
ingress. The results showed highly deterministic forwarding with minimal dependence on
dynamic routing changes.
Convergence testing was performed by generating continuous ICMP traffic between
the client and the server while introducing link failures. In the ECMP scenario, traffic
experienced brief disruptions, with recovery dependent on OSPF reconvergence. In the
cost-based routing scenario, failover occurred after convergence delays, leading to temporary
packet loss. In contrast, the static route scenario showed more stable behaviour, although
it lacked automatic adaptability to topology changes.
In a second part of the experiment, an extended topology with routers R1 to R7 was used
to implement policy-based traffic steering. At router R3, specific traffic flows were matched
using access control logic and redirected through an alternate path. Initially, traffic followed
the default shortest path (R2–R3–R4–R5). After applying the policy, the path changed to R6–R7, demonstrating explicit control over traffic forwarding. This confirmed that selective
path steering could be achieved based on predefined rules.
Additional validation was carried out using traceroute and ping. The results verified
path changes before and after applying routing policies. MTU testing further showed that
packets exceeding the configured size limits resulted in transmission failure, highlighting
the importance of proper MTU configuration in multi-hop environments.
Overall, the experiment demonstrated that although native SRv6 features such as SRH
and SID processing were not available, similar behavioural characteristics such as ingress-
based path control, deterministic forwarding, and traffic steering could be effectively
emulated using conventional IPv6 routing mechanisms combined with static and policy-
based configurations.

This is also part of [[Thesis_Planning]]