I. Thesis Planning


1. Collect information from RFCs (2460 and 8400, 8402, 8754 and 8986)

- IPv6 basic structures and importance of next header and extension header.

- SR architeture and trusted doamin explained and 





2. SRv6 similar mechanism on Cisco packet tracer

- instead of using SPF, force the packets to forward packets by configure manually on each node. It gives fully predictable path and fully controll over the network but no automatic recovery, no optimal paths, not scalable and no intelligence. 

3. Find alternative tools for CPT.

- alternatively containarlab with FRR used and new version FRR has the feature of SRv6 and advertising via ISIS. 

4. Topology

Toplogy has been created with 9 core routers and 2 edge routers and 5 end devices. It followed the spain-leaf clow system. SRv6 has been enabled and SIDs has been advertised. Add imperiments to reduce the ideal condition and make it similar to the real network.

 - Delays added
 - Bandwidth controlled
 - RED added to avoid congestion on routers and predict the queue and drop the packets early to avoid congestion

Later apply another domain and analyse the forwarding with each other.


5. Analyse the Network

- now analyse the network and find the problems of the network and find the solution with SRv6 for this network.


6. Policy Formation

- policy for better Traffic engineering
- policy for services like firewall, load balancing 
- policy for automatic path optimization.
- different policies


7. Test SRH overhead

 - Analyse the SRH overhead 
 - apply compression SIDs and then again analyse the SRH overhead
 - apply different mecahnism to optimize the header

8. Record the results and compare them with each other

 - record the results from each mechanism. Normal IPv6, normal SRH, SRH with compression SID, optimized header SR. 
 - Differen policy outputs

- compare all things with eachother.

9. Results with RFCs

 - Later compare the results with RFCs and check which are simialr and which behaviors act different. 
 - list out the new informations.



II. Planning

1. Fix foundation

 Separate locator address space
 Clean SRv6 config
 Validate forwarding

 Output:

 Stable lab


2. Policies (CORE WORK)
 
 Implement:

 Traffic Engineering
 Load balancing
 Firewall path
 L3VPN

 Output:

 Working policies + packet flow proof

3. Measurement phase

 Collect:

 latency
 throughput
 packet drops

 Compare:

 IPv6 vs SRv6

 Output:

 graphs + tables

4. uSID

 Implement uSID
 Repeat measurements

 Output:

 compression analysis

5. Advanced idea (Context ID)

 Design model
 Small test OR theoretical evaluation

 Output:

 your original contribution

6. Week 11–12

 Writing

 Final thesis writing
 diagrams
 RFC comparison

III. What MUST be Avoid

 1. Don’t try to:
  - Build a perfect real-world emulator
  - Implement everything fully in hardware-level detail

  our job is:

  Observation + comparison, not production deployment

 2. Don’t go too deep into control plane protocols e.g., IS-IS extensions like RFC 8667

  - Not needed for our thesis focus

 3. Don’t overcomplicate Context ID

  - conceptual model
  - partial implementation

  this is enough.

 IV. What Will Make this Thesis STRONG

 1. Same topology for all experiments
   - fair comparison

 2. Clear metrics
   - latency, throughput, overhead

 3. Before vs After comparison
   - IPv6
   - SRv6
   - uSID
   - (optional) Context model


V. Risk Assessment

1. Your strengths:
 - Good topic (modern, relevant)
 - Practical lab (very valuable)
 - Clear direction (comparison-based)
 - Uses real RFCs
2. Your risks:
 - If you don’t analyze results deeply
 - If you just show screenshots instead of explaining
3. What would make it weak:
 - No clear comparison
 - No interpretation of results
 - No discussion