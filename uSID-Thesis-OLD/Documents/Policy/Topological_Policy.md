
[[Policy Formation]]

client 1 => web server

SPF => client 1 --> ingress --> R1 --> R7 --> R8 --> egress --> web server

![[tr1.png]]

client 2 => backup server

SPF => client 2 --> ingress --> R1 --> R7 --> R8 --> egress --> backup server

![[tr2.png]]

client 1 => backup server

SPF => client 1 --> ingress --> R1 --> R7 --> R8 --> egress --> backup server

![[tr3.png]]

client 2 => web server

SPF => client 2 --> ingress --> R1 --> R7 --> R8 --> egress --> web server

![[tr4.png]]


Before SRv6 implementation, forwarding chooses the above path as SPF. Now the alternative path will be chosen by the SRv6 topology policy by destination address. This is the first case for SRv6 implementation. Best path as per the bash file: the best path is **client1 → ingress → R1 → R3 → R8 → egress → web-server**. Raw speed is very high; even though delay is slightly higher, stability is good. At the same time packet loss is lower, RED activation is also more stable, and TBF oscillation is also minimal. TCP friendliness and queue consistency are much better compared to the SPF path.







