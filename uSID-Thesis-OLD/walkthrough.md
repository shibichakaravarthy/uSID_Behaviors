SRv6 Topology Project: Step-by-Step Configuration & Troubleshooting Walkthrough

This document serves as a complete history of the SRv6 Containerlab topology setup. It covers the initial configuration steps required to spin up the lab and extensively documents the mistakes made and problems faced along the way, serving as a guide for future deployments.

1. Project Overview & Initial Configuration
-------------------------------------------
The goal was to deploy an SRv6 (Segment Routing over IPv6) lab using Containerlab. The initial design included FRRouting (frrouting/frr:latest) for the ingress, egress, and backbone routers (R1-R9), alongside end systems (host and server) attached to the edges.

Base Configuration:
The topology/SRv6_Topology.yml file defined:
- Sysctls: Global IPv6 forwarding enabled (net.ipv6.conf.all.forwarding: 1).
- Nodes: Spines, Leafs, Ingress, Egress, and End Hosts.
- Links: Defining the Clos fabric connections and host-to-edge mappings.

2. Problems Faced & Lessons Learned
-----------------------------------
During the deployment process, several critical issues were encountered and resolved.

Mistake 1: Incorrect Relative Bind Paths
- The Problem: When running containerlab deploy -t SRv6_Topology.yml, the deployment failed with a "stat" error: "no such file or directory". The binds section for the router nodes referenced configuration files using ./configs/. Because the topology file was located inside the topology/ subdirectory, ./configs/ resolved to topology/configs/, which did not exist.
- The Fix: Updated all relative paths in the binds section to traverse up one directory level using ../configs/.

Mistake 2: Missing Network Tools in Minimal Base Images
- The Problem: Originally, the end systems (host and server) were configured to use the ubuntu:22.04 Docker image. Post-deployment exec commands like "ip -6 addr add fc00:1000:1101::10/64 dev eth1" failed sequentially because ubuntu:22.04 is heavily stripped down and does not include the iproute2 package (ip command) or iputils-ping. This blocked interface configuration entirely.
- The Fix: The image was intelligently switched to nicolaka/netshoot. Netshoot is a purpose-built container loaded with every network troubleshooting tool imaginable, removing the need for manual package installations.

Mistake 3: The Docker "Host" Namespace Naming Conflict
- The Problem: Even after switching to netshoot, configuring the eth1 interface on the end host failed with: 'Cannot find device "eth1"'. Subsequent attempts to send a ping from the host to the ingress node resulted in 100% packet loss.
- The Diagnosis: The topology file named the end-system node exactly "host". In Containerlab and Docker, naming a resource "host" forces the container to bind directly to the physical host machine's global network namespace (--network host). Because it was bound to the host network namespace instead of an isolated container namespace, Containerlab could not construct or inject the virtual eth1 interface into the container.
- The Fix: Renamed the "host" node to "client" throughout the entire topology YAML (both in the node definitions and link definitions). This restored default Containerlab behavior, allowing the isolated network namespace to spin up and successfully receive the virtual interface.

Mistake 4: apply_tc.sh Script set -e and pkill Traps
- The Problem: The network impairment script apply_tc.sh failed immediately and silently on execution. Later, when checking dynamic impairments on R3, it failed again on the pkill step, terminating the script due to set -e.
- The Diagnosis: 
  1. Bash post-increment ((container_count++)) starting at 0 evaluates to an arithmetic 0, natively returning an exit status of 1. Under set -euo pipefail, this aborted the script. 
  2. pkill -f 'sleep.*tc qdisc change' matched its own bash -c wrapper because the search matched the execution string itself, effectively sending a SIGTERM to itself.
- The Fix: Changed the increment to a standard reassignment container_count=$((container_count + 1)). De-weaponized the pkill by applying a regex bracket trick pkill -f '[s]leep.*tc qdisc change' so the string no longer matches its own executing pattern.

Problem 5: End-to-End Ping Failure (Server Unreachable via ISIS)
- The Problem: When pinging from client1 to the server (fc00:1000:1213::10), 100% packet loss was observed persistently when impairments were enabled.
- The Diagnosis: Tracing routes from ingress revealed it lacked a route to the server's subnet. Checking egress showed 0 IS-IS neighbors. Checking R6 (attached to egress) showed the interface connecting them was stuck in an IS-IS "Initializing" state indefinitely. We found that the `apply_tc.sh` script applied a Token Bucket Filter (TBF) with a `burst` limit of `32kbit` (roughly ~4000 bytes). Because IS-IS pads its Hello packets to full MTU (1497 bytes), sending a couple back-to-back packets alongside regular traffic would instantly exhaust the 4000-byte token bucket burst allowance and force the queue to drop the IS-IS network control packets. This constantly severed the OSPF/IS-IS adjacency!
- The Fix: Updated `apply_tc.sh` and permanently increased the TBF token bucket size: changed `burst 32kbit` to `burst 1mbit`. This expands the momentary buffer sufficiently to easily digest simultaneous large IS-IS protocol bursts without artificial drop-tailing them. Pings now reliably succeed continuously across the dynamically impaired paths yielding the intended ~15-55ms jitter/latency payload tracking!

3. Final Step-by-Step Deployment Guide
--------------------------------------
With all pitfalls resolved, here are the step-by-step instructions to clear existing state and cleanly run the project.

Step 1: Purge Old State
To ensure no hung interfaces or stale Docker caches interfere with the setup, heavily clean the containerlab environment:
cd /home/shibi/uSID_Behaviors/topology
containerlab destroy -t SRv6_Topology.yml --cleanup

Step 2: Deploy the Lab
Deploy the fixed YAML file:
containerlab deploy -t SRv6_Topology.yml
You should observe 13 containers successfully deploying and creating the dense link web without any exec failures on client or server.

Step 3: Verify the Fixes (The Ping Test)
Once everything is running, access the client node (formerly host) and verify that we can ping across the L2 link to the ingress node:
docker exec clab-srv6-usid-lab-client ping6 -c 4 fc00:1000:1101::1

Output should display a successful response:
--- fc00:1000:1101::1 ping statistics ---
4 packets transmitted, 4 received, 0% packet loss

The topology is now stable, and the project is ready for SRv6 packet forwarding analysis.
