# SRv6 Test Lab — Step-by-Step Instructions

## Prerequisites

Make sure the following are installed on your machine:

```bash
# Check Containerlab
clab version

# Check Docker
docker --version
```

If not installed:
- **Containerlab**: https://containerlab.dev/install/
- **Docker**: https://docs.docker.com/engine/install/

---

## Step 1: Pull the Required Docker Images

```bash
docker pull frrouting/frr:latest
docker pull alpine:latest
```

---

## Step 2: Verify the Project Structure

```
uSID_Behaviors/topology/
├── test1.yml                  # Containerlab topology
└── configs/
    ├── ingress.conf           # Ingress router FRR config
    ├── R1.conf                # Core router R1 FRR config
    ├── R2.conf                # Core router R2 FRR config
    └── egress.conf            # Egress router FRR config
```

Verify with:
```bash
ls -la ~/uSID_Behaviors/topology/
ls -la ~/uSID_Behaviors/topology/configs/
```

---

## Step 3: Deploy the Lab

```bash
cd ~/uSID_Behaviors/topology
sudo clab deploy --topo test1.yml
```

You should see output showing all 6 nodes starting:
`ingress`, `R1`, `R2`, `egress`, `h1`, `h2`

---

## Step 4: Verify All Containers Are Running

```bash
sudo clab inspect --topo test1.yml
```

Or with Docker directly:
```bash
docker ps --filter "label=clab-node-name"
```

All 6 containers should show status `Up`.

---

## Step 5: Verify IPv6 Addressing

Check that each router has its IPv6 addresses configured:

```bash
# Ingress
docker exec clab-SRv6-Test-Lab-ingress vtysh -c "show interface brief"

# R1
docker exec clab-SRv6-Test-Lab-R1 vtysh -c "show interface brief"

# R2
docker exec clab-SRv6-Test-Lab-R2 vtysh -c "show interface brief"

# Egress
docker exec clab-SRv6-Test-Lab-egress vtysh -c "show interface brief"
```

### Expected IPv6 Address Table

| Node    | eth1           | eth2           | lo                    |
|---------|----------------|----------------|-----------------------|
| ingress | fc00:10::1/64  | fc00:12::1/64  | fc00:1000:1::1/128    |
| R1      | fc00:12::2/64  | fc00:23::1/64  | fc00:1000:2::1/128    |
| R2      | fc00:23::2/64  | fc00:34::1/64  | fc00:1000:3::1/128    |
| egress  | fc00:34::2/64  | fc00:40::1/64  | fc00:1000:4::1/128    |
| h1      | fc00:10::10/64 | —              | —                     |
| h2      | fc00:40::10/64 | —              | —                     |

---

## Step 6: Verify OSPFv6 Neighbors

```bash
# Check from ingress (should see R1 as neighbor)
docker exec clab-SRv6-Test-Lab-ingress vtysh -c "show ipv6 ospf6 neighbor"

# Check from R1 (should see ingress and R2)
docker exec clab-SRv6-Test-Lab-R1 vtysh -c "show ipv6 ospf6 neighbor"

# Check from R2 (should see R1 and egress)
docker exec clab-SRv6-Test-Lab-R2 vtysh -c "show ipv6 ospf6 neighbor"

# Check from egress (should see R2 as neighbor)
docker exec clab-SRv6-Test-Lab-egress vtysh -c "show ipv6 ospf6 neighbor"
```

All neighbors should be in **Full** state.

---

## Step 7: Verify OSPFv6 Routes

```bash
docker exec clab-SRv6-Test-Lab-ingress vtysh -c "show ipv6 route ospf6"
docker exec clab-SRv6-Test-Lab-egress vtysh -c "show ipv6 route ospf6"
```

You should see routes to remote loopbacks and link subnets learned via OSPFv6.

---

## Step 8: Verify SRv6 Locators

```bash
docker exec clab-SRv6-Test-Lab-ingress vtysh -c "show segment-routing srv6 locator"
docker exec clab-SRv6-Test-Lab-R1 vtysh -c "show segment-routing srv6 locator"
docker exec clab-SRv6-Test-Lab-R2 vtysh -c "show segment-routing srv6 locator"
docker exec clab-SRv6-Test-Lab-egress vtysh -c "show segment-routing srv6 locator"
```

### Expected Locators

| Node    | Locator | Prefix             |
|---------|---------|---------------------|
| ingress | LOC1    | fc00:1000:1::/48    |
| R1      | LOC1    | fc00:1000:2::/48    |
| R2      | LOC1    | fc00:1000:3::/48    |
| egress  | LOC1    | fc00:1000:4::/48    |

---

## Step 9: Verify SRv6 SID Table

```bash
docker exec clab-SRv6-Test-Lab-ingress vtysh -c "show segment-routing srv6 sid"
docker exec clab-SRv6-Test-Lab-egress vtysh -c "show segment-routing srv6 sid"
```

---

## Step 10: Verify SRv6 Kernel Sysctls

```bash
# Check IPv6 forwarding and SRv6 is enabled on all routers
for node in ingress R1 R2 egress; do
  echo "=== $node ==="
  docker exec clab-SRv6-Test-Lab-$node sysctl net.ipv6.conf.all.forwarding
  docker exec clab-SRv6-Test-Lab-$node sysctl net.ipv6.conf.all.seg6_enabled
done
```

All values should be `1`.

---

## Step 11: Test End-to-End Connectivity

### Ping from h1 to h2 (via the SRv6 path)

```bash
docker exec clab-SRv6-Test-Lab-h1 ping6 -c 4 fc00:40::10
```

### Ping from h1 to ingress gateway

```bash
docker exec clab-SRv6-Test-Lab-h1 ping6 -c 4 fc00:10::1
```

### Ping from h2 to egress gateway

```bash
docker exec clab-SRv6-Test-Lab-h2 ping6 -c 4 fc00:40::1
```

---

## Step 12: Advanced — Traceroute the SRv6 Path

```bash
docker exec clab-SRv6-Test-Lab-h1 traceroute6 -n fc00:40::10
```

Expected hops: `fc00:10::1` → `fc00:12::2` → `fc00:23::2` → `fc00:34::2` → `fc00:40::10`

---

## Troubleshooting

### FRR daemons not running?
```bash
docker exec clab-SRv6-Test-Lab-ingress vtysh -c "show version"
```

If vtysh is not available, check the FRR process:
```bash
docker exec clab-SRv6-Test-Lab-ingress ps aux | grep frr
```

### No OSPF neighbors?
```bash
# Check if the interface is actually up
docker exec clab-SRv6-Test-Lab-ingress ip -6 addr show

# Check OSPF config
docker exec clab-SRv6-Test-Lab-ingress vtysh -c "show running-config"
```

### Hosts can't ping?
```bash
# Verify host IP and routes
docker exec clab-SRv6-Test-Lab-h1 ip -6 addr show eth1
docker exec clab-SRv6-Test-Lab-h1 ip -6 route show
```

---

## Cleanup — Destroy the Lab

```bash
cd ~/uSID_Behaviors/topology
sudo clab destroy --topo test1.yml
```

---

## Network Topology Diagram

```
  [h1]                                                      [h2]
   |                                                         |
   | fc00:10::/64                                fc00:40::/64|
   |                                                         |
[ingress] ---fc00:12::/64--- [R1] ---fc00:23::/64--- [R2] ---fc00:34::/64--- [egress]
  lo: fc00:1000:1::1       lo: fc00:1000:2::1      lo: fc00:1000:3::1      lo: fc00:1000:4::1
  LOC1: fc00:1000:1::/48   LOC1: fc00:1000:2::/48  LOC1: fc00:1000:3::/48  LOC1: fc00:1000:4::/48
```
