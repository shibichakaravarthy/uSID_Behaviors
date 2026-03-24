# OSPFv6 Test Lab — Step-by-Step Instructions

## Topology Overview

```
[h1: fc00:10::10]
      |
      | fc00:10::/64
      |
  [ingress] ---fc00:12::/64--- [R1] ---fc00:23::/64--- [R2] ---fc00:34::/64--- [egress]
  lo: fc00:1000:1::1/128      lo: fc00:1000:2::1/128  lo: fc00:1000:3::1/128  lo: fc00:1000:4::1/128
                                                                                      |
                                                                               fc00:40::/64
                                                                                      |
                                                                               [h2: fc00:40::10]
```

All routers run **FRR OSPFv6**. ingress and egress redistribute their host-facing subnets into OSPF so h1 and h2 can reach each other.

---

## Prerequisites

```bash
clab version       # Containerlab installed?
docker --version   # Docker installed?
```

- **Containerlab**: https://containerlab.dev/install/
- **Docker**: https://docs.docker.com/engine/install/

---

## Step 1 — Pull Docker images

```bash
docker pull frrouting/frr:latest
docker pull alpine:latest
```

---

## Step 2 — Destroy any previous lab (if running)

```bash
cd ~/uSID_Behaviors/topology
sudo containerlab destroy -t test1.yml
```

---

## Step 3 — Deploy the lab

```bash
cd ~/uSID_Behaviors/topology
sudo containerlab deploy -t test1.yml
```

Expected: 6 nodes created — `ingress`, `R1`, `R2`, `egress`, `h1`, `h2`.

---

## Step 4 — Verify all containers are up

```bash
sudo containerlab inspect -t test1.yml
# or
docker ps --filter "label=clab-node-name"
```

All 6 containers must show status **Up**.

---

## Step 5 — Verify IPv6 addressing on routers

Run on each FRR node to confirm addresses are assigned:

```bash
docker exec clab-SRv6-Test-Lab-ingress vtysh -c "show interface brief"
docker exec clab-SRv6-Test-Lab-R1      vtysh -c "show interface brief"
docker exec clab-SRv6-Test-Lab-R2      vtysh -c "show interface brief"
docker exec clab-SRv6-Test-Lab-egress  vtysh -c "show interface brief"
```

| Node    | eth1            | eth2            | lo                   |
|---------|-----------------|-----------------|----------------------|
| ingress | fc00:10::1/64   | fc00:12::1/64   | fc00:1000:1::1/128   |
| R1      | fc00:12::2/64   | fc00:23::1/64   | fc00:1000:2::1/128   |
| R2      | fc00:23::2/64   | fc00:34::1/64   | fc00:1000:3::1/128   |
| egress  | fc00:34::2/64   | fc00:40::1/64   | fc00:1000:4::1/128   |

---

## Step 6 — Verify OSPFv6 neighbors are FULL

```bash
docker exec clab-SRv6-Test-Lab-ingress vtysh -c "show ipv6 ospf6 neighbor"
docker exec clab-SRv6-Test-Lab-R1      vtysh -c "show ipv6 ospf6 neighbor"
docker exec clab-SRv6-Test-Lab-R2      vtysh -c "show ipv6 ospf6 neighbor"
docker exec clab-SRv6-Test-Lab-egress  vtysh -c "show ipv6 ospf6 neighbor"
```

Expected neighbor state: **Full** on all links.

| Link            | Neighbors         |
|-----------------|-------------------|
| ingress ↔ R1    | ingress sees R1, R1 sees ingress |
| R1 ↔ R2         | R1 sees R2, R2 sees R1 |
| R2 ↔ egress     | R2 sees egress, egress sees R2 |

> **If state is stuck at Init/2-Way** — wait 30–60 s for OSPFv6 hello timers. If still stuck, see Troubleshooting.

---

## Step 7 — Verify OSPFv6 route table

```bash
docker exec clab-SRv6-Test-Lab-ingress vtysh -c "show ipv6 route ospf6"
docker exec clab-SRv6-Test-Lab-egress  vtysh -c "show ipv6 route ospf6"
```

Ingress must see `fc00:40::/64` (h2's subnet) via OSPF.  
Egress must see `fc00:10::/64` (h1's subnet) via OSPF.

---

## Step 8 — Verify host addressing and default routes

```bash
# h1
docker exec clab-SRv6-Test-Lab-h1 ip -6 addr show eth1
docker exec clab-SRv6-Test-Lab-h1 ip -6 route show

# h2
docker exec clab-SRv6-Test-Lab-h2 ip -6 addr show eth1
docker exec clab-SRv6-Test-Lab-h2 ip -6 route show
```

Expected:
- h1: address `fc00:10::10/64`, default via `fc00:10::1`
- h2: address `fc00:40::10/64`, default via `fc00:40::1`

---

## Step 9 — Test end-to-end connectivity

### h1 → ingress gateway
```bash
docker exec clab-SRv6-Test-Lab-h1 ping6 -c 4 fc00:10::1
```

### h2 → egress gateway
```bash
docker exec clab-SRv6-Test-Lab-h2 ping6 -c 4 fc00:40::1
```

### h1 → h2 (full end-to-end)
```bash
docker exec clab-SRv6-Test-Lab-h1 ping6 -c 4 fc00:40::10
```

### Traceroute h1 → h2
```bash
docker exec clab-SRv6-Test-Lab-h1 traceroute6 -n fc00:40::10
```

Expected hops: `fc00:10::1` → `fc00:12::2` → `fc00:23::2` → `fc00:34::2` → `fc00:40::10`

---

## Troubleshooting

### FRR not running?
```bash
docker exec clab-SRv6-Test-Lab-ingress ps aux | grep frr
docker exec clab-SRv6-Test-Lab-ingress vtysh -c "show version"
```

If FRR is not running, check that the `daemons` file is correctly mounted:
```bash
docker exec clab-SRv6-Test-Lab-ingress cat /etc/frr/daemons
```

### No OSPF neighbors?
```bash
# Check interfaces are up and IPv6 is assigned
docker exec clab-SRv6-Test-Lab-ingress ip -6 addr show
# Check IPv6 forwarding is enabled
docker exec clab-SRv6-Test-Lab-ingress sysctl net.ipv6.conf.all.forwarding
# Show running FRR config
docker exec clab-SRv6-Test-Lab-ingress vtysh -c "show running-config"
```

### Hosts can't ping gateway?
```bash
docker exec clab-SRv6-Test-Lab-h1 ip -6 addr show eth1
docker exec clab-SRv6-Test-Lab-h1 ip -6 route show
# If no default route, add it manually:
docker exec clab-SRv6-Test-Lab-h1 ip -6 route replace default via fc00:10::1 dev eth1
```

### h1 can reach gateway but not h2?
```bash
# Check ingress has route to fc00:40::/64
docker exec clab-SRv6-Test-Lab-ingress vtysh -c "show ipv6 route"
# Check IPv6 forwarding on all routers
for node in ingress R1 R2 egress; do
  echo "=== $node ==="
  docker exec clab-SRv6-Test-Lab-$node sysctl net.ipv6.conf.all.forwarding
done
```

---

## Cleanup

```bash
cd ~/uSID_Behaviors/topology
sudo containerlab destroy -t test1.yml
```
