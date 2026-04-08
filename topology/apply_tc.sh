#!/bin/bash

echo "Cleaning existing qdisc..."

NODES="R1 R2 R3 R4 R5 R6 R7 R8 R9 ingress egress"

for node in $NODES; do
  docker exec clab-SRv6-lab-$node bash -c '
    for i in $(ls /sys/class/net | grep eth); do
      tc qdisc del dev $i root 2>/dev/null
    done
  '
done

echo "Applying baseline delay to all interfaces..."

for node in $NODES; do
  docker exec clab-SRv6-lab-$node bash -c '
    for i in $(ls /sys/class/net | grep eth); do
      tc qdisc add dev $i root netem delay 2ms 0.5ms 2>/dev/null
    done
  '
done

echo "Configuring GOOD path (R2)..."
docker exec clab-SRv6-lab-R1 tc qdisc change dev eth2 root netem delay 3ms 1ms rate 100mbit
docker exec clab-SRv6-lab-R4 tc qdisc change dev eth2 root netem delay 3ms 1ms rate 100mbit
docker exec clab-SRv6-lab-R2 tc qdisc change dev eth4 root netem delay 3ms 1ms rate 100mbit

echo "Configuring SLOW path (R3)..."
docker exec clab-SRv6-lab-R1 tc qdisc change dev eth3 root netem delay 15ms 3ms
docker exec clab-SRv6-lab-R4 tc qdisc change dev eth3 root netem delay 15ms 3ms
docker exec clab-SRv6-lab-R3 tc qdisc change dev eth5 root netem delay 15ms 3ms

echo "Configuring BAD path (R7)..."
docker exec clab-SRv6-lab-R1 tc qdisc change dev eth4 root netem delay 8ms 2ms loss 2% rate 50mbit
docker exec clab-SRv6-lab-R4 tc qdisc change dev eth4 root netem delay 8ms 2ms loss 2% rate 50mbit
docker exec clab-SRv6-lab-R7 tc qdisc change dev eth5 root netem delay 8ms 2ms loss 2% rate 50mbit

echo "Adding egress delay..."
docker exec clab-SRv6-lab-R6 tc qdisc change dev eth4 root netem delay 5ms
docker exec clab-SRv6-lab-R8 tc qdisc change dev eth4 root netem delay 5ms

echo "Done!"