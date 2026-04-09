#!/bin/bash

#==============================================================================
# FRR Containerlab Impairment Script
# Purpose: Apply realistic network conditions (delay, jitter, bandwidth limits)
#          to traditional routing baseline before SRv6 experiments
#
# Topology: 12-node lab with core, mid, and edge paths
# Impairments: TBF (shaping) + RED (congestion) + netem (delay/jitter)
#==============================================================================

set -euo pipefail  # Fail fast on errors, undefined vars, pipe failures

# Color output for clarity
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'  # No Color

# Configuration
CONTAINERLAB_NAME="SRv6-lab"
NODES=("R1" "R2" "R3" "R4" "R5" "R6" "R7" "R8" "R9" "ingress" "egress")
DYNAMIC_NODES=("R3" "R7")  # Nodes with dynamic congestion cycling

# ============================================================================
# UTILITY FUNCTIONS
# ============================================================================

log_info() {
  echo -e "${GREEN}[INFO]${NC} $1"
}

log_warn() {
  echo -e "${YELLOW}[WARN]${NC} $1"
}

log_error() {
  echo -e "${RED}[ERROR]${NC} $1"
}

# Validate container exists
check_container() {
  local node=$1
  local container_name="clab-${CONTAINERLAB_NAME}-${node}"
  
  if ! docker ps --filter "name=${container_name}$" --quiet | grep -q .; then
    log_error "Container ${container_name} not found. Verify Containerlab is running."
    return 1
  fi
  return 0
}

# Execute command inside container with error handling
exec_in_container() {
  local node=$1
  local cmd=$2
  local container_name="clab-${CONTAINERLAB_NAME}-${node}"
  
  if ! docker exec "$container_name" bash -c "$cmd" 2>/dev/null; then
    log_warn "Failed to execute on ${container_name}: $cmd"
    return 1
  fi
  return 0
}

# ============================================================================
# QDISC MANAGEMENT
# ============================================================================

# Remove all qdisc from a node
reset_qdisc() {
  local node=$1
  
  if ! check_container "$node"; then
    return 1
  fi
  
  log_info "Resetting qdisc on ${node}..."
  
  exec_in_container "$node" '
    for iface in $(ls /sys/class/net 2>/dev/null | grep -E "^eth[0-9]"); do
      tc qdisc del dev "$iface" root 2>/dev/null || true
    done
  '
}

# Apply comprehensive impairment profile to an interface
# Uses: TBF (token bucket filter for bandwidth) 
#       RED (random early detection for congestion)
#       netem (network emulation for delay + jitter)
#       netem (processing delay - router CPU overhead)
#
# Philosophy: Let RED handle realistic congestion drops, not artificial loss %.
# This models real networks where packet drops occur due to queue exhaustion,
# not random chance.
apply_profile() {
  local node=$1
  local iface=$2
  local rate=$3
  local delay=$4
  local jitter=$5
  local red_min=$6    # RED min queue depth (bytes)
  local red_max=$7    # RED max queue depth (bytes)
  local proc_delay=$8 # Router processing delay (ms)
  
  if ! check_container "$node"; then
    return 1
  fi
  
  log_info "Applying profile to ${node}::${iface} (rate=${rate}, delay=${delay}+${proc_delay}ms proc)"
  
  exec_in_container "$node" "
    # Step 1: TBF (Token Bucket Filter) - bandwidth shaping
    # Limits throughput to specified rate with burst allowance
    tc qdisc add dev $iface root handle 1: tbf \
      rate $rate burst 1mbit latency 300ms
    
    # Step 2: RED (Random Early Detection)
    # Early signal when queue builds (realistic congestion feedback)
    # Probability 0.01 = 1% drop when between min and max
    # This is subtle, as in real networks
    tc qdisc add dev $iface parent 1:1 handle 10: red \
      limit 500000 \
      min $red_min \
      max $red_max \
      avpkt 1000 \
      probability 0.01
    
    # Step 3: netem (Network Emulation) - Link delay + jitter
    # Realistic propagation delay and timing variation
    tc qdisc add dev $iface parent 10:1 handle 20: netem \
      delay $delay $jitter distribution normal
    
    # Step 4: netem (Processing delay) - Router CPU overhead
    # Real routers have microsecond-scale processing overhead per packet
    # Subtle but measurable effect on latency
    tc qdisc add dev $iface parent 20:1 handle 30: netem \
      delay ${proc_delay}ms
  "
}

# ============================================================================
# DYNAMIC IMPAIRMENT (Congestion Cycling)
# ============================================================================

# Stop any existing dynamic impairment processes for a node
stop_dynamic_impairment() {
  local node=$1
  local iface=$2
  
  log_info "Stopping dynamic impairment on ${node}::${iface}..."
  
  exec_in_container "$node" "
    pkill -f '[s]leep.*tc qdisc change' 2>/dev/null || true
  "
}

# Start dynamic congestion cycling on an interface
# Uses SUBTLE variation: 6ms → 9ms → 6ms (slow cycles)
# This reflects realistic network behavior, not artificial lab cycling
start_dynamic_impairment() {
  local node=$1
  local iface=$2
  
  if ! check_container "$node"; then
    return 1
  fi
  
  log_info "Starting dynamic impairment on ${node}::${iface} (subtle variation)"
  
  # First, stop any existing process
  stop_dynamic_impairment "$node" "$iface"
  
  # Start new cycling process in background
  exec_in_container "$node" "
    nohup bash -c '
      while true; do
        # Phase 1: Normal operation (6ms delay, low jitter)
        tc qdisc change dev $iface parent 10:1 handle 20: netem delay 6ms 0.5ms
        sleep 60
        
        # Phase 2: Slight congestion buildup (9ms delay, increased jitter)
        tc qdisc change dev $iface parent 10:1 handle 20: netem delay 9ms 2ms
        sleep 60
      done
    ' > /tmp/impair_${iface}.log 2>&1 &
  "
}

# ============================================================================
# TOPOLOGY PROFILES
# ============================================================================

configure_topology() {
  log_info "Configuring CORE path (fast spine routers)"
  # Core backbone: high bandwidth, minimal delay, low processing overhead
  # RED scaled for 200mbit: larger queue depths
  apply_profile "R1" "eth2" "200mbit" "2ms" "0.5ms" "50000" "150000" "0.2"
  apply_profile "R4" "eth2" "200mbit" "2ms" "0.5ms" "50000" "150000" "0.2"
  apply_profile "R2" "eth4" "200mbit" "2ms" "0.5ms" "50000" "150000" "0.2"
  
  log_info "Configuring MID path (moderate speed)"
  # Mid-tier: reduced capacity, moderate delay
  # RED scaled for 80mbit: medium queue depths
  apply_profile "R1" "eth3" "80mbit" "10ms" "2ms" "20000" "80000" "0.5"
  apply_profile "R4" "eth3" "80mbit" "10ms" "2ms" "20000" "80000" "0.5"
  apply_profile "R3" "eth5" "80mbit" "10ms" "2ms" "20000" "80000" "0.5"
  
  log_info "Configuring EDGE path (constrained, high latency)"
  # Edge: limited bandwidth, high delay
  # RED scaled for 30mbit: smaller queue depths
  # Higher processing delay from edge routers
  apply_profile "R1" "eth4" "30mbit" "15ms" "5ms" "10000" "40000" "1.0"
  apply_profile "R4" "eth4" "30mbit" "15ms" "5ms" "10000" "40000" "1.0"
  apply_profile "R7" "eth5" "30mbit" "15ms" "5ms" "10000" "40000" "1.0"
  
  log_info "Configuring EGRESS shaping"
  # Egress nodes: moderate capacity, good conditions
  # RED scaled for 60mbit: medium-low queue depths
  apply_profile "R6" "eth4" "60mbit" "5ms" "1ms" "25000" "90000" "0.5"
  apply_profile "R8" "eth4" "60mbit" "5ms" "1ms" "25000" "90000" "0.5"
}

# ============================================================================
# MAIN EXECUTION
# ============================================================================

main() {
  echo ""
  echo "╔═════════════════════════════════════════════════════════════╗"
  echo "║  FRR Containerlab Network Impairment Configuration         ║"
  echo "║  Topology: ${CONTAINERLAB_NAME}"
  echo "╚═════════════════════════════════════════════════════════════╝"
  echo ""
  
  # Validate all containers exist
  log_info "Validating container availability..."
  local container_count=0
  for node in "${NODES[@]}"; do
    if check_container "$node"; then
      container_count=$((container_count + 1))
    fi
  done
  
  if [ "$container_count" -eq 0 ]; then
    log_error "No containers found! Start Containerlab with: sudo clab deploy"
    exit 1
  fi
  log_info "Found ${container_count} containers"
  echo ""
  
  # Reset baseline
  log_info "Resetting all qdisc..."
  for node in "${NODES[@]}"; do
    reset_qdisc "$node"
  done
  log_info "Baseline reset complete"
  echo ""
  
  # Apply impairment profiles
  configure_topology
  echo ""
  
  # Apply dynamic conditions
  log_info "Starting dynamic impairment cycling..."
  for node in "${DYNAMIC_NODES[@]}"; do
    start_dynamic_impairment "$node" "eth5"
  done
  echo ""
  
  # Summary
  echo "╔═════════════════════════════════════════════════════════════╗"
  echo "║  Configuration Complete - Realistic Baseline Established    ║"
  echo "╚═════════════════════════════════════════════════════════════╝"
  echo ""
  echo "Impairment Strategy (Realistic, Not Artificial):"
  echo "  ✓ Bandwidth shaping (TBF - Token Bucket Filter)"
  echo "  ✓ Congestion detection (RED - Random Early Detection @ 1%)"
  echo "  ✓ Propagation delay + jitter (netem)"
  echo "  ✓ Router processing delay (0.2ms-1.0ms per tier)"
  echo "  ✓ Dynamic subtle variation (6-9ms cycles, 60s intervals)"
  echo ""
  echo "  REMOVED: Static packet loss percentage"
  echo "   → RED handles realistic congestion drops instead"
  echo ""
  echo "Topology Configuration:"
  echo "  CORE (R1,R2,R4 - Spine):"
  echo "    • Bandwidth: 200mbit  | Link delay: 2ms  | Processing: 0.2ms"
  echo "    • RED tuning: min=50KB, max=150KB (large queue)"
  echo ""
  echo "  MID (R3,R5,R6 - Distribution):"
  echo "    • Bandwidth: 80mbit   | Link delay: 10ms | Processing: 0.5ms"
  echo "    • RED tuning: min=20KB, max=80KB (medium queue)"
  echo ""
  echo "  EDGE (R1,R4,R7 - Access):"
  echo "    • Bandwidth: 30mbit   | Link delay: 15ms | Processing: 1.0ms"
  echo "    • RED tuning: min=10KB, max=40KB (small queue)"
  echo ""
  echo "  EGRESS (R6,R8):"
  echo "    • Bandwidth: 60mbit   | Link delay: 5ms  | Processing: 0.5ms"
  echo "    • RED tuning: min=25KB, max=90KB (medium queue)"
  echo ""
  echo "Dynamic Impairment on R3::eth5 and R7::eth5:"
  echo "  • Phase 1 (60s): 6ms delay (normal operation)"
  echo "  • Phase 2 (60s): 9ms delay + jitter (realistic variation)"
  echo "  → Slow, subtle cycles reflect real network behavior"
  echo ""
  echo "Verification:"
  echo "  docker exec clab-${CONTAINERLAB_NAME}-R1 tc -s qdisc show dev eth2"
  echo "  docker exec clab-${CONTAINERLAB_NAME}-R3 cat /tmp/impair_eth5.log"
  echo ""
  echo "Reset all impairments:"
  echo "  $0 --reset"
  echo ""
}

# Handle cleanup option
if [[ "${1:-}" == "--reset" || "${1:-}" == "--clean" ]]; then
  log_info "Resetting all impairments..."
  for node in "${NODES[@]}"; do
    reset_qdisc "$node"
  done
  log_info "All qdisc removed. Baseline restored."
  exit 0
fi

# Run main
main