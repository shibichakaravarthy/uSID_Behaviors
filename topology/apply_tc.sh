#!/bin/bash
set -euo pipefail
#-e stop if any error occurs
#-u stop if any variable is not set
#-o pipefail stop if any command in a pipe fails

# ================= CONFIG =================
LAB_NAME="SRv6-lab"
NODES=("R1" "R2" "R3" "R4" "R5" "R6" "R7" "R8" "R9" "ingress" "egress")
DYNAMIC_NODES=("R3" "R7")

# ================= COLORS =================
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

# ================= LOGGING =================
log_info() { printf "${GREEN}[INFO]${NC} $1\n"; }
log_warn() { printf "${YELLOW}[WARN]${NC} $1\n"; }
log_error() { printf "${RED}[ERROR]${NC} $1\n"; }

# \n = newline
# \t = tab
# \r = carriage return
# \b = backspace
# \a = alert
# \\ = backslash
# \" = double quote
# \' = single quote
#echo        → print
#-e          → enable formatting
#${GREEN}    → start green color
#[INFO]      → label
#${NC}       → reset color
#$1          → actual message

# ================= CONTAINER =================
check_container() {
  local node=$1
  local name="clab-${LAB_NAME}-${node}"
  
  if docker ps --filter "name=${name}$" --quiet | grep -q .; then
    return 0
  else
    return 1
  fi
}

exec_in_container() {
  local node=$1
  local cmd=$2
  local name="clab-${LAB_NAME}-${node}"
  
  if ! docker exec "$name" bash -c "$cmd"; then
    log_error "Failed on ${node}"
    return 1
  fi
}

# ================= RESET =================
reset_qdisc() {
  local node=$1
  
  if ! check_container "$node"; then
    log_warn "Container ${node} not found, skipping"
    return 0
  fi
  
  log_info "Resetting $node"
  
  exec_in_container "$node" '
    for iface in $(ls /sys/class/net | grep -E "^eth[0-9]"); do
      tc qdisc del dev "$iface" root 2>/dev/null || true
    done
  '
}

# iface - interface
# 2>/dev/null - Redirect error output to null
# || true - OR true (if the previous command fails, run true which does nothing)

reset_all() {
  for n in "${NODES[@]}"; do
    reset_qdisc "$n"
  done
}

# ================= IMPAIRMENT =================
apply_profile() {
  local node=$1 iface=$2 rate=$3 delay=$4 jitter=$5 red_min=$6 red_max=$7 proc=$8
  
  if ! check_container "$node"; then
    log_warn "Container ${node} not found, skipping"
    return 0
  fi
  
  log_info "Applying $node::$iface (rate=$rate, delay=$delay)"
  
  exec_in_container "$node" "
    tc qdisc add dev $iface root handle 1: tbf rate $rate burst 1mbit latency 300ms
    tc qdisc add dev $iface parent 1:1 handle 10: red \
      limit 500000 min $red_min max $red_max avpkt 1000 probability 0.01
    tc qdisc add dev $iface parent 10:1 handle 20: netem \
      delay $delay $jitter distribution normal
    tc qdisc add dev $iface parent 20:1 handle 30: netem \
      delay ${proc}ms
  "
}

# ================= TOPOLOGY =================
configure_topology() {

  log_info "===== INGRESS → LEAF ====="
  apply_profile "ingress" "eth2" "100mbit" "2ms" "0.5ms" "30000" "90000" "0.3"
  apply_profile "ingress" "eth3" "90mbit"  "3ms" "1ms"   "25000" "80000" "0.4"


  log_info "===== LEAF → SPINE (Clos Fabric) ====="

  # R1 paths (diversified)
  apply_profile "R1" "eth2" "200mbit" "2ms"   "0.5ms" "50000" "150000" "0.2"
  apply_profile "R1" "eth3" "150mbit" "3ms"   "1ms"   "40000" "120000" "0.3"
  apply_profile "R1" "eth4" "180mbit" "1.5ms" "0.3ms" "30000" "100000" "0.2"

  # R4 paths (slightly worse)
  apply_profile "R4" "eth2" "170mbit" "2.5ms" "0.7ms" "50000" "140000" "0.3"
  apply_profile "R4" "eth3" "140mbit" "3.5ms" "1.2ms" "40000" "120000" "0.4"
  apply_profile "R4" "eth4" "160mbit" "2ms"   "0.5ms" "30000" "100000" "0.3"


  log_info "===== SPINE → LEAF ====="

  # R2 side (congested spine)
  apply_profile "R2" "eth3" "120mbit" "4ms" "1.5ms" "20000" "80000" "0.6"
  apply_profile "R2" "eth4" "110mbit" "5ms" "2ms"   "20000" "70000" "0.7"
  apply_profile "R2" "eth5" "100mbit" "5ms" "2ms"   "15000" "60000" "0.8"
  apply_profile "R2" "eth6" "90mbit"  "6ms" "2.5ms" "15000" "60000" "0.9"

  # R3 side (balanced)
  apply_profile "R3" "eth3" "150mbit" "3ms"   "1ms"   "30000" "100000" "0.5"
  apply_profile "R3" "eth4" "140mbit" "3ms"   "1ms"   "30000" "90000"  "0.5"
  apply_profile "R3" "eth5" "130mbit" "3.5ms" "1.2ms" "25000" "80000"  "0.6"
  apply_profile "R3" "eth6" "120mbit" "4ms"   "1.5ms" "20000" "70000"  "0.6"

  # R7 side (fast spine)
  apply_profile "R7" "eth3" "180mbit" "2ms"   "0.5ms" "40000" "120000" "0.3"
  apply_profile "R7" "eth4" "170mbit" "2ms"   "0.5ms" "40000" "120000" "0.3"
  apply_profile "R7" "eth5" "160mbit" "2.5ms" "0.7ms" "35000" "110000" "0.4"
  apply_profile "R7" "eth6" "150mbit" "3ms"   "1ms"   "30000" "100000" "0.4"


  log_info "===== EXIT PATH (CRITICAL BOTTLENECK) ====="

  apply_profile "R6" "eth4" "60mbit" "6ms" "2ms"   "15000" "50000" "1.0"
  apply_profile "R8" "eth4" "80mbit" "5ms" "1.5ms" "20000" "70000" "0.8"
}

# ================= DYNAMIC =================
stop_dynamic() {
  local node=$1
  
  if ! check_container "$node"; then
    return 0
  fi
  
  exec_in_container "$node" "pkill -f '[s]leep.*tc qdisc change' 2>/dev/null || true"
}

start_dynamic() {
  local node=$1
  local iface=$2
  
  if ! check_container "$node"; then
    log_warn "Container ${node} not found, skipping dynamic setup"
    return 0
  fi
  
  log_info "Starting dynamic impairment on $node::$iface"
  stop_dynamic "$node"
  
  exec_in_container "$node" "
    nohup bash -c '
      while true; do
        tc qdisc change dev '$iface' parent 10:1 handle 20: netem delay 6ms 0.5ms
        sleep 60
        tc qdisc change dev '$iface' parent 10:1 handle 20: netem delay 9ms 2ms
        sleep 60
      done
    ' > /tmp/dynamic_${iface}.log 2>&1 &
    echo \$! > /tmp/dynamic_${iface}.pid
  "
  
  log_info "Dynamic process started on $node::$iface"
}

# ================= MAIN =================
main() {
  echo ""
  echo "=========================================="
  echo "  Network Impairment Setup"
  echo "  Lab: ${LAB_NAME}"
  echo "=========================================="
  echo ""
  
  log_info "Checking for containers..."
  local count=0
  for n in "${NODES[@]}"; do
    if check_container "$n"; then
      count=$((count+1))
    fi
  done
  
  if [ "$count" -eq 0 ]; then
    log_error "No containers found! Start Containerlab with: sudo clab deploy"
    exit 1
  fi
  
  log_info "Found $count containers"
  echo ""
  
  log_info "Resetting all impairments..."
  reset_all
  echo ""
  
  log_info "Applying network impairments..."
  configure_topology
  echo ""
  
  log_info "Starting dynamic congestion cycling..."
  for n in "${DYNAMIC_NODES[@]}"; do
    start_dynamic "$n" "eth5"
  done
  echo ""
  
  echo "=========================================="
  echo "  Setup Complete!"
  echo "=========================================="
  echo ""
  echo "Verify with:"
  echo "  docker exec clab-${LAB_NAME}-R1 tc qdisc show dev eth2"
  echo ""
  echo "Reset all:"
  echo "  $0 --reset"
  echo ""
}

# ================= ENTRY =================
if [[ "${1:-}" == "--reset" ]]; then
  log_info "Resetting all impairments..."
  reset_all
  log_info "All qdisc removed"
  exit 0
fi

main