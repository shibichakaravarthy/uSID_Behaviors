#!/bin/bash

set -euo pipefail

LAB_NAME="uSID-lab"

# Infrastructure nodes only (end-hosts / switches do not need TC impairments)
NODES=(
    edge1 edge2 edge3 edge4
    ids1 ids2 ids3
    firewall
    R1 R2 R3 R4 R5 R6 R7 R8 R9
    ce1 ce2 ce3 ce4
)

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

log_info()  { printf "${GREEN}[INFO]${NC} %s\n" "$1"; }
log_warn()  { printf "${YELLOW}[WARN]${NC} %s\n" "$1"; }
log_error() { printf "${RED}[ERROR]${NC} %s\n" "$1"; }

container_name() {
    echo "clab-${LAB_NAME}-$1"
}

# Returns 0 (true) if the container is running, 1 otherwise.
check_container() {
    docker ps \
        --filter "name=^/$(container_name "$1")$" \
        --quiet | grep -q .
}

interface_exists() {
    local node=$1
    local iface=$2

    docker exec "$(container_name "$node")" \
        ip link show "$iface" >/dev/null 2>&1
}

exec_in_container() {
    local node=$1
    local cmd=$2

    docker exec -u root \
        "$(container_name "$node")" \
        bash -c "$cmd"
}

reset_qdisc() {
    local node=$1

    if ! check_container "$node"; then
        log_warn "$node not running – skipping"
        return
    fi

    log_info "Resetting qdiscs on $node"

    exec_in_container "$node" '
        for iface in $(ls /sys/class/net | grep "^eth")
        do
            tc qdisc del dev $iface root 2>/dev/null || true
        done
    '
}

reset_all() {
    for n in "${NODES[@]}"; do
        reset_qdisc "$n"
    done
}

apply_profile() {
    local node=$1
    local iface=$2
    local delay=$3
    local jitter=$4

    if ! check_container "$node"; then
        log_warn "$node not running – skipping"
        return
    fi

    if ! interface_exists "$node" "$iface"; then
        log_warn "$node::$iface missing – skipping"
        return
    fi

    log_info "$node::$iface  delay=$delay  jitter=$jitter"

    exec_in_container "$node" "
        tc qdisc del dev $iface root 2>/dev/null || true
        tc qdisc add dev $iface root netem \
            delay $delay $jitter distribution normal \
            loss 0.2%
    "
}

configure_topology() {

    # ── Ingress edge nodes ──────────────────────────────────────────────────
    # edge1: eth1→ce1 (client-side), eth2→ids1 (fabric-side)
    log_info "===== INGRESS EDGES ====="
    apply_profile edge1 eth2 2ms 0.5ms   # edge1 → ids1

    # edge2: eth1→ce4 (client-side), eth2→ids2 (fabric-side)
    apply_profile edge2 eth2 2ms 0.5ms   # edge2 → ids2

    # edge3: eth1→ce3 (client-side), eth2→ids3 (fabric-side)
    apply_profile edge3 eth2 2ms 0.5ms   # edge3 → ids3

    # ── Egress edge node ────────────────────────────────────────────────────
    # edge4: eth1→firewall (fabric-side), eth2→ce2 (server-side)
    log_info "===== EGRESS EDGE ====="
    apply_profile edge4 eth1 2ms 0.5ms   # firewall → edge4

    # ── IDS nodes ───────────────────────────────────────────────────────────
    # ids1: eth1→edge1, eth2→R1, eth3→R4
    log_info "===== IDS NODES ====="
    apply_profile ids1 eth2 1ms 0.3ms    # ids1 → R1
    apply_profile ids1 eth3 1ms 0.3ms    # ids1 → R4

    # ids2: eth1→edge2, eth2→R9
    apply_profile ids2 eth2 1ms 0.3ms    # ids2 → R9

    # ids3: eth1→edge3, eth2→R5
    apply_profile ids3 eth2 1ms 0.3ms    # ids3 → R5

    # ── Firewall ────────────────────────────────────────────────────────────
    # firewall: eth1→R6, eth2→R8, eth3→edge4
    log_info "===== FIREWALL ====="
    apply_profile firewall eth1 1ms 0.2ms  # firewall ← R6
    apply_profile firewall eth2 1ms 0.2ms  # firewall ← R8
    apply_profile firewall eth3 2ms 0.5ms  # firewall → edge4

    # ── Leaf routers ────────────────────────────────────────────────────────
    # R1: eth1→ids1, eth2→R2, eth3→R3, eth4→R7
    log_info "===== LEAF TO SPINE ====="
    apply_profile R1 eth2 2ms  0.5ms   # R1 → R2
    apply_profile R1 eth3 3ms  1ms     # R1 → R3
    apply_profile R1 eth4 1.5ms 0.3ms  # R1 → R7

    # R4: eth1→ids1, eth2→R2, eth3→R3, eth4→R7
    apply_profile R4 eth2 2.5ms 0.7ms  # R4 → R2
    apply_profile R4 eth3 3.5ms 1.2ms  # R4 → R3
    apply_profile R4 eth4 2ms   0.5ms  # R4 → R7

    # R5: eth1→R2, eth2→R3, eth3→R7, eth4→ids3
    apply_profile R5 eth1 2ms  0.5ms   # R5 → R2
    apply_profile R5 eth2 3ms  1ms     # R5 → R3
    apply_profile R5 eth3 2ms  0.5ms   # R5 → R7
    apply_profile R5 eth4 1ms  0.3ms   # R5 → ids3

    # R6: eth1→R2, eth2→R3, eth3→R7, eth4→firewall
    apply_profile R6 eth1 3ms  1ms     # R6 → R2
    apply_profile R6 eth2 3ms  1ms     # R6 → R3
    apply_profile R6 eth3 2ms  0.5ms   # R6 → R7
    apply_profile R6 eth4 6ms  2ms     # R6 → firewall

    # R8: eth1→R2, eth2→R3, eth3→R7, eth4→firewall
    apply_profile R8 eth1 3ms  1ms     # R8 → R2
    apply_profile R8 eth2 3ms  1ms     # R8 → R3
    apply_profile R8 eth3 2ms  0.5ms   # R8 → R7
    apply_profile R8 eth4 5ms  1.5ms   # R8 → firewall

    # R9: eth1→R2, eth2→R3, eth3→R7, eth4→ids2
    apply_profile R9 eth1 3ms  1ms     # R9 → R2
    apply_profile R9 eth2 3ms  1ms     # R9 → R3
    apply_profile R9 eth3 2ms  0.5ms   # R9 → R7
    apply_profile R9 eth4 1ms  0.3ms   # R9 → ids2

    # ── Spine routers ───────────────────────────────────────────────────────
    # R2: eth1→R1, eth2→R4, eth3→R5, eth4→R6, eth5→R8, eth6→R9
    log_info "===== SPINE ROUTERS ====="
    apply_profile R2 eth3 4ms  1.5ms   # R2 → R5
    apply_profile R2 eth4 5ms  2ms     # R2 → R6
    apply_profile R2 eth5 5ms  2ms     # R2 → R8
    apply_profile R2 eth6 6ms  2.5ms   # R2 → R9

    # R3: eth1→R1, eth2→R4, eth3→R5, eth4→R6, eth5→R8, eth6→R9
    apply_profile R3 eth3 3ms  1ms     # R3 → R5
    apply_profile R3 eth4 3ms  1ms     # R3 → R6
    apply_profile R3 eth5 3.5ms 1.2ms  # R3 → R8
    apply_profile R3 eth6 4ms  1.5ms   # R3 → R9

    # R7: eth1→R1, eth2→R4, eth3→R5, eth4→R6, eth5→R8, eth6→R9
    apply_profile R7 eth3 2ms  0.5ms   # R7 → R5
    apply_profile R7 eth4 2ms  0.5ms   # R7 → R6
    apply_profile R7 eth5 2.5ms 0.7ms  # R7 → R8
    apply_profile R7 eth6 3ms  1ms     # R7 → R9
}

verify_interface() {
    local node=$1
    local iface=$2

    echo ""
    echo "$node::$iface"

    docker exec \
        "$(container_name "$node")" \
        tc qdisc show dev "$iface"
}

verify_impairments() {
    echo ""
    echo "===== Verification ====="

    # Ingress edges
    verify_interface edge1 eth2
    verify_interface edge2 eth2
    verify_interface edge3 eth2

    # Egress edge
    verify_interface edge4 eth1

    # IDS
    verify_interface ids1 eth2
    verify_interface ids1 eth3
    verify_interface ids2 eth2
    verify_interface ids3 eth2

    # Firewall
    verify_interface firewall eth1
    verify_interface firewall eth2
    verify_interface firewall eth3

    # Leaf routers
    verify_interface R1 eth2
    verify_interface R1 eth3
    verify_interface R1 eth4

    verify_interface R4 eth2
    verify_interface R4 eth3
    verify_interface R4 eth4

    verify_interface R5 eth1
    verify_interface R5 eth4

    verify_interface R6 eth4
    verify_interface R8 eth4
    verify_interface R9 eth4

    # Spine routers
    verify_interface R2 eth3
    verify_interface R3 eth3
    verify_interface R7 eth3
}

main() {
    echo ""
    echo "======================================"
    echo "  Network Impairment Framework"
    echo "======================================"
    echo ""

    local count=0

    for n in "${NODES[@]}"; do
        check_container "$n" && count=$((count + 1)) || true
    done

    if [[ $count -eq 0 ]]; then
        log_error "No running containers found – is the lab deployed?"
        exit 1
    fi

    log_info "Found $count / ${#NODES[@]} infrastructure containers"

    reset_all

    configure_topology

    verify_impairments

    echo ""
    echo "======================================"
    echo " Lab Ready"
    echo "======================================"
    echo ""
}

# ── Entry point ─────────────────────────────────────────────────────────────
case "${1:-}" in
    --reset)
        reset_all
        exit 0
        ;;
    --verify)
        verify_impairments
        exit 0
        ;;
    "")
        main
        ;;
    *)
        echo "Usage: $0 [--reset | --verify]"
        exit 1
        ;;
esac
