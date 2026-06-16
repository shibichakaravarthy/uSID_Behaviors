#!/usr/bin/env bash
# =============================================================================
# start_monitoring.sh  —  Start the full uSID monitoring stack
#
# What this script does (in order):
#   1. Starts Grafana (systemd service)
#   2. Starts Prometheus  (~/Shibiraj/Application/prometheus-3.12.0.linux-amd64)
#   3. Copies telemetry.py into the edge1 container and runs it there
#      (edge1 is inside the topology so it can ping all 29 nodes)
#   4. Prints URLs and status
#
# Usage:
#   cd ~/Networking/uSID_Behaviors/uSID-thesis-clean
#   bash start_monitoring.sh
#
# Stop everything:
#   bash start_monitoring.sh stop
# =============================================================================

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROM_DIR="/home/shibi/Shibiraj/Application/prometheus-3.12.0.linux-amd64"
TELEMETRY="$SCRIPT_DIR/scripts/telemetry.py"
CONTAINER="clab-uSID-lab-edge1"
PROM_LOG="/tmp/prometheus_usid.log"
PROM_PID_FILE="/tmp/prometheus_usid.pid"

# ── Colours ───────────────────────────────────────────────────────────────────
GREEN='\033[0;32m'; YELLOW='\033[1;33m'; RED='\033[0;31m'; NC='\033[0m'
ok()   { echo -e "${GREEN}  ✓ $*${NC}"; }
warn() { echo -e "${YELLOW}  ⚠ $*${NC}"; }
fail() { echo -e "${RED}  ✗ $*${NC}"; }

# ── STOP mode ─────────────────────────────────────────────────────────────────
if [[ "${1:-}" == "stop" ]]; then
    echo "Stopping monitoring stack..."
    sudo systemctl stop grafana-server 2>/dev/null && ok "Grafana stopped" || warn "Grafana was not running"
    if [[ -f "$PROM_PID_FILE" ]]; then
        kill "$(cat "$PROM_PID_FILE")" 2>/dev/null && ok "Prometheus stopped" || warn "Prometheus PID stale"
        rm -f "$PROM_PID_FILE"
    else
        pkill -f "prometheus --config" 2>/dev/null && ok "Prometheus stopped" || warn "Prometheus was not running"
    fi
    docker exec "$CONTAINER" sh -c "pkill -f telemetry.py 2>/dev/null; echo done" 2>/dev/null \
        && ok "telemetry.py stopped inside $CONTAINER" \
        || warn "telemetry.py was not running (or container is down)"
    echo "Done."
    exit 0
fi

echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  uSID Lab — Monitoring Stack Startup"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

# ── 1. Grafana ─────────────────────────────────────────────────────────────────
echo ""
echo "[ 1/3 ] Grafana"
if systemctl is-active --quiet grafana-server; then
    ok "Grafana already running"
else
    # Try non-interactive sudo (works if NOPASSWD is set for this user)
    if sudo -n systemctl start grafana-server 2>/dev/null; then
        sleep 2
        if systemctl is-active --quiet grafana-server; then
            ok "Grafana started"
        else
            fail "Grafana failed to start — run manually: sudo systemctl start grafana-server"
        fi
    else
        warn "Grafana is not running. Start it manually in another terminal:"
        warn "  sudo systemctl start grafana-server"
        warn "Then re-run this script, or continue — Prometheus and telemetry will still start."
    fi
fi

# ── 2. Prometheus ──────────────────────────────────────────────────────────────
echo ""
echo "[ 2/3 ] Prometheus"

# Kill any stale instance
pkill -f "prometheus --config" 2>/dev/null || true
sleep 1

nohup "$PROM_DIR/prometheus" \
    --config.file="$PROM_DIR/prometheus.yml" \
    --web.enable-lifecycle \
    --log.level=warn \
    > "$PROM_LOG" 2>&1 &
PROM_PID=$!
echo "$PROM_PID" > "$PROM_PID_FILE"
disown "$PROM_PID"

# Wait up to 10 s for Prometheus to be healthy
for i in $(seq 1 10); do
    if curl -sf http://localhost:9090/-/healthy > /dev/null 2>&1; then
        ok "Prometheus started (PID $PROM_PID)"
        break
    fi
    sleep 1
    if [[ $i -eq 10 ]]; then
        fail "Prometheus did not become healthy in 10 s"
        fail "Check log: $PROM_LOG"
        exit 1
    fi
done

# ── 3. telemetry.py inside edge1 ──────────────────────────────────────────────
echo ""
echo "[ 3/3 ] telemetry.py  (inside $CONTAINER)"

if ! docker ps --format '{{.Names}}' | grep -q "^${CONTAINER}$"; then
    warn "Container $CONTAINER is not running."
    warn "Deploy the topology first:  sudo containerlab deploy -t topology/uSID.yml"
    warn "Then re-run this script."
    echo ""
    warn "Prometheus and Grafana are running — re-run this script after lab deploy."
else
    # ── Get edge1 management IP dynamically ──────────────────────────────────
    EDGE1_IP=$(docker inspect "$CONTAINER" \
        --format '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' \
        | awk '{print $1}')

    if [[ -z "$EDGE1_IP" ]]; then
        fail "Could not determine IP of $CONTAINER"
        exit 1
    fi
    ok "edge1 management IP: $EDGE1_IP"

    # ── Update prometheus.yml scrape target if IP changed ─────────────────────
    PROM_YML="$PROM_DIR/prometheus.yml"
    OLD_TARGET=$(grep -oP '(?<=")\d+\.\d+\.\d+\.\d+:8000(?=")' "$PROM_YML" 2>/dev/null || echo "")
    NEW_TARGET="${EDGE1_IP}:8000"

    if [[ "$OLD_TARGET" != "$NEW_TARGET" ]]; then
        if [[ -n "$OLD_TARGET" ]]; then
            sed -i "s|${OLD_TARGET}|${NEW_TARGET}|g" "$PROM_YML"
            ok "Updated Prometheus scrape target: $OLD_TARGET → $NEW_TARGET"
        else
            # No IP target found — replace localhost:8000 if present
            sed -i "s|localhost:8000|${NEW_TARGET}|g" "$PROM_YML"
            ok "Set Prometheus scrape target → $NEW_TARGET"
        fi
        # Hot-reload Prometheus config
        curl -sf -X POST http://localhost:9090/-/reload > /dev/null 2>&1 || true
    else
        ok "Prometheus scrape target already correct: $NEW_TARGET"
    fi

    # ── Kill any previous telemetry instance ─────────────────────────────────
    docker exec "$CONTAINER" sh -c \
        "pkill -f 'python3 telemetry' 2>/dev/null; pkill -f run_telemetry 2>/dev/null; sleep 1" \
        > /dev/null 2>&1 || true

    # ── Copy latest telemetry.py ──────────────────────────────────────────────
    docker cp "$TELEMETRY" "${CONTAINER}:/tmp/telemetry.py"
    docker exec "$CONTAINER" mkdir -p /tmp/data
    docker exec "$CONTAINER" sh -c "> /tmp/telemetry.log"  # clear old log

    # ── Launch via watchdog (Alpine-compatible: no disown) ───────────────────
    # The watchdog loop auto-restarts telemetry.py if it crashes.
    # We use 'nohup ... &' inside sh -c — this works on Alpine busybox.
    docker exec "$CONTAINER" sh -c "
        nohup sh -c '
            while true; do
                cd /tmp && python3 telemetry.py >> /tmp/telemetry.log 2>&1
                echo \"[watchdog] \$(date) — restarted\" >> /tmp/telemetry.log
                sleep 5
            done
        ' > /tmp/watchdog.log 2>&1 &
        echo \$! > /tmp/watchdog.pid
    "

    sleep 6  # wait for first ping round

    # ── Verify ───────────────────────────────────────────────────────────────
    FIRST_SNAP=$(docker exec "$CONTAINER" sh -c \
        "grep 'Snapshot:' /tmp/telemetry.log 2>/dev/null | head -1")
    PROM_UP=$(curl -s --max-time 3 "http://${EDGE1_IP}:8000/metrics" 2>/dev/null | \
        grep -c "^srv6_rtt_ms" || true)

    if [[ -n "$FIRST_SNAP" ]]; then
        ok "telemetry.py running with watchdog  (auto-restarts on crash)"
        ok "First measurement: $FIRST_SNAP"
    elif docker exec "$CONTAINER" sh -c \
        "grep -q 'Prometheus metrics' /tmp/telemetry.log 2>/dev/null"; then
        ok "telemetry.py started (first ping round in progress...)"
    else
        fail "telemetry.py may have crashed — check log:"
        fail "  docker exec $CONTAINER cat /tmp/telemetry.log"
    fi

    if [[ "$PROM_UP" -gt 0 ]]; then
        ok "Port 8000 reachable from host — $PROM_UP metric series exposed"
    else
        warn "Port 8000 not yet reachable at $EDGE1_IP — may still be starting"
    fi
fi

# ── Reload Prometheus to pick up any config changes ───────────────────────────
curl -sf -X POST http://localhost:9090/-/reload > /dev/null 2>&1 && \
    ok "Prometheus config reloaded" || true

# ── Summary ────────────────────────────────────────────────────────────────────
EDGE1_IP="${EDGE1_IP:-172.20.20.11}"
echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo -e "${GREEN}  All services started.${NC}"
echo ""
echo "  Grafana      →  http://localhost:3000"
echo "                  Login: admin / admin123"
echo "                  Dashboard: /d/usid-thesis-live/"
echo ""
echo "  Prometheus   →  http://localhost:9090/targets"
echo "                  (both targets must show UP)"
echo ""
echo "  Metrics      →  http://${EDGE1_IP}:8000/metrics"
echo "                  (raw Prometheus exposition from edge1)"
echo ""
echo "  Telemetry log →  docker exec $CONTAINER cat /tmp/telemetry.log"
echo ""
echo "  Stop all     →  bash start_monitoring.sh stop"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo ""
