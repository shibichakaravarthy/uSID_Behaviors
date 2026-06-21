#!/usr/bin/env bash
# =============================================================================
# start_monitoring.sh  —  Start the telemetry-only monitoring stack
#
# Pipeline:
#   1. topology_mapper.py      -> writes data/topology_graph.json
#   2. Telemetry_Collector.py  -> exposes Prometheus metrics on localhost:8000
#   3. Prometheus              -> scrapes localhost:8000
#   4. Grafana (optional)      -> dashboard visualization
#
# Usage:
#   cd ~/Networking/uSID_Behaviors/uSID-thesis-clean
#   bash start_monitoring.sh
#
# Stop:
#   bash start_monitoring.sh stop
# =============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORKSPACE_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
VENV_PYTHON="${SCRIPT_DIR}/.venv/bin/python"
TOPOLOGY_MAPPER="${SCRIPT_DIR}/scripts/V1/topology_mapper.py"
TELEMETRY_COLLECTOR="${SCRIPT_DIR}/scripts/V1/Telemetry_Collector.py"
PROM_DIR="/home/shibi/Shibiraj/Application/prometheus-3.12.0.linux-amd64"
PROM_YML="${PROM_DIR}/prometheus.yml"
PROM_LOG="/tmp/prometheus_usid.log"
PROM_PID_FILE="/tmp/prometheus_usid.pid"
TELEMETRY_LOG="/tmp/usid_telemetry.log"
TELEMETRY_PID_FILE="/tmp/usid_telemetry.pid"
METRICS_URL="http://localhost:8000/metrics"
PROM_HEALTH_URL="http://localhost:9090/-/healthy"
PROM_JOB_START="# BEGIN usid-telemetry"
PROM_JOB_END="# END usid-telemetry"

GREEN='\033[0;32m'; YELLOW='\033[1;33m'; RED='\033[0;31m'; NC='\033[0m'
ok()   { echo -e "${GREEN}  [ok] $*${NC}"; }
warn() { echo -e "${YELLOW}  [warn] $*${NC}"; }
fail() { echo -e "${RED}  [fail] $*${NC}"; }

stop_pid_file() {
    local pid_file="$1"
    if [[ -f "${pid_file}" ]]; then
        local pid
        pid="$(cat "${pid_file}")"
        if kill "${pid}" 2>/dev/null; then
            ok "Stopped PID ${pid}"
        else
            warn "PID file ${pid_file} was stale"
        fi
        rm -f "${pid_file}"
    fi
}

ensure_prometheus_job() {
    if [[ ! -f "${PROM_YML}" ]]; then
        return
    fi

    "${VENV_PYTHON}" - <<'PY' "${PROM_YML}" "${PROM_JOB_START}" "${PROM_JOB_END}"
from pathlib import Path
import sys

prom_yml = Path(sys.argv[1])
start_marker = sys.argv[2]
end_marker = sys.argv[3]
block = f"""{start_marker}
  - job_name: "srv6-telemetry"
    scrape_interval: 5s
    static_configs:
      - targets: ["localhost:8000"]
{end_marker}
"""

text = prom_yml.read_text(encoding="utf-8")
if start_marker in text and end_marker in text:
    prefix = text.split(start_marker, 1)[0].rstrip()
    suffix = text.split(end_marker, 1)[1].lstrip("\n")
    new_text = prefix + "\n" + block
    if suffix:
        new_text += "\n" + suffix
else:
    legacy_lines = []
    skipping = False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("# uSID / SRv6 telemetry exporter"):
            skipping = True
            continue
        if skipping and stripped.startswith('- job_name: "srv6-telemetry"'):
            continue
        if skipping and stripped.startswith("scrape_interval:"):
            continue
        if skipping and stripped.startswith("static_configs:"):
            continue
        if skipping and "localhost:8000" in stripped:
            continue
        if skipping and stripped.startswith("# edge1 container management IP:"):
            continue
        if skipping and (stripped == "" or stripped.startswith("- localhost:8000")):
            continue
        if skipping:
            skipping = False
        legacy_lines.append(line)
    text = "\n".join(legacy_lines).rstrip() + "\n"
    if not text.endswith("\n"):
        text += "\n"
    new_text = text + "\n" + block

prom_yml.write_text(new_text, encoding="utf-8")
PY
}

if [[ "${1:-}" == "stop" ]]; then
    echo "Stopping telemetry monitoring stack..."
    stop_pid_file "${TELEMETRY_PID_FILE}"
    stop_pid_file "${PROM_PID_FILE}"

    if sudo -n systemctl stop grafana-server 2>/dev/null; then
        ok "Grafana stopped"
    else
        warn "Grafana not stopped automatically (may already be down or need sudo)"
    fi

    exit 0
fi

echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  uSID Lab — Telemetry Monitoring Startup"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

if [[ ! -x "${VENV_PYTHON}" ]]; then
    fail "Missing virtualenv interpreter: ${VENV_PYTHON}"
    exit 1
fi

if ! "${VENV_PYTHON}" -c "import yaml, prometheus_client" >/dev/null 2>&1; then
    fail "Missing Python dependencies in .venv."
    fail "Install them with: ${VENV_PYTHON} -m pip install -r ${SCRIPT_DIR}/requirements.txt"
    exit 1
fi

if ! docker ps --format '{{.Names}}' | grep -q '^clab-uSID-lab-'; then
    fail "No uSID-lab containers are running."
    fail "Deploy the topology first: sudo containerlab deploy -t ${SCRIPT_DIR}/topology/uSID.yml"
    exit 1
fi

echo ""
echo "[ 1/4 ] Topology Mapper"
"${VENV_PYTHON}" "${TOPOLOGY_MAPPER}" > /tmp/topology_mapper.log
ok "Topology graph refreshed at ${WORKSPACE_ROOT}/data/topology_graph.json"

echo ""
echo "[ 2/4 ] Telemetry Collector"
stop_pid_file "${TELEMETRY_PID_FILE}"
nohup "${VENV_PYTHON}" "${TELEMETRY_COLLECTOR}" > "${TELEMETRY_LOG}" 2>&1 &
TELEMETRY_PID=$!
echo "${TELEMETRY_PID}" > "${TELEMETRY_PID_FILE}"
disown "${TELEMETRY_PID}" || true

for _ in $(seq 1 15); do
    if curl -sf "${METRICS_URL}" > /dev/null 2>&1; then
        ok "Telemetry exporter running on localhost:8000 (PID ${TELEMETRY_PID})"
        break
    fi
    sleep 1
done

if ! curl -sf "${METRICS_URL}" > /dev/null 2>&1; then
    fail "Telemetry exporter did not become ready."
    fail "Check log: ${TELEMETRY_LOG}"
    exit 1
fi

echo ""
echo "[ 3/4 ] Prometheus"
if [[ ! -x "${PROM_DIR}/prometheus" ]]; then
    warn "Prometheus binary not found at ${PROM_DIR}/prometheus"
    warn "Skipping Prometheus startup. Configure it to scrape localhost:8000 manually."
else
    stop_pid_file "${PROM_PID_FILE}"
    pkill -f "${PROM_DIR}/prometheus" 2>/dev/null || true

    ensure_prometheus_job

    nohup "${PROM_DIR}/prometheus" \
        --config.file="${PROM_YML}" \
        --web.enable-lifecycle \
        --log.level=warn \
        > "${PROM_LOG}" 2>&1 &
    PROM_PID=$!
    echo "${PROM_PID}" > "${PROM_PID_FILE}"
    disown "${PROM_PID}" || true

    for _ in $(seq 1 15); do
        if curl -sf "${PROM_HEALTH_URL}" > /dev/null 2>&1; then
            ok "Prometheus started on localhost:9090 (PID ${PROM_PID})"
            break
        fi
        sleep 1
    done

    if ! curl -sf "${PROM_HEALTH_URL}" > /dev/null 2>&1; then
        fail "Prometheus did not become healthy."
        fail "Check log: ${PROM_LOG}"
        exit 1
    fi
fi

echo ""
echo "[ 4/4 ] Grafana"
if systemctl is-active --quiet grafana-server; then
    ok "Grafana already running"
elif sudo -n systemctl start grafana-server 2>/dev/null; then
    ok "Grafana started"
else
    warn "Grafana was not started automatically."
    warn "Start it manually if you want dashboards: sudo systemctl start grafana-server"
fi

echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo -e "${GREEN}  Monitoring stack ready.${NC}"
echo ""
echo "  Topology JSON  →  ${WORKSPACE_ROOT}/data/topology_graph.json"
echo "  Telemetry JSON →  ${WORKSPACE_ROOT}/data/telemetry_paths.json"
echo "                    ${WORKSPACE_ROOT}/data/telemetry_links.json"
echo "  Metrics        →  ${METRICS_URL}"
echo "  Prometheus     →  http://localhost:9090"
echo "  Grafana        →  http://localhost:3000"
echo "  Telemetry log  →  ${TELEMETRY_LOG}"
echo "  Stop stack     →  bash start_monitoring.sh stop"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo ""
