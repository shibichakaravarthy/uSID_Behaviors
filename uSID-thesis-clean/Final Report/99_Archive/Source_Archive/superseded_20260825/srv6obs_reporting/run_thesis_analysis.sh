#!/usr/bin/env bash
set -euo pipefail

export PYTHONPATH="${PWD}/src:${PYTHONPATH:-}"

echo "Starting Thesis Analysis Generator..."
python3 -m srv6obs.thesis_report "$@"
echo "Done."
