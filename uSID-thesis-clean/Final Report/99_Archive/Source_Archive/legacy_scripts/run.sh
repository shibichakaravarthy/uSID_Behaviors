#!/usr/bin/env bash
set -euo pipefail

export PYTHONPATH="${PWD}/src:${PYTHONPATH:-}"

# One run: stages 1-6 against the live lab (Declare .. Observe), then stages
# 7-11 over the run directory it produced (Extract .. Verify). Pass
# --no-analyse to stop after the raw evidence is archived; `analyse.sh` then
# runs the remaining stages later, from the archive alone, with no lab present.
EXPERIMENT="${1:-experiments/P1-usid-multi.yaml}"
shift || true

python3 -m srv6obs.run "${EXPERIMENT}" "$@"
