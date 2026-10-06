#!/usr/bin/env bash
set -euo pipefail

export PYTHONPATH="${PWD}/src:${PYTHONPATH:-}"

# Cross-run characterisation over a set of completed run directories. Writes
# evidence tables under analysis/<study>/. No lab is required.
#
#   ./characterise.sh --study P1 runs/P1-classic-multi_* runs/P1-usid-multi_*
python3 -m srv6obs.characterise "$@"
