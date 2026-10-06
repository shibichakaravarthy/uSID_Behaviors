#!/usr/bin/env bash
set -euo pipefail

export PYTHONPATH="${PWD}/src:${PYTHONPATH:-}"

# Stages 7-11 (Extract, Correlate, Reconstruct, Classify, Verify) over one
# archived run directory. No lab is required and none is contacted.
if [[ "${1:-}" == "--dry-run" ]]; then
	python3 -m srv6obs.analyse "$@"
else
	RUN_DIR="${1:?usage: ./analyse.sh [--dry-run] runs/<run_id>}"
	python3 -m srv6obs.analyse "${RUN_DIR}"
fi
