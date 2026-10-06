#!/usr/bin/env bash
# Execute the qualification grid: five logical programs x two representations
# at observation_condition: multi, one run each (§4.10.2). These ten runs are
# the qualification result units. The one-point `single` control and Eq. 4.17
# (dC_trace, dC_obs) have been withdrawn from the study.
#
# Repetitions are NOT performed here. Eq. 4.14 (cons = N_matching / r) needs a
# repetition count the author sets deliberately; a single run reports a
# measurement, never a statistic.
set -uo pipefail
export PYTHONPATH="${PWD}/src:${PYTHONPATH:-}"
PYTHON="${PYTHON:-.venv/bin/python}"
LOG="${1:-runs/qualification.log}"

: > "${LOG}"
failed=0
for program in P1 P2 P3 P4 P5; do
  for representation in classic usid; do
    experiment="experiments/${program}-${representation}-multi.yaml"
    printf '=== %s ===\n' "${experiment}" | tee -a "${LOG}"
    if "${PYTHON}" -m srv6obs.run "${experiment}" >>"${LOG}" 2>&1; then
      printf '    ok\n' | tee -a "${LOG}"
    else
      printf '    RUN DISCARDED (see %s)\n' "${LOG}" | tee -a "${LOG}"
      failed=$((failed + 1))
    fi
  done
done
printf '\n%d of 10 runs did not complete.\n' "${failed}" | tee -a "${LOG}"
exit 0
