#!/usr/bin/env bash
# The uSID half of the Experiment 1 corpus.
#
# Prerequisite: the uSID lab must have its data-plane links. Check with
#   docker exec clab-uSID-lab-R4 ip -br link
# If R4 shows only lo and eth0, redeploy first:
#   sudo clab deploy -t topology/uSID.yml --reconfigure
#
# Five repetitions per policy, matching the classic half. Every run declares
# experiment E1 BEFORE transmission; nothing here edits existing evidence.
set -u
cd "$(dirname "$0")"
LOG="${1:-/tmp/e1_usid_corpus.log}"
: > "$LOG"
for policy in P01 P02 P03; do
  for rep in 1 2 3 4 5; do
    echo "=== $policy usid rep $rep ===" >> "$LOG"
    if python3 run_experiment.py --policy "$policy" --representation usid \
         --experiment E1 >> "$LOG" 2>&1; then
      echo "OK $policy usid $rep" >> "$LOG"
    else
      echo "FAIL $policy usid $rep" >> "$LOG"
    fi
  done
done
echo "USID CORPUS DONE" >> "$LOG"
grep -E '^(OK|FAIL)' "$LOG"
