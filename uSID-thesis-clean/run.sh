#!/usr/bin/env bash
#
# One experiment, end to end, into one directory.
#
#   ./run.sh                                  # the uSID lab
#   ./run.sh -t "topology/IPv6 only.yml"      # another variant
#   ./run.sh -n 50                            # 50 probes per journey
#
# Every stage already knew how to write somewhere other than its own folder.
# This script only tells them all to write to the same place:
#
#   runs/YYYY-MM-DD_NNN-<mode>/          e.g. runs/2026-08-07_001-usid/
#     preflight.yaml              is the lab worth observing?
#     observation_plan.yaml       what was declared            (Stage 1)
#     evidence/                   what was observed            (Stage 2)
#     verification_report.yaml    did they match?              (Stage 3)
#     network_program_profile.yaml + characterization_report.md (Stage 4)
#
# That directory is the unit of reproducibility: it holds the plan, the
# evidence, the verdicts and the environment they were produced in, so two runs
# can be compared without either of them having been overwritten.

set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PYTHON="${PYTHON:-python3}"

TOPOLOGY="$REPO/topology/uSID.yml"
PROBES=20
INTERVAL=0.2
SKIP_PREFLIGHT=0

usage() {
    sed -n '2,25p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
    exit "${1:-0}"
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -t|--topology)      TOPOLOGY="$2"; shift 2 ;;
        -n|--probes)        PROBES="$2";   shift 2 ;;
        -i|--interval)      INTERVAL="$2"; shift 2 ;;
        --skip-preflight)   SKIP_PREFLIGHT=1; shift ;;
        -h|--help)          usage 0 ;;
        *) echo "unknown option: $1" >&2; usage 2 ;;
    esac
done

[[ -f "$TOPOLOGY" ]] || { echo "error: topology not found: $TOPOLOGY" >&2; exit 2; }

step() { printf '\n=== %s ===\n' "$1"; }

# ---------------------------------------------------------------------------
# Stage 1 first, into a temporary spot: the plan is what names the mode, and the
# mode is part of the run directory's name.
# ---------------------------------------------------------------------------
TMP_PLAN="$(mktemp)"
trap 'rm -f "$TMP_PLAN"' EXIT

step "Stage 1 - Information Collection"
"$PYTHON" "$REPO/scripts/declaration/info_collector.py" -t "$TOPOLOGY" -o "$TMP_PLAN"

MODE="$("$PYTHON" -c "import sys,yaml; print(yaml.safe_load(open(sys.argv[1]))['environment']['mode']['name'])" "$TMP_PLAN")"

# ---------------------------------------------------------------------------
# Run identity: runs/YYYY-MM-DD_NNN-<mode>
#
# The date orders runs chronologically; NNN is the run number *within that day*,
# so two runs on the same day are 001 and 002 rather than two timestamps that
# have to be read carefully to be ordered. The mode is kept in the name because
# it is the first thing you need when choosing two runs to compare, and the
# alternative - opening each plan to find out - defeats the point of the name.
#
# NNN is the first free number, so an interrupted run never silently reuses a
# directory. Nothing is ever overwritten: that is what makes two runs
# comparable.
# ---------------------------------------------------------------------------
TODAY="$(date -u +%Y-%m-%d)"
SEQ=1
while :; do
    RUN="$REPO/runs/$(printf '%s_%03d-%s' "$TODAY" "$SEQ" "$MODE")"
    [[ -e "$RUN" ]] || break
    SEQ=$((SEQ + 1))
done
mkdir -p "$RUN/evidence"
cp "$TMP_PLAN" "$RUN/observation_plan.yaml"
echo "run directory: $RUN"

# ---------------------------------------------------------------------------
# Preflight. A lab that is not deployed, converged and programmed as declared
# is not worth spending an observation run on - so this can stop the pipeline,
# and its report is kept either way.
# ---------------------------------------------------------------------------
if [[ "$SKIP_PREFLIGHT" -eq 0 ]]; then
    step "Preflight"
    if ! "$PYTHON" "$REPO/scripts/preflight/preflight.py" \
            -t "$TOPOLOGY" -p "$RUN/observation_plan.yaml" -r "$RUN/preflight.yaml"; then
        echo
        echo "preflight failed; the lab is not in a state worth observing." >&2
        echo "fix it, or re-run with --skip-preflight to observe it anyway." >&2
        echo "report: $RUN/preflight.yaml" >&2
        exit 1
    fi
fi

# ---------------------------------------------------------------------------
# Stage 2 needs a live lab; 3 and 4 do not, and can be re-run from this
# directory at any time without touching it.
# ---------------------------------------------------------------------------
step "Stage 2 - Observation"
"$PYTHON" "$REPO/scripts/collectors/observer.py" \
    --plan "$RUN/observation_plan.yaml" \
    --output-dir "$RUN/evidence" \
    --target-count "$PROBES" \
    --interval "$INTERVAL"

step "Stage 3 - Verification"
set +e
"$PYTHON" "$REPO/scripts/verification/verifier.py" \
    -p "$RUN/observation_plan.yaml" \
    -e "$RUN/evidence/evidence_package.yaml" \
    -o "$RUN/verification_report.yaml"
VERIFY_RC=$?
set -e

# A FAIL is a result, not a crash: Stage 4 still reports it, and bounds its
# interpretation accordingly. Only stop if the report was never written.
[[ -f "$RUN/verification_report.yaml" ]] || {
    echo "Stage 3 wrote no report (exit $VERIFY_RC)" >&2; exit 1; }

step "Stage 4 - Interpretation"
"$PYTHON" "$REPO/scripts/characterization/main.py" \
    --report "$RUN/verification_report.yaml" \
    --plan "$RUN/observation_plan.yaml" \
    --output-dir "$RUN"

step "Done"
echo "mode    : $MODE"
echo "run     : $RUN"
echo "verdict : $("$PYTHON" -c "import sys,yaml; print(yaml.safe_load(open(sys.argv[1]))['summary']['status'])" "$RUN/verification_report.yaml")"
echo
echo "read: $RUN/characterization_report.md"
