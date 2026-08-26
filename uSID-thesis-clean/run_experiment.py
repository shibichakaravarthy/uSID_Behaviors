#!/usr/bin/env python3
"""Run one SRv6 observation experiment.

    python run_experiment.py --policy P01 --representation classic --dry-run
    python run_experiment.py --policy P01 --representation usid

Only the policy definition changes between experiments. There is no
per-policy script and never should be: `policies/P0N.yaml` describes the
logical network program, and this one pipeline executes it.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(REPO_ROOT / "src"))

from srv6obs import runlog  # noqa: E402
from srv6obs.capture_plan import CapturePlanError  # noqa: E402
from srv6obs.pipeline import PipelineError, format_dry_run, plan_run  # noqa: E402
from srv6obs.policy import PolicyError, load_policy  # noqa: E402
from srv6obs.topology import TopologyError  # noqa: E402


def available_policies() -> list[str]:
    return sorted(p.stem for p in (REPO_ROOT / "policies").glob("P*.yaml"))


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--policy", required=True, metavar="P0N",
        help=f"policy id; one of: {', '.join(available_policies()) or '(none found)'}",
    )
    parser.add_argument(
        "--representation", default=None, choices=["classic", "usid"],
        help="which encoding to run; default: every representation the policy declares",
    )
    parser.add_argument(
        "--dry-run", action="store_true",
        help="validate and print the full plan without contacting the laboratory",
    )
    arguments = parser.parse_args()

    runlog.start(log_path=None, verbose=False)

    policy_file = REPO_ROOT / "policies" / f"{arguments.policy}.yaml"
    if not policy_file.is_file():
        print(f"error: no policy file at {policy_file}", file=sys.stderr)
        print(f"       available: {', '.join(available_policies()) or '(none)'}",
              file=sys.stderr)
        return 2

    try:
        policy = load_policy(policy_file)
        representations = (
            [arguments.representation] if arguments.representation
            else list(policy.representations)
        )
        for representation in representations:
            if arguments.dry_run:
                plan = plan_run(arguments.policy, representation, REPO_ROOT)
                print(format_dry_run(plan))
                continue
            
            from srv6obs.run import execute_run
            summary = execute_run(arguments.policy, representation, REPO_ROOT)
            print(f"Run successful: {summary['run_id']} in {summary['run_directory']}")
    except (PolicyError, TopologyError, CapturePlanError, PipelineError, Exception) as error:
        # We catch Exception here just in case RunError isn't imported globally,
        # but to be specific we can just let it print properly.
        print(f"\nerror: {error}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
