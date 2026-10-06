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
from srv6obs.identity import DEFAULT_EXPERIMENT, IdentityError  # noqa: E402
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
        "--count", type=int, default=None, metavar="N",
        help="override the probe count the policy declares, for a smoke test or a "
             "quick capture check. The declared count (100) is what the thesis "
             "experiment uses; a run that overrides it says so in its own manifest",
    )
    parser.add_argument(
        "--repetitions", type=int, default=None, metavar="N",
        help="override how many repetitions of each representation to run. "
             "Default: the count the policy declares (repetitions: 10), which "
             "is the thesis design; repetition is what makes the consistency "
             "metrics meaningful",
    )
    parser.add_argument(
        "--experiment", default=None, metavar="E1",
        help="the experiment this run belongs to, declared BEFORE transmission and "
             "frozen into run.yaml, the traffic manifest and every PacketID. "
             f"Default: {DEFAULT_EXPERIMENT}. Pass EXP0 to run outside any experiment; "
             "such a run is never admitted to an experiment result",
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
                plan = plan_run(arguments.policy, representation, REPO_ROOT,
                                experiment=arguments.experiment or DEFAULT_EXPERIMENT)
                print(format_dry_run(plan))
                continue
            
            from srv6obs.run import execute_policy
            # execute_policy, not execute_run: the policy declares how many
            # repetitions the experiment needs (`repetitions: 10`), and calling
            # execute_run here carried out exactly one of them, silently
            # discarding the declared design. Repetition is what makes the
            # consistency metrics meaningful, so it is honoured by default and
            # overridden only explicitly.
            summaries = execute_policy(
                arguments.policy, representation, REPO_ROOT,
                repetitions=arguments.repetitions,
                traffic_overrides=({"count": arguments.count} if arguments.count else None),
                experiment=arguments.experiment or DEFAULT_EXPERIMENT,
            )
            for summary in summaries:
                print(f"Run successful: {summary['run_id']} in {summary['run_directory']}")
    except (PolicyError, TopologyError, CapturePlanError, PipelineError, IdentityError,
            Exception) as error:
        # We catch Exception here just in case RunError isn't imported globally,
        # but to be specific we can just let it print properly.
        print(f"\nerror: {error}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
