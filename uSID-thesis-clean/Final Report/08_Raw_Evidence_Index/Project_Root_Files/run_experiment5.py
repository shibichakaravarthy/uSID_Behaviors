#!/usr/bin/env python3
"""Experiment 5 — repeatability of SRv6 network-program observation.

    python run_experiment5.py --check            # the pre-run environment gate only
    python run_experiment5.py --acquire          # 5 fresh repetitions of each condition
    python run_experiment5.py --build            # every deliverable, from frozen evidence
    python run_experiment5.py                    # acquire, then build

Acquisition is 30 independent executions of the Experiment 1 observation, each
declaring experiment `E5` before it transmits. The build reads only frozen
evidence and can be rerun at any time.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(REPO_ROOT / "src"))


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true",
                        help="run the pre-run environment gate for every condition")
    parser.add_argument("--acquire", action="store_true",
                        help="acquire the repetitions and stop")
    parser.add_argument("--build", action="store_true",
                        help="build the tables, workbook, figures and reports")
    parser.add_argument("--policy", choices=["P01", "P02", "P03"], default=None)
    parser.add_argument("--representation", choices=["classic", "usid"], default=None)
    parser.add_argument("--runs", type=int, default=5,
                        help="repetitions per condition (default 5, the declared design)")
    arguments = parser.parse_args()

    from srv6obs.experiments.exp5 import acquire, build

    if arguments.check:
        return acquire.main(["--check-only", "--all"])

    status = 0
    if arguments.acquire or not arguments.build:
        argv = ["--runs", str(arguments.runs)]
        if arguments.policy or arguments.representation:
            argv += ([] if not arguments.policy else ["--policy", arguments.policy])
            argv += ([] if not arguments.representation
                     else ["--representation", arguments.representation])
        else:
            argv.append("--all")
        status = acquire.main(argv)
        if arguments.acquire:
            return status

    return build.main() or status


if __name__ == "__main__":
    raise SystemExit(main())
