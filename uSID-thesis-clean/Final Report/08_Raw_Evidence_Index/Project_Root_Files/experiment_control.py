#!/usr/bin/env python3
"""Activate and inspect exactly one experiment-owned SRv6 program."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "src"))

from srv6obs import control  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    for name in ("status", "verify", "deactivate", "clean"):
        subparsers.add_parser(name)
    activate = subparsers.add_parser("activate")
    activate.add_argument("--policy", required=True)
    activate.add_argument("--representation", required=True, choices=("classic", "usid"))
    run = subparsers.add_parser("run")
    run.add_argument("--policy", required=True)
    run.add_argument("--representation", required=True, choices=("classic", "usid"))
    args = parser.parse_args()

    try:
        if args.command == "activate":
            result = control.activate(args.policy, args.representation, ROOT)
        elif args.command == "verify":
            result = control.verify(ROOT)
        elif args.command in ("deactivate", "clean"):
            result = control.deactivate(ROOT) if args.command == "deactivate" else control.clean(ROOT)
        elif args.command == "status":
            result = control.verify(ROOT)
            state_path = ROOT / control.ACTIVE_FILE
            state = json.loads(state_path.read_text()) if state_path.is_file() else {"status": "NONE"}
            result.update(state)
        else:
            state = control._load_state(ROOT)
            if not state or state.get("status") != "ACTIVE":
                raise control.ControlError("no active experiment; activate the requested policy before running traffic")
            if state.get("policy") != args.policy or state.get("representation") != args.representation:
                raise control.ControlError(
                    f"{args.policy} [{args.representation}] is not the active experiment "
                    f"({state.get('policy')} [{state.get('representation')}])"
                )
            from srv6obs.run import execute_run
            result = execute_run(args.policy, args.representation, ROOT)
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    except Exception as error:  # noqa: BLE001
        print(f"ERROR: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
