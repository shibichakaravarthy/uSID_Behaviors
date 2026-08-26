#!/usr/bin/env python3
"""Wrapper for Experiment 5 execution.

This script delegates to the canonical runner in src/srv6obs/experiments/exp5/runner.py
to maintain backward compatibility for existing commands.
"""

import sys

def main():
    try:
        from srv6obs.experiments.exp5.runner import main as exp5_main
    except ImportError as e:
        print(f"Error importing exp5 runner: {e}", file=sys.stderr)
        return 1
    return exp5_main()

if __name__ == "__main__":
    sys.exit(main())
