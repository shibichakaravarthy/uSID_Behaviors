#!/usr/bin/env python3
"""Run every framework test.

    python3 scripts/tests/run_all.py

The suite is deliberately small and offline. It does not need a running lab: it
exercises the arithmetic and the verification rules against the plan and
evidence already recorded in the repository, so it can be run before a lab is
deployed and after any change to a stage.
"""

import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent


def main():
    suite = unittest.TestLoader().discover(str(HERE), pattern="test_*.py")
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    if result.wasSuccessful():
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
