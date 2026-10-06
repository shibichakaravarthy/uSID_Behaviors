#!/usr/bin/env python3
"""Run Experiment 3 — Classic SRv6 vs uSID Representation Comparison Workbench.

Usage:
    python run_experiment3.py validate
    python run_experiment3.py dry-run --representation classic
    python run_experiment3.py run --representation usid
    python run_experiment3.py analyse
    python run_experiment3.py report
    python run_experiment3.py all
"""

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(REPO_ROOT / "src"))

from srv6obs.experiments.exp3.runner import main

if __name__ == "__main__":
    sys.exit(main())
