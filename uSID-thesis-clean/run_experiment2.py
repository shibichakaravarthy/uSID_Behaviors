#!/usr/bin/env python3
"""Run Experiment 2: RFC-defined versus observed behaviour characterisation."""

import sys
from pathlib import Path

# Add src/ to sys.path
REPO_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(REPO_ROOT / "src"))

from srv6obs.experiments.exp2.characterisation import main as exp2_main

if __name__ == "__main__":
    # Inject args since exp2_main expects --repo-root
    if "--repo-root" not in sys.argv:
        sys.argv.extend(["--repo-root", str(REPO_ROOT)])
    sys.exit(exp2_main())
