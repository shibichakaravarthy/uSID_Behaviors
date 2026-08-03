"""paths.py — Phase 4's two roots, and the shared-plumbing import wiring.

Phase 4 reads Phase 3's evidence and writes its own interpretation. Those
are two different trees, so they are two different constants:

    EVIDENCE_ROOT   scripts/phase3/results   read-only input
    RESULTS_ROOT    scripts/phase4/results   everything Phase 4 produces

Phase 4 used to write into EVIDENCE_ROOT — both phases shared one results
directory and each cleared its own half by naming the artifacts it owned.
That worked, but it left the tree self-describing only by convention: a
reader could not tell which phase produced a directory, and Phase 3's
reset could not be made total without destroying Phase 4's output. Every
other phase already publishes to `scripts/phase<n>/results`; this restores
that rule for Phase 4.

Importing this module also puts Phase 3 on sys.path — Phase 4 shares its
plumbing (`common`, `usid_math`), one implementation across both phases —
so every entry point gets the same wiring from one place.
"""

import sys
from pathlib import Path

PHASE4_DIR = Path(__file__).resolve().parent
PHASE3_DIR = PHASE4_DIR.parent / "phase3"

# Phase 3 first, then Phase 4, so Phase 4's modules end up ahead of it and
# shadow any same-named module.
for _directory in (PHASE3_DIR, PHASE4_DIR):
    if str(_directory) not in sys.path:
        sys.path.insert(0, str(_directory))

EVIDENCE_ROOT = PHASE3_DIR / "results"
RESULTS_ROOT = PHASE4_DIR / "results"
