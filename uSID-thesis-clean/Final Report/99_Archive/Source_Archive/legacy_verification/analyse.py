"""Stages 7-11: one archived run directory, from raw evidence to a verdict.

Sequences extract → correlate → reconstruct → classify → verify over a run
directory that already contains `raw/`. No lab is required and none is
contacted: every stage below reads files only, which is what makes an archived
run re-analysable by someone who never had the laboratory (§4.10.3).

`raw/` is not written to. The manifest is re-written at the end so it covers
the derived artefacts as well, and the raw-evidence manifest taken at the end
of stage 6 is preserved beside it as `manifest.raw.sha256`, so it stays
possible to show that no raw file changed while the analysis ran.
"""

from __future__ import annotations

import argparse
import json
import shutil
from pathlib import Path
from typing import Any

from srv6obs import evidence
from srv6obs.correlate import correlate_run
from srv6obs.extract import extract_run
from srv6obs.classify import classify_run
from srv6obs.reconstruct import reconstruct_run
from srv6obs.verify import verify_run


def validate_run_inputs(run_dir: Path) -> list[str]:
    """Return missing prerequisites without reading or writing run data."""
    # Every file stages 7-11 open before they can produce a verdict. Listing
    # fewer made --dry-run answer "ready" for a run the pipeline then crashed
    # on, so the check has to name each one: verify.py reads run.yaml and
    # expected/representation.json just as it reads the expected trace.
    required = [
        run_dir / "run.yaml",
        run_dir / "raw" / "captures" / "index.json",
        run_dir / "expected" / "Texp.json",
        run_dir / "expected" / "representation.json",
        run_dir / "inputs" / "observation_plan.yaml",
    ]
    return [str(path.relative_to(run_dir)) for path in required if not path.is_file()]


def analyse_run(run_dir: Path) -> dict[str, Any]:
    run_dir = run_dir.resolve()
    missing = validate_run_inputs(run_dir)
    if missing:
        raise SystemExit(f"{run_dir} is missing required inputs: {', '.join(missing)}")

    raw_manifest = run_dir / "manifest.raw.sha256"
    if not raw_manifest.exists() and (run_dir / "manifest.sha256").exists():
        shutil.copy2(run_dir / "manifest.sha256", raw_manifest)

    results = {
        "extract": extract_run(run_dir),
        "correlate": correlate_run(run_dir),
        "reconstruct": reconstruct_run(run_dir),
        "classify": classify_run(run_dir),
        "verify": verify_run(run_dir),
    }
    evidence.write_manifest(run_dir)
    return results


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_dir", type=Path, help="a run directory containing raw/")
    parser.add_argument(
        "--dry-run", action="store_true",
        help="check analysis prerequisites without reading evidence or writing files",
    )
    args = parser.parse_args()
    if args.dry_run:
        missing = validate_run_inputs(args.run_dir.resolve())
        print(json.dumps({"run_dir": str(args.run_dir.resolve()), "missing": missing,
                          "ready": not missing}, indent=2))
        raise SystemExit(0 if not missing else 1)
    print(json.dumps(analyse_run(args.run_dir), indent=2))


if __name__ == "__main__":
    main()
