import json
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from srv6obs.analyse import validate_run_inputs  # noqa: E402


REQUIRED = (
    "run.yaml",
    "raw/captures/index.json",
    "expected/Texp.json",
    "expected/representation.json",
    "inputs/observation_plan.yaml",
)


def test_validate_run_inputs_reports_missing_files(tmp_path):
    assert validate_run_inputs(tmp_path) == list(REQUIRED)


def test_every_file_the_pipeline_opens_is_checked(tmp_path):
    """A run missing any one prerequisite must not be reported as ready.

    The check previously named three of the five, so --dry-run said "ready"
    for a run whose expected/representation.json had gone missing and the
    pipeline then failed on it.
    """
    for omitted in REQUIRED:
        for relative in REQUIRED:
            path = tmp_path / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            if relative == omitted:
                path.unlink(missing_ok=True)
            else:
                path.write_text("{}")
        assert validate_run_inputs(tmp_path) == [omitted]


def test_dry_run_is_read_only_and_reports_ready_run(tmp_path):
    for relative in REQUIRED:
        path = tmp_path / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("{}")

    result = subprocess.run(
        [sys.executable, "-m", "srv6obs.analyse", "--dry-run", str(tmp_path)],
        cwd=ROOT,
        env={"PYTHONPATH": str(ROOT / "src")},
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 0
    assert json.loads(result.stdout)["ready"] is True
    assert not (tmp_path / "derived").exists()