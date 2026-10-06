import sys
import json
from pathlib import Path

# Add src to pythonpath
sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from srv6obs import control

root = Path(__file__).resolve().parent

try:
    manifest = control.activate("P01", "classic", root)
    print("Success")
except control.ControlError as e:
    print(f"Error: {e}")
    # Inspect the failures:
    from srv6obs.pipeline import plan_run
    plan = plan_run("P01", "classic", root)
    prefix = plan["topology"].lab_name
    entries = control._sid_entries(plan, root)
    verification = control._verify_entries(entries, prefix)
    print(json.dumps(verification, indent=2))
