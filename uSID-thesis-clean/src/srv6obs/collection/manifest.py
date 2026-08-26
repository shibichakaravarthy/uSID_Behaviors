"""Manifest generation module.

Provides ``generate_manifest`` to create a ``manifest.json`` file for a run.
The file contains a unique ``run_id`` and a timestamp. This is a placeholder
implementation – the full schema will be added later.
"""
import json
import uuid
from datetime import datetime

def generate_manifest(run_id: str, base_dir: str) -> None:
    """Create ``manifest.json`` for the given run.

    Parameters
    ----------
    run_id: str
        Unique identifier for the experiment run.
    base_dir: str
        Base directory where ``data/raw/<run_id>`` resides.
    """
    manifest = {
        "run_id": run_id,
        "generated_at": datetime.utcnow().isoformat() + "Z",
        "uuid": str(uuid.uuid4()),
    }
    manifest_path = f"{base_dir}/{run_id}/manifest.json"
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)
