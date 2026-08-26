"""Node‑state collector module.

Provides ``collect_node_state`` as a thin wrapper around the legacy
``collect.py`` functionality. Currently a stub.
"""

def collect_node_state(run_id: str, output_dir: str) -> None:
    """Collect node‑state data for a given run.

    Parameters
    ----------
    run_id: str
        Unique identifier of the experiment run.
    output_dir: str
        Destination directory under ``data/raw/<run_id>/node_state``.
    """
    raise NotImplementedError("Node‑state collection not yet implemented")
