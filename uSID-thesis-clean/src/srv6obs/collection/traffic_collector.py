"""Traffic collector module.

Provides ``collect_traffic_metadata`` as a thin wrapper around existing traffic capture logic.
Currently a stub.
"""

def collect_traffic_metadata(run_id: str, output_dir: str) -> None:
    """Collect traffic metadata for a given run.

    Parameters
    ----------
    run_id: str
        Unique identifier of the experiment run.
    output_dir: str
        Destination directory under ``data/raw/<run_id>/traffic``.
    """
    raise NotImplementedError("Traffic metadata collection not yet implemented")
