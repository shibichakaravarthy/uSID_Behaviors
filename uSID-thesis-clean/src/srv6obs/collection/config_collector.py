"""Configuration collector module.

Provides ``collect_configuration`` as a wrapper around existing configuration
capture logic (currently stubbed).
"""

def collect_configuration(run_id: str, output_dir: str) -> None:
    """Collect FRR and experiment configuration files for a run.

    Parameters
    ----------
    run_id: str
        Unique identifier of the experiment run.
    output_dir: str
        Destination directory under ``data/raw/<run_id>/configuration``.
    """
    raise NotImplementedError("Configuration collection not yet implemented")
