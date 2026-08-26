"""Collection layer for gathering raw experimental evidence.

This package provides utilities to collect:
- PCAP files
- Node state information
- FRR/control‑plane state
- Linux forwarding state
- Experiment configuration
- Traffic metadata
- Observation‑point metadata
- Run metadata and manifest generation

Each collector is implemented as a thin wrapper around existing logic in the
project (e.g., `collect.py`). The wrappers expose a clean API for the higher
layers.
"""

def collect_pcap(run_id: str, output_dir: str) -> None:
    """Collect PCAP data for the given run.

    Parameters
    ----------
    run_id: str
        Unique identifier for the experiment run.
    output_dir: str
        Destination directory under ``data/raw/<run_id>/pcaps``.
    """
    # Placeholder implementation – integrate with existing ``collect.py``
    # when the full pipeline is ready.
    pass

def collect_node_state(run_id: str, output_dir: str) -> None:
    """Collect node‑state information for the run.

    Parameters
    ----------
    run_id: str
        Unique identifier for the experiment run.
    output_dir: str
        Destination directory under ``data/raw/<run_id>/node_state``.
    """
    # Placeholder – actual implementation will parse output from FRR/CLI.
    pass

def collect_configuration(run_id: str, output_dir: str) -> None:
    """Collect FRR and experiment configuration files.

    Parameters
    ----------
    run_id: str
    output_dir: str
    """
    pass

def collect_traffic_metadata(run_id: str, output_dir: str) -> None:
    """Collect traffic‑metadata (e.g., packet counts, timestamps)."""
    pass

def generate_manifest(run_id: str, base_dir: str) -> None:
    """Generate a ``manifest.json`` file describing the run.

    The manifest includes the run identifier, timestamps, and a checksum of all
    collected files. It is written to ``data/raw/<run_id>/manifest.json``.
    """
    pass
