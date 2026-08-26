"""PCAP collector module.

Provides a function ``collect_pcap`` that wraps the legacy ``collect.py`` logic.
The implementation will be filled in later; currently it raises ``NotImplementedError``.
"""

def collect_pcap(run_id: str, output_dir: str) -> None:
    """Collect PCAP files for a given run.

    Parameters
    ----------
    run_id: str
        Unique identifier of the experiment run.
    output_dir: str
        Directory where PCAP files should be stored (e.g., ``data/raw/<run_id>/pcaps``).
    """
    raise NotImplementedError("PCAP collection not yet implemented")
