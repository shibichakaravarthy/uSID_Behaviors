"""Graph generation for SRv6 Observation results."""

from __future__ import annotations

import collections
from pathlib import Path
from typing import Any, Dict, List

import matplotlib.pyplot as plt


def _ensure_dir(filepath: Path) -> None:
    filepath.parent.mkdir(parents=True, exist_ok=True)


def generate_transformation_density_chart(e1_summary: Dict[str, Any], out_path: Path) -> None:
    """Graph the average transformation density by behaviour/representation."""
    _ensure_dir(out_path)
    
    labels = list(e1_summary.keys())
    densities = [e1_summary[k]["avg_density"] for k in labels]
    
    plt.figure(figsize=(10, 6))
    plt.bar(labels, densities, color="steelblue")
    plt.title("E1: Behaviour-to-Packet Transformation Density")
    plt.xlabel("Behaviour and Representation")
    plt.ylabel("Avg Transformation Density")
    plt.xticks(rotation=45, ha="right")
    plt.tight_layout()
    plt.savefig(out_path)
    plt.close()


def generate_srh_size_comparison(classic_events: List[Dict[str, Any]], usid_events: List[Dict[str, Any]], out_path: Path) -> None:
    """Compare SRH sizes across classic and usid representations."""
    _ensure_dir(out_path)
    
    def extract_sizes(events):
        return [e.get("after_srh_size") or 0 for e in events if e.get("correlation_status") == "unique"]
        
    classic_sizes = extract_sizes(classic_events)
    usid_sizes = extract_sizes(usid_events)
    
    plt.figure(figsize=(8, 6))
    plt.boxplot([classic_sizes, usid_sizes], labels=["Classic", "uSID/NEXT-CSID"])
    plt.title("E3: SRH Size Comparison")
    plt.ylabel("SRH Size (Bytes)")
    plt.tight_layout()
    plt.savefig(out_path)
    plt.close()


def generate_rtt_comparison(classic_rtt: List[float], usid_rtt: List[float], out_path: Path) -> None:
    """Compare RTTs across classic and usid representations."""
    _ensure_dir(out_path)
    
    plt.figure(figsize=(8, 6))
    plt.boxplot([classic_rtt, usid_rtt], labels=["Classic", "uSID/NEXT-CSID"])
    plt.title("E3: RTT Comparison")
    plt.ylabel("Round Trip Time (ms)")
    plt.tight_layout()
    plt.savefig(out_path)
    plt.close()


def generate_execution_signature_plot(events_by_node: Dict[str, int], out_path: Path) -> None:
    """Plot event counts by node to show the execution signature."""
    _ensure_dir(out_path)
    
    nodes = list(events_by_node.keys())
    counts = list(events_by_node.values())
    
    plt.figure(figsize=(10, 6))
    plt.bar(nodes, counts, color="coral")
    plt.title("E2: Execution Signature (Events per Node)")
    plt.xlabel("Node")
    plt.ylabel("Execution Event Count")
    plt.tight_layout()
    plt.savefig(out_path)
    plt.close()
