#!/usr/bin/env python3

import re
import subprocess
import sys
from pathlib import Path
import matplotlib

# Non-interactive backend for headless lab hosts
matplotlib.use("Agg")
import matplotlib.pyplot as plt

# ==========================================
# 1. Configuration
# ==========================================
# All results land in the "Delay" folder next to this script, regardless of the
# directory the script is launched from.
OUTPUT_DIR = Path(__file__).resolve().parent / "Delay"

CLIENT_CONTAINER = "clab-uSID-lab-client1"
WEB_SERVER = "fc00:1000:1213::10"
CLOUD_SERVER = "fc00:1000:1213::30"
PING_COUNT = 20

# Fixed axes per specification
X_MIN, X_MAX = 1, PING_COUNT
Y_MIN, Y_MAX = 0, 100  # Changed from 50 to 20 to fit the 5, 10, 15, 20 scale beautifully

# ==========================================
# 2. Ping Execution & Parsing
# ==========================================
def run_ping(destination, filename):
    """Executes ping inside the container, saves raw output, and extracts data."""
    command = [
        "docker", "exec", CLIENT_CONTAINER, 
        "ping", "-6", "-c", str(PING_COUNT), destination
    ]
    
    # Capture both stdout and stderr
    completed = subprocess.run(command, capture_output=True, text=True, check=False)
    output = completed.stdout + completed.stderr

    # Check for valid output containing ICMP sequence data
    if not output.strip() or (completed.returncode != 0 and "icmp_seq" not in output):
        raise RuntimeError(f"Ping to {destination} failed:\n{output.strip()}")

    # Save raw output (overwrites previous execution)
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    (OUTPUT_DIR / filename).write_text(output, encoding="utf-8")

    # Extract sequence numbers and RTT times in ms
    sequences, rtts = [], []
    for match in re.finditer(r"icmp_seq=(\d+).*?time=([\d.]+)\s*ms", output):
        sequences.append(int(match.group(1)))
        rtts.append(float(match.group(2)))

    if not sequences:
        raise RuntimeError(f"No ICMPv6 replies parsed from {destination}.")

    return sequences, rtts

# ==========================================
# 3. Figure Generation
# ==========================================
def plot_comparison_graph(web_data, cloud_data):
    """Generates the IEEE-quality comparison graph."""
    fig, ax = plt.subplots(figsize=(6.5, 4.0))
    
    # Setup background colors
    fig.patch.set_facecolor("white")
    ax.set_facecolor("white")

    # Grid sits behind the data
    ax.set_axisbelow(True)
    ax.grid(True, linestyle="--", linewidth=0.6, color="#CCCCCC", alpha=0.8)

    # Plot datasets using tuple unpacking
    ax.plot(*web_data, color="#1F4E79", marker="o", linestyle="-", linewidth=2.2, 
            markersize=6, markeredgecolor="white", label="Web Server")
    ax.plot(*cloud_data, color="#C55A11", marker="s", linestyle="-", linewidth=2.2, 
            markersize=6, markeredgecolor="white", label="Cloud Server")

    # Labels and Title
    ax.set_title("ICMPv6 RTT Comparison: Web Server vs Cloud Server", fontsize=13, pad=12)
    ax.set_xlabel("ICMP Sequence Number", fontsize=11, labelpad=8)
    ax.set_ylabel("Round Trip Time (ms)", fontsize=11, labelpad=8)

    # Fixed axes limits and ticks (Y-axis steps by 5)
    ax.set(xlim=(X_MIN, X_MAX), ylim=(Y_MIN, Y_MAX))
    ax.set_xticks(range(X_MIN, X_MAX + 1))
    ax.set_yticks(range(Y_MIN, Y_MAX + 1, 5)) # This line forces the 5, 10, 15, 20 ticks
    ax.tick_params(axis="both", labelsize=10)

    # Recessive frame formatting for academic style
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color("#444444")

    # Legend formatting
    ax.legend(loc="upper right", fontsize=10, frameon=True, edgecolor="#CCCCCC")
    fig.tight_layout()

    # Save output as high-res PNG
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    fig.savefig(OUTPUT_DIR / "icmpv6_rtt_comparison.png", dpi=600, bbox_inches="tight")
    plt.close(fig)

# ==========================================
# 4. Main Execution
# ==========================================
def main():
    try:
        print("Running Web Server ping test...")
        web_data = run_ping(WEB_SERVER, "web_server_ping.txt")
        print("Completed.\n")

        print("Running Cloud Server ping test...")
        cloud_data = run_ping(CLOUD_SERVER, "cloud_server_ping.txt")
        print("Completed.\n")

        print("Generating comparison graph...")
        plot_comparison_graph(web_data, cloud_data)
        print("Completed.\n")
        
        print("All results successfully saved.")
        return 0

    except RuntimeError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

if __name__ == "__main__":
    sys.exit(main())