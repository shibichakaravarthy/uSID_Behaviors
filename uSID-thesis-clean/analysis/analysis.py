"""Analysis pipeline for uSID behavior experiment results.

Reads metrics.csv files from results/<EXP_ID>/, computes statistics,
and writes outputs to analysis/outputs/.

The experiment writer (experiment_manager.py) owns the raw-data CSV schema
and that header is frozen. This analysis layer is the CONSUMER: it adapts
to the CSV rather than forcing the CSV to change. So at read time we map the
frozen column names to the internal names the stats code uses, and tag each
row with experiment_id derived from its folder (the CSV itself has no
experiment_id column -- the folder name is the id).

Usage:
    python3 analysis/analysis.py                 # all experiments
    python3 analysis/analysis.py results/EXP001  # single experiment
"""

import csv
import json
import math
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
RESULTS_DIR = PROJECT_ROOT / "results"
OUT_DIR = Path(__file__).resolve().parent / "outputs"


# Frozen-CSV column  ->  internal name used by the stats code below.
# Cells that don't exist yet (throughput, etc.) simply stay absent.
_COLUMN_MAP = {
    "RTT_ms": "rtt_avg_ms",
    "PacketLoss_pct": "packet_loss_pct",
    "Throughput_Mbps": "throughput_mbps",
    "Behavior": "behavior",
    "Verification": "status",
    "Run": "run",
}


# ---------------------------------------------------------------------------
# Read
# ---------------------------------------------------------------------------

def read_metrics(results_dir=None):
    """Return all rows from every metrics.csv under results_dir.

    Each row is normalized to internal column names and tagged with the
    experiment_id taken from its parent folder (results/EXP001 -> EXP001).
    """
    root = Path(results_dir) if results_dir else RESULTS_DIR

    # Accept either a results root (contains EXP*/metrics.csv) or a single
    # experiment dir (contains metrics.csv directly).
    if (root / "metrics.csv").exists():
        csv_paths = [root / "metrics.csv"]
    else:
        csv_paths = sorted(root.glob("*/metrics.csv"))

    rows = []
    for csv_path in csv_paths:
        experiment_id = csv_path.parent.name  # folder name is the id
        with open(csv_path, newline="", encoding="utf-8") as fh:
            for raw in csv.DictReader(fh):
                row = {_COLUMN_MAP.get(k, k): v for k, v in raw.items()}
                row["experiment_id"] = experiment_id
                rows.append(row)
    return rows


# ---------------------------------------------------------------------------
# Calculate statistics
# ---------------------------------------------------------------------------

def calculate_statistics(rows):
    """Group by experiment_id and compute per-experiment stats.

    Returns a dict keyed by experiment_id.
    """
    groups = {}
    for row in rows:
        groups.setdefault(row["experiment_id"], []).append(row)

    stats = {}
    for eid, group in groups.items():
        rtt_vals   = _floats(group, "rtt_avg_ms")
        loss_vals  = _floats(group, "packet_loss_pct")
        tput_vals  = _floats(group, "throughput_mbps")
        pass_count = sum(1 for r in group if r.get("status") == "PASS")

        entry = {
            "experiment_id": eid,
            "behavior": group[0].get("behavior", ""),
            "runs": len(group),
            "verification_success_rate": round(pass_count / len(group) * 100, 1),
            "rtt": _stat_block(rtt_vals),
            "packet_loss": {
                "average": _avg(loss_vals),
                "maximum": round(max(loss_vals), 3) if loss_vals else None,
            },
        }
        if tput_vals:
            entry["throughput"] = _stat_block(tput_vals)

        stats[eid] = entry
    return stats


def _floats(rows, key):
    out = []
    for r in rows:
        v = r.get(key)
        if v not in (None, "", "None"):
            try:
                out.append(float(v))
            except ValueError:
                pass
    return out


def _avg(vals):
    return round(sum(vals) / len(vals), 3) if vals else None


def _stddev(vals):
    if len(vals) < 2:
        return None
    mean = sum(vals) / len(vals)
    variance = sum((v - mean) ** 2 for v in vals) / (len(vals) - 1)
    return round(math.sqrt(variance), 3)


def _stat_block(vals):
    if not vals:
        return {"average": None, "minimum": None, "maximum": None, "stddev": None}
    return {
        "average": _avg(vals),
        "minimum": round(min(vals), 3),
        "maximum": round(max(vals), 3),
        "stddev": _stddev(vals),
    }


# ---------------------------------------------------------------------------
# Write summary
# ---------------------------------------------------------------------------

def write_summary(stats, out_dir=None):
    """Write one summary_<EXP_ID>.json per experiment."""
    out = Path(out_dir) if out_dir else OUT_DIR
    out.mkdir(parents=True, exist_ok=True)
    for eid, s in sorted(stats.items()):
        path = out / f"summary_{eid}.json"
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(s, fh, indent=2)
        print(f"  wrote {path.relative_to(PROJECT_ROOT)}")


# ---------------------------------------------------------------------------
# Build comparison
# ---------------------------------------------------------------------------

def build_comparison(stats, out_dir=None):
    """Write behavior_comparison.csv when two or more experiments exist."""
    if len(stats) < 2:
        return
    out = Path(out_dir) if out_dir else OUT_DIR
    out.mkdir(parents=True, exist_ok=True)
    path = out / "behavior_comparison.csv"
    fieldnames = [
        "experiment_id", "behavior", "runs", "verification_success_rate",
        "rtt_avg_ms", "rtt_min_ms", "rtt_max_ms", "rtt_stddev_ms",
        "loss_avg_pct", "loss_max_pct",
    ]
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for eid, s in sorted(stats.items()):
            rtt  = s.get("rtt", {})
            loss = s.get("packet_loss", {})
            writer.writerow({
                "experiment_id":              eid,
                "behavior":                   s["behavior"],
                "runs":                       s["runs"],
                "verification_success_rate":  s["verification_success_rate"],
                "rtt_avg_ms":                 rtt.get("average"),
                "rtt_min_ms":                 rtt.get("minimum"),
                "rtt_max_ms":                 rtt.get("maximum"),
                "rtt_stddev_ms":              rtt.get("stddev"),
                "loss_avg_pct":               loss.get("average"),
                "loss_max_pct":               loss.get("maximum"),
            })
    print(f"  wrote {path.relative_to(PROJECT_ROOT)}")


# ---------------------------------------------------------------------------
# Create graphs
# ---------------------------------------------------------------------------

def create_graphs(stats, out_dir=None):
    """Generate rtt.png and loss.png bar charts."""
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        print("  matplotlib not available -- skipping graphs")
        return

    out = Path(out_dir) if out_dir else OUT_DIR / "graphs"
    out.mkdir(parents=True, exist_ok=True)

    labels    = sorted(stats.keys())
    behaviors = [stats[e]["behavior"] for e in labels]
    x         = list(range(len(labels)))
    width     = max(4, len(labels) * 1.5)

    rtt_avgs = [stats[e]["rtt"]["average"] or 0 for e in labels]
    rtt_errs = [stats[e]["rtt"]["stddev"]  or 0 for e in labels]
    fig, ax = plt.subplots(figsize=(width, 4))
    ax.bar(x, rtt_avgs, yerr=rtt_errs, capsize=4, color="steelblue", alpha=0.8)
    ax.set_xticks(x)
    ax.set_xticklabels(behaviors, rotation=15, ha="right")
    ax.set_ylabel("RTT avg (ms)")
    ax.set_title("Round-Trip Time per Behavior")
    ax.grid(axis="y", linestyle="--", alpha=0.5)
    fig.tight_layout()
    rtt_path = out / "rtt.png"
    fig.savefig(rtt_path, dpi=150)
    plt.close(fig)
    print(f"  wrote {rtt_path.relative_to(PROJECT_ROOT)}")

    loss_avgs = [stats[e]["packet_loss"]["average"] or 0 for e in labels]
    fig, ax = plt.subplots(figsize=(width, 4))
    ax.bar(x, loss_avgs, color="tomato", alpha=0.8)
    ax.set_xticks(x)
    ax.set_xticklabels(behaviors, rotation=15, ha="right")
    ax.set_ylabel("Packet loss (%)")
    ax.set_title("Packet Loss per Behavior")
    ax.grid(axis="y", linestyle="--", alpha=0.5)
    fig.tight_layout()
    loss_path = out / "loss.png"
    fig.savefig(loss_path, dpi=150)
    plt.close(fig)
    print(f"  wrote {loss_path.relative_to(PROJECT_ROOT)}")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else None

    print("Reading metrics...")
    rows = read_metrics(target)
    if not rows:
        print("No metrics.csv files found.")
        sys.exit(0)

    exp_count = len(set(r["experiment_id"] for r in rows))
    print(f"Computing statistics ({len(rows)} rows across {exp_count} experiment(s))...")
    stats = calculate_statistics(rows)

    print("Writing outputs...")
    write_summary(stats)
    build_comparison(stats)
    create_graphs(stats)

    print("Done.")