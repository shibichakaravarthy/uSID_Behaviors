#!/usr/bin/env python3
"""Repeat the observation workflow and summarise how consistently it agrees.

    python3 scripts/automation/automate_srv6_runs.py --mode single
    python3 scripts/automation/automate_srv6_runs.py --mode multiple --runs 20

One run answers "did the declared network program execute?". This answers a
different question: "does it answer the same way every time?" - which is what a
thesis result needs before a single PASS can be reported as a property of the
lab rather than of one lucky capture.

It adds no verification of its own. It drives `run.sh`, reads the verdict each
run already wrote to its own `verification_report.yaml`, and tabulates them, so
a batch cannot disagree with the runs it is built from. Every run keeps its own
directory under `runs/`; this writes only the summary.

Outputs, into --output-dir:

    runs.csv        one row per run: verdict, duration, run directory
    summary.csv     the batch as one row (see summarize_results)
    verdicts.png    verdict per run, in order
    durations.png   wall-clock duration per run, with the mean

`consistency_percentage` is the share of runs that agree with the *modal*
verdict, not the share that passed. A lab that fails every time is perfectly
consistent and not passing; keeping the two apart is the point - an intermittent
result is a different problem from a reproducible failure, and only the former
is a reason to distrust the measurement itself.
"""

import argparse
import csv
import os
import statistics
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
RUN_SCRIPT = REPO_ROOT / "run.sh"
DEFAULT_TOPOLOGY = REPO_ROOT / "topology" / "uSID.yml"

# A run that never produced a report has no verdict to record. It is kept in the
# table as ERROR rather than dropped: a batch that silently shrank when runs
# failed to start would report a consistency it never measured.
ERROR = "ERROR"


# ---------------------------------------------------------------------------
# Summarising
# ---------------------------------------------------------------------------

def summarize_results(runs):
    """Reduce a list of run records to the batch-level metrics.

    Each record is a mapping with a "status" and an "execution_time". Kept free
    of any I/O so the arithmetic can be tested directly against hand-built
    records, which is the only part of this module a unit test can pin down
    without a live lab.
    """
    total = len(runs)
    statuses = [run.get("status") for run in runs]
    durations = [
        float(run["execution_time"])
        for run in runs
        if run.get("execution_time") is not None
    ]

    passed = statuses.count("PASS")
    failed = statuses.count("FAIL")

    def percentage(count):
        return (count / total) * 100 if total else 0.0

    # The modal verdict and how much of the batch agreed with it. With nothing
    # to be consistent about, an empty batch is 0.0 rather than 100.
    if statuses:
        modal_count = Counter(statuses).most_common(1)[0][1]
        consistency = (modal_count / total) * 100
    else:
        consistency = 0.0

    return {
        "total_runs": total,
        "passed_runs": passed,
        "failed_runs": failed,
        "pass_percentage": percentage(passed),
        "failure_percentage": percentage(failed),
        "consistency_percentage": consistency,
        "average_execution_time": statistics.fmean(durations) if durations else 0.0,
        "minimum_execution_time": min(durations) if durations else 0.0,
        "maximum_execution_time": max(durations) if durations else 0.0,
    }


# ---------------------------------------------------------------------------
# Driving the workflow
# ---------------------------------------------------------------------------

def parse_run_directory(stdout):
    """The run directory run.sh reported, or None if it never got that far."""
    for line in stdout.splitlines():
        if line.startswith("run directory:"):
            return Path(line.split(":", 1)[1].strip())
    return None


def read_verdict(run_dir):
    """The verdict the run recorded, read from its own Stage 3 report."""
    if run_dir is None:
        return ERROR
    report = run_dir / "verification_report.yaml"
    if not report.exists():
        return ERROR
    try:
        document = yaml.safe_load(report.read_text(encoding="utf-8"))
        return (document.get("summary") or {}).get("status") or ERROR
    except (OSError, yaml.YAMLError):
        return ERROR


def execute_run(index, topology, probes, interval, skip_preflight, python):
    """Run the workflow once and record what it produced."""
    command = [
        "bash", str(RUN_SCRIPT),
        "-t", str(topology),
        "-n", str(probes),
        "-i", str(interval),
    ]
    if skip_preflight:
        command.append("--skip-preflight")

    print(f"--- run {index} ---", flush=True)
    started = time.monotonic()
    completed = subprocess.run(
        command,
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        env={**os.environ, "PYTHON": python},
    )
    elapsed = time.monotonic() - started

    run_dir = parse_run_directory(completed.stdout)
    status = read_verdict(run_dir)

    # run.sh exits non-zero on a failed preflight as well as on a FAIL verdict;
    # the report is what distinguishes them, so the verdict above is what counts
    # and the exit code is recorded only for diagnosis.
    if status == ERROR:
        print(f"    no verdict (exit {completed.returncode})", flush=True)
        if completed.stderr.strip():
            print("    " + completed.stderr.strip().splitlines()[-1], flush=True)
    else:
        print(f"    {status} in {elapsed:.1f}s -> {run_dir}", flush=True)

    return {
        "run": index,
        "status": status,
        "execution_time": elapsed,
        "run_directory": str(run_dir) if run_dir else "",
        "exit_code": completed.returncode,
    }


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------

def write_runs_csv(runs, path):
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=["run", "status", "execution_time", "run_directory", "exit_code"],
        )
        writer.writeheader()
        writer.writerows(runs)


def write_summary_csv(summary, path):
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["metric", "value"])
        for metric, value in summary.items():
            if isinstance(value, float):
                value = round(value, 4)
            writer.writerow([metric, value])


def write_plots(runs, summary, output_dir):
    """Verdict and duration per run. Returns the files written.

    Imported lazily so the tables are still produced on a machine without
    matplotlib rather than the whole batch being lost to a missing plotting
    library.
    """
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        print("matplotlib not installed; skipping plots (CSV tables were written)",
              file=sys.stderr)
        return []

    written = []
    indices = [run["run"] for run in runs]
    colours = {"PASS": "#2E7D32", "FAIL": "#C62828", ERROR: "#757575"}

    # Verdict per run, in order: an intermittent result shows up here as a
    # pattern over time that a pass percentage alone would flatten away.
    figure, axes = plt.subplots(figsize=(max(6, len(runs) * 0.4), 3.2))
    axes.bar(
        indices,
        [1] * len(runs),
        color=[colours.get(run["status"], colours[ERROR]) for run in runs],
    )
    axes.set_yticks([])
    axes.set_xlabel("run")
    axes.set_title(
        f"Verdict per run - {summary['consistency_percentage']:.1f}% consistent "
        f"({summary['passed_runs']}/{summary['total_runs']} PASS)"
    )
    handles = [plt.Rectangle((0, 0), 1, 1, color=colour) for colour in colours.values()]
    axes.legend(handles, colours.keys(), ncol=3, fontsize="small", loc="upper right")
    figure.tight_layout()
    verdicts = Path(output_dir) / "verdicts.png"
    figure.savefig(verdicts, dpi=150)
    plt.close(figure)
    written.append(verdicts)

    # Duration per run against the mean.
    figure, axes = plt.subplots(figsize=(max(6, len(runs) * 0.4), 3.2))
    axes.plot(indices, [run["execution_time"] for run in runs], marker="o")
    axes.axhline(
        summary["average_execution_time"],
        linestyle="--",
        color="#757575",
        label=f"mean {summary['average_execution_time']:.1f}s",
    )
    axes.set_xlabel("run")
    axes.set_ylabel("seconds")
    axes.set_title("Wall-clock duration per run")
    axes.legend(fontsize="small")
    figure.tight_layout()
    durations = Path(output_dir) / "durations.png"
    figure.savefig(durations, dpi=150)
    plt.close(figure)
    written.append(durations)

    return written


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="Repeat the observation workflow and summarise its consistency.",
    )
    parser.add_argument("--mode", choices=["single", "multiple"], default="single",
                        help="one run, or a batch of --runs repetitions")
    parser.add_argument("--runs", type=int, default=10,
                        help="repetitions when --mode multiple (default 10)")
    parser.add_argument("--output-dir", type=Path, required=True,
                        help="where the CSV tables and PNG plots are written")
    parser.add_argument("-t", "--topology", type=Path, default=DEFAULT_TOPOLOGY,
                        help="topology to observe (default: topology/uSID.yml)")
    parser.add_argument("-n", "--probes", type=int, default=20,
                        help="probes per journey, passed to run.sh")
    parser.add_argument("-i", "--interval", type=float, default=0.2,
                        help="probe interval, passed to run.sh")
    parser.add_argument("--skip-preflight", action="store_true",
                        help="observe the lab even if preflight would stop it")
    parser.add_argument("--python", default=sys.executable,
                        help="interpreter run.sh should use for the stages")
    args = parser.parse_args()

    if not RUN_SCRIPT.exists():
        print(f"error: {RUN_SCRIPT} not found", file=sys.stderr)
        return 2
    if not args.topology.exists():
        print(f"error: topology not found: {args.topology}", file=sys.stderr)
        return 2
    if args.mode == "multiple" and args.runs < 1:
        print("error: --runs must be at least 1", file=sys.stderr)
        return 2

    total = 1 if args.mode == "single" else args.runs
    args.output_dir.mkdir(parents=True, exist_ok=True)

    runs = [
        execute_run(index, args.topology, args.probes, args.interval,
                    args.skip_preflight, args.python)
        for index in range(1, total + 1)
    ]

    summary = summarize_results(runs)

    write_runs_csv(runs, args.output_dir / "runs.csv")
    write_summary_csv(summary, args.output_dir / "summary.csv")
    plots = write_plots(runs, summary, args.output_dir)

    print()
    print("=" * 62)
    print(f"runs        : {summary['total_runs']}")
    print(f"passed      : {summary['passed_runs']} ({summary['pass_percentage']:.1f}%)")
    print(f"failed      : {summary['failed_runs']} ({summary['failure_percentage']:.1f}%)")
    print(f"consistency : {summary['consistency_percentage']:.1f}%")
    print(f"duration    : mean {summary['average_execution_time']:.1f}s "
          f"(min {summary['minimum_execution_time']:.1f}s, "
          f"max {summary['maximum_execution_time']:.1f}s)")
    print("=" * 62)
    for path in [args.output_dir / "runs.csv", args.output_dir / "summary.csv", *plots]:
        print(f"wrote {path}")

    # A batch that never produced a verdict is a failure of this tool's job.
    return 0 if summary["total_runs"] and any(
        run["status"] != ERROR for run in runs) else 1


if __name__ == "__main__":
    sys.exit(main())
