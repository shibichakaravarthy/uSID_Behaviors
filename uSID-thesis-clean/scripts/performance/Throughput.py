#!/usr/bin/env python3

import json
import statistics
import subprocess
import sys
import time
from pathlib import Path

import matplotlib

# Non-interactive backend for headless lab hosts
matplotlib.use("Agg")
import matplotlib.pyplot as plt

# ==========================================
# 1. Configuration
# ==========================================
# All results land in the "Throughput" folder next to this script, regardless
# of the directory the script is launched from.
OUTPUT_DIR = Path(__file__).resolve().parent / "Throughput"

CLIENT_CONTAINER = "clab-uSID-lab-client1"

# (label, server container, destination address)
DESTINATIONS = [
    ("Web Server", "clab-uSID-lab-webserver", "fc00:1000:1213::10"),
    ("Cloud Server", "clab-uSID-lab-cloudserver", "fc00:1000:1213::30"),
    ("Backup Server", "clab-uSID-lab-backup-server", "fc00:1000:1213::20"),
]

TEST_DURATION = 10      # seconds per iperf3 run
REPETITIONS = 3         # runs per destination, for the confidence interval
WARMUP_SECONDS = 1      # leading interval dropped from steady-state statistics
BASE_PORT = 5301        # incremented per run so a lingering server never clashes

# iperf3 refuses an MSS above this, independent of the path MTU.
IPERF_MAX_MSS = 9216
# IPv6 (40) + TCP (20) headers sit inside the path MTU alongside the segment.
TCP_IPV6_HEADER_BYTES = 60
# ICMPv6 echo (8) + IPv6 (40) headers added to the ping -s payload size.
PING_HEADER_BYTES = 48

# Probe window for the path MTU search, bounded by the lab's link MTU.
MTU_SEARCH_LOW = 1280   # IPv6 minimum link MTU
MTU_SEARCH_HIGH = 9500  # configured core link MTU

MSS_SWEEP = [1200, 2000, 4000, 6000, 8000, 9216]
SWEEP_DURATION = 5      # seconds per sweep point

# Validated categorical palette (see the palette check in the thesis notes):
# all adjacent pairs clear the CVD separation and contrast thresholds.
SERIES_COLORS = ["#2E6FA7", "#C55A11", "#7B4FA8"]
SERIES_MARKERS = ["o", "s", "^"]

GRID_COLOR = "#CCCCCC"
SPINE_COLOR = "#444444"


# ==========================================
# 2. Lab Execution Helpers
# ==========================================
def docker_exec(container, args, detach=False, timeout=120):
    """Runs a command inside a lab container and returns the completed process."""
    # Build up the full command word by word instead of using "*args".
    command = ["docker", "exec"]
    if detach:
        command.append("-d")
    command.append(container)
    for one_argument in args:
        command.append(one_argument)

    result = subprocess.run(
        command, capture_output=True, text=True, check=False, timeout=timeout
    )
    return result


def packet_fits(destination, packet_bytes):
    """True when a DF-bit echo request of this total size survives the path.

    ping -s counts payload only, so the ICMPv6 and IPv6 headers are removed to
    turn the requested on-the-wire size into a payload length.
    """
    payload_size = packet_bytes - PING_HEADER_BYTES
    completed = docker_exec(
        CLIENT_CONTAINER,
        [
            "ping", "-6", "-c", "1", "-W", "1", "-M", "do",
            "-s", str(payload_size), destination,
        ],
        timeout=15,
    )
    if completed.returncode == 0:
        return True
    else:
        return False


def discover_path_mtu(destination):
    """Largest inner packet the encapsulated path carries, by binary search.

    The lab disables PMTUD reporting end to end, so an oversized TCP segment is
    silently dropped rather than signalled. Probing directly is the only way to
    size the MSS correctly.
    """
    if packet_fits(destination, MTU_SEARCH_HIGH):
        return MTU_SEARCH_HIGH
    if not packet_fits(destination, MTU_SEARCH_LOW):
        raise RuntimeError(
            f"{destination} is unreachable even at the {MTU_SEARCH_LOW} B IPv6 minimum MTU."
        )

    low = MTU_SEARCH_LOW
    high = MTU_SEARCH_HIGH
    while high - low > 1:
        middle = (low + high) // 2
        if packet_fits(destination, middle):
            low = middle
        else:
            high = middle
    return low


def stop_iperf_server(server_container, port):
    """Removes a listener that never took a connection.

    An `iperf3 -s -1` server exits on its own once a test completes, so this
    only matters on the failure path - without it a stalled run would leave a
    socket bound in the topology.
    """
    docker_exec(
        server_container, ["pkill", "-f", f"iperf3 -s -1 -p {port}"], timeout=15
    )


def run_iperf3(server_container, destination, port, duration, mss=None):
    """Runs one iperf3 TCP flow and returns the decoded JSON report.

    A single-use (-1) server is started per run so nothing is left listening in
    the topology afterwards.
    """
    docker_exec(server_container, ["iperf3", "-s", "-1", "-p", str(port)], detach=True)

    client_args = ["iperf3", "-c", destination, "-p", str(port),
                   "-t", str(duration), "-J"]
    if mss is not None:
        client_args.append("-M")
        client_args.append(str(mss))

    # The detached server needs a moment to bind before the client connects.
    last_error = ""
    try:
        for attempt_number in range(5):
            time.sleep(0.5)
            completed = docker_exec(
                CLIENT_CONTAINER, client_args, timeout=duration + 60
            )
            if completed.stdout.strip():
                try:
                    report = json.loads(completed.stdout)
                except json.JSONDecodeError:
                    last_error = completed.stdout.strip()
                    continue
                if not report.get("error"):
                    return report
                last_error = report["error"]
            else:
                last_error = completed.stderr.strip()
    finally:
        stop_iperf_server(server_container, port)

    raise RuntimeError(f"iperf3 to {destination} failed: {last_error}")


def parse_intervals(report):
    """(seconds, gbps) samples plus the retransmit count for one iperf3 run."""
    seconds_list = []
    gbps_list = []

    interval_list = report.get("intervals", [])
    for interval in interval_list:
        summary = interval["sum"]
        seconds_list.append(summary["end"])
        gbps_value = summary["bits_per_second"] / 1e9
        gbps_list.append(gbps_value)

    sent = report["end"]["sum_sent"]
    retransmit_count = sent.get("retransmits", 0)
    return seconds_list, gbps_list, retransmit_count


# ==========================================
# 3. Measurement Passes
# ==========================================
def get_next_port(port_counter):
    """Returns the next port number to use, and moves the counter forward.

    port_counter is a list holding a single number, e.g. [5301]. We use a
    list instead of a plain number so that this function can change the
    value and have the caller see the updated value afterwards.
    """
    port = port_counter[0]
    port_counter[0] = port_counter[0] + 1
    return port


def measure_destination(label, server_container, destination, port_counter):
    """Path MTU, per-second series and steady-state statistics for one server."""
    print(f"  -> Discovering path MTU to {destination}...")
    path_mtu = discover_path_mtu(destination)
    mss = min(path_mtu - TCP_IPV6_HEADER_BYTES, IPERF_MAX_MSS)
    overhead = MTU_SEARCH_HIGH - path_mtu
    print(f"     Path MTU {path_mtu} B "
          f"({overhead} B encapsulation overhead), MSS {mss} B.")

    runs = []
    steady_samples = []
    retransmits = []

    for repetition in range(1, REPETITIONS + 1):
        port = get_next_port(port_counter)
        print(f"  -> Throughput run {repetition}/{REPETITIONS} ({TEST_DURATION}s)...")
        report = run_iperf3(server_container, destination, port, TEST_DURATION, mss)
        seconds, gbps, retransmit = parse_intervals(report)

        runs.append({"seconds": seconds, "gbps": gbps})
        retransmits.append(retransmit)

        # Drop the slow-start ramp so the summary describes steady state.
        sample_index = 0
        while sample_index < len(seconds):
            if seconds[sample_index] > WARMUP_SECONDS:
                steady_samples.append(gbps[sample_index])
            sample_index = sample_index + 1

        lowercase_label = label.lower()
        label_with_underscores = lowercase_label.replace(" ", "_")
        raw_name = label_with_underscores + "_run" + str(repetition) + ".json"
        report_text = json.dumps(report, indent=2)
        (OUTPUT_DIR / raw_name).write_text(report_text, encoding="utf-8")

    summary = summarise(steady_samples)

    result = {
        "label": label,
        "destination": destination,
        "path_mtu": path_mtu,
        "mss": mss,
        "runs": runs,
        "steady_samples": steady_samples,
        "retransmits": retransmits,
        "mean": summary["mean"],
        "stdev": summary["stdev"],
        "ci95": summary["ci95"],
        "minimum": summary["minimum"],
        "maximum": summary["maximum"],
    }
    return result


def measure_mss_sweep(label, server_container, destination, path_mtu, port_counter):
    """Throughput against segment size, plus the unclamped-MSS baseline."""
    points = []
    for mss in MSS_SWEEP:
        port = get_next_port(port_counter)
        print(f"  -> MSS {mss} B ({SWEEP_DURATION}s)...")
        report = run_iperf3(server_container, destination, port, SWEEP_DURATION, mss)
        bits_per_second = report["end"]["sum_sent"]["bits_per_second"]
        gbps = bits_per_second / 1e9
        points.append({"mss": mss, "gbps": gbps})

    print("  -> Default MSS, unclamped...")
    default_port = get_next_port(port_counter)
    report = run_iperf3(server_container, destination, default_port, SWEEP_DURATION)
    default_bits_per_second = report["end"]["sum_sent"]["bits_per_second"]
    default_gbps = default_bits_per_second / 1e9

    sweep_result = {
        "label": label,
        "path_mtu": path_mtu,
        "points": points,
        "default_gbps": default_gbps,
    }
    return sweep_result


def summarise(samples):
    """Mean, standard deviation and a 95% confidence half-width."""
    if len(samples) == 0:
        empty_summary = {
            "mean": 0.0, "stdev": 0.0, "ci95": 0.0,
            "minimum": 0.0, "maximum": 0.0,
        }
        return empty_summary

    mean = statistics.fmean(samples)
    if len(samples) > 1:
        stdev = statistics.stdev(samples)
    else:
        stdev = 0.0

    # Normal approximation; the sample count per destination is well above 30.
    sample_count = len(samples)
    ci95 = 1.96 * stdev / (sample_count ** 0.5)

    summary = {
        "mean": mean,
        "stdev": stdev,
        "ci95": ci95,
        "minimum": min(samples),
        "maximum": max(samples),
    }
    return summary


# ==========================================
# 4. Figure Generation
# ==========================================
def style_axes(ax):
    """Recessive grid and frame, matching the delay figures."""
    ax.set_facecolor("white")
    ax.set_axisbelow(True)
    ax.grid(True, linestyle="--", linewidth=0.6, color=GRID_COLOR, alpha=0.8)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(SPINE_COLOR)
    ax.tick_params(axis="both", labelsize=10)


def plot_timeseries(results):
    """Per-second throughput, averaged over repetitions, with a min-max band."""
    fig, ax = plt.subplots(figsize=(6.5, 4.0))
    fig.patch.set_facecolor("white")
    style_axes(ax)

    result_index = 0
    while result_index < len(results):
        result = results[result_index]
        color = SERIES_COLORS[result_index % len(SERIES_COLORS)]
        marker = SERIES_MARKERS[result_index % len(SERIES_MARKERS)]

        # Repetitions share a schedule but can differ slightly in length, so
        # we line them up on whichever repetition is shortest.
        length = len(result["runs"][0]["gbps"])
        run_index = 0
        while run_index < len(result["runs"]):
            run_length = len(result["runs"][run_index]["gbps"])
            if run_length < length:
                length = run_length
            run_index = run_index + 1

        seconds = result["runs"][0]["seconds"][:length]

        # For every second, gather that second's value from each repetition,
        # then compute the mean, minimum and maximum across repetitions.
        means = []
        minimums = []
        maximums = []
        second_index = 0
        while second_index < length:
            values_at_this_second = []
            for run in result["runs"]:
                values_at_this_second.append(run["gbps"][second_index])

            means.append(statistics.fmean(values_at_this_second))
            minimums.append(min(values_at_this_second))
            maximums.append(max(values_at_this_second))
            second_index = second_index + 1

        ax.fill_between(seconds, minimums, maximums,
                        color=color, alpha=0.15, linewidth=0)
        ax.plot(seconds, means, color=color, marker=marker, linestyle="-",
                linewidth=2.2, markersize=6, markeredgecolor="white",
                label=result["label"])

        result_index = result_index + 1

    ax.set_title("Data Transfer Speed Over the Course of the Test", fontsize=13, pad=12)
    ax.set_xlabel("Time Since the Test Started (seconds)", fontsize=11, labelpad=8)
    ax.set_ylabel("Transfer Speed (Gigabits per second, Gbps)", fontsize=11, labelpad=8)
    ax.set_xlim(0, TEST_DURATION)
    ax.set_ylim(bottom=0)

    ax.legend(loc="lower right", fontsize=10, frameon=True, edgecolor=GRID_COLOR)
    fig.tight_layout()
    fig.savefig(OUTPUT_DIR / "throughput_timeseries.png", dpi=600, bbox_inches="tight")
    plt.close(fig)


def plot_distribution(results):
    """ECDF of the per-second samples beside the mean with its 95% interval."""
    fig, axes = plt.subplots(1, 2, figsize=(10.0, 4.0))
    ax_ecdf = axes[0]
    ax_bar = axes[1]
    fig.patch.set_facecolor("white")
    style_axes(ax_ecdf)
    style_axes(ax_bar)

    # (a) ECDF - shows stability, not just the average.
    result_index = 0
    while result_index < len(results):
        result = results[result_index]
        color = SERIES_COLORS[result_index % len(SERIES_COLORS)]
        samples = sorted(result["steady_samples"])

        percentages = []
        sample_count = len(samples)
        position = 0
        while position < sample_count:
            # Expressed as a percentage (0-100) instead of a 0-1 fraction,
            # since "63% of measurements" is easier to read than "0.63".
            percentage_value = (position + 1) / sample_count * 100
            percentages.append(percentage_value)
            position = position + 1

        ax_ecdf.step(samples, percentages, where="post", color=color,
                     linewidth=2.2, label=result["label"])
        result_index = result_index + 1

    ax_ecdf.set_title("(a) How Consistent the Speed Was", fontsize=12, pad=10)
    ax_ecdf.set_xlabel("Transfer Speed (Gigabits per second, Gbps)", fontsize=11, labelpad=8)
    ax_ecdf.set_ylabel("Share of Measurements at or Below This Speed (%)", fontsize=11, labelpad=8)
    ax_ecdf.set_ylim(0, 102)
    ax_ecdf.legend(loc="lower right", fontsize=9, frameon=True, edgecolor=GRID_COLOR)

    # (b) Mean with a 95% confidence interval, direct-labelled.
    labels = []
    means = []
    errors = []
    colors = []
    index = 0
    while index < len(results):
        labels.append(results[index]["label"])
        means.append(results[index]["mean"])
        errors.append(results[index]["ci95"])
        colors.append(SERIES_COLORS[index % len(SERIES_COLORS)])
        index = index + 1

    positions = range(len(results))
    bars = ax_bar.bar(positions, means, yerr=errors, capsize=5, width=0.55,
                      color=colors, edgecolor="white", linewidth=2)

    highest_mean = max(means)
    bar_index = 0
    while bar_index < len(bars):
        bar = bars[bar_index]
        mean = means[bar_index]
        error = errors[bar_index]
        text_x = bar.get_x() + bar.get_width() / 2
        text_y = mean + error + highest_mean * 0.03
        ax_bar.text(text_x, text_y, f"{mean:.2f}", ha="center", va="bottom",
                    fontsize=10, color="#333333")
        bar_index = bar_index + 1

    ax_bar.set_title("(b) Average Speed (With Uncertainty Range)", fontsize=12, pad=10)
    ax_bar.set_ylabel("Transfer Speed (Gigabits per second, Gbps)", fontsize=11, labelpad=8)
    ax_bar.set_xticks(list(positions))

    label_lines = []
    for label in labels:
        label_lines.append(label.replace(" ", "\n"))
    ax_bar.set_xticklabels(label_lines, fontsize=10)

    # Highest (mean + error) across all destinations, computed by hand.
    highest_total = 0
    total_index = 0
    while total_index < len(means):
        total = means[total_index] + errors[total_index]
        if total > highest_total:
            highest_total = total
        total_index = total_index + 1
    ax_bar.set_ylim(0, highest_total * 1.18)

    fig.tight_layout()
    fig.savefig(OUTPUT_DIR / "throughput_distribution.png", dpi=600, bbox_inches="tight")
    plt.close(fig)


def plot_mss_sweep(sweeps):
    """Throughput against MSS, beside the unclamped result per destination.

    The unclamped case is kept as its own panel rather than a single reference
    line: whether the stack recovers from an oversized MSS is a per-path
    property, so collapsing the destinations into one average would hide the
    only interesting part of the measurement.
    """
    fig, axes = plt.subplots(1, 2, figsize=(10.0, 4.0))
    ax_sweep = axes[0]
    ax_default = axes[1]
    fig.patch.set_facecolor("white")
    style_axes(ax_sweep)
    style_axes(ax_default)

    # (a) Clamped sweep - throughput rises with segment size on every path.
    sweep_index = 0
    while sweep_index < len(sweeps):
        sweep = sweeps[sweep_index]
        color = SERIES_COLORS[sweep_index % len(SERIES_COLORS)]
        marker = SERIES_MARKERS[sweep_index % len(SERIES_MARKERS)]

        mss_values = []
        gbps_values = []
        for point in sweep["points"]:
            mss_values.append(point["mss"])
            gbps_values.append(point["gbps"])

        ax_sweep.plot(mss_values, gbps_values, color=color, marker=marker,
                      linestyle="-", linewidth=2.2, markersize=6,
                      markeredgecolor="white", label=sweep["label"])
        sweep_index = sweep_index + 1

    ax_sweep.set_title("(a) Speed at Different Data Chunk Sizes", fontsize=12, pad=10)
    ax_sweep.set_xlabel("Size of Each Data Chunk Sent (Bytes)", fontsize=11, labelpad=8)
    ax_sweep.set_ylabel("Transfer Speed (Gigabits per second, Gbps)", fontsize=11, labelpad=8)
    ax_sweep.set_ylim(bottom=0)
    ax_sweep.legend(loc="upper left", fontsize=9, frameon=True, edgecolor=GRID_COLOR)

    # (b) Unclamped - the sender sizes segments from the 9500 B local MTU and
    # ignores the encapsulation overhead. Paths that never learn the real MTU
    # black-hole every full segment.
    labels = []
    values = []
    colors = []
    index = 0
    while index < len(sweeps):
        labels.append(sweeps[index]["label"])
        values.append(sweeps[index]["default_gbps"])
        colors.append(SERIES_COLORS[index % len(SERIES_COLORS)])
        index = index + 1

    positions = range(len(sweeps))
    bars = ax_default.bar(positions, values, width=0.55, color=colors,
                          edgecolor="white", linewidth=2)

    highest_value = max(values)
    bar_index = 0
    while bar_index < len(bars):
        bar = bars[bar_index]
        value = values[bar_index]
        # Sub-gigabit collapses need Mbit/s to stay readable next to a 4 Gbit/s bar.
        if value >= 0.1:
            text = f"{value:.2f}"
        else:
            text = f"{value * 1000:.1f} Mbit/s"
        text_x = bar.get_x() + bar.get_width() / 2
        text_y = value + highest_value * 0.03
        ax_default.text(text_x, text_y, text, ha="center", va="bottom",
                        fontsize=10, color="#333333")
        bar_index = bar_index + 1

    ax_default.set_title("(b) Speed With the Default (Unadjusted) Chunk Size", fontsize=12, pad=10)
    ax_default.set_ylabel("Transfer Speed (Gigabits per second, Gbps)", fontsize=11, labelpad=8)
    ax_default.set_xticks(list(positions))

    label_lines = []
    for label in labels:
        label_lines.append(label.replace(" ", "\n"))
    ax_default.set_xticklabels(label_lines, fontsize=10)

    ax_default.set_ylim(0, highest_value * 1.18)

    fig.tight_layout()
    fig.savefig(OUTPUT_DIR / "throughput_mss_sweep.png", dpi=600, bbox_inches="tight")
    plt.close(fig)


# ==========================================
# 5. Result Reporting
# ==========================================
def save_report(results, sweeps):
    lines = []
    lines.append("===========================================================")
    lines.append("TCP THROUGHPUT ANALYSIS - uSID DATA PLANE")
    lines.append("===========================================================")
    lines.append("")
    lines.append(f"Client            : {CLIENT_CONTAINER}")
    lines.append(f"Run duration      : {TEST_DURATION} s x {REPETITIONS} repetitions")
    lines.append(f"Steady state      : samples after t > {WARMUP_SECONDS} s")
    lines.append(f"Core link MTU     : {MTU_SEARCH_HIGH} B")
    lines.append("")
    lines.append("-----------------------------------------------------------")
    lines.append("PATH MTU AND SEGMENT SIZING")
    lines.append("-----------------------------------------------------------")
    lines.append(f"{'Destination':<16} {'Path MTU':>10} {'Overhead':>10} {'MSS':>8}")

    for result in results:
        overhead = MTU_SEARCH_HIGH - result["path_mtu"]
        line = (f"{result['label']:<16} {result['path_mtu']:>10} "
                f"{overhead:>10} {result['mss']:>8}")
        lines.append(line)

    lines.append("")
    lines.append("-----------------------------------------------------------")
    lines.append("STEADY-STATE THROUGHPUT (Gbit/s)")
    lines.append("-----------------------------------------------------------")
    lines.append(f"{'Destination':<16} {'Mean':>8} {'StDev':>8} {'95% CI':>8} "
                  f"{'Min':>8} {'Max':>8} {'Retr':>8}")

    for result in results:
        total_retransmits = sum(result["retransmits"])
        line = (f"{result['label']:<16} {result['mean']:>8.3f} {result['stdev']:>8.3f} "
                f"{result['ci95']:>8.3f} {result['minimum']:>8.3f} "
                f"{result['maximum']:>8.3f} {total_retransmits:>8}")
        lines.append(line)

    lines.append("")
    lines.append("-----------------------------------------------------------")
    lines.append("MSS SENSITIVITY (Gbit/s)")
    lines.append("-----------------------------------------------------------")

    for sweep in sweeps:
        lines.append(f"{sweep['label']} (path MTU {sweep['path_mtu']} B)")
        for point in sweep["points"]:
            lines.append(f"  MSS {point['mss']:>6} B : {point['gbps']:>8.3f}")

        # A black-holed path rounds to 0.000 Gbit/s, so annotate it in Mbit/s.
        default_gbps = sweep["default_gbps"]
        if default_gbps >= 0.1:
            note = ""
        else:
            note = f"   ({default_gbps * 1000:.1f} Mbit/s)"
        lines.append(f"  MSS default  : {default_gbps:>8.3f}{note}")
        lines.append("")

    report_text = "\n".join(lines) + "\n"
    (OUTPUT_DIR / "throughput_report.txt").write_text(report_text, encoding="utf-8")
    return "\n".join(lines)


# ==========================================
# 6. Main Execution
# ==========================================
def main():
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    # A list holding one number, so get_next_port() can update it in place.
    port_counter = [BASE_PORT]

    try:
        results = []
        for label, server_container, destination in DESTINATIONS:
            print(f"\nMeasuring {label} ({destination})")
            result = measure_destination(label, server_container, destination, port_counter)
            results.append(result)

        sweeps = []
        index = 0
        while index < len(results):
            result = results[index]
            label = DESTINATIONS[index][0]
            server_container = DESTINATIONS[index][1]
            destination = DESTINATIONS[index][2]

            print(f"\nMSS sweep for {label}")
            sweep = measure_mss_sweep(label, server_container, destination,
                                       result["path_mtu"], port_counter)
            sweeps.append(sweep)
            index = index + 1

        print("\nGenerating figures...")
        plot_timeseries(results)
        plot_distribution(results)
        plot_mss_sweep(sweeps)

        print(save_report(results, sweeps))
        print(f"\nAnalysis complete. Outputs written to {OUTPUT_DIR}.")
        return 0

    except (RuntimeError, subprocess.TimeoutExpired) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())