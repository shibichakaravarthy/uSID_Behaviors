#!/usr/bin/env python3

# ============================================================================
# TCP THROUGHPUT: SRv6-ENCAPSULATED FORWARD PATH vs NATIVE IPv6 FORWARD PATH
# ============================================================================
# Three destinations from the same client, in the same subnet, behind the same
# egress PE, over the same impaired lab path. They differ in ONE controlled
# variable: whether the FORWARD direction (client -> server, carrying the large
# TCP data segments) is SRv6-encapsulated or plain IS-IS hop-by-hop IPv6.
#
#   Web Server   (::10) : forward path steered through a uSID SR policy  -> SRv6
#   Cloud Server (::30) : forward path is native IS-IS IPv6              -> native
#   Backup Server(::20) : forward path is native IS-IS IPv6              -> native
#
# WHY THE FORWARD DIRECTION IS THE ONLY THING THAT VARIES
# -------------------------------------------------------
# The return direction is encapsulated for all three destinations: the egress PE
# steers the whole client subnet fc00:1000:1101::/64 back through one SR policy
# and cannot tell the three servers apart, because it forwards on destination.
# That is deliberate here - the return path is held constant while the forward
# path is varied.
#
# It does invalidate the obvious MTU measurement. A DF-ping sweep reports
# min(forward MTU, return MTU): the echo reply is the same size as the request
# and rides the encapsulated return path, so every destination sweeps to the
# same value and the result cannot be attributed to either direction. Measured
# in this lab, a DF-ping sweep returns an identical 9436 B for the SRv6 and the
# native destinations alike, and tells you nothing.
#
# Only a ONE-WAY probe can attribute a shortfall to the forward path. This
# script uses UDP datagrams of a controlled size and counts what the RECEIVER
# took delivery of, which is a pure forward-direction measurement.
#
# THE SENDER-SIDE-FIELD TRAP
# --------------------------
# Both iperf3 modes report a sender-side view that looks healthy on a path that
# delivered nothing:
#
#   * UDP  : end.sum        reports the client's own transmit count, with
#            lost_packets = 0, even when the receiver got zero packets.
#            end.sum_received is the receiver's count and is the one that
#            matters.
#   * TCP  : end.sum_sent   charges the sender for retransmissions of segments
#            that never arrived, reading a small but non-zero rate on a
#            black-holed path. end.sum_received is the goodput.
#
# Every verdict below is taken from a receiver-side field. Reading the sender
# side is what makes a black hole look like a slow link.
#
# WHY THE BLACK HOLE IS PERMANENT (measured, not assumed)
# --------------------------------------------------------
# When the encapsulated packet exceeds the core link MTU the ingress PE cannot
# fragment it - it is forwarded traffic - so it drops it and generates an
# ICMPv6 Packet Too Big. That PTB is addressed to the source of the OUTER
# packet, which is the ingress PE itself, not the original client. The ingress
# PE's Icmp6InPktTooBigs and Icmp6OutPktTooBigs therefore track each other
# exactly, the client's Icmp6InPktTooBigs stays at zero, and Path MTU Discovery
# never fires at the host. The script measures these three counters around the
# default-MSS run and reports them.
#
# NOTHING BELOW IS ASSUMED. Each run measures:
#   * the forward path type actually programmed on the ingress PE (route lookup)
#   * the effective forward MTU of each path       (one-way UDP size sweep)
#   * steady-state throughput at a safe, common MSS (iperf3 TCP, repeated)
#   * whether a default-MSS host black-holes        (iperf3 TCP, unclamped)
#   * whether any PTB feedback reaches the client   (ICMPv6 counters)
# ============================================================================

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
CLIENT_INTERFACE = "eth1"

# Ingress PE for the client. The forward path type is read back from this
# node's FIB at run time rather than being taken on trust - see verify step.
EDGE_CONTAINER = "clab-uSID-lab-edge1"

FORWARD_SRV6 = "SRv6"
FORWARD_NATIVE = "native IPv6"

# (label, server container, destination address, EXPECTED forward-path type)
# The expected type is a declaration of intent that the run checks against the
# live FIB. It is never used to interpret a result on its own.
DESTINATIONS = [
    ("Web Server", "clab-uSID-lab-webserver", "fc00:1000:1213::10", FORWARD_SRV6),
    ("Cloud Server", "clab-uSID-lab-cloudserver", "fc00:1000:1213::30", FORWARD_NATIVE),
    ("Backup Server", "clab-uSID-lab-backup-server", "fc00:1000:1213::20", FORWARD_NATIVE),
]

TEST_DURATION = 10      # seconds per iperf3 run, main throughput test
REPETITIONS = 3         # repeated runs per destination, for a 95% CI
WARMUP_SECONDS = 1      # leading interval dropped before averaging (slow start)
BASE_PORT = 5301        # incremented per run so a lingering server never clashes

# ---- Header sizes, for size <-> MTU conversion ------------------------------
UDP_IPV6_HEADERS = 48   # 40 B IPv6 + 8 B UDP
TCP_IPV6_HEADERS = 60   # 40 B IPv6 + 20 B TCP

# ---- Forward MTU sweep (one-way UDP) ---------------------------------------
# Binary search for the largest UDP datagram the forward path delivers. Bounded
# above by the largest datagram the CLIENT can emit without fragmenting it
# itself - past that point the probe would measure the client, not the path.
SWEEP_DURATION = 2      # seconds per probe - only "did it arrive?" matters
SWEEP_FLOOR_LEN = 1200  # must deliver on every path, or the lab itself is broken
# Resolve the boundary to the byte. The headline number is an encapsulation
# overhead that should land on an exact header size (40 B outer IPv6 + 24 B
# SRH), so a +/- 4 B bracket would blur the one digit the result turns on.
# Costs about two extra probes per destination.
SWEEP_TOLERANCE = 1     # stop when the bracket is this narrow, in bytes
UDP_PROBE_RATE = "100M"
# Fraction of transmitted datagrams the receiver must take delivery of for the
# size to count as delivered. A working path loses none; a black-holed path
# receives none. Nothing lands in between, so the exact value is not critical.
DELIVERY_RATIO = 0.5

# iperf3 refuses "-M" above this. It is a limit of the measuring tool, NOT a
# property of any path, and both effective forward MTUs in this lab imply an
# MSS ceiling above it. The clamp used for the throughput comparison is capped
# here and the report says so, rather than presenting a tool limit as a finding.
IPERF3_MAX_MSS = 9216

# Margin below the smallest measured forward MSS ceiling, so the throughput
# comparison never sits on the black-hole boundary it is measuring.
MSS_SAFETY_MARGIN = 128

# A path that cannot carry the offered segment size black-holes every full-size
# segment: the connection establishes, the sender writes, and the receiver gets
# essentially nothing. A path with headroom reads thousands of Mbit/s.
# 50 Mbit/s sits in the empty gap between those two regimes.
DELIVERS_MBPS = 50.0

# Colour encodes the forward-path type, not the destination.
COLOR_SRV6 = "#C55A11"      # SRv6-encapsulated forward path
COLOR_NATIVE = "#2E6FA7"    # native IPv6 forward path

GRID_COLOR = "#CCCCCC"
SPINE_COLOR = "#444444"


def path_color(forward_type):
    """Colour for a forward-path type."""
    if forward_type == FORWARD_SRV6:
        return COLOR_SRV6
    else:
        return COLOR_NATIVE


# ==========================================
# 2. Lab Execution Helpers
# ==========================================
def docker_exec(container, args, detach=False, timeout=120):
    """Runs a command inside a lab container and returns the completed process."""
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


def stop_iperf_server(server_container, port):
    """Removes a listener that never took a connection."""
    docker_exec(server_container, ["pkill", "-f", f"iperf3 -s -1 -p {port}"], timeout=15)


def start_iperf_server(server_container, port):
    """Starts a single-use iperf3 server on a clean port.

    Any leftover server from an earlier, interrupted run is killed first -
    otherwise a fresh "iperf3 -s -1 -p <port>" silently fails to bind and the
    client sees a plain connection refusal with no clue why.
    """
    stop_iperf_server(server_container, port)
    time.sleep(0.2)

    completed = docker_exec(server_container, ["iperf3", "-s", "-1", "-p", str(port)], detach=True)
    if completed.returncode != 0:
        raise RuntimeError(
            f"Could not launch iperf3 server in {server_container} on port {port}: "
            f"{completed.stderr.strip()}"
        )


def try_iperf3(server_container, destination, port, duration,
               mss=None, udp_length=None, attempts=6):
    """Runs one iperf3 flow. Returns (report, error_text).

    On success report is the decoded JSON and error_text is "". On failure
    report is None and error_text says why. Failure is a normal outcome for a
    probe deliberately aimed above a path's MTU, so this never raises. Callers
    that genuinely require a result use require_iperf3() instead.

    A single-use (-1) server is started per attempt so nothing is left listening
    in the topology afterwards, and because a "-1" server is consumed by the
    first connection whether or not that connection succeeded.
    """
    client_args = ["iperf3", "-c", destination, "-p", str(port), "-t", str(duration), "-J"]
    if mss is not None:
        client_args.append("-M")
        client_args.append(str(mss))
    if udp_length is not None:
        client_args.append("-u")
        client_args.append("-l")
        client_args.append(str(udp_length))
        client_args.append("-b")
        client_args.append(UDP_PROBE_RATE)

    last_error = "no attempt produced output"
    try:
        for attempt_number in range(attempts):
            start_iperf_server(server_container, port)
            # The detached server needs a moment to bind before the client connects.
            time.sleep(1.0)
            completed = docker_exec(CLIENT_CONTAINER, client_args, timeout=duration + 60)
            if completed.stdout.strip():
                try:
                    report = json.loads(completed.stdout)
                except json.JSONDecodeError:
                    # iperf3 rejects bad parameters with plain text on stdout,
                    # e.g. "TCP MSS too large". Retrying cannot help.
                    last_error = completed.stdout.strip().splitlines()[0]
                    break
                if not report.get("error"):
                    return report, ""
                last_error = report["error"]
            else:
                last_error = completed.stderr.strip()
    finally:
        stop_iperf_server(server_container, port)

    return None, last_error


def require_iperf3(server_container, destination, port, duration, mss=None):
    """try_iperf3() for a flow the experiment cannot proceed without."""
    report, error_text = try_iperf3(server_container, destination, port, duration, mss)
    if report is not None:
        return report

    hint = (
        "Repeated failures usually mean either a firewall/ACL between the client "
        f"and this server is blocking the TCP port ({port}), or iperf3 is not "
        f"installed in {server_container}, or a parameter was rejected. "
        "ICMP (ping) reachability does not guarantee a TCP port is open."
    )
    raise RuntimeError(f"iperf3 to {destination} failed: {error_text}\n{hint}")


def received_mbps(report):
    """Mbit/s the RECEIVER took delivery of. See the sender-side-field note."""
    end_section = report["end"]
    if "sum_received" in end_section:
        return end_section["sum_received"]["bits_per_second"] / 1e6
    return end_section["sum_sent"]["bits_per_second"] / 1e6


def udp_packet_counts(report):
    """(sent, received) datagram counts for a UDP run.

    "sent" comes from end.sum, which for UDP is the client's own transmit
    tally. "received" comes from end.sum_received, the server's tally. Only the
    second one says whether the path delivered anything.
    """
    end_section = report["end"]
    sent = end_section.get("sum", {}).get("packets", 0)
    received = end_section.get("sum_received", {}).get("packets", 0)
    return sent, received


def steady_state_samples(report):
    """Per-second throughput samples (Mbit/s) after warm-up, plus retransmits."""
    samples = []
    interval_list = report.get("intervals", [])
    for interval in interval_list:
        summary = interval["sum"]
        if summary["end"] > WARMUP_SECONDS:
            samples.append(summary["bits_per_second"] / 1e6)

    sent = report["end"]["sum_sent"]
    retransmit_count = sent.get("retransmits", 0)
    return samples, retransmit_count


# ==========================================
# 3. Pre-flight: what is actually programmed?
# ==========================================
def read_client_mtu():
    """Link MTU of the client's lab-facing interface, in bytes."""
    completed = docker_exec(
        CLIENT_CONTAINER, ["cat", f"/sys/class/net/{CLIENT_INTERFACE}/mtu"], timeout=15
    )
    if completed.returncode != 0 or not completed.stdout.strip().isdigit():
        raise RuntimeError(
            f"Could not read MTU of {CLIENT_INTERFACE} in {CLIENT_CONTAINER}: "
            f"{completed.stderr.strip()}"
        )
    return int(completed.stdout.strip())


def read_snmp6_counter(container, counter_name):
    """One counter from a container's /proc/net/snmp6, or 0 if absent."""
    completed = docker_exec(container, ["cat", "/proc/net/snmp6"], timeout=15)
    if completed.returncode != 0:
        return 0
    for line in completed.stdout.splitlines():
        fields = line.split()
        if len(fields) == 2 and fields[0] == counter_name:
            return int(fields[1])
    return 0


def read_ptb_counters():
    """ICMPv6 Packet-Too-Big counters that show whether PMTUD feedback lands."""
    return {
        "edge_out": read_snmp6_counter(EDGE_CONTAINER, "Icmp6OutPktTooBigs"),
        "edge_in": read_snmp6_counter(EDGE_CONTAINER, "Icmp6InPktTooBigs"),
        "client_in": read_snmp6_counter(CLIENT_CONTAINER, "Icmp6InPktTooBigs"),
    }


def ptb_delta(before, after):
    delta = {}
    for key in before:
        delta[key] = after[key] - before[key]
    return delta


def read_forward_path(destination):
    """Forward-path type the ingress PE will actually use for a destination.

    Reads the FIB rather than trusting the deployment scripts: an SR policy
    installed with too wide a prefix silently swallows the control group, and
    every "SRv6 vs native" number then compares SRv6 against itself.
    """
    completed = docker_exec(
        EDGE_CONTAINER, ["ip", "-6", "route", "get", destination], timeout=15
    )
    if completed.returncode != 0:
        raise RuntimeError(
            f"Could not read the route to {destination} on {EDGE_CONTAINER}: "
            f"{completed.stderr.strip()}"
        )

    route_line = completed.stdout.strip()
    if "encap seg6 mode encap" in route_line:
        return FORWARD_SRV6, route_line
    return FORWARD_NATIVE, route_line


def verify_forward_paths():
    """Checks every destination's live forward path against its declaration.

    Returns (route lines, observed types). Raises if the topology does not
    implement the experiment the script claims to be running.
    """
    print("Verifying forward paths on the ingress PE...")
    observed_routes = {}
    observed_types = {}
    mismatches = []

    for label, server_container, destination, expected_type in DESTINATIONS:
        observed_type, route_line = read_forward_path(destination)
        observed_routes[destination] = route_line
        observed_types[destination] = observed_type
        print(f"  {label:<15}{destination:<22}{observed_type}")
        if observed_type != expected_type:
            mismatches.append(
                f"  {label} ({destination}): expected {expected_type}, "
                f"FIB says {observed_type}\n    {route_line}"
            )

    if len(mismatches) > 0:
        raise RuntimeError(
            "Forward paths on "
            + EDGE_CONTAINER
            + " do not match the experiment:\n"
            + "\n".join(mismatches)
            + "\n\nThe usual cause is an SR policy installed with too wide a prefix, "
            "e.g. a static route for fc00:1000:1213::/64 instead of a /128 for the "
            "SRv6 destination only. That steers the native control group through the "
            "same policy, so both arms measure SRv6 and the comparison is empty. "
            "Fix deployment/usid/edge1.sh, re-apply it, and re-run."
        )

    if len(set(observed_types.values())) < 2:
        raise RuntimeError(
            "Every destination uses the same forward-path type, so there is no "
            "control group and no comparison to make."
        )

    return observed_routes, observed_types


# ==========================================
# 4. Measurement Passes
# ==========================================
def get_next_port(port_counter):
    """Returns the next port number to use, and moves the counter forward.

    port_counter is a list holding a single number, e.g. [5301]. We use a list
    instead of a plain number so this function can change the value and have the
    caller see the updated value afterwards.
    """
    port = port_counter[0]
    port_counter[0] = port_counter[0] + 1
    return port


def udp_delivers(server_container, destination, datagram_length, port_counter):
    """True if datagrams of this size actually reach the receiver.

    One-way by construction: the datagrams travel forward and nothing of
    comparable size comes back, so a failure here belongs to the forward path.
    """
    port = get_next_port(port_counter)
    report, error_text = try_iperf3(
        server_container, destination, port, SWEEP_DURATION,
        udp_length=datagram_length, attempts=2
    )
    if report is None:
        return False

    sent, received = udp_packet_counts(report)
    if sent <= 0:
        return False
    return (received / sent) >= DELIVERY_RATIO


def find_forward_mtu(label, server_container, destination, max_length, port_counter):
    """Effective forward MTU, by binary search over one-way datagram size.

    Returns (effective forward MTU in bytes, whether the sweep was bounded by
    the client's own link MTU rather than by the path).
    """
    print(f"  -> Forward MTU sweep, UDP {SWEEP_FLOOR_LEN}..{max_length} B payload...")

    if udp_delivers(server_container, destination, max_length, port_counter):
        mtu = max_length + UDP_IPV6_HEADERS
        print(f"     forward MTU: >= {mtu} B (no shortfall below the client link MTU)")
        return mtu, True

    if not udp_delivers(server_container, destination, SWEEP_FLOOR_LEN, port_counter):
        raise RuntimeError(
            f"{label} ({destination}) does not deliver even a {SWEEP_FLOOR_LEN} B "
            "datagram. That is a broken path, not an MTU shortfall - check "
            "reachability and the iperf3 server before trusting any result."
        )

    # Invariant: low delivers, high does not. Narrow until they nearly meet.
    low = SWEEP_FLOOR_LEN
    high = max_length
    while high - low > SWEEP_TOLERANCE:
        middle = (low + high) // 2
        if udp_delivers(server_container, destination, middle, port_counter):
            low = middle
        else:
            high = middle

    mtu = low + UDP_IPV6_HEADERS
    print(f"     forward MTU: {mtu} B (first loss at {high + UDP_IPV6_HEADERS} B)")
    return mtu, False


def measure_destination(label, server_container, destination, forward_type,
                        mss, forward_mtu, mtu_unbounded, port_counter):
    """Steady-state throughput at the common clamped MSS, plus a default-MSS check."""
    print(f"     Clamped MSS {mss} B, forward path: {forward_type}.")

    steady_samples = []
    retransmits = []
    delivered_rates = []

    for repetition in range(1, REPETITIONS + 1):
        port = get_next_port(port_counter)
        print(f"  -> Throughput run {repetition}/{REPETITIONS} ({TEST_DURATION}s)...")
        report = require_iperf3(server_container, destination, port, TEST_DURATION, mss)
        samples, retransmit_count = steady_state_samples(report)
        steady_samples.extend(samples)
        retransmits.append(retransmit_count)
        delivered_rates.append(received_mbps(report))

        raw_name = label.lower().replace(" ", "_") + "_run" + str(repetition) + ".json"
        (OUTPUT_DIR / raw_name).write_text(json.dumps(report, indent=2), encoding="utf-8")

    # The clamp is chosen to sit below every measured forward MTU, so these runs
    # must deliver. If one does not, the number is not a throughput and must not
    # be reported as one.
    clamped_valid = min(delivered_rates) >= DELIVERS_MBPS

    # Black-hole check: one unclamped flow. The host offers its full link MTU,
    # so on a forward path carrying encapsulation overhead the full-size
    # segments exceed the effective MTU and are silently dropped. PTB counters
    # are sampled around it to show whether any feedback reaches the host.
    print("  -> Default-MSS (unclamped) black-hole check...")
    ptb_before = read_ptb_counters()
    default_port = get_next_port(port_counter)
    default_report, default_error = try_iperf3(
        server_container, destination, default_port, TEST_DURATION, attempts=2
    )
    ptb_after = read_ptb_counters()

    if default_report is None:
        # A harder failure than a black hole, but the same verdict for this
        # test - recorded as such rather than aborting and discarding
        # everything already measured.
        default_mbps = 0.0
        default_note = f"flow failed: {default_error.splitlines()[0][:60]}"
    else:
        default_mbps = received_mbps(default_report)
        default_note = ""

    summary = summarise(steady_samples)

    result = {
        "label": label,
        "destination": destination,
        "forward_type": forward_type,
        "mss": mss,
        "forward_mtu": forward_mtu,
        "mtu_unbounded": mtu_unbounded,
        "retransmits": retransmits,
        "mean": summary["mean"],
        "stdev": summary["stdev"],
        "ci95": summary["ci95"],
        "clamped_valid": clamped_valid,
        "default_mbps": default_mbps,
        "default_note": default_note,
        "black_holed": default_mbps < DELIVERS_MBPS,
        "ptb": ptb_delta(ptb_before, ptb_after),
    }
    return result


def summarise(samples):
    """Mean, standard deviation and a 95% confidence half-width."""
    if len(samples) == 0:
        return {"mean": 0.0, "stdev": 0.0, "ci95": 0.0}

    mean = statistics.fmean(samples)
    if len(samples) > 1:
        stdev = statistics.stdev(samples)
    else:
        stdev = 0.0

    sample_count = len(samples)
    ci95 = 1.96 * stdev / (sample_count ** 0.5)
    return {"mean": mean, "stdev": stdev, "ci95": ci95}


# ==========================================
# 5. Figure Generation
# ==========================================
def style_axes(ax):
    """Recessive grid and frame, matching the other thesis figures."""
    ax.set_facecolor("white")
    ax.set_axisbelow(True)
    ax.grid(True, linestyle="--", linewidth=0.6, color=GRID_COLOR, alpha=0.8)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(SPINE_COLOR)
    ax.tick_params(axis="both", labelsize=10)


def legend_by_forward_type(ax):
    """One legend entry per forward-path type, not per bar."""
    import matplotlib.patches as mpatches
    srv6_patch = mpatches.Patch(color=COLOR_SRV6, label="SRv6-encapsulated forward path")
    native_patch = mpatches.Patch(color=COLOR_NATIVE, label="Native IPv6 forward path")
    ax.legend(handles=[srv6_patch, native_patch], loc="upper right",
              fontsize=9, frameon=True, edgecolor=GRID_COLOR)


def headroom(values):
    """Upper y-limit that leaves room for bar captions, even if every bar is 0."""
    highest = max(values)
    if highest <= 0:
        return 1.0, 1.0
    return highest, highest * 1.28


def x_labels(results):
    label_lines = []
    for result in results:
        label_lines.append(result["label"].replace(" ", "\n"))
    return label_lines


def bar_colors(results):
    colors = []
    for result in results:
        colors.append(path_color(result["forward_type"]))
    return colors


def plot_throughput_summary(results):
    """Mean steady-state throughput per destination, coloured by forward path."""
    fig, ax = plt.subplots(figsize=(6.4, 4.4))
    fig.patch.set_facecolor("white")
    style_axes(ax)

    means = []
    errors = []
    for result in results:
        means.append(result["mean"])
        errors.append(result["ci95"])

    positions = range(len(results))
    bars = ax.bar(positions, means, yerr=errors, capsize=5, width=0.55,
                  color=bar_colors(results), edgecolor="white", linewidth=2)

    highest_mean, top = headroom(means)
    bar_index = 0
    while bar_index < len(bars):
        bar = bars[bar_index]
        text_x = bar.get_x() + bar.get_width() / 2
        text_y = means[bar_index] + errors[bar_index] + highest_mean * 0.03
        ax.text(text_x, text_y, f"{means[bar_index]:.0f} Mbit/s", ha="center",
                va="bottom", fontsize=10, color="#333333")
        bar_index = bar_index + 1

    ax.set_title(f"TCP Throughput at a Common {results[0]['mss']} B MSS (Mean, 95% CI)",
                 fontsize=12.5, pad=12)
    ax.set_ylabel("Transfer Speed (Megabits per second, Mbps)", fontsize=11, labelpad=8)
    ax.set_xticks(list(positions))
    ax.set_xticklabels(x_labels(results), fontsize=10)
    ax.set_ylim(0, top)
    legend_by_forward_type(ax)

    fig.tight_layout()
    fig.savefig(OUTPUT_DIR / "throughput_summary.png", dpi=600, bbox_inches="tight")
    plt.close(fig)


def plot_forward_mtu(results, client_mtu):
    """Effective forward MTU per path - the encapsulation overhead, measured."""
    fig, ax = plt.subplots(figsize=(6.4, 4.4))
    fig.patch.set_facecolor("white")
    style_axes(ax)

    mtus = []
    for result in results:
        mtus.append(result["forward_mtu"])

    positions = range(len(results))
    bars = ax.bar(positions, mtus, width=0.55, color=bar_colors(results),
                  edgecolor="white", linewidth=2)

    ax.axhline(client_mtu, linestyle="--", linewidth=1.2, color=SPINE_COLOR)
    ax.text(len(results) - 0.5, client_mtu, f"  client link MTU {client_mtu} B",
            ha="right", va="bottom", fontsize=9, color=SPINE_COLOR)

    bar_index = 0
    while bar_index < len(bars):
        bar = bars[bar_index]
        shortfall = client_mtu - mtus[bar_index]
        if shortfall > 0:
            caption = f"{mtus[bar_index]} B\n(-{shortfall} B)"
        else:
            caption = f"{mtus[bar_index]} B"
        ax.text(bar.get_x() + bar.get_width() / 2, mtus[bar_index] * 0.5, caption,
                ha="center", va="center", fontsize=9.5, color="white")
        bar_index = bar_index + 1

    ax.set_title("Effective Forward MTU (one-way UDP sweep)", fontsize=12.5, pad=12)
    ax.set_ylabel("Effective Forward MTU (bytes)", fontsize=11, labelpad=8)
    ax.set_xticks(list(positions))
    ax.set_xticklabels(x_labels(results), fontsize=10)
    ax.set_ylim(0, client_mtu * 1.18)
    legend_by_forward_type(ax)

    fig.tight_layout()
    fig.savefig(OUTPUT_DIR / "throughput_forward_mtu.png", dpi=600, bbox_inches="tight")
    plt.close(fig)


def plot_blackhole(results):
    """Default-MSS goodput per destination - the encapsulation black-hole."""
    fig, ax = plt.subplots(figsize=(6.4, 4.4))
    fig.patch.set_facecolor("white")
    style_axes(ax)

    values = []
    for result in results:
        values.append(result["default_mbps"])

    positions = range(len(results))
    bars = ax.bar(positions, values, width=0.55, color=bar_colors(results),
                  edgecolor="white", linewidth=2)

    highest, top = headroom(values)
    bar_index = 0
    while bar_index < len(bars):
        bar = bars[bar_index]
        text_x = bar.get_x() + bar.get_width() / 2
        text_y = values[bar_index] + highest * 0.03
        if results[bar_index]["black_holed"]:
            caption = f"{values[bar_index]:.1f} Mbit/s\n(black-holed)"
        else:
            caption = f"{values[bar_index]:.0f} Mbit/s"
        ax.text(text_x, text_y, caption, ha="center", va="bottom",
                fontsize=9.5, color="#333333")
        bar_index = bar_index + 1

    ax.set_title("Full-Size Segments at Default MSS: Encapsulation Black-Hole",
                 fontsize=12.5, pad=12)
    ax.set_ylabel("Receiver-Side Goodput at Default MSS (Mbps)", fontsize=11, labelpad=8)
    ax.set_xticks(list(positions))
    ax.set_xticklabels(x_labels(results), fontsize=10)
    ax.set_ylim(0, top)
    legend_by_forward_type(ax)

    fig.tight_layout()
    fig.savefig(OUTPUT_DIR / "throughput_blackhole.png", dpi=600, bbox_inches="tight")
    plt.close(fig)


# ==========================================
# 6. Result Reporting
# ==========================================
def save_report(results, client_mtu, default_mss, clamped_mss, clamp_capped,
                observed_routes):
    lines = []
    lines.append("===========================================================")
    lines.append("TCP THROUGHPUT - SRv6 FORWARD PATH vs NATIVE IPv6 FORWARD PATH")
    lines.append("===========================================================")
    lines.append("")
    lines.append(f"Client            : {CLIENT_CONTAINER} ({CLIENT_INTERFACE})")
    lines.append(f"Ingress PE        : {EDGE_CONTAINER}")
    lines.append(f"Client link MTU   : {client_mtu} B")
    lines.append(f"Host default MSS  : {default_mss} B ({client_mtu} - {TCP_IPV6_HEADERS})")
    lines.append(f"Run duration      : {TEST_DURATION} s x {REPETITIONS} repetitions")
    lines.append(f"Steady state      : samples after t > {WARMUP_SECONDS} s")
    lines.append(f"Clamped MSS       : {clamped_mss} B (both path types)")
    if clamp_capped:
        lines.append(f"                    capped at iperf3's {IPERF3_MAX_MSS} B "
                     "'-M' limit, a tool")
        lines.append("                    limit, not a property of any path")
    lines.append(f"Delivery threshold: {DELIVERS_MBPS:.0f} Mbit/s receiver-side goodput")
    lines.append("")
    lines.append("Controlled variable: forward-direction encapsulation. The return")
    lines.append("direction is encapsulated for all three destinations and is held")
    lines.append("constant. Forward-path types below were read from the ingress PE's")
    lines.append("FIB at run time, not assumed. Every verdict is taken from a")
    lines.append("receiver-side field; sender-side fields report a healthy-looking")
    lines.append("number on a path that delivered nothing.")
    lines.append("")

    lines.append("-----------------------------------------------------------")
    lines.append("FORWARD PATH AS PROGRAMMED (ip -6 route get, on the ingress PE)")
    lines.append("-----------------------------------------------------------")
    for result in results:
        lines.append(f"  {result['label']:<15}{result['forward_type']}")
        lines.append(f"    {observed_routes[result['destination']]}")
    lines.append("")

    lines.append("-----------------------------------------------------------")
    lines.append("EFFECTIVE FORWARD MTU (one-way UDP size sweep)")
    lines.append("-----------------------------------------------------------")
    lines.append("Measured one-way, not by DF-ping. A ping sweep returns")
    lines.append("min(forward, return) MTU, because the echo reply is the same size")
    lines.append("as the request and rides the encapsulated return path - it reports")
    lines.append("the same value for every destination here and attributes nothing.")
    lines.append("Datagrams travel forward only, and the receiver's own count decides.")
    lines.append("")
    lines.append(f"{'Destination':<15}{'Forward':<14}{'Fwd MTU':>10}"
                 f"{'vs link':>9}{'Implied MSS':>13}")
    for result in results:
        shortfall = client_mtu - result["forward_mtu"]
        if shortfall > 0:
            shortfall_text = f"-{shortfall}"
        else:
            shortfall_text = "0"
        implied_mss = result["forward_mtu"] - TCP_IPV6_HEADERS
        lines.append(f"{result['label']:<15}{result['forward_type']:<14}"
                     f"{result['forward_mtu']:>10}{shortfall_text:>9}"
                     f"{implied_mss:>13}")
    lines.append("")
    lines.append(f"Sweep resolution: +/- {SWEEP_TOLERANCE} B.")
    for result in results:
        if result["mtu_unbounded"]:
            lines.append(f"  {result['label']}: no shortfall found below the client's")
            lines.append("    own link MTU, so the value is a lower bound.")
    lines.append("")

    lines.append("-----------------------------------------------------------")
    lines.append(f"CLAMPED-MSS THROUGHPUT AT {clamped_mss} B (Mbit/s, mean +/- 95% CI)")
    lines.append("-----------------------------------------------------------")
    lines.append("The clamp sits below every measured forward MTU, so no path")
    lines.append("black-holes here and the comparison is like-for-like.")
    lines.append("")
    lines.append(f"{'Destination':<15}{'Forward':<14}{'MSS':>7}"
                 f"{'Mean':>9}{'95%CI':>8}{'Retr':>6}  Valid")

    for result in results:
        total_retransmits = sum(result["retransmits"])
        if result["clamped_valid"]:
            valid_text = "yes"
        else:
            valid_text = "NO - did not deliver, not a throughput"
        lines.append(f"{result['label']:<15}{result['forward_type']:<14}"
                     f"{result['mss']:>7}"
                     f"{result['mean']:>9.1f}{result['ci95']:>8.1f}"
                     f"{total_retransmits:>6}  {valid_text}")

    lines.append("")
    lines.append("-----------------------------------------------------------")
    lines.append("DEFAULT-MSS BLACK-HOLE CHECK (full-size segments)")
    lines.append("-----------------------------------------------------------")
    lines.append("Unclamped flow: the host offers its full link MTU. Goodput is what")
    lines.append("the receiver took delivery of, so a path that drops every full-size")
    lines.append("segment reads ~0 even though the sender kept retransmitting.")
    lines.append("")

    for result in results:
        if result["black_holed"]:
            status = "BLACK-HOLED"
        else:
            status = "flows"
        line = (f"  {result['label']:<15}{result['forward_type']:<14}"
                f"{result['default_mbps']:>9.1f} Mbit/s  {status}")
        if result["default_note"]:
            line = line + f"  [{result['default_note']}]"
        lines.append(line)

    lines.append("")
    lines.append("-----------------------------------------------------------")
    lines.append("WHY IT IS PERMANENT: ICMPv6 PTB DURING THE DEFAULT-MSS RUN")
    lines.append("-----------------------------------------------------------")
    lines.append("Counter deltas measured around each unclamped run. The ingress PE")
    lines.append("cannot fragment forwarded traffic, so it drops the oversized")
    lines.append("encapsulated packet and emits a Packet Too Big - addressed to the")
    lines.append("source of the OUTER packet, which is the ingress PE itself. Its own")
    lines.append("In and Out counters therefore move together while the client's stay")
    lines.append("at zero, so Path MTU Discovery never fires at the host and the")
    lines.append("black hole never heals.")
    lines.append("")
    lines.append(f"{'Destination':<15}{'Forward':<14}{'PE out':>8}{'PE in':>8}"
                 f"{'Client in':>11}")
    for result in results:
        counters = result["ptb"]
        lines.append(f"{result['label']:<15}{result['forward_type']:<14}"
                     f"{counters['edge_out']:>8}{counters['edge_in']:>8}"
                     f"{counters['client_in']:>11}")

    lines.append("")
    report_text = "\n".join(lines) + "\n"
    (OUTPUT_DIR / "throughput_report.txt").write_text(report_text, encoding="utf-8")
    return "\n".join(lines)


# ==========================================
# 7. Main Execution
# ==========================================
def main():
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    # A list holding one number, so get_next_port() can update it in place.
    port_counter = [BASE_PORT]

    try:
        observed_routes, observed_types = verify_forward_paths()

        client_mtu = read_client_mtu()
        default_mss = client_mtu - TCP_IPV6_HEADERS
        max_udp_length = client_mtu - UDP_IPV6_HEADERS
        print(f"\nClient link MTU {client_mtu} B -> host default MSS {default_mss} B")

        # Pass 1: measure each forward path's effective MTU, so the clamp used
        # for the throughput comparison comes from measurement rather than from
        # an assumed encapsulation size.
        forward_mtus = {}
        unbounded = {}
        for label, server_container, destination, expected_type in DESTINATIONS:
            print(f"\nProbing {label} ({destination})")
            mtu, was_unbounded = find_forward_mtu(
                label, server_container, destination, max_udp_length, port_counter
            )
            forward_mtus[destination] = mtu
            unbounded[destination] = was_unbounded

        lowest_mtu = min(forward_mtus.values())
        clamped_mss = lowest_mtu - TCP_IPV6_HEADERS - MSS_SAFETY_MARGIN
        clamp_capped = clamped_mss > IPERF3_MAX_MSS
        if clamp_capped:
            clamped_mss = IPERF3_MAX_MSS
        print(f"\nLowest forward MTU {lowest_mtu} B -> common clamped MSS {clamped_mss} B")

        # Pass 2: throughput at the common clamp, plus the default-MSS check.
        results = []
        for label, server_container, destination, expected_type in DESTINATIONS:
            observed_type = observed_types[destination]
            print(f"\nMeasuring {label} ({destination}) - {observed_type} forward path")
            results.append(measure_destination(
                label, server_container, destination, observed_type, clamped_mss,
                forward_mtus[destination], unbounded[destination], port_counter
            ))

        print("\nGenerating figures...")
        plot_throughput_summary(results)
        plot_forward_mtu(results, client_mtu)
        plot_blackhole(results)

        print(save_report(results, client_mtu, default_mss, clamped_mss,
                          clamp_capped, observed_routes))
        print(f"\nAnalysis complete. Outputs written to {OUTPUT_DIR}.")
        return 0

    except (RuntimeError, subprocess.TimeoutExpired) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
