#!/usr/bin/env python3
"""Stepped load generator for SRv6 Containerlab experiments.

Instead of one big traffic blast, this runs a LADDER: a quiet baseline,
then a series of increasing offered loads, with an idle gap between each
step, repeated a few times.  That gives a cost curve rather than a single
number, and the slope of that curve is the figure worth reporting.

While it runs it writes the name of the current phase into a small marker
file.  resource_monitor.py reads that file every sample, so both CSV files
line up on the 'phase' column and no manual alignment is needed afterwards.

Traffic is generated with iperf3 in UDP mode.  UDP with a fixed datagram
size and a fixed target bitrate is a proper offered-load generator: the
packet rate is simply bitrate divided by datagram size, and iperf3 reports
how many datagrams were lost.  (TCP would not work here, because TCP backs
off as soon as the network is stressed, which is the opposite of what a
load test needs.)

Requirements:
  - iperf3 installed inside both the client and the server container
  - the lab already deployed

Typical use, in two terminals.  Both scripts default to the same marker
file, so nothing has to be passed for the phase columns to line up:

  Terminal 1:
    python3 resource_monitor.py --lab uSID-lab --interval 0.5

  Terminal 2:
    python3 "Load ladder.py" --lab uSID-lab \
        --client client1 --server webserver \
        --dest-ip fc00:1000:1213::10 \
        --rates 10M,50M,100M,200M,400M \
        --size 200 --step 60 --idle 30 --repeats 3

Always pass --lab.  More than one lab is often deployed at once and every
lab uses the same short node names, so 'client1' on its own is ambiguous.

A note on --flows: iperf3 applies -b to EACH parallel stream, so the load
actually offered is the rate times the number of flows.  The CSV records
both target_rate_mbps (per flow) and offered_rate_mbps (the real total),
so plots use the right x axis.
"""

import argparse
import csv
import json
import os
import subprocess
import sys
import time
from datetime import datetime


SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_OUTPUT_DIR = os.path.join(SCRIPT_DIR, "resource")
DEFAULT_MARKER_FILE = "/tmp/srv6_phase.txt"

CLAB_LABEL = "containerlab"

RESULT_FIELDS = [
    "timestamp",
    "run_id",
    "phase",
    "repeat",
    "step",
    "target_rate",
    "target_rate_mbps",
    "offered_rate_mbps",
    "packet_size",
    "flows",
    "duration_s",
    "sent_packets",
    "lost_packets",
    "loss_percent",
    "sent_pps",
    "throughput_mbps",
    "received_mbps",
    "jitter_ms",
    "note",
]


# ==========================================
# Helpers
# ==========================================
def now_string():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def run_command(command, timeout=None):
    """Run a command and return (return_code, stdout_text, stderr_text)."""
    try:
        result = subprocess.run(command, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, timeout=timeout)
    except subprocess.TimeoutExpired:
        return 124, "", "timed out"
    except Exception as error:
        return 1, "", str(error)
    return (result.returncode,
            result.stdout.decode("utf-8", "replace"),
            result.stderr.decode("utf-8", "replace"))


def write_marker(marker_file, phase):
    """Tell the resource monitor which phase of the experiment is running."""
    if marker_file is None:
        return
    try:
        handle = open(marker_file, "w", encoding="utf-8")
        handle.write(phase)
        handle.close()
    except Exception as error:
        print("Could not write marker file: " + str(error), file=sys.stderr)


def find_container(lab, wanted):
    """Turn a short node name like 'client1' into the full container name.

    Accepts either the short Containerlab name or the full container name,
    so both 'client1' and 'clab-uSID-lab-client1' work.

    Returns (container_name, error_text).  A short name that matches nodes
    in more than one deployed lab is refused rather than guessed at: the
    labs in this project reuse the same node names, so silently picking
    the first match would send the whole ladder at the wrong topology and
    the mistake would only show up as puzzling numbers hours later.
    """
    label = "label=" + CLAB_LABEL
    if lab:
        label = label + "=" + lab

    code, output, _ = run_command(["docker", "ps", "--filter", label,
                                   "--format", "{{.Names}}"])
    if code != 0:
        return None, "could not run 'docker ps'"

    candidates = []
    lines = output.split("\n")
    for line in lines:
        line = line.strip()
        if line:
            candidates.append(line)

    for name in candidates:
        if name == wanted:
            return name, None

    matches = []
    for name in candidates:
        if name.endswith("-" + wanted):
            matches.append(name)

    if len(matches) == 1:
        return matches[0], None
    if len(matches) > 1:
        return None, ("'" + wanted + "' matches more than one running lab: "
                      + ", ".join(sorted(matches))
                      + ". Pass --lab to say which one.")
    return None, ("no running container matches '" + wanted + "'")


def has_iperf3(container):
    code, _, _ = run_command(["docker", "exec", container,
                              "which", "iperf3"], timeout=15)
    return code == 0


def can_reach(container, destination):
    """Check the destination answers before committing to a long ladder.

    A ladder is typically 15 minutes or more.  Without this check a
    mistyped address or a route that has not converged yet produces a full
    CSV of failed steps and the time is simply lost.
    """
    code, _, _ = run_command(["docker", "exec", container, "ping6",
                              "-c", "2", "-W", "2", destination], timeout=20)
    if code == 0:
        return True
    # Some images ship only the unified 'ping' with IPv6 support.
    code, _, _ = run_command(["docker", "exec", container, "ping",
                              "-6", "-c", "2", "-W", "2", destination],
                             timeout=20)
    return code == 0


def parse_rate(text):
    """Turn an iperf3 rate string such as '100M' into Mbit/s.

    Returns None if the string is not something iperf3 would accept, so a
    typo is caught before the run starts rather than becoming a step that
    silently offers the wrong load.
    """
    text = text.strip()
    if not text:
        return None

    multiplier = 1.0 / 1000000.0
    last = text[-1:]
    if last in ("K", "k"):
        multiplier = 1.0 / 1000.0
        text = text[:-1]
    elif last in ("M", "m"):
        multiplier = 1.0
        text = text[:-1]
    elif last in ("G", "g"):
        multiplier = 1000.0
        text = text[:-1]

    try:
        number = float(text)
    except ValueError:
        return None
    if number <= 0:
        return None
    return number * multiplier


def start_server(container, port):
    """Start iperf3 in server mode inside the destination container."""
    run_command(["docker", "exec", container, "pkill", "-f", "iperf3"],
                timeout=15)
    time.sleep(1.0)
    code, _, error = run_command(["docker", "exec", "-d", container,
                                  "iperf3", "-s", "-p", str(port)],
                                 timeout=15)
    if code != 0:
        print("Could not start iperf3 server: " + error, file=sys.stderr)
        return False
    time.sleep(1.0)
    return True


def stop_server(container):
    run_command(["docker", "exec", container, "pkill", "-f", "iperf3"],
                timeout=15)


# ==========================================
# One load step
# ==========================================
def run_one_step(client, dest_ip, port, rate, size, flows, seconds):
    """Run a single iperf3 UDP test and pull the numbers out of the JSON."""
    command = ["docker", "exec", client, "iperf3",
               "-c", dest_ip,
               "-p", str(port),
               "-u",
               "-b", rate,
               "-l", str(size),
               # iperf3 wants a whole number of seconds here.
               "-t", str(int(round(seconds))),
               "-P", str(flows),
               "--json"]

    code, output, error = run_command(command, timeout=seconds + 30)

    result = {"sent_packets": None, "lost_packets": None,
              "loss_percent": None, "sent_pps": None,
              "throughput_mbps": None, "received_mbps": None,
              "jitter_ms": None, "duration_s": None,
              "note": "", "server_busy": False}

    if not output.strip():
        result["note"] = "no output from iperf3"
        if error.strip():
            result["note"] = error.strip()[:120]
        result["server_busy"] = "busy" in result["note"].lower()
        return result

    try:
        data = json.loads(output)
    except ValueError:
        result["note"] = "could not parse iperf3 JSON"
        return result

    if "error" in data:
        result["note"] = str(data["error"])[:120]
        # "the server is busy running a test" means a previous step left
        # the daemon wedged; the caller restarts it rather than losing
        # every remaining step of the ladder to the same error.
        result["server_busy"] = "busy" in result["note"].lower()
        return result

    end_section = data.get("end")
    if end_section is None:
        result["note"] = "iperf3 gave no end section"
        return result

    summary = end_section.get("sum")
    if summary is None:
        summary = end_section.get("sum_sent")
    if summary is None:
        result["note"] = "iperf3 gave no summary"
        return result

    duration = summary.get("seconds")
    packets = summary.get("packets")
    bits = summary.get("bits_per_second")

    result["duration_s"] = duration
    result["sent_packets"] = packets
    result["lost_packets"] = summary.get("lost_packets")
    result["loss_percent"] = summary.get("lost_percent")
    result["jitter_ms"] = summary.get("jitter_ms")

    if bits is not None:
        result["throughput_mbps"] = bits / 1000000.0
    if packets is not None and duration:
        result["sent_pps"] = packets / duration

    # What actually arrived, which is the number the cost curve is about.
    # For UDP iperf3 reports the sender in 'sum' and the receiver's own
    # view in 'sum_received'.
    received = end_section.get("sum_received")
    if received is not None and received.get("bits_per_second") is not None:
        result["received_mbps"] = received["bits_per_second"] / 1000000.0

    if code != 0 and not result["note"]:
        result["note"] = "iperf3 exit code " + str(code)

    return result


def round_or_blank(value, digits):
    if value is None:
        return ""
    return round(value, digits)


# ==========================================
# The ladder
# ==========================================
def split_rates(text):
    """Split the --rates string into (label, Mbit/s) pairs."""
    rates = []
    pieces = text.split(",")
    for piece in pieces:
        piece = piece.strip()
        if piece:
            rates.append((piece, parse_rate(piece)))
    return rates


def run_ladder(args, client, server, results_csv, handle, run_id):
    """Baseline, then rate steps with idle gaps, repeated N times."""
    rates = split_rates(args.rates)

    total_steps = len(rates) * args.repeats
    step_number = 0
    failures = 0

    print("")
    print("Baseline: " + str(args.idle) + "s of no traffic")
    write_marker(args.marker_file, "baseline")
    time.sleep(args.idle)

    repeat = 1
    while repeat <= args.repeats:
        for rate, rate_mbps in rates:
            step_number = step_number + 1
            phase = "rep" + str(repeat) + "_" + rate + "_" + str(args.size) + "B"

            print("[" + str(step_number) + "/" + str(total_steps) + "] "
                  + phase + "  (" + str(args.step) + "s)")

            write_marker(args.marker_file, phase)
            # Small settle so the monitor records the label before traffic
            # actually starts.
            time.sleep(args.settle)

            result = run_one_step(client, args.dest_ip, args.port, rate,
                                  args.size, args.flows, args.step)

            row = {}
            row["timestamp"] = now_string()
            row["run_id"] = run_id
            row["phase"] = phase
            row["repeat"] = repeat
            row["step"] = step_number
            row["target_rate"] = rate
            row["target_rate_mbps"] = round_or_blank(rate_mbps, 3)
            if rate_mbps is None:
                row["offered_rate_mbps"] = ""
            else:
                row["offered_rate_mbps"] = round(rate_mbps * args.flows, 3)
            row["packet_size"] = args.size
            row["flows"] = args.flows
            row["duration_s"] = round_or_blank(result["duration_s"], 2)
            row["sent_packets"] = round_or_blank(result["sent_packets"], 0)
            row["lost_packets"] = round_or_blank(result["lost_packets"], 0)
            row["loss_percent"] = round_or_blank(result["loss_percent"], 3)
            row["sent_pps"] = round_or_blank(result["sent_pps"], 1)
            row["throughput_mbps"] = round_or_blank(result["throughput_mbps"], 3)
            row["received_mbps"] = round_or_blank(result["received_mbps"], 3)
            row["jitter_ms"] = round_or_blank(result["jitter_ms"], 3)
            row["note"] = result["note"]
            results_csv.writerow(row)
            # Flushed per step so a ladder that is interrupted halfway,
            # or watched from another terminal, still has its results.
            handle.flush()

            if result["note"]:
                failures = failures + 1
                print("      warning: " + result["note"])
                if result["server_busy"]:
                    print("      restarting the iperf3 server")
                    start_server(server, args.port)
            else:
                print("      sent " + str(row["sent_pps"]) + " pps, "
                      + str(row["throughput_mbps"]) + " Mbit/s, loss "
                      + str(row["loss_percent"]) + "%")

            # Idle gap so CPU and queues return to baseline before the next
            # step. Without this, one step's tail contaminates the next.
            write_marker(args.marker_file, "idle")
            time.sleep(args.idle)

        repeat = repeat + 1

    write_marker(args.marker_file, "done")
    print("")
    if failures:
        print("Ladder finished with " + str(failures) + " failed step(s) of "
              + str(total_steps) + ". See the 'note' column.")
    else:
        print("Ladder finished: " + str(total_steps) + " steps, no failures.")
    return failures


# ==========================================
# Entry point
# ==========================================
def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description="Run a stepped UDP load ladder across an SRv6 lab and "
                    "write phase markers for resource_monitor.py.")
    parser.add_argument("-l", "--lab", default=None,
                        help="Containerlab lab name, e.g. uSID-lab")
    parser.add_argument("-c", "--client", required=True,
                        help="node that sends traffic, e.g. host1")
    parser.add_argument("-s", "--server", required=True,
                        help="node that receives traffic, e.g. host2")
    parser.add_argument("--dest-ip", required=True,
                        help="IPv6 address of the server node, e.g. "
                             "fc00:1000:1213::2")
    parser.add_argument("--port", type=int, default=5201,
                        help="iperf3 port (default 5201)")
    parser.add_argument("--rates", default="10M,50M,100M,200M,400M",
                        help="comma separated target rates for the ladder "
                             "(default 10M,50M,100M,200M,400M)")
    parser.add_argument("--size", type=int, default=200,
                        help="UDP payload size in bytes (default 200). Small "
                             "packets stress the SRv6 dataplane much harder "
                             "than large ones at the same bitrate")
    parser.add_argument("--flows", type=int, default=1,
                        help="parallel streams (default 1). Use more to "
                             "spread traffic across ECMP branches")
    parser.add_argument("--step", type=float, default=60.0,
                        help="seconds per load step (default 60)")
    parser.add_argument("--idle", type=float, default=30.0,
                        help="seconds of quiet between steps (default 30)")
    parser.add_argument("--repeats", type=int, default=3,
                        help="how many times to run the whole ladder "
                             "(default 3, so variance can be measured)")
    parser.add_argument("--settle", type=float, default=2.0,
                        help="seconds between writing the phase marker and "
                             "starting traffic (default 2)")
    parser.add_argument("-m", "--marker-file", default=DEFAULT_MARKER_FILE,
                        help="phase marker file shared with the monitor "
                             "(default " + DEFAULT_MARKER_FILE + ")")
    parser.add_argument("-o", "--output-dir", default=DEFAULT_OUTPUT_DIR,
                        help="where to write the results CSV")
    parser.add_argument("--run-id", default=None,
                        help="tag for the output filename (default: the "
                             "current timestamp). Pass the same value to "
                             "resource_monitor.py to name a paired run")
    parser.add_argument("--skip-checks", action="store_true",
                        help="do not check iperf3 and reachability first")

    args = parser.parse_args(argv)
    if args.step <= 0:
        parser.error("--step must be greater than 0")
    if args.idle < 0:
        parser.error("--idle cannot be negative")
    if args.repeats < 1:
        parser.error("--repeats must be at least 1")
    if args.size < 1:
        parser.error("--size must be at least 1")
    if args.flows < 1:
        parser.error("--flows must be at least 1")
    if args.settle < 0:
        parser.error("--settle cannot be negative")

    rates = split_rates(args.rates)
    if not rates:
        parser.error("--rates is empty")
    for label, value in rates:
        if value is None:
            parser.error("--rates: '" + label + "' is not a rate iperf3 "
                         "understands (use forms like 10M, 500K, 1G)")
    return args


def estimate_runtime(args):
    steps = len(split_rates(args.rates)) * args.repeats
    seconds = args.idle + steps * (args.settle + args.step + args.idle)
    return seconds


def main(argv=None):
    args = parse_args(argv)

    client, error = find_container(args.lab, args.client)
    if client is None:
        print("Client '" + args.client + "': " + error, file=sys.stderr)
        return 1

    server, error = find_container(args.lab, args.server)
    if server is None:
        print("Server '" + args.server + "': " + error, file=sys.stderr)
        return 1

    print("Client : " + client)
    print("Server : " + server + " (" + args.dest_ip + ")")

    if not args.skip_checks:
        if not has_iperf3(client):
            print("iperf3 is not installed in " + client, file=sys.stderr)
            return 1
        if not has_iperf3(server):
            print("iperf3 is not installed in " + server, file=sys.stderr)
            return 1
        if not can_reach(client, args.dest_ip):
            print(client + " cannot reach " + args.dest_ip + ". Check the "
                  "address and that the lab has converged.", file=sys.stderr)
            return 1
        print("Checks  : iperf3 present on both nodes, destination reachable")

    minutes = estimate_runtime(args) / 60.0
    print("Estimated runtime: " + ("%.1f" % minutes) + " minutes")
    print("Marker file: " + str(args.marker_file))
    if args.flows > 1:
        offered = split_rates(args.rates)[-1][1] * args.flows
        print("Note: -b is per stream, so " + str(args.flows) + " flows offer "
              + "up to " + ("%.1f" % offered) + " Mbit/s at the top step.")

    if not os.path.isdir(args.output_dir):
        os.makedirs(args.output_dir)

    run_id = args.run_id
    if not run_id:
        run_id = datetime.now().strftime("%Y%m%d_%H%M%S")
    results_path = os.path.join(args.output_dir, "ladder_" + run_id + ".csv")
    handle = open(results_path, "w", newline="", encoding="utf-8")
    results_csv = csv.DictWriter(handle, fieldnames=RESULT_FIELDS)
    results_csv.writeheader()
    handle.flush()

    if not start_server(server, args.port):
        handle.close()
        return 1

    failures = 0
    try:
        failures = run_ladder(args, client, server, results_csv, handle, run_id)
    except KeyboardInterrupt:
        print("")
        print("Interrupted.")
        write_marker(args.marker_file, "aborted")
    finally:
        handle.close()
        stop_server(server)

    print("Results: " + results_path)
    if failures:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())