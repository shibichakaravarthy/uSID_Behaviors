#!/usr/bin/env python3
"""Per-node resource monitor for Containerlab / FRR SRv6 experiments.

This version reads everything directly from the Linux kernel through /proc
and /sys.  It does NOT use the Docker stats API.  There are three reasons:

  1. Accuracy.  Docker stats gives byte counters only.  Under load the
     numbers that matter are packets, drops and errors, and those only
     exist in /proc/<pid>/net/dev.
  2. Cost.  Reading a few small text files takes microseconds, so the
     monitor itself barely shows up in the measurement.  The old stats
     streams made the Docker daemon burn CPU that then polluted the host
     CPU figure we were trying to measure.
  3. Simplicity.  No background threads and no extra Python packages.

IMPORTANT NOTE ON WHAT THE NUMBERS MEAN
---------------------------------------
In a Containerlab lab the SRv6 packet forwarding is done by the HOST
kernel, in softirq context, not by a process inside the container.  So the
per-container CPU column mostly shows CONTROL PLANE cost (the FRR daemons,
IS-IS, and so on).  The cost of actually forwarding SRv6 packets shows up
in the host softirq columns.  Always read the two together.

The per-node drop columns come from /proc/<pid>/net/snmp6, which IS scoped
to the container's network namespace.  The kernel receive backlog counter
in /proc/net/softnet_stat is NOT namespaced - every container sees the same
host-wide number - so it is reported once per sample as a host column
rather than pretended to be per node.

By default the mgmt interface (eth0, the Containerlab management network)
is left out of the per-node totals, because mgmt traffic is not lab
traffic and it would pollute the packet rates.  It still appears in the
per-interface CSV.  Use --include-mgmt to fold it back in.

Run this with sudo if /proc/<pid>/net of another container is not readable
as your user.  On most desktop distributions it is readable without sudo.

Usage:
    python3 resource_monitor.py --lab uSID-lab
    python3 resource_monitor.py --lab uSID-lab --interval 0.5 --duration 600

Paired with the load ladder (two terminals, same marker file, which is the
default on both sides so the 'phase' columns line up automatically):

    Terminal 1:  python3 resource_monitor.py --lab uSID-lab --interval 0.5
    Terminal 2:  python3 "Load ladder.py" --lab uSID-lab \
                     --client client1 --server webserver \
                     --dest-ip fc00:1000:1213::10
"""

import argparse
import csv
import os
import subprocess
import sys
import time
from datetime import datetime


SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_OUTPUT_DIR = os.path.join(SCRIPT_DIR, "resource")

# Shared with "Load ladder.py".  Both sides default to the same path so the
# 'phase' column lines up without anyone having to pass a flag.
DEFAULT_MARKER_FILE = "/tmp/srv6_phase.txt"

# Containerlab puts this label on every node it starts.  The value of the
# label is the lab name, for example "uSID-lab".
CLAB_LABEL = "containerlab"

MB = 1024.0 * 1024.0

# Loopback carries no lab traffic, so it is skipped everywhere.
SKIP_INTERFACES = ["lo"]

# Containerlab always wires its management network in as eth0.  It carries
# docker exec, SSH and the monitor's own polling, none of which is lab
# traffic, so it is excluded from the per-node totals by default.
MGMT_INTERFACE = "eth0"

# Names in /proc/<pid>/net/snmp6 that are worth a column, mapped to the CSV
# column they end up in.  These ARE per network namespace, unlike
# /proc/net/softnet_stat.
IP6_COUNTERS = {
    "Ip6InReceives": "ip6_in_receives",
    "Ip6OutForwDatagrams": "ip6_out_forwarded",
    "Ip6InNoRoutes": "ip6_in_no_routes",
    "Ip6InDiscards": "ip6_in_discards",
    "Ip6OutDiscards": "ip6_out_discards",
    "Ip6InTooBigErrors": "ip6_in_too_big_errors",
    "Ip6InHdrErrors": "ip6_in_hdr_errors",
}

# The subset of the above that means "a packet was thrown away".  Summed
# into one delta column so a phase can be scanned for trouble at a glance.
IP6_DROP_COUNTERS = [
    "ip6_in_no_routes",
    "ip6_in_discards",
    "ip6_out_discards",
    "ip6_in_too_big_errors",
    "ip6_in_hdr_errors",
]

NODE_FIELDS = [
    "timestamp",
    "elapsed_s",
    "phase",
    "node",
    "clab_node",
    "kind",
    "status",
    "cpu_percent",
    "cpu_throttled_count",
    "cpu_throttled_ms",
    "cpu_throttled_delta_ms",
    "mem_used_mb",
    "mem_limit_mb",
    "mem_percent",
    "processes",
    "rx_packets",
    "tx_packets",
    "rx_bytes",
    "tx_bytes",
    "rx_pps",
    "tx_pps",
    "rx_mbps",
    "tx_mbps",
    "rx_dropped",
    "tx_dropped",
    "rx_errors",
    "tx_errors",
    "dropped_delta",
    "ip6_in_receives",
    "ip6_out_forwarded",
    "ip6_forward_pps",
    "ip6_in_no_routes",
    "ip6_in_discards",
    "ip6_out_discards",
    "ip6_in_too_big_errors",
    "ip6_in_hdr_errors",
    "ip6_drops_delta",
    "host_cpu_percent",
    "host_softirq_percent",
    "host_busiest_core_percent",
    "host_busiest_core_softirq_percent",
    "host_mem_used_mb",
    "host_mem_available_mb",
    "host_backlog_drops",
    "host_backlog_drops_delta",
    "monitor_cpu_percent",
]

INTERFACE_FIELDS = [
    "timestamp",
    "elapsed_s",
    "phase",
    "node",
    "clab_node",
    "interface",
    "rx_packets",
    "tx_packets",
    "rx_bytes",
    "tx_bytes",
    "rx_pps",
    "tx_pps",
    "rx_mbps",
    "tx_mbps",
    "rx_dropped",
    "tx_dropped",
    "rx_errors",
    "tx_errors",
]


# ==========================================
# Small file helpers
# ==========================================
def now_string():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def read_text_file(path):
    """Return the whole file as a string, or None if it cannot be read."""
    try:
        handle = open(path, "r")
        text = handle.read()
        handle.close()
        return text
    except Exception:
        return None


def read_int_file(path):
    """Return a single integer from a file, or None.

    cgroup files sometimes contain the word "max" instead of a number,
    which means "no limit".  That is returned as None.
    """
    text = read_text_file(path)
    if text is None:
        return None
    text = text.strip()
    if text == "max":
        return None
    try:
        return int(text)
    except ValueError:
        return None


def read_keyed_file(path):
    """Read a file of "name value" lines into a dictionary of integers."""
    values = {}
    text = read_text_file(path)
    if text is None:
        return values
    lines = text.split("\n")
    for line in lines:
        parts = line.split()
        if len(parts) >= 2:
            try:
                values[parts[0]] = int(parts[1])
            except ValueError:
                pass
    return values


def run_command(command):
    """Run a command and return (return_code, stdout_text)."""
    try:
        result = subprocess.run(command, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE)
    except Exception:
        return 1, ""
    return result.returncode, result.stdout.decode("utf-8", "replace")


# ==========================================
# Host level metrics
# ==========================================
def read_cpu_times():
    """Read /proc/stat.

    Returns a dictionary like {"cpu": [...], "cpu0": [...], "cpu1": [...]}.
    Each list holds the raw jiffy counters in this order:
    user nice system idle iowait irq softirq steal ...
    """
    times = {}
    text = read_text_file("/proc/stat")
    if text is None:
        return times
    lines = text.split("\n")
    for line in lines:
        if not line.startswith("cpu"):
            continue
        parts = line.split()
        numbers = []
        index = 1
        while index < len(parts):
            try:
                numbers.append(int(parts[index]))
            except ValueError:
                numbers.append(0)
            index = index + 1
        if len(numbers) >= 7:
            times[parts[0]] = numbers
    return times


def cpu_percentages(previous, current):
    """Turn two /proc/stat readings into busy percent and softirq percent."""
    total_delta = 0
    index = 0
    while index < len(current) and index < len(previous):
        total_delta = total_delta + (current[index] - previous[index])
        index = index + 1
    if total_delta <= 0:
        return 0.0, 0.0

    # index 3 is idle, index 4 is iowait, index 6 is softirq
    idle_delta = (current[3] - previous[3]) + (current[4] - previous[4])
    softirq_delta = current[6] - previous[6]

    busy_percent = (total_delta - idle_delta) * 100.0 / total_delta
    softirq_percent = softirq_delta * 100.0 / total_delta
    return busy_percent, softirq_percent


def host_cpu_summary(previous_times, current_times):
    """Overall host CPU plus the single busiest core.

    The busiest core matters a lot here.  A four core host can show 25%
    overall while one core is pinned at 100% doing all the softirq work,
    which is exactly the point where packets start being dropped.
    """
    summary = {
        "cpu_percent": 0.0,
        "softirq_percent": 0.0,
        "busiest_core_percent": 0.0,
        "busiest_core_softirq_percent": 0.0,
    }
    if previous_times is None:
        return summary

    if "cpu" in previous_times and "cpu" in current_times:
        busy, softirq = cpu_percentages(previous_times["cpu"],
                                        current_times["cpu"])
        summary["cpu_percent"] = busy
        summary["softirq_percent"] = softirq

    for name in current_times:
        if name == "cpu":
            continue
        if name not in previous_times:
            continue
        busy, softirq = cpu_percentages(previous_times[name],
                                        current_times[name])
        if busy > summary["busiest_core_percent"]:
            summary["busiest_core_percent"] = busy
        if softirq > summary["busiest_core_softirq_percent"]:
            summary["busiest_core_softirq_percent"] = softirq

    return summary


def read_meminfo():
    """Host memory in bytes: total, used and available."""
    values = {}
    text = read_text_file("/proc/meminfo")
    if text is None:
        return 0.0, 0.0, 0.0
    lines = text.split("\n")
    for line in lines:
        parts = line.split()
        if len(parts) >= 2:
            name = parts[0].replace(":", "")
            try:
                values[name] = int(parts[1]) * 1024.0
            except ValueError:
                pass
    total = values.get("MemTotal", 0.0)
    available = values.get("MemAvailable", 0.0)
    used = total - available
    return total, used, available


def read_self_cpu_seconds():
    """CPU seconds used by this monitor process itself.

    Recorded so the observer effect can be subtracted during analysis.
    """
    text = read_text_file("/proc/self/stat")
    if text is None:
        return None
    # The second field is the command name in brackets and may contain
    # spaces, so the fields are counted from the last closing bracket.
    end_of_name = text.rfind(")")
    if end_of_name < 0:
        return None
    parts = text[end_of_name + 1:].split()
    # After the name the fields are: state, ppid, pgrp, session, tty,
    # tpgid, flags, minflt, cminflt, majflt, cmajflt, utime, stime
    if len(parts) < 13:
        return None
    try:
        utime = int(parts[11])
        stime = int(parts[12])
    except ValueError:
        return None
    ticks = os.sysconf("SC_CLK_TCK")
    if not ticks:
        ticks = 100
    return (utime + stime) * 1.0 / ticks


# ==========================================
# Finding the Containerlab nodes
# ==========================================
def discover_nodes(lab, node_filter):
    """Ask Docker for the running Containerlab containers.

    Returns a list of dictionaries, one per node.
    """
    label = "label=" + CLAB_LABEL
    if lab:
        label = label + "=" + lab

    code, output = run_command(["docker", "ps", "--filter", label,
                                "--format", "{{.Names}}"])
    if code != 0:
        print("Could not run 'docker ps'. Is Docker running and are you root?",
              file=sys.stderr)
        return []

    names = []
    lines = output.split("\n")
    for line in lines:
        line = line.strip()
        if line:
            names.append(line)

    if not names:
        return []

    template = ('{{.Name}}|{{.State.Pid}}|'
                '{{index .Config.Labels "clab-node-name"}}|'
                '{{index .Config.Labels "clab-node-kind"}}')
    command = ["docker", "inspect", "--format", template]
    for name in names:
        command.append(name)

    code, output = run_command(command)
    if code != 0:
        print("Could not run 'docker inspect'.", file=sys.stderr)
        return []

    nodes = []
    lines = output.split("\n")
    for line in lines:
        line = line.strip()
        if not line:
            continue
        parts = line.split("|")
        if len(parts) < 4:
            continue

        name = parts[0]
        if name.startswith("/"):
            name = name[1:]

        try:
            pid = int(parts[1])
        except ValueError:
            continue
        if pid <= 0:
            continue

        clab_node = parts[2]
        if clab_node == "<no value>" or clab_node == "":
            clab_node = name
        kind = parts[3]
        if kind == "<no value>":
            kind = ""

        if node_filter:
            if name not in node_filter and clab_node not in node_filter:
                continue

        node = {}
        node["name"] = name
        node["clab_node"] = clab_node
        node["kind"] = kind
        node["pid"] = pid
        node["cgroup"] = cgroup_paths(pid)
        nodes.append(node)

    nodes.sort(key=sort_key_by_name)
    return nodes


def sort_key_by_name(node):
    return node["name"]


# ==========================================
# cgroup reading (CPU, memory, throttling)
# ==========================================
def cgroup_is_v2():
    return os.path.exists("/sys/fs/cgroup/cgroup.controllers")


def cgroup_paths(pid):
    """Work out where this container's cgroup files live.

    Modern systems use cgroup v2, where every controller shares one
    directory.  Older systems use cgroup v1, where each controller has its
    own directory.  Both are handled.
    """
    paths = {"version": 0, "cpu": None, "memory": None, "pids": None}
    text = read_text_file("/proc/" + str(pid) + "/cgroup")
    if text is None:
        return paths

    lines = text.split("\n")

    if cgroup_is_v2():
        paths["version"] = 2
        for line in lines:
            if line.startswith("0::"):
                relative = line[3:].strip()
                base = "/sys/fs/cgroup" + relative
                paths["cpu"] = base
                paths["memory"] = base
                paths["pids"] = base
        return paths

    paths["version"] = 1
    for line in lines:
        parts = line.split(":")
        if len(parts) < 3:
            continue
        controllers = parts[1].split(",")
        relative = parts[2].strip()
        for controller in controllers:
            if controller == "cpuacct" or controller == "cpu":
                if paths["cpu"] is None:
                    paths["cpu"] = "/sys/fs/cgroup/" + parts[1] + relative
            if controller == "memory":
                paths["memory"] = "/sys/fs/cgroup/memory" + relative
            if controller == "pids":
                paths["pids"] = "/sys/fs/cgroup/pids" + relative
    return paths


def read_cpu_seconds(paths):
    """Total CPU seconds this container has used since it started."""
    if paths["cpu"] is None:
        return None

    if paths["version"] == 2:
        values = read_keyed_file(paths["cpu"] + "/cpu.stat")
        micro = values.get("usage_usec")
        if micro is None:
            return None
        return micro / 1000000.0

    nano = read_int_file(paths["cpu"] + "/cpuacct.usage")
    if nano is None:
        return None
    return nano / 1000000000.0


def read_throttling(paths):
    """How often the CPU limit stopped this container, and for how long.

    A node that looks idle may simply have been throttled, so this has to
    be recorded to keep the CPU numbers honest.
    """
    if paths["cpu"] is None:
        return None, None
    values = read_keyed_file(paths["cpu"] + "/cpu.stat")
    count = values.get("nr_throttled")
    if paths["version"] == 2:
        micro = values.get("throttled_usec")
        if micro is None:
            return count, None
        return count, micro / 1000.0
    nano = values.get("throttled_time")
    if nano is None:
        return count, None
    return count, nano / 1000000.0


def read_memory(paths, host_total_bytes):
    """Working set memory in bytes, the limit, and the percentage used.

    Page cache is subtracted so the figure matches what 'docker stats'
    shows rather than counting cached file data as memory in use.
    """
    if paths["memory"] is None:
        return None, None, None

    if paths["version"] == 2:
        usage = read_int_file(paths["memory"] + "/memory.current")
        limit = read_int_file(paths["memory"] + "/memory.max")
        details = read_keyed_file(paths["memory"] + "/memory.stat")
        cache = details.get("inactive_file", 0)
    else:
        usage = read_int_file(paths["memory"] + "/memory.usage_in_bytes")
        limit = read_int_file(paths["memory"] + "/memory.limit_in_bytes")
        details = read_keyed_file(paths["memory"] + "/memory.stat")
        cache = details.get("total_inactive_file", 0)
        # cgroup v1 writes a huge number instead of "max" for no limit.
        if limit is not None and limit > host_total_bytes * 2:
            limit = None

    if usage is None:
        return None, None, None

    used = usage - cache
    if used < 0:
        used = 0

    if limit is None:
        limit = host_total_bytes

    percent = 0.0
    if limit > 0:
        percent = used * 100.0 / limit
    return used, limit, percent


def read_process_count(paths):
    if paths["pids"] is None:
        return None
    return read_int_file(paths["pids"] + "/pids.current")


# ==========================================
# Network counters inside the node
# ==========================================
def read_net_dev(pid):
    """Read /proc/<pid>/net/dev, which is the node's own interface table.

    Because the container has its own network namespace, this file shows
    exactly the counters of that node's links.  No 'docker exec' needed.
    """
    interfaces = {}
    text = read_text_file("/proc/" + str(pid) + "/net/dev")
    if text is None:
        return interfaces

    lines = text.split("\n")
    for line in lines:
        if ":" not in line:
            continue
        head, _, tail = line.partition(":")
        name = head.strip()
        if name in SKIP_INTERFACES:
            continue
        parts = tail.split()
        if len(parts) < 16:
            continue

        numbers = []
        index = 0
        while index < 16:
            try:
                numbers.append(int(parts[index]))
            except ValueError:
                numbers.append(0)
            index = index + 1

        counters = {}
        counters["rx_bytes"] = numbers[0]
        counters["rx_packets"] = numbers[1]
        counters["rx_errors"] = numbers[2]
        counters["rx_dropped"] = numbers[3]
        counters["tx_bytes"] = numbers[8]
        counters["tx_packets"] = numbers[9]
        counters["tx_errors"] = numbers[10]
        counters["tx_dropped"] = numbers[11]
        interfaces[name] = counters

    return interfaces


def sum_interfaces(interfaces, skip=None):
    """Add up the lab interfaces of one node into a single set of counters.

    'skip' is the list of interface names to leave out, normally the
    Containerlab management link.  Management traffic is not lab traffic
    and it would otherwise show up as a floor under every packet rate.
    """
    if skip is None:
        skip = []
    totals = {"rx_bytes": 0, "rx_packets": 0, "rx_errors": 0, "rx_dropped": 0,
              "tx_bytes": 0, "tx_packets": 0, "tx_errors": 0, "tx_dropped": 0}
    for name in interfaces:
        if name in skip:
            continue
        counters = interfaces[name]
        for key in totals:
            totals[key] = totals[key] + counters[key]
    return totals


def read_ip6_counters(pid):
    """IPv6 forwarding and drop counters for this node's namespace.

    /proc/<pid>/net/snmp6 is per network namespace, so unlike the softirq
    backlog counter these really do describe the one node.  Ip6InNoRoutes
    and Ip6InTooBigErrors are the two that usually explain a broken SRv6
    path: no matching route for a SID, or an encapsulated packet that no
    longer fits the link MTU.
    """
    values = {}
    for column in IP6_COUNTERS.values():
        values[column] = None

    text = read_text_file("/proc/" + str(pid) + "/net/snmp6")
    if text is None:
        return values

    lines = text.split("\n")
    for line in lines:
        parts = line.split()
        if len(parts) < 2:
            continue
        column = IP6_COUNTERS.get(parts[0])
        if column is None:
            continue
        try:
            values[column] = int(parts[1])
        except ValueError:
            pass
    return values


def read_host_backlog_drops():
    """Packets dropped by the kernel receive backlog, host wide.

    This is the first place drops appear when a software dataplane cannot
    keep up, so it is an early warning that the lab is overloaded.

    Note that /proc/net/softnet_stat is NOT per network namespace: reading
    it through /proc/<pid>/net of a container returns the identical
    host-wide number for every node.  It is therefore collected once per
    sample and written to the host columns, not to a per-node column.
    """
    text = read_text_file("/proc/net/softnet_stat")
    if text is None:
        return None
    total = 0
    lines = text.split("\n")
    for line in lines:
        parts = line.split()
        if len(parts) < 2:
            continue
        try:
            total = total + int(parts[1], 16)
        except ValueError:
            pass
    return total


# ==========================================
# Turning counters into rates
# ==========================================
def rate_per_second(current_value, previous_value, seconds):
    if current_value is None or previous_value is None or seconds <= 0:
        return None
    delta = current_value - previous_value
    if delta < 0:
        return None
    return delta / seconds


def bytes_to_mbps(byte_rate):
    if byte_rate is None:
        return None
    return byte_rate * 8.0 / 1000000.0


def format_number(value, digits):
    """Format a number for the CSV, or return an empty cell if unknown."""
    if value is None:
        return ""
    return round(value, digits)


# ==========================================
# Output files
# ==========================================
class CsvFile:
    """A very small wrapper around csv.DictWriter."""

    def __init__(self, path, fields):
        self.path = path
        self.handle = open(path, "w", newline="", encoding="utf-8")
        self.writer = csv.DictWriter(self.handle, fieldnames=fields)
        self.writer.writeheader()

    def write_rows(self, rows):
        self.writer.writerows(rows)
        self.handle.flush()

    def close(self):
        try:
            self.handle.close()
        except Exception:
            pass


def write_summary(path, totals, samples, started, ended, context):
    """Write a short human readable summary at the end of the run."""
    handle = open(path, "w", encoding="utf-8")
    handle.write("Containerlab SRv6 resource monitor - summary\n")
    handle.write("=" * 60 + "\n\n")
    handle.write("Started  : " + started + "\n")
    handle.write("Ended    : " + ended + "\n")
    handle.write("Samples  : " + str(samples) + "\n")
    handle.write("Interval : " + str(context["interval"]) + " s\n")
    handle.write("Lab      : " + str(context["lab"]) + "\n")
    handle.write("Marker   : " + str(context["marker_file"]) + "\n")
    handle.write("Totals   : " + context["totals_scope"] + "\n")
    if context["phases"]:
        handle.write("Phases   : " + ", ".join(context["phases"]) + "\n")
    handle.write("\n")

    if not totals:
        handle.write("No node samples were collected.\n")
        handle.close()
        return

    header = ("NODE".ljust(28) + "CPUavg%".rjust(9) + "CPUmax%".rjust(9)
              + "MEMmax MB".rjust(12) + "PeakRXpps".rjust(12)
              + "PeakTXpps".rjust(12) + "IfDrops".rjust(10)
              + "IP6Drops".rjust(10) + "Thrtl ms".rjust(10))
    handle.write(header + "\n")
    handle.write("-" * len(header) + "\n")

    names = sorted(totals.keys())
    for name in names:
        item = totals[name]
        count = item["count"]
        if count < 1:
            count = 1
        average_cpu = item["cpu_sum"] / count
        line = (name.ljust(28)
                + ("%.1f" % average_cpu).rjust(9)
                + ("%.1f" % item["cpu_max"]).rjust(9)
                + ("%.1f" % (item["mem_max"] / MB)).rjust(12)
                + ("%.0f" % item["rx_pps_max"]).rjust(12)
                + ("%.0f" % item["tx_pps_max"]).rjust(12)
                + str(item["dropped_total"]).rjust(10)
                + str(item["ip6_drops_total"]).rjust(10)
                + ("%.0f" % item["throttled_ms"]).rjust(10))
        handle.write(line + "\n")

    handle.write("\nHost peaks\n")
    handle.write("-" * 28 + "\n")
    handle.write("CPU              : "
                 + ("%.1f" % context["host_cpu_max"]) + " %\n")
    handle.write("softirq          : "
                 + ("%.1f" % context["host_softirq_max"]) + " %\n")
    handle.write("busiest core     : "
                 + ("%.1f" % context["host_core_max"]) + " %\n")
    handle.write("backlog drops    : "
                 + str(context["backlog_drops_total"]) + " (host wide)\n")

    handle.write("\nNotes\n")
    handle.write("-" * 28 + "\n")
    handle.write("The CPU columns above are container CPU, which in a\n")
    handle.write("Containerlab lab is mostly control plane cost (FRR/IS-IS).\n")
    handle.write("SRv6 forwarding cost appears in the host softirq columns\n")
    handle.write("of the CSV file.\n\n")
    handle.write("IfDrops is rx_dropped + tx_dropped summed over the node's\n")
    handle.write("interfaces.  IP6Drops is Ip6InNoRoutes + Ip6InDiscards +\n")
    handle.write("Ip6OutDiscards + Ip6InTooBigErrors + Ip6InHdrErrors, which\n")
    handle.write("is what usually explains a broken SRv6 path.\n\n")
    handle.write("Backlog drops are host wide, not per node: the kernel does\n")
    handle.write("not keep /proc/net/softnet_stat per network namespace.\n")
    handle.close()


# ==========================================
# Main sampling loop
# ==========================================
def read_phase(marker_file, started_at):
    """Read the current experiment phase written by the load generator.

    A marker file left behind by an earlier ladder is ignored.  Without
    this check the first samples of a run get labelled with the previous
    run's last phase (usually "done"), and those mislabelled rows then
    sit inside whatever phase the analysis groups by.  Anything not
    rewritten since this monitor started is treated as absent.
    """
    if marker_file is None:
        return ""
    try:
        if os.path.getmtime(marker_file) < started_at:
            return ""
    except OSError:
        return ""
    text = read_text_file(marker_file)
    if text is None:
        return ""
    return text.strip()


def collect_node_row(node, previous, seconds, host_total_bytes, skip_interfaces):
    """Gather every metric for one node.

    Returns (node_row_values, interface_rows_values, new_previous_state).
    """
    pid = node["pid"]
    values = {"status": "running"}

    if not os.path.exists("/proc/" + str(pid)):
        values["status"] = "gone"
        return values, {}, None

    # --- CPU -------------------------------------------------------------
    cpu_seconds = read_cpu_seconds(node["cgroup"])
    cpu_percent = None
    if cpu_seconds is not None and previous is not None:
        old = previous.get("cpu_seconds")
        if old is not None and seconds > 0:
            delta = cpu_seconds - old
            if delta >= 0:
                cpu_percent = delta * 100.0 / seconds
    values["cpu_percent"] = cpu_percent

    throttled_count, throttled_ms = read_throttling(node["cgroup"])
    values["cpu_throttled_count"] = throttled_count
    values["cpu_throttled_ms"] = throttled_ms

    # The raw throttle counters run since the container started, so on
    # their own they say nothing about the phase being measured.  The
    # delta is what shows that THIS load step hit the CPU limit.
    values["cpu_throttled_delta_ms"] = None
    if throttled_ms is not None and previous is not None:
        old_ms = previous.get("cpu_throttled_ms")
        if old_ms is not None and throttled_ms >= old_ms:
            values["cpu_throttled_delta_ms"] = throttled_ms - old_ms

    # --- memory ----------------------------------------------------------
    mem_used, mem_limit, mem_percent = read_memory(node["cgroup"],
                                                   host_total_bytes)
    values["mem_used"] = mem_used
    values["mem_limit"] = mem_limit
    values["mem_percent"] = mem_percent
    values["processes"] = read_process_count(node["cgroup"])

    # --- network ---------------------------------------------------------
    interfaces = read_net_dev(pid)
    totals = sum_interfaces(interfaces, skip_interfaces)
    values["totals"] = totals

    ip6 = read_ip6_counters(pid)
    values["ip6"] = ip6

    previous_totals = None
    previous_interfaces = {}
    previous_ip6 = None
    if previous is not None:
        previous_totals = previous.get("totals")
        previous_interfaces = previous.get("interfaces", {})
        previous_ip6 = previous.get("ip6")

    values["rates"] = compute_rates(totals, previous_totals, seconds)
    values["ip6_forward_pps"] = None
    values["ip6_drops_delta"] = None
    if previous_ip6 is not None:
        values["ip6_forward_pps"] = rate_per_second(
            ip6.get("ip6_out_forwarded"), previous_ip6.get("ip6_out_forwarded"),
            seconds)
        values["ip6_drops_delta"] = ip6_drops_delta(ip6, previous_ip6)

    interface_values = {}
    for name in interfaces:
        old_counters = previous_interfaces.get(name)
        interface_values[name] = {
            "counters": interfaces[name],
            "rates": compute_rates(interfaces[name], old_counters, seconds),
        }

    new_previous = {"cpu_seconds": cpu_seconds, "totals": totals,
                    "interfaces": interfaces, "ip6": ip6,
                    "cpu_throttled_ms": throttled_ms}
    return values, interface_values, new_previous


def ip6_drops_delta(current, previous):
    """How many IPv6 packets this node threw away since the last sample."""
    total = None
    for column in IP6_DROP_COUNTERS:
        now_value = current.get(column)
        old_value = previous.get(column)
        if now_value is None or old_value is None:
            continue
        delta = now_value - old_value
        if delta < 0:
            continue
        if total is None:
            total = 0
        total = total + delta
    return total


def compute_rates(counters, previous_counters, seconds):
    """Packets per second and megabits per second between two samples."""
    rates = {"rx_pps": None, "tx_pps": None, "rx_mbps": None,
             "tx_mbps": None, "dropped_delta": None}
    if previous_counters is None:
        return rates

    rates["rx_pps"] = rate_per_second(counters["rx_packets"],
                                      previous_counters["rx_packets"], seconds)
    rates["tx_pps"] = rate_per_second(counters["tx_packets"],
                                      previous_counters["tx_packets"], seconds)
    rates["rx_mbps"] = bytes_to_mbps(
        rate_per_second(counters["rx_bytes"],
                        previous_counters["rx_bytes"], seconds))
    rates["tx_mbps"] = bytes_to_mbps(
        rate_per_second(counters["tx_bytes"],
                        previous_counters["tx_bytes"], seconds))

    dropped_now = counters["rx_dropped"] + counters["tx_dropped"]
    dropped_before = (previous_counters["rx_dropped"]
                      + previous_counters["tx_dropped"])
    delta = dropped_now - dropped_before
    if delta >= 0:
        rates["dropped_delta"] = delta
    return rates


def build_node_row(stamp, elapsed, phase, node, values, host, monitor_cpu):
    """Put one node's numbers into the dictionary the CSV writer expects."""
    row = {}
    row["timestamp"] = stamp
    row["elapsed_s"] = round(elapsed, 3)
    row["phase"] = phase
    row["node"] = node["name"]
    row["clab_node"] = node["clab_node"]
    row["kind"] = node["kind"]
    row["status"] = values["status"]

    if values["status"] != "running":
        for field in NODE_FIELDS:
            if field not in row:
                row[field] = ""
        add_host_columns(row, host, monitor_cpu)
        return row

    row["cpu_percent"] = format_number(values["cpu_percent"], 2)
    row["cpu_throttled_count"] = format_number(values["cpu_throttled_count"], 0)
    row["cpu_throttled_ms"] = format_number(values["cpu_throttled_ms"], 1)
    row["cpu_throttled_delta_ms"] = format_number(
        values["cpu_throttled_delta_ms"], 1)

    mem_used = values["mem_used"]
    mem_limit = values["mem_limit"]
    if mem_used is None:
        row["mem_used_mb"] = ""
        row["mem_limit_mb"] = ""
        row["mem_percent"] = ""
    else:
        row["mem_used_mb"] = round(mem_used / MB, 2)
        row["mem_limit_mb"] = round(mem_limit / MB, 2)
        row["mem_percent"] = round(values["mem_percent"], 2)

    row["processes"] = format_number(values["processes"], 0)

    totals = values["totals"]
    row["rx_packets"] = totals["rx_packets"]
    row["tx_packets"] = totals["tx_packets"]
    row["rx_bytes"] = totals["rx_bytes"]
    row["tx_bytes"] = totals["tx_bytes"]
    row["rx_dropped"] = totals["rx_dropped"]
    row["tx_dropped"] = totals["tx_dropped"]
    row["rx_errors"] = totals["rx_errors"]
    row["tx_errors"] = totals["tx_errors"]

    rates = values["rates"]
    row["rx_pps"] = format_number(rates["rx_pps"], 1)
    row["tx_pps"] = format_number(rates["tx_pps"], 1)
    row["rx_mbps"] = format_number(rates["rx_mbps"], 3)
    row["tx_mbps"] = format_number(rates["tx_mbps"], 3)
    row["dropped_delta"] = format_number(rates["dropped_delta"], 0)

    ip6 = values["ip6"]
    for column in IP6_COUNTERS.values():
        row[column] = format_number(ip6.get(column), 0)
    row["ip6_forward_pps"] = format_number(values["ip6_forward_pps"], 1)
    row["ip6_drops_delta"] = format_number(values["ip6_drops_delta"], 0)

    add_host_columns(row, host, monitor_cpu)
    return row


def add_host_columns(row, host, monitor_cpu):
    row["host_cpu_percent"] = round(host["cpu_percent"], 2)
    row["host_softirq_percent"] = round(host["softirq_percent"], 2)
    row["host_busiest_core_percent"] = round(host["busiest_core_percent"], 2)
    row["host_busiest_core_softirq_percent"] = round(
        host["busiest_core_softirq_percent"], 2)
    row["host_mem_used_mb"] = round(host["mem_used"] / MB, 1)
    row["host_mem_available_mb"] = round(host["mem_available"] / MB, 1)
    row["host_backlog_drops"] = format_number(host["backlog_drops"], 0)
    row["host_backlog_drops_delta"] = format_number(
        host["backlog_drops_delta"], 0)
    row["monitor_cpu_percent"] = format_number(monitor_cpu, 2)


def build_interface_rows(stamp, elapsed, phase, node, interface_values):
    rows = []
    names = sorted(interface_values.keys())
    for name in names:
        item = interface_values[name]
        counters = item["counters"]
        rates = item["rates"]
        row = {}
        row["timestamp"] = stamp
        row["elapsed_s"] = round(elapsed, 3)
        row["phase"] = phase
        row["node"] = node["name"]
        row["clab_node"] = node["clab_node"]
        row["interface"] = name
        row["rx_packets"] = counters["rx_packets"]
        row["tx_packets"] = counters["tx_packets"]
        row["rx_bytes"] = counters["rx_bytes"]
        row["tx_bytes"] = counters["tx_bytes"]
        row["rx_dropped"] = counters["rx_dropped"]
        row["tx_dropped"] = counters["tx_dropped"]
        row["rx_errors"] = counters["rx_errors"]
        row["tx_errors"] = counters["tx_errors"]
        row["rx_pps"] = format_number(rates["rx_pps"], 1)
        row["tx_pps"] = format_number(rates["tx_pps"], 1)
        row["rx_mbps"] = format_number(rates["rx_mbps"], 3)
        row["tx_mbps"] = format_number(rates["tx_mbps"], 3)
        rows.append(row)
    return rows


def update_summary(summary, node_name, values):
    """Keep running totals so the final .txt summary can be printed."""
    if node_name not in summary:
        summary[node_name] = {"count": 0, "cpu_sum": 0.0, "cpu_max": 0.0,
                              "mem_max": 0.0, "rx_pps_max": 0.0,
                              "tx_pps_max": 0.0, "dropped_total": 0,
                              "ip6_drops_total": 0, "throttled_ms": 0.0}
    item = summary[node_name]

    if values.get("cpu_percent") is not None:
        item["count"] = item["count"] + 1
        item["cpu_sum"] = item["cpu_sum"] + values["cpu_percent"]
        if values["cpu_percent"] > item["cpu_max"]:
            item["cpu_max"] = values["cpu_percent"]

    if values.get("mem_used") is not None:
        if values["mem_used"] > item["mem_max"]:
            item["mem_max"] = values["mem_used"]

    if values.get("cpu_throttled_delta_ms"):
        item["throttled_ms"] = (item["throttled_ms"]
                                + values["cpu_throttled_delta_ms"])

    if values.get("ip6_drops_delta"):
        item["ip6_drops_total"] = (item["ip6_drops_total"]
                                   + values["ip6_drops_delta"])

    rates = values.get("rates")
    if rates is not None:
        if rates["rx_pps"] is not None and rates["rx_pps"] > item["rx_pps_max"]:
            item["rx_pps_max"] = rates["rx_pps"]
        if rates["tx_pps"] is not None and rates["tx_pps"] > item["tx_pps_max"]:
            item["tx_pps_max"] = rates["tx_pps"]
        if rates["dropped_delta"] is not None:
            item["dropped_total"] = (item["dropped_total"]
                                     + rates["dropped_delta"])


def monitor_loop(args, nodes, node_csv, interface_csv):
    """Sample every node at a fixed interval until the run is finished."""
    summary = {}
    samples = 0
    started = now_string()

    skip_interfaces = list(SKIP_INTERFACES)
    if not args.include_mgmt:
        skip_interfaces.append(MGMT_INTERFACE)

    context = {
        "interval": args.interval,
        "lab": args.lab if args.lab else "all labs",
        "marker_file": args.marker_file if args.marker_file else "none",
        "totals_scope": ("all interfaces except " + ", ".join(skip_interfaces)),
        "phases": [],
        "host_cpu_max": 0.0,
        "host_softirq_max": 0.0,
        "host_core_max": 0.0,
        "backlog_drops_total": 0,
    }

    previous_state = {}
    previous_cpu_times = read_cpu_times()
    previous_self_cpu = read_self_cpu_seconds()
    previous_backlog = read_host_backlog_drops()
    previous_wall = time.monotonic()

    # Wall clock, to compare against the marker file's modification time.
    started_at = time.time()
    start = time.monotonic()
    next_tick = start + args.interval

    print("Sampling " + str(len(nodes)) + " node(s) every "
          + str(args.interval) + "s. Press Ctrl+C to stop.")

    try:
        while True:
            if args.duration is not None:
                if time.monotonic() - start >= args.duration:
                    break

            # Sleep first so the very first sample already has a delta.
            wait_for = next_tick - time.monotonic()
            if wait_for > 0:
                time.sleep(wait_for)
            next_tick = next_tick + args.interval

            now_wall = time.monotonic()
            seconds = now_wall - previous_wall
            if seconds <= 0:
                seconds = args.interval

            stamp = now_string()
            elapsed = now_wall - start
            phase = read_phase(args.marker_file, started_at)

            current_cpu_times = read_cpu_times()
            host = host_cpu_summary(previous_cpu_times, current_cpu_times)
            total_mem, used_mem, available_mem = read_meminfo()
            host["mem_used"] = used_mem
            host["mem_available"] = available_mem

            # Host wide, because the kernel does not namespace this counter.
            backlog = read_host_backlog_drops()
            host["backlog_drops"] = backlog
            host["backlog_drops_delta"] = None
            if backlog is not None and previous_backlog is not None:
                delta = backlog - previous_backlog
                if delta >= 0:
                    host["backlog_drops_delta"] = delta
                    context["backlog_drops_total"] = (
                        context["backlog_drops_total"] + delta)

            if host["cpu_percent"] > context["host_cpu_max"]:
                context["host_cpu_max"] = host["cpu_percent"]
            if host["softirq_percent"] > context["host_softirq_max"]:
                context["host_softirq_max"] = host["softirq_percent"]
            if host["busiest_core_percent"] > context["host_core_max"]:
                context["host_core_max"] = host["busiest_core_percent"]
            if phase and phase not in context["phases"]:
                context["phases"].append(phase)

            current_self_cpu = read_self_cpu_seconds()
            monitor_cpu = None
            if current_self_cpu is not None and previous_self_cpu is not None:
                monitor_cpu = ((current_self_cpu - previous_self_cpu)
                               * 100.0 / seconds)

            node_rows = []
            interface_rows = []

            for node in nodes:
                name = node["name"]
                values, interface_values, new_state = collect_node_row(
                    node, previous_state.get(name), seconds, total_mem,
                    skip_interfaces)

                node_rows.append(build_node_row(stamp, elapsed, phase, node,
                                                values, host, monitor_cpu))
                if interface_csv is not None:
                    rows = build_interface_rows(stamp, elapsed, phase, node,
                                                interface_values)
                    for row in rows:
                        interface_rows.append(row)

                update_summary(summary, name, values)
                if new_state is not None:
                    previous_state[name] = new_state

            node_csv.write_rows(node_rows)
            if interface_csv is not None and interface_rows:
                interface_csv.write_rows(interface_rows)

            samples = samples + 1
            previous_cpu_times = current_cpu_times
            previous_self_cpu = current_self_cpu
            if backlog is not None:
                previous_backlog = backlog
            previous_wall = now_wall

            if not args.quiet:
                message = ("\r[" + stamp + "] sample " + str(samples)
                           + " | host CPU " + ("%5.1f" % host["cpu_percent"])
                           + "% | softirq "
                           + ("%5.1f" % host["softirq_percent"]) + "%")
                if phase:
                    message = message + " | phase " + phase
                sys.stdout.write(message + "   ")
                sys.stdout.flush()

            # If the loop fell behind, give up on catching up rather than
            # firing a burst of samples back to back.
            if next_tick < time.monotonic():
                next_tick = time.monotonic() + args.interval

    except KeyboardInterrupt:
        pass

    if not args.quiet:
        print("")
    return summary, samples, started, context


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description="Monitor CPU, memory and packet counters of Containerlab "
                    "nodes during an SRv6 load test.")
    parser.add_argument("-i", "--interval", type=float, default=1.0,
                        help="seconds between samples (default 1.0; 0.2 is "
                             "fine because /proc reads are very cheap)")
    parser.add_argument("-d", "--duration", type=float, default=None,
                        help="stop after N seconds (default: until Ctrl+C)")
    parser.add_argument("-l", "--lab", default=None,
                        help="restrict to one Containerlab lab, e.g. uSID-lab")
    parser.add_argument("-f", "--filter", default=None,
                        help="comma separated node names to monitor")
    parser.add_argument("-o", "--output-dir", default=DEFAULT_OUTPUT_DIR,
                        help="output directory (default: " + DEFAULT_OUTPUT_DIR
                             + ")")
    parser.add_argument("-p", "--prefix", default="resource",
                        help="output filename prefix (default: resource)")
    parser.add_argument("--run-id", default=None,
                        help="tag for the output filenames (default: the "
                             "current timestamp). Pass the same value to "
                             "'Load ladder.py' to name a paired run")
    parser.add_argument("-m", "--marker-file", default=DEFAULT_MARKER_FILE,
                        help="file written by 'Load ladder.py' holding the "
                             "current experiment phase; its contents are "
                             "copied into the 'phase' column (default "
                             + DEFAULT_MARKER_FILE + ")")
    parser.add_argument("--no-marker", action="store_true",
                        help="ignore the marker file and leave 'phase' empty")
    parser.add_argument("--include-mgmt", action="store_true",
                        help="include the Containerlab management interface ("
                             + MGMT_INTERFACE + ") in the per-node totals; by "
                             "default it is excluded so mgmt traffic does not "
                             "inflate the packet rates")
    parser.add_argument("--no-interfaces", action="store_true",
                        help="skip the per-interface CSV")
    parser.add_argument("-q", "--quiet", action="store_true",
                        help="do not print progress on screen")

    args = parser.parse_args(argv)
    if args.interval <= 0:
        parser.error("--interval must be greater than 0")
    if args.duration is not None and args.duration <= 0:
        parser.error("--duration must be greater than 0")
    if args.no_marker:
        args.marker_file = None
    return args


def main(argv=None):
    args = parse_args(argv)

    if os.geteuid() != 0:
        print("Warning: not running as root. Reading another container's "
              "network counters usually needs sudo.", file=sys.stderr)

    node_filter = []
    if args.filter:
        pieces = args.filter.split(",")
        for piece in pieces:
            piece = piece.strip()
            if piece:
                node_filter.append(piece)

    nodes = discover_nodes(args.lab, node_filter)
    if not nodes:
        print("No running Containerlab nodes matched. Is the lab deployed?",
              file=sys.stderr)
        return 1

    print("Monitoring " + str(len(nodes)) + " node(s):")
    for node in nodes:
        print("  " + node["name"] + "  (pid " + str(node["pid"]) + ")")

    if args.marker_file:
        print("Marker file: " + args.marker_file)
    if not args.include_mgmt:
        print("Per-node totals exclude the mgmt interface ("
              + MGMT_INTERFACE + ").")

    if not os.path.isdir(args.output_dir):
        os.makedirs(args.output_dir)

    run_id = args.run_id
    if not run_id:
        run_id = datetime.now().strftime("%Y%m%d_%H%M%S")
    base = os.path.join(args.output_dir, args.prefix + "_" + run_id)
    node_path = base + "_nodes.csv"
    interface_path = base + "_interfaces.csv"
    summary_path = base + "_summary.txt"

    node_csv = CsvFile(node_path, NODE_FIELDS)
    interface_csv = None
    if not args.no_interfaces:
        interface_csv = CsvFile(interface_path, INTERFACE_FIELDS)

    try:
        summary, samples, started, context = monitor_loop(
            args, nodes, node_csv, interface_csv)
    finally:
        node_csv.close()
        if interface_csv is not None:
            interface_csv.close()

    write_summary(summary_path, summary, samples, started, now_string(),
                  context)

    print("Collected " + str(samples) + " sample(s).")
    print("  nodes      : " + node_path)
    if interface_csv is not None:
        print("  interfaces : " + interface_path)
    print("  summary    : " + summary_path)
    return 0


if __name__ == "__main__":
    sys.exit(main())