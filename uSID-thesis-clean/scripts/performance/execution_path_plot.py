"""
SRv6 / uSID Network Programming Execution Path
==============================================

Thesis: "Observation of IPv6 Segment Routing (SRv6) Network Routing in
         Simulated Lab Environments"
Part of the Performance Evaluation component.

WHAT THIS SCRIPT DRAWS
----------------------
One step-by-step picture of how a single packet travelled through the network:

    X-axis = execution step, labelled with the destination address observed
    Y-axis = the nodes
    marker = the behaviour that was executed at that step
    under each marker = the hop limit and the packet size at that moment

WHERE THE DATA COMES FROM
-------------------------
It reads a "packet evolution trace" text file, which the laboratory already
writes next to the overhead results, for example:

    runs/<run-id>/overhead/OBS-001_trace.txt

That file contains one line per observation:

    Node         Dir   HL   Size   SegLeft  uSID   Destination Address
    edge1        BOTH  63   118    -        -      fc00:1000:1213::10
    edge1        BOTH  62   198    1        0082   fcbb:3000:82:1:2:4:7:8

Everything plotted is read from that file. Nothing is invented. If the file is
missing something, the script says so instead of guessing.

HOW THE BEHAVIOUR LABELS ARE DECIDED
------------------------------------
The trace records what the packet looked like, not what the behaviour was
called, so the role of each step is worked out from the observed change. The
rule is deliberately simple and is applied in this order:

    first line of the journey            -> Packet Entry
    same node, packet got bigger         -> encapsulation
    same node, packet returned to native -> decapsulation
    same node, active uSID/carrier moved -> endpoint behaviour (uN / uA)
    a different node than the line above -> transit

Those are structural roles. If you also point VERIFICATION_REPORT at a Stage 3
verification_report.yaml, the exact behaviour NAMES verified for the experiment
(H.Encaps, uN, End.DX6, ...) are read from it and used on the labels instead.
Without that file the generic role names are used, and the script prints a note
saying so.

HOW TO USE
----------
Edit the settings below, then run:

    python3 execution_path_plot.py

You can also pass a trace file on the command line:

    python3 execution_path_plot.py path/to/OBS-001_trace.txt
"""

import os
import re
import sys

import matplotlib

# Non-interactive backend, so this also works on a headless lab host.
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.lines import Line2D


# ---------------------------------------------------------------------------
# 1. SETTINGS  --  change these to point at your own data
# ---------------------------------------------------------------------------

# The packet evolution trace to draw.
TRACE_FILE = "../../runs/2026-08-09_043-usid/overhead/OBS-001_trace.txt"

# Optional. A Stage 3 verification_report.yaml. When given, the real behaviour
# names and the policy name are taken from it. Set to None to work from the
# trace file alone.
VERIFICATION_REPORT = "../../runs/2026-08-09_043-usid/verification_report.yaml"

# Which ICMP sequence in the trace to draw. A trace usually repeats the same
# journey many times; sequence 1 is the first one.
SEQUENCE = 1

# Which direction to draw: "forward", "return", or "both" (one figure each).
DIRECTION = "forward"

# Where the figures are written.
OUTPUT_DIR = "."
OUTPUT_PREFIX = "execution_path"


# ---------------------------------------------------------------------------
# 2. HOW EACH ROLE IS DRAWN
# ---------------------------------------------------------------------------
# One colour and one marker shape per role, so the figure is readable in print
# and still distinguishable in greyscale.

ENTRY = "entry"
ENCAP = "encap"
TRANSIT = "transit"
ENDPOINT = "endpoint"
DECAP = "decap"

ROLE_STYLE = {
    ENTRY:    {"colour": "#444444", "marker": "o"},
    ENCAP:    {"colour": "#1F4E79", "marker": "s"},
    TRANSIT:  {"colour": "#7F7F7F", "marker": "o"},
    ENDPOINT: {"colour": "#C55A11", "marker": "D"},
    DECAP:    {"colour": "#548235", "marker": "^"},
}

# Names used when no verification report is supplied.
DEFAULT_ROLE_NAME = {
    ENTRY: "Packet Entry",
    ENCAP: "Encapsulation",
    TRANSIT: "Transit",
    ENDPOINT: "Endpoint",
    DECAP: "Decapsulation",
}

# The order roles appear in the legend.
LEGEND_ORDER = [ENTRY, ENCAP, TRANSIT, ENDPOINT, DECAP]


# ---------------------------------------------------------------------------
# 3. READING THE TRACE FILE
# ---------------------------------------------------------------------------

# The experiment name on the trace header, e.g. "PACKET EVOLUTION TRACE : OBS-001"
EXPERIMENT_RE = re.compile(r"PACKET EVOLUTION TRACE\s*:\s*(\S+)", re.IGNORECASE)

# "ICMP Sequence : 1  (ID: 54378)"
SEQUENCE_RE = re.compile(r"ICMP Sequence\s*:\s*(\d+)\s*(?:\(ID:\s*(\d+)\))?",
                         re.IGNORECASE)

# One observation row. Node, direction, hop limit, size, segments left, uSID,
# destination address. "-" is used where a field does not apply.
ROW_RE = re.compile(
    r"^(?P<node>\S+)\s+"
    r"(?P<direction>\S+)\s+"
    r"(?P<hop_limit>\d+)\s+"
    r"(?P<size>\d+)\s+"
    r"(?P<segments_left>\S+)\s+"
    r"(?P<usid>\S+)\s+"
    r"(?P<destination>\S+)\s*$"
)


def read_trace(path, sequence_wanted, warnings):
    """Read the trace file and return (experiment, icmp_id, rows).

    `rows` are the observation lines belonging to the requested ICMP sequence,
    in the order the file records them.
    """
    experiment = None
    icmp_id = None
    rows = []
    current_sequence = None
    sequences_seen = []

    with open(path, encoding="utf-8", errors="replace") as handle:
        for line in handle:
            stripped = line.strip()

            match = EXPERIMENT_RE.search(stripped)
            if match:
                experiment = match.group(1)
                continue

            match = SEQUENCE_RE.search(stripped)
            if match:
                current_sequence = int(match.group(1))
                sequences_seen.append(current_sequence)
                if current_sequence == sequence_wanted and match.group(2):
                    icmp_id = match.group(2)
                continue

            # Skip rulers, blank lines and the column heading.
            if not stripped or set(stripped) <= set("-=") or stripped.startswith("Node "):
                continue

            if current_sequence != sequence_wanted:
                continue

            match = ROW_RE.match(stripped)
            if match:
                rows.append({
                    "node": match.group("node"),
                    "hop_limit": int(match.group("hop_limit")),
                    "size": int(match.group("size")),
                    "segments_left": match.group("segments_left"),
                    "usid": match.group("usid"),
                    "destination": match.group("destination"),
                })

    if not rows and sequences_seen:
        warnings.append(
            "Sequence %d was not found in the trace. Sequences present: %s."
            % (sequence_wanted, ", ".join(str(s) for s in sorted(set(sequences_seen)))))

    return experiment, icmp_id, rows


def all_nodes_in_trace(path):
    """Every node name the trace mentions anywhere.

    This is what lets the figure grey out nodes that exist in the laboratory
    and were captured, but that this particular journey did not visit.
    """
    nodes = []
    with open(path, encoding="utf-8", errors="replace") as handle:
        for line in handle:
            stripped = line.strip()
            if not stripped or stripped.startswith("Node "):
                continue
            match = ROW_RE.match(stripped)
            if match:
                node = match.group("node")
                if node not in nodes:
                    nodes.append(node)
    return nodes


# ---------------------------------------------------------------------------
# 4. SPLITTING THE FORWARD AND RETURN JOURNEYS
# ---------------------------------------------------------------------------


def split_journeys(rows):
    """Cut the row list into separate journeys.

    A ping trace holds the request and the reply one after the other. A journey
    is finished once the packet has been decapsulated, that is once it is back
    to its native size at a node other than the one it started at. The next row
    after that begins the next journey.
    """
    if not rows:
        return []

    native_size = rows[0]["size"]
    journeys = []
    current = []

    for row in rows:
        current.append(row)
        finished = (len(current) > 2
                    and row["size"] == native_size
                    and row["node"] != current[0]["node"])
        if finished:
            journeys.append(current)
            current = []

    if current:
        journeys.append(current)
    return journeys


# ---------------------------------------------------------------------------
# 5. WORKING OUT THE ROLE OF EACH STEP
# ---------------------------------------------------------------------------


def classify(journey):
    """Attach a structural role to every row. See the rule in the docstring."""
    steps = []
    native_size = journey[0]["size"]

    for index, row in enumerate(journey):
        if index == 0:
            role = ENTRY
        else:
            previous = journey[index - 1]
            if row["node"] != previous["node"]:
                # The packet has arrived somewhere new.
                role = TRANSIT
            elif row["size"] > previous["size"]:
                role = ENCAP
            elif row["size"] < previous["size"] and row["size"] == native_size:
                role = DECAP
            else:
                # Same node, same size: the node consumed a segment and moved
                # the carrier on.
                role = ENDPOINT

        step = dict(row)
        step["role"] = role
        steps.append(step)

    return steps


# ---------------------------------------------------------------------------
# 6. OPTIONAL: REAL BEHAVIOUR NAMES FROM THE STAGE 3 REPORT
# ---------------------------------------------------------------------------


def read_behaviour_names(path, experiment, warnings):
    """Return {role: name} and the policy name, from a verification report.

    Returns ({}, None) when the report cannot be used, so the caller simply
    falls back to the generic role names.
    """
    try:
        import yaml
    except ImportError:
        warnings.append("PyYAML is not installed, so behaviour names could not "
                        "be read. Generic role names are used instead.")
        return {}, None

    try:
        with open(path, encoding="utf-8") as handle:
            report = yaml.safe_load(handle)
    except (OSError, ValueError) as error:
        warnings.append("Could not read %s (%s). Generic role names are used."
                        % (path, error))
        return {}, None

    experiments = (report or {}).get("experiments") or []
    chosen = None
    for entry in experiments:
        if str(entry.get("experiment")) == str(experiment):
            chosen = entry
            break

    if chosen is None:
        warnings.append("Experiment %s was not found in %s, so generic role "
                        "names are used." % (experiment, os.path.basename(path)))
        return {}, None

    # Map each verified behaviour name onto the role it plays.
    names = {}
    for behaviour in chosen.get("behaviours") or []:
        text = str(behaviour)
        if text.startswith("H.Encaps"):
            names[ENCAP] = text
        elif text.startswith("End.D"):
            names[DECAP] = text
        else:
            names[ENDPOINT] = text

    policy = chosen.get("policy")
    headend = chosen.get("headend")
    return names, (policy, headend)


# ---------------------------------------------------------------------------
# 7. DRAWING
# ---------------------------------------------------------------------------


def plot_execution_path(steps, node_rows, title, subtitle, role_names, output_path):
    """Draw one execution-path figure and save it as a PNG."""

    # Nodes are drawn top to bottom in the order they are first visited, then
    # any capable node that this journey did not touch.
    visited = []
    for step in steps:
        if step["node"] not in visited:
            visited.append(step["node"])
    ordered_nodes = visited + [n for n in node_rows if n not in visited]

    y_of = {node: index for index, node in enumerate(ordered_nodes)}

    # Size the canvas from the amount of data, so a long path stays readable
    # instead of being squeezed into a fixed box.
    width = max(7.0, 1.05 * len(steps) + 3.0)
    height = max(5.0, 0.60 * len(ordered_nodes) + 3.0)
    fig, ax = plt.subplots(figsize=(width, height))

    # Faint alternating bands make it easy to follow a row across the figure.
    for index in range(len(ordered_nodes)):
        if index % 2 == 0:
            ax.axhspan(index - 0.5, index + 0.5, color="#F2F2F2", zorder=0)

    xs = list(range(len(steps)))
    ys = [y_of[step["node"]] for step in steps]

    # The connecting line shows the order of execution.
    ax.plot(xs, ys, color="#1F4E79", linewidth=1.4, zorder=2, alpha=0.85)

    for x, step in zip(xs, steps):
        style = ROLE_STYLE[step["role"]]
        y = y_of[step["node"]]

        ax.plot(x, y, marker=style["marker"], color=style["colour"],
                markersize=8, markeredgecolor="white", markeredgewidth=1.0,
                zorder=3, linestyle="none")

        # Behaviour name above the marker.
        ax.annotate(role_names[step["role"]], (x, y),
                    textcoords="offset points", xytext=(0, 12),
                    ha="center", fontsize=7, fontweight="bold",
                    color=style["colour"], zorder=4)

        # Hop limit and packet size below the marker: the two things that
        # actually change as the packet is processed.
        ax.annotate("HL %d | %d B" % (step["hop_limit"], step["size"]), (x, y),
                    textcoords="offset points", xytext=(0, -17),
                    ha="center", fontsize=6, color="#333333", zorder=4)

    # X axis: the step number, and under it the destination address observed.
    # Addresses are long, so the label font shrinks as the path gets longer to
    # stop neighbouring addresses running into each other.
    tick_size = 6 if len(steps) <= 10 else 5
    ax.set_xticks(xs)
    ax.set_xticklabels(["S%d\n%s" % (i + 1, step["destination"])
                        for i, step in enumerate(steps)], fontsize=tick_size)
    ax.set_xlim(-0.6, len(steps) - 0.4)
    ax.set_xlabel("Execution Step (Destination Address Observed)", fontsize=9)

    # Y axis: nodes. Nodes this journey visited are emphasised.
    ax.set_yticks(range(len(ordered_nodes)))
    ax.set_yticklabels(ordered_nodes, fontsize=8)
    for label in ax.get_yticklabels():
        if label.get_text() in visited:
            label.set_color("#1F4E79")
            label.set_fontweight("bold")
        else:
            label.set_color("#AAAAAA")

    ax.set_ylim(len(ordered_nodes) - 0.5, -0.5)   # first node at the top
    ax.set_ylabel("Nodes (%d of %d observed on this path)"
                  % (len(visited), len(ordered_nodes)), fontsize=9)

    # The title is pushed clear of the legend, which sits just above the axes.
    ax.set_title(title + "\n" + subtitle, fontsize=10, pad=34)
    ax.grid(False)
    for spine in ("top", "right"):
        ax.spines[spine].set_visible(False)

    # Legend: only the roles that actually occur, plus the greyed-node note.
    used_roles = [role for role in LEGEND_ORDER
                  if any(step["role"] == role for step in steps)]
    handles = [Line2D([], [], linestyle="none", marker=ROLE_STYLE[r]["marker"],
                      color=ROLE_STYLE[r]["colour"], markersize=7,
                      label=role_names[r])
               for r in used_roles]
    if len(ordered_nodes) > len(visited):
        handles.append(Line2D([], [], linestyle="none", marker="s",
                              color="#DDDDDD", markersize=7,
                              label="Node observed, not on this path"))
    ax.legend(handles=handles, loc="lower center", bbox_to_anchor=(0.5, 1.0),
              ncol=min(len(handles), 6), frameon=False, fontsize=7)

    fig.tight_layout()
    fig.savefig(output_path, dpi=200, bbox_inches="tight")
    plt.close(fig)
    print("Saved figure: %s" % output_path)


# ---------------------------------------------------------------------------
# 8. PRINTING THE STEPS FOR CHECKING
# ---------------------------------------------------------------------------


def print_steps(steps, role_names, label):
    print("")
    print("Execution steps (%s)" % label)
    print("-" * 82)
    print("%-5s %-12s %-18s %5s %7s  %s"
          % ("Step", "Node", "Behaviour", "HL", "Size B", "Destination"))
    print("-" * 82)
    for index, step in enumerate(steps, start=1):
        print("%-5s %-12s %-18s %5d %7d  %s"
              % ("S%d" % index, step["node"][:12],
                 role_names[step["role"]][:18], step["hop_limit"],
                 step["size"], step["destination"]))
    print("-" * 82)


def safe_name(text):
    """Make a string safe to use inside a filename."""
    return re.sub(r"[^A-Za-z0-9._-]+", "_", str(text)).strip("_") or "path"


# ---------------------------------------------------------------------------
# 9. MAIN PROGRAM
# ---------------------------------------------------------------------------


def main():
    warnings = []

    trace_file = sys.argv[1] if len(sys.argv) > 1 else TRACE_FILE

    # Validation: the trace must exist before anything else is attempted.
    if not os.path.isfile(trace_file):
        print("ERROR: trace file not found: %s" % trace_file)
        print("       Set TRACE_FILE at the top of this script, or pass the "
              "file as an argument.")
        return 1

    experiment, icmp_id, rows = read_trace(trace_file, SEQUENCE, warnings)

    if not rows:
        print("ERROR: no observation rows could be read from %s" % trace_file)
        show_warnings(warnings)
        return 1

    print("Trace: %s" % trace_file)
    print("Experiment: %s | ICMP sequence: %s%s"
          % (experiment or "(not recorded)", SEQUENCE,
             " (ID %s)" % icmp_id if icmp_id else ""))

    # Behaviour names: real ones if a Stage 3 report was supplied.
    role_names = dict(DEFAULT_ROLE_NAME)
    policy_label = experiment or "unknown"

    if VERIFICATION_REPORT and os.path.isfile(VERIFICATION_REPORT):
        names, policy_info = read_behaviour_names(
            VERIFICATION_REPORT, experiment, warnings)
        role_names.update(names)
        if policy_info:
            policy, headend = policy_info
            if policy and headend:
                policy_label = "%s-%s" % (headend, policy)
            elif policy:
                policy_label = str(policy)
    else:
        if VERIFICATION_REPORT:
            warnings.append("Verification report not found: %s" % VERIFICATION_REPORT)
        warnings.append(
            "No verification report was read, so generic role names are shown "
            "(Encapsulation, Endpoint, Decapsulation) rather than the verified "
            "behaviour names such as H.Encaps or End.DX6.")

    # Every node the trace mentions, so unvisited ones can be greyed out.
    node_rows = all_nodes_in_trace(trace_file)

    journeys = split_journeys(rows)
    if not journeys:
        print("ERROR: the rows could not be split into a journey.")
        show_warnings(warnings)
        return 1

    # Choose which journeys to draw.
    wanted = []
    if DIRECTION == "forward":
        wanted = [("forward", journeys[0])]
    elif DIRECTION == "return":
        if len(journeys) > 1:
            wanted = [("return", journeys[1])]
        else:
            print("ERROR: the trace contains only one journey, so there is no "
                  "return path to draw.")
            show_warnings(warnings)
            return 1
    else:
        labels = ["forward", "return"]
        for index, journey in enumerate(journeys[:2]):
            wanted.append((labels[index], journey))

    for label, journey in wanted:
        steps = classify(journey)
        print_steps(steps, role_names, label)

        title = "SRv6 Network Programming Execution Path — %s" % policy_label
        subtitle = "%s journey to %s  (ICMP ID %s, Sequence %d)" % (
            label, steps[-1]["destination"],
            icmp_id or "not recorded", SEQUENCE)

        filename = "%s_%s_%s.png" % (OUTPUT_PREFIX,
                                     safe_name(experiment or "trace"),
                                     safe_name(label))
        plot_execution_path(steps, node_rows, title, subtitle, role_names,
                            os.path.join(OUTPUT_DIR, filename))

    show_warnings(warnings)
    return 0


def show_warnings(warnings):
    """Print all collected warnings together at the end."""
    if not warnings:
        return
    print("")
    print("Warnings (%d):" % len(warnings))
    for message in warnings:
        print("  - %s" % message)


if __name__ == "__main__":
    sys.exit(main())
