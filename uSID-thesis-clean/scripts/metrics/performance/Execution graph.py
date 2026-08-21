#!/usr/bin/env python3
"""Execution-path figures drawn from the Stage 3 Verification Report.

Stage 3 has already reconstructed, verified and attributed the journey: which
node executed which behaviour, the address the packet carried into and out of
each of them, and the capture point that witnessed it. This script only draws
that result. It derives nothing about the path itself, and it never overrides a
Stage 3 verdict - a FAIL is drawn as a FAIL.

One figure per declared experiment is written to ./execution/.
"""

import re
import sys
import math
from pathlib import Path

import matplotlib
import yaml

# Non-interactive backend for headless lab hosts.
# This line must stay BEFORE we import pyplot, otherwise matplotlib may pick
# a different backend and fail on a machine with no screen.
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.lines import Line2D
from matplotlib.transforms import ScaledTranslation

# ==========================================
# 1. Configuration
# ==========================================
# Input and output locations are anchored to this script, so the tool behaves
# identically regardless of the directory it is launched from.
SCRIPT_DIR = Path(__file__).resolve().parent
STAGE3_REPORT = SCRIPT_DIR.parent.parent / "verification" / "verification_report.yaml"
OUTPUT_DIR = SCRIPT_DIR / "execution"

# Step classes and their presentation. Every step except the synthesised entry
# corresponds to one behaviour execution, styled by the role Stage 3 assigned
# it, so an H.Encaps at an edge reads differently from a uA in the core.
ENTRY = "entry"
ENCAP = "encap"
TRANSIT = "transit"
DECAP = "decap"
OTHER = "other"

ROLE_STYLE = {
    ENTRY:   ("#444444", "o"),
    ENCAP:   ("#1F4E79", "s"),
    TRANSIT: ("#C55A11", "D"),
    DECAP:   ("#548235", "^"),
    OTHER:   ("#7F7F7F", "o"),
}

# A Stage 3 status is drawn on the marker edge, not in place of the marker: the
# behaviour that executed and the verdict on it are two separate readings.
STATUS_EDGE = {
    "PASS": ("white", 1.2),
    "FAIL": ("#C00000", 2.4),
    "INCOMPLETE": ("#BF8F00", 2.4),
}

# How a node's axis row is shaded, by the part it played in this experiment.
EXECUTING = "executing"
CARRIED = "carried"
QUIET = "quiet"
ABSENT = "absent"

ROW_STYLE = {
    EXECUTING: (None,      "#1F4E79", "bold"),
    CARRIED:   ("#EAF0F7", "#7F7F7F", "normal"),
    QUIET:     ("#F2F2F2", "#AAAAAA", "normal"),
    ABSENT:    ("#FAFAFA", "#BBBBBB", "normal"),
}

ROW_LEGEND = {
    CARRIED: "Carried the packet, executed no SID",
    QUIET:   "Instrumented, no packets of this flow",
    ABSENT:  "SRv6-capable, not instrumented here",
}

# The axis carries the SRv6-capable nodes only, laid out in the lab's physical
# order rather than by name or by the order a given journey met them: the
# ingress edge and the inspection node in front of it, the numbered core, then
# the firewall guarding the egress edge. Every figure therefore uses the same
# vertical scale, so two experiments can be compared row for row. Which nodes
# are capable is read from the plan; this only fixes the order they appear in.
# Built step by step below instead of in one packed line, so it is easy to read.
AXIS_ORDER = ["edge1", "ids1"]
for core_number in range(1, 10):
    AXIS_ORDER.append("R" + str(core_number))
AXIS_ORDER.append("firewall")
AXIS_ORDER.append("edge4")


# ==========================================
# 2. Reading the Stage 3 Report
# ==========================================
def load_report(path):
    """The Verification Report as a plain document."""
    with open(path, "r", encoding="utf-8") as f:
        report = yaml.safe_load(f)

    if not isinstance(report, dict) or "experiments" not in report:
        raise ValueError(str(path) + " is not a Stage 3 Verification Report")
    return report


def load_srv6_nodes(report, report_path):
    """The SRv6-capable nodes of the lab, from the Stage 1 plan.

    The report records the plan it verified against as a repo-relative path, so
    the inventory is reached by following Stage 3's own pointer rather than by
    guessing a location. A router is capable when the plan says so - hosts,
    bridges and CE routers never appear here. Returns an empty set when the plan
    cannot be read; the axis then falls back to the nodes the report mentions.
    """
    header = report.get("verification_report") or {}
    inputs = header.get("inputs") or {}
    declared = inputs.get("observation_plan")
    if not declared:
        return set()

    # The path is relative to the repository root, which is some ancestor of the
    # report. Walk up until one of them resolves. We use a simple "found" flag
    # instead of a for/else block, which is easier to follow.
    plan_path = None
    found_plan = False
    for ancestor in report_path.parents:
        possible_path = ancestor / declared
        if possible_path.is_file():
            plan_path = possible_path
            found_plan = True
            break

    if not found_plan:
        return set()

    try:
        with open(plan_path, "r", encoding="utf-8") as f:
            plan = yaml.safe_load(f)
        routers = plan["environment"]["routing"]["routers"]
    except (OSError, yaml.YAMLError, KeyError, TypeError):
        return set()

    if not isinstance(routers, dict):
        return set()

    # Collect the router names that are marked as srv6-capable.
    capable_nodes = set()
    for name in routers:
        entry = routers[name] or {}
        if entry.get("srv6"):
            capable_nodes.add(name)
    return capable_nodes


def rule_evidence(experiment, rule):
    """The evidence block a named verification rule recorded, or {}.

    A rule that reached INCOMPLETE may have no evidence key at all, so every
    read of the report goes through here rather than indexing directly.
    """
    verification = experiment.get("verification") or {}
    block = verification.get(rule) or {}
    evidence = block.get("evidence")
    if isinstance(evidence, dict):
        return evidence
    return {}


def observed_address(execution, direction):
    """The address and capture points on one side of a behaviour execution."""
    side = execution.get(direction) or {}
    points = side.get("at") or []
    return side.get("address"), list(points)


def node_of(point):
    """The node half of a 'node:interface' capture point."""
    text = str(point)
    parts = text.split(":")
    return parts[0]


def natural_key(name):
    """Sorts R2 before R10, and letters before digits within a name."""
    pieces = re.split(r"(\d+)", name)
    key = []
    for part in pieces:
        if part.isdigit():
            key.append(int(part))
        else:
            key.append(part)
    return key


# ==========================================
# 3. Building the Execution Path
# ==========================================
def classify_role(execution):
    """Maps the role Stage 3 recorded onto a drawing style."""
    role = execution.get("role") or ""
    role = role.lower()
    if role in (ENCAP, TRANSIT, DECAP):
        return role
    return OTHER


def build_steps(experiment):
    """One step per behaviour execution, preceded by the packet's entry.

    Each step carries the address the packet was observed leaving with, which
    is also the address the next step was observed receiving - Stage 3 has
    already checked that those two agree. The entry step is the exception: it
    carries the address arriving at the first executing node, so the figure
    opens on the native packet before any policy was imposed.
    """
    execution_evidence = rule_evidence(experiment, "behaviour_execution")
    executions = execution_evidence.get("executions") or []
    if not executions:
        return []

    # Packet counts per carrier address, so each step can state how much
    # evidence stands behind it.
    packets_for = {}
    address_evidence = rule_evidence(experiment, "destination_address")
    carrier_addresses = address_evidence.get("carrier_addresses") or []
    for carrier in carrier_addresses:
        address = carrier.get("address")
        if address is not None:
            packets_for[address] = carrier.get("packets")

    steps = []

    # The synthetic entry step: the address arriving at the first node.
    entry_address, entry_points = observed_address(executions[0], "observed_in")
    if entry_address is not None:
        entry_step = {
            "node": executions[0].get("node"),
            "role": ENTRY,
            "label": "Packet Entry",
            "sid": None,
            "address": entry_address,
            "points": entry_points,
            "packets": packets_for.get(entry_address),
            "status": "PASS",
            "spec": None,
        }
        steps.append(entry_step)

    # One step per behaviour execution.
    for execution in executions:
        address, points = observed_address(execution, "observed_out")

        # A carrier is often seen at several points on a node, because the
        # return leg reuses the same links. The interface the behaviour was
        # bound to is the one it actually forwarded onto, so prefer it and
        # keep the raw observation list only when there is no bound adjacency.
        adjacency = execution.get("bound_adjacency")
        if adjacency:
            if execution.get("bound_adjacency_observed"):
                points = [adjacency]
            else:
                points = [adjacency + " (not observed)"]

        specification = execution.get("specification")
        section = execution.get("section")
        if specification and section:
            spec = specification + " \u00a7" + str(section)
        else:
            spec = specification

        status = execution.get("status") or "INCOMPLETE"
        label = execution.get("behaviour") or "unnamed behaviour"

        step = {
            "node": execution.get("node"),
            "role": classify_role(execution),
            "label": label,
            "sid": execution.get("sid"),
            "address": address,
            "points": points,
            "packets": packets_for.get(address),
            "status": status,
            "spec": spec,
        }
        steps.append(step)

    return steps


def note_point(point, packets, seen, carried):
    """Record one capture point: it was seen, and maybe it carried packets.

    Pulled out into its own function (instead of a function defined inside
    another function) so it is easy to read. 'seen' and 'carried' are sets
    passed in and updated in place.
    """
    node = node_of(point)
    seen.add(node)
    if packets:
        carried.add(node)


def instrumented_nodes(experiment):
    """Every node Stage 1 instrumented, split by whether traffic reached it.

    A declared point that recorded no packets is still part of the experiment -
    an ECMP branch not taken is a result, not an omission - so it keeps its row
    on the axis and is simply shaded as quiet.
    """
    coverage = rule_evidence(experiment, "observation_coverage")

    seen = set()
    carried = set()

    mandatory_points = coverage.get("mandatory") or []
    for entry in mandatory_points:
        note_point(entry.get("point", ""), entry.get("packets"), seen, carried)

    ecmp_groups = coverage.get("ecmp_alternatives") or []
    for group in ecmp_groups:
        branches = group.get("branches") or []
        for branch in branches:
            branch_points = branch.get("points") or []
            for point in branch_points:
                note_point(point, branch.get("packets"), seen, carried)

    empty_points = coverage.get("points_without_evidence") or []
    for entry in empty_points:
        note_point(entry.get("point", ""), 0, seen, carried)

    # Underlay hops are recorded on the path rule, not the coverage rule, and
    # a leg is only reported once its packets were seen crossing it.
    path_evidence = rule_evidence(experiment, "path")
    transitions = path_evidence.get("transitions") or []
    for transition in transitions:
        underlay_points = transition.get("underlay_points") or []
        for point in underlay_points:
            note_point(point, 1, seen, carried)

    seen.discard("")
    return seen, carried


def unique_in_order(values):
    """Return the values with duplicates removed, keeping the first order seen.

    A small helper used instead of OrderedDict.fromkeys, which does the same
    thing but is less obvious to a beginner reader.
    """
    result = []
    for value in values:
        if value not in result:
            result.append(value)
    return result


def node_rows(experiment, steps, srv6_nodes):
    """The vertical axis: the SRv6-capable nodes, in the lab's physical order.

    The axis is the same for every experiment, so a forward journey descends it
    and a return journey climbs it. Nodes that are not SRv6-capable - hosts,
    bridges, CE routers - are left off entirely, whether or not Stage 2
    instrumented them.
    """
    step_nodes = []
    for step in steps:
        step_nodes.append(step["node"])
    executing = unique_in_order(step_nodes)

    seen, carried = instrumented_nodes(experiment)

    # Without the plan the capable set is unknown, so fall back to the nodes the
    # report itself mentions. Either way a node that executed a SID is capable
    # by demonstration and is never dropped from the axis.
    if srv6_nodes:
        eligible = set(srv6_nodes)
    else:
        eligible = seen | set(executing)
    eligible.update(executing)

    # First place the known nodes in the fixed physical order, then append any
    # remaining eligible nodes sorted in a natural (R2 before R10) order.
    order = []
    for node in AXIS_ORDER:
        if node in eligible:
            order.append(node)

    leftover = eligible.difference(order)
    leftover_sorted = sorted(leftover, key=natural_key)
    for node in leftover_sorted:
        order.append(node)

    # Decide how each row is shaded, based on what the node did.
    kinds = {}
    for node in order:
        if node in executing:
            kinds[node] = EXECUTING
        elif node in carried:
            kinds[node] = CARRIED
        elif node in seen:
            kinds[node] = QUIET
        else:
            kinds[node] = ABSENT

    return order, kinds


# ==========================================
# 4. Figure Generation
# ==========================================
def subtitle_for(experiment, steps):
    """The line under the title: what was sent, and how Stage 3 judged it."""
    completeness = rule_evidence(experiment, "evidence_completeness")
    traffic = completeness.get("traffic") or {}
    source = traffic.get("source")
    destination = traffic.get("destination")

    parts = []
    policy = experiment.get("policy")
    headend = experiment.get("headend")
    if policy and headend:
        parts.append(policy + " policy from " + headend)
    if source and destination:
        parts.append(source + " \u2192 " + destination)
    if steps and steps[0]["address"]:
        # Encapsulation preserves the inner destination, so stating it once is
        # enough: the x axis already carries the address at every step.
        parts.append("inner destination " + steps[0]["address"])

    verdict = experiment.get("status", "UNKNOWN")
    parts.append("Stage 3 verdict: " + verdict)

    coverage = rule_evidence(experiment, "observation_coverage")
    groups = coverage.get("ecmp_alternatives") or []
    if groups:
        parts.append(str(len(groups)) + " ECMP group(s) declared")

    return "  \u00b7  ".join(parts)


def offset_below_axes(ax, fig, points):
    """A transform that sits a given number of points below the axes bottom.

    Pulled out of the plotting function so it is a normal top-level function
    that takes everything it needs as arguments, instead of a function defined
    inside another function.
    """
    shift = ScaledTranslation(0, -points / 72, fig.dpi_scale_trans)
    return ax.transAxes + shift


def plot_execution_path(experiment, steps, srv6_nodes, provenance, output_path):
    """Renders one experiment as a node/step execution-path diagram."""
    nodes, kinds = node_rows(experiment, steps, srv6_nodes)

    # Map each node name to its row number on the axis.
    node_index = {}
    for i in range(len(nodes)):
        node_index[nodes[i]] = i

    # The x position of each step, and the row (y) its node sits on.
    x_vals = []
    for i in range(len(steps)):
        x_vals.append(i)

    y_vals = []
    for step in steps:
        y_vals.append(node_index[step["node"]])

    # The height covers the rows plus the two margin rows, then the fixed space
    # the title, tick labels and axis title take whatever the node count is.
    fig_width = max(9.0, 2.15 * len(steps))
    fig_height = max(6.5, 0.5 * (len(nodes) + 2.5) + 3.2)
    fig, ax = plt.subplots(figsize=(fig_width, fig_height))
    fig.patch.set_facecolor("white")
    ax.set_facecolor("white")

    ax.set_axisbelow(True)
    ax.grid(True, linestyle="--", linewidth=0.6, color="#CCCCCC", alpha=0.8)

    # Shade the rows the journey did not execute on, so the nodes that were
    # instrumented but stayed passive remain visible without competing.
    for node in node_index:
        index = node_index[node]
        shade = ROW_STYLE[kinds[node]][0]
        if shade:
            ax.axhspan(index - 0.5, index + 0.5, color=shade, zorder=0)

    # The path itself, then one marker per step coloured by behaviour.
    ax.plot(x_vals, y_vals, linestyle="-", linewidth=2.0, color="#1F4E79", zorder=2)

    # One marker per step. We loop by index so we can read x, y and the step
    # together without zipping three lists at once.
    for i in range(len(steps)):
        x = x_vals[i]
        y = y_vals[i]
        step = steps[i]

        colour, marker = ROLE_STYLE[step["role"]]
        edge_colour, edge_width = STATUS_EDGE.get(step["status"], STATUS_EDGE["INCOMPLETE"])
        ax.plot(x, y, marker=marker, markersize=11, color=colour,
                markeredgecolor=edge_colour, markeredgewidth=edge_width, zorder=3)

        # Behaviour above the marker, evidence below it. Point offsets keep both
        # readable no matter where the node sits on the inverted axis, and the
        # opaque backing keeps them legible where the path line runs behind.
        backing = dict(boxstyle="round,pad=0.18", facecolor="white",
                       edgecolor="none", alpha=0.85)

        ax.annotate(step["label"], (x, y),
                    textcoords="offset points", xytext=(0, 27),
                    ha="center", va="bottom", fontsize=9, fontweight="bold",
                    color=colour, bbox=backing, zorder=4)

        detail = step["sid"] or step["spec"]
        if detail:
            ax.annotate(detail, (x, y),
                        textcoords="offset points", xytext=(0, 15),
                        ha="center", va="bottom", fontsize=7, color="#666666",
                        bbox=backing, zorder=4)

        if step["points"]:
            joined_points = ", ".join(step["points"])
            ax.annotate(joined_points, (x, y),
                        textcoords="offset points", xytext=(0, -15),
                        ha="center", va="top", fontsize=7.5, color="#444444",
                        bbox=backing, zorder=4)

        if step["packets"]:
            packet_text = str(step["packets"]) + " pkt"
            ax.annotate(packet_text, (x, y),
                        textcoords="offset points", xytext=(0, -26),
                        ha="center", va="top", fontsize=7.5, color="#888888",
                        bbox=backing, zorder=4)

    # Destination address carried at each step, written horizontally.
    ax.set_xticks(x_vals)
    x_labels = []
    for i in range(len(steps)):
        step = steps[i]
        address = step["address"] or "not observed"
        x_labels.append("S" + str(i + 1) + "\n" + address)
    ax.set_xticklabels(x_labels, fontsize=8, rotation=0)
    ax.set_xlim(-0.6, len(steps) - 0.4)

    ax.set_yticks(range(len(nodes)))
    ax.set_yticklabels(nodes, fontsize=11)
    for label in ax.get_yticklabels():
        node_name = label.get_text()
        kind = kinds.get(node_name, QUIET)
        colour = ROW_STYLE[kind][1]
        weight = ROW_STYLE[kind][2]
        label.set_color(colour)
        label.set_fontweight(weight)

    # Inverted limits run the axis ingress to egress. A step on the first or
    # last row still writes a behaviour above it and two lines of evidence
    # below, so the margins are a little over one row deep at each end to keep
    # that stack inside the frame rather than across the spine.
    ax.set_ylim(len(nodes) + 0.25, -1.25)

    # Count how many nodes actually executed a SID, for the y axis label.
    executing_count = 0
    for node in kinds:
        if kinds[node] == EXECUTING:
            executing_count += 1

    ax.set_xlabel("Execution Step (Destination Address Observed on the Wire)",
                  fontsize=11, labelpad=10)
    ax.set_ylabel("SRv6-Capable Nodes (" + str(executing_count) + " of "
                  + str(len(nodes)) + " executed a SID)",
                  fontsize=11, labelpad=10)

    title_line = ("SRv6 Network Programming Execution Path — "
                  + str(experiment.get("experiment")))
    subtitle_line = subtitle_for(experiment, steps)
    ax.set_title(title_line + "\n" + subtitle_line, fontsize=13, pad=18)

    # Recessive frame formatting for academic style.
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color("#444444")

    # Legend limited to what this path actually shows.
    handles = []

    # One legend entry per distinct behaviour label, in the order first seen.
    label_to_role = {}
    label_order = []
    for step in steps:
        label = step["label"]
        if label not in label_to_role:
            label_to_role[label] = step["role"]
            label_order.append(label)

    for label in label_order:
        role = label_to_role[label]
        colour, marker = ROLE_STYLE[role]
        handle = Line2D([], [], color=colour, marker=marker, linestyle="none",
                        markersize=9, markeredgecolor="white", label=label)
        handles.append(handle)

    kind_values = list(kinds.values())
    for kind in ROW_LEGEND:
        text = ROW_LEGEND[kind]
        if kind in kind_values:
            handle = Line2D([], [], color=ROW_STYLE[kind][0], marker="s",
                            linestyle="none", markersize=9,
                            markeredgecolor="#CCCCCC", label=text)
            handles.append(handle)

    for status in ("FAIL", "INCOMPLETE"):
        status_present = False
        for step in steps:
            if step["status"] == status:
                status_present = True
                break
        if status_present:
            handle = Line2D([], [], color="white", marker="o", linestyle="none",
                            markersize=9, markeredgecolor=STATUS_EDGE[status][0],
                            markeredgewidth=2.4, label="Stage 3: " + status)
            handles.append(handle)

    # Placed under the axis rather than inside it: the plot area belongs to the
    # step annotations, and "best" collides with them once a path grows. The
    # anchor is offset in points, not in axes fractions, so the gap clearing
    # the tick labels and axis title stays the same on a short figure as on a
    # tall one.
    columns = min(len(handles), 4)
    ax.legend(handles=handles, loc="upper center", bbox_to_anchor=(0.5, 0.0),
              bbox_transform=offset_below_axes(ax, fig, 70), fontsize=9,
              frameon=True, edgecolor="#CCCCCC", ncol=columns)

    # One line of provenance under the legend, however many rows it took.
    # math.ceil does the "round up" the original did with the -(-a // b) trick.
    if columns > 0:
        rows = math.ceil(len(handles) / columns)
    else:
        rows = 0
    ax.text(0.0, 0.0, provenance,
            transform=offset_below_axes(ax, fig, 88 + 21 * rows),
            ha="left", va="top", fontsize=6.5, color="#999999")

    fig.tight_layout()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(output_path, dpi=600, bbox_inches="tight")
    plt.close(fig)


# ==========================================
# 5. Main Execution
# ==========================================
def provenance_line(report, report_path):
    """A one-line trail from the figure back to the evidence behind it."""
    header = report.get("verification_report") or {}
    inputs = header.get("inputs") or {}
    generated = header.get("generated", "unknown")
    evidence_package = inputs.get("evidence_package", "evidence package")
    observation_plan = inputs.get("observation_plan", "observation plan")

    line = ("Drawn from " + report_path.name + " (generated " + str(generated) + ") "
            + "\u2190 " + str(evidence_package) + " "
            + "\u2190 " + str(observation_plan))
    return line


def process_report(report, report_path, srv6_nodes, output_dir):
    """Generates one figure per experiment in the Verification Report."""
    provenance = provenance_line(report, report_path)
    written = 0

    experiments = report.get("experiments") or []
    for experiment in experiments:
        experiment_id = experiment.get("experiment")
        if not experiment_id:
            experiment_id = "experiment" + str(written + 1)

        steps = build_steps(experiment)

        if len(steps) < 2:
            print("  -> " + str(experiment_id)
                  + ": no behaviour executions recorded, skipped.")
            continue

        output_path = output_dir / (str(experiment_id) + "_execution_path.png")
        plot_execution_path(experiment, steps, srv6_nodes, provenance, output_path)

        # Count the distinct nodes touched by this path.
        node_set = set()
        for step in steps:
            node_set.add(step["node"])
        node_count = len(node_set)

        # The distinct verdicts, in the order they first appear.
        verdicts = []
        for step in steps:
            if step["status"] not in verdicts:
                verdicts.append(step["status"])
        verdict_text = "/".join(verdicts)

        print("  -> " + str(experiment_id) + ": " + str(len(steps))
              + " steps across " + str(node_count) + " node(s), "
              + verdict_text + " -> " + output_path.name)
        written += 1

    return written


def main(argv):
    if len(argv) > 1:
        report_path = Path(argv[1]).resolve()
    else:
        report_path = STAGE3_REPORT

    if not report_path.is_file():
        print("Error: Stage 3 report not found: " + str(report_path) + "\n"
              "Run scripts/verification/verifier.py first.", file=sys.stderr)
        return 1

    try:
        report = load_report(report_path)
    except (OSError, yaml.YAMLError, ValueError) as exc:
        print("Error reading " + str(report_path) + ": " + str(exc), file=sys.stderr)
        return 1

    srv6_nodes = load_srv6_nodes(report, report_path)

    summary = report.get("summary") or {}
    print("Stage 3 report      : " + str(report_path))
    print("Experiments         : " + str(summary.get("experiments", "unknown")))
    print("Overall verdict     : " + str(summary.get("status", "unknown")))

    if srv6_nodes:
        print("SRv6-capable nodes  : " + str(len(srv6_nodes)))
    else:
        print("Warning: the observation plan named by the report could not be "
              "read; the axis will show only the nodes the report mentions.",
              file=sys.stderr)

    print("\nDrawing execution paths")
    try:
        total = process_report(report, report_path, srv6_nodes, OUTPUT_DIR)
    except OSError as exc:
        print("Error writing figures: " + str(exc), file=sys.stderr)
        return 1

    if not total:
        print("\nError: no execution paths could be drawn.", file=sys.stderr)
        return 1

    print("\n" + str(total) + " figure(s) written to " + str(OUTPUT_DIR) + ".")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))