#!/usr/bin/env python3
import csv
import ipaddress
import json
import sys
from collections import OrderedDict, defaultdict, deque
from pathlib import Path

import matplotlib

# Non-interactive backend for headless lab hosts
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.lines import Line2D

# ==========================================
# 1. Configuration
# ==========================================
# Input and output locations are anchored to this script, so the tool behaves
# identically regardless of the directory it is launched from.
SCRIPT_DIR = Path(__file__).resolve().parent
INPUT_DIR = SCRIPT_DIR / "outputs"
OUTPUT_DIR = SCRIPT_DIR / "execution"
COLLECTED_DIR = SCRIPT_DIR.parent / "phase1" / "collected"

# Locally significant uSID block prefix used by the lab (fcbb:3000::/32).
USID_MARKER = "fcbb:"

# Behaviour classes and their presentation
ENTRY, ENCAP, SHIFT, TRANSIT, DECAP = "ENTRY", "ENCAP", "SHIFT", "TRANSIT", "DECAP"

BEHAVIOUR_STYLE = {
    ENTRY:   ("Packet Entry",  "#444444", "o"),
    ENCAP:   ("H.Encaps.Red",  "#1F4E79", "s"),
    SHIFT:   ("uN",            "#C55A11", "D"),
    TRANSIT: ("Transit",       "#7F7F7F", "o"),
    DECAP:   ("Decapsulation", "#548235", "^"),
}


# ==========================================
# 2. SRv6 Node Inventory (Phase 1 collected configuration)
# ==========================================
def read_json(path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def srv6_node_order():
    """Every SRv6-capable node, ordered by topology from the ingress edge.

    The axis order is a breadth-first walk of the SRv6 underlay so the node
    list runs ingress to egress instead of alphabetically. Returns an empty
    list when the collected inventory is unavailable.
    """
    try:
        routers = read_json(COLLECTED_DIR / "routers.json")
        topology = read_json(COLLECTED_DIR / "topology.json")
    except (OSError, json.JSONDecodeError):
        return []

    capable = {name for name, cfg in routers.items() if cfg.get("srv6")}
    if not capable:
        return []

    # Adjacency restricted to links between two SRv6-capable nodes
    neighbours = defaultdict(set)
    for link in topology.get("links", []):
        try:
            left, right = (endpoint.split(":")[0] for endpoint in link)
        except ValueError:
            continue
        if left in capable and right in capable:
            neighbours[left].add(right)
            neighbours[right].add(left)

    # Start from the least connected node (an edge of the underlay) so the
    # walk runs across the network rather than out from its core.
    root = min(capable, key=lambda name: (len(neighbours[name]), name))

    order, seen = [], {root}
    queue = deque([root])
    while queue:
        node = queue.popleft()
        order.append(node)
        for neighbour in sorted(neighbours[node]):
            if neighbour not in seen:
                seen.add(neighbour)
                queue.append(neighbour)

    # Anything the walk could not reach still belongs on the axis
    order.extend(sorted(capable - seen))
    return order


def load_localsid_table():
    """Returns [(network, node, behaviour)] for every configured local SID."""
    try:
        localsids = read_json(COLLECTED_DIR / "localsids.json")
    except (OSError, json.JSONDecodeError):
        return []

    table = []
    for node, entry in localsids.items():
        for localsid in entry.get("localsids", []):
            try:
                network = ipaddress.ip_network(localsid["sid"], strict=False)
            except (KeyError, ValueError):
                continue
            table.append((network, node, localsid.get("behavior", "")))

    # Longest prefix first, so a /128 End.DX6 wins over the node's /48 uN
    table.sort(key=lambda item: item[0].prefixlen, reverse=True)
    return table


def lookup_behaviour(localsid_table, node, address):
    """Names the local SID behaviour the node applied to this destination."""
    try:
        target = ipaddress.ip_address(address)
    except ValueError:
        return None

    for network, sid_node, behaviour in localsid_table:
        if sid_node == node and target in network:
            return behaviour or None
    return None


# ==========================================
# 3. Observation Parsing
# ==========================================
def hextets(address):
    """Returns the explicit hextets of an IPv6 address (before the '::')."""
    return [block for block in address.split("::")[0].split(":") if block]


def load_observations(csv_path):
    """Reads one *_raw.csv and groups the hops by (ICMP ID, ICMP sequence)."""
    grouped = defaultdict(list)

    with open(csv_path, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            if row.get("parse_ok") != "True":
                continue
            try:
                hop = {
                    "node": row["node"],
                    "interface": row["interface"],
                    "timestamp": float(row["timestamp"]),
                    "size": int(row["frame_bytes"]),
                    "src": row["ipv6_src"],
                    "dst": row["ipv6_dst"],
                    "hop_limit": row["hop_limit"],
                    "srh": row["srh_present"].strip().lower() == "yes",
                    "seg_left": row["segments_left"],
                    "icmp_id": row["icmp_id"],
                    "icmp_seq": int(row["icmp_seq"]),
                }
            except (KeyError, ValueError):
                continue
            grouped[(hop["icmp_id"], hop["icmp_seq"])].append(hop)

    # Chronological order reconstructs the end-to-end hop sequence
    for hops in grouped.values():
        hops.sort(key=lambda hop: hop["timestamp"])

    return grouped


def extract_forward_leg(hops):
    """Returns the Echo Request leg only, dropping the Echo Reply that follows.

    The request ends on the first packet observed without an SRH after the
    policy has been imposed, i.e. the decapsulated packet handed to the
    destination host.
    """
    leg = []
    encapsulated = False

    for hop in hops:
        leg.append(hop)
        if hop["srh"]:
            encapsulated = True
        elif encapsulated:
            break

    return leg


def classify(leg, localsid_table):
    """Labels every observation in the leg with the SRv6 behaviour it shows."""
    steps = []

    for index, hop in enumerate(leg):
        previous = leg[index - 1] if index else None

        if previous is None:
            behaviour = ENTRY
        elif not previous["srh"] and hop["srh"]:
            behaviour = ENCAP
        elif previous["srh"] and not hop["srh"]:
            behaviour = DECAP
        elif len(hextets(hop["dst"])) < len(hextets(previous["dst"])):
            behaviour = SHIFT
        else:
            behaviour = TRANSIT

        label = BEHAVIOUR_STYLE[behaviour][0]
        if behaviour in (SHIFT, DECAP):
            # The node matched the destination the packet carried on arrival,
            # so the local SID lookup uses the previous step's address.
            configured = lookup_behaviour(localsid_table, hop["node"],
                                          previous["dst"])
            if configured:
                label = configured

        steps.append(dict(hop, behaviour=behaviour, label=label))

    return steps


# ==========================================
# 3. Figure Generation
# ==========================================
def plot_execution_path(steps, journey_id, icmp_id, srv6_nodes, output_path):
    """Renders one flow as a node/step execution path diagram.

    The vertical axis carries every SRv6-capable node in the lab, not only the
    ones the policy traversed, so untouched capable nodes remain visible.
    """
    traversed = list(OrderedDict.fromkeys(step["node"] for step in steps))
    # Observed nodes missing from the inventory are still worth an axis row
    nodes = list(srv6_nodes) + [n for n in traversed if n not in srv6_nodes]
    node_index = {node: i for i, node in enumerate(nodes)}

    x_vals = list(range(len(steps)))
    y_vals = [node_index[step["node"]] for step in steps]

    fig, ax = plt.subplots(figsize=(max(9.0, 1.7 * len(steps)),
                                    max(6.0, 0.55 * len(nodes) + 2.4)))
    fig.patch.set_facecolor("white")
    ax.set_facecolor("white")

    ax.set_axisbelow(True)
    ax.grid(True, linestyle="--", linewidth=0.6, color="#CCCCCC", alpha=0.8)

    # Shade the SRv6-capable nodes that produced no observation for this flow.
    # A node may still forward the packet transparently: only nodes carrying a
    # capture point, or matching a local SID, appear on the path.
    for node, index in node_index.items():
        if node not in traversed:
            ax.axhspan(index - 0.5, index + 0.5, color="#F2F2F2", zorder=0)

    # The path itself, then one marker per step coloured by behaviour
    ax.plot(x_vals, y_vals, linestyle="-", linewidth=2.0, color="#1F4E79", zorder=2)

    for x, y, step in zip(x_vals, y_vals, steps):
        _, colour, marker = BEHAVIOUR_STYLE[step["behaviour"]]
        ax.plot(x, y, marker=marker, markersize=11, color=colour,
                markeredgecolor="white", markeredgewidth=1.2, zorder=3)

        # Behaviour above the marker, packet state below it. Point offsets keep
        # both readable no matter where the node sits on the inverted axis.
        ax.annotate(step["label"], (x, y),
                    textcoords="offset points", xytext=(0, 13),
                    ha="center", va="bottom", fontsize=9, fontweight="bold",
                    color=colour)

        hop_limit = step["hop_limit"] or "-"
        ax.annotate(f"HL {hop_limit} | {step['size']} B", (x, y),
                    textcoords="offset points", xytext=(0, -15),
                    ha="center", va="top", fontsize=8, color="#444444")

    # Destination address carried at each step, written horizontally
    ax.set_xticks(x_vals)
    ax.set_xticklabels([f"S{i + 1}\n{step['dst']}" for i, step in enumerate(steps)],
                       fontsize=8, rotation=0)
    ax.set_xlim(-0.6, len(steps) - 0.4)

    ax.set_yticks(range(len(nodes)))
    ax.set_yticklabels(nodes, fontsize=11)
    # Traversed nodes carry the path; the rest stay recessive
    for label in ax.get_yticklabels():
        if label.get_text() in traversed:
            label.set_fontweight("bold")
            label.set_color("#1F4E79")
        else:
            label.set_color("#999999")
    # Inverted limits show the progression descending, with room for the labels
    ax.set_ylim(len(nodes) - 0.4, -0.7)

    ax.set_xlabel("Execution Step (Destination Address Observed)",
                  fontsize=11, labelpad=10)
    ax.set_ylabel(f"SRv6-Capable Nodes ({len(traversed)} of {len(nodes)} "
                  "observed)", fontsize=11, labelpad=10)
    ax.set_title(
        f"SRv6 Network Programming Execution Path — {journey_id}\n"
        f"{steps[0]['src']} to {steps[0]['dst']}  (ICMP ID {icmp_id}, "
        f"Sequence {steps[0]['icmp_seq']})",
        fontsize=13, pad=16)

    # Recessive frame formatting for academic style
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color("#444444")

    # Legend limited to the behaviours actually observed on this path
    observed = OrderedDict((step["label"], step["behaviour"]) for step in steps)
    handles = [
        Line2D([], [], color=BEHAVIOUR_STYLE[behaviour][1],
               marker=BEHAVIOUR_STYLE[behaviour][2], linestyle="none",
               markersize=9, markeredgecolor="white", label=label)
        for label, behaviour in observed.items()
    ]
    handles.append(Line2D([], [], color="#F2F2F2", marker="s", linestyle="none",
                          markersize=9, markeredgecolor="#CCCCCC",
                          label="Capable node, not observed"))
    ax.legend(handles=handles, loc="best", fontsize=9, frameon=True,
              edgecolor="#CCCCCC", ncol=len(handles))

    fig.tight_layout()
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    fig.savefig(output_path, dpi=600, bbox_inches="tight")
    plt.close(fig)


# ==========================================
# 4. Main Execution
# ==========================================
def process_csv(csv_path, srv6_nodes, localsid_table):
    """Generates one figure per ICMP flow found in a single observation file."""
    journey_id = csv_path.name.replace("_raw.csv", "")
    grouped = load_observations(csv_path)

    if not grouped:
        print(f"  -> No parsable observations in {csv_path.name}.")
        return 0

    # One figure per flow, using its first captured sequence
    first_sequence = {}
    for icmp_id, icmp_seq in grouped:
        if icmp_id not in first_sequence or icmp_seq < first_sequence[icmp_id]:
            first_sequence[icmp_id] = icmp_seq

    written = 0
    for icmp_id in sorted(first_sequence):
        icmp_seq = first_sequence[icmp_id]
        leg = extract_forward_leg(grouped[(icmp_id, icmp_seq)])

        if len(leg) < 2:
            print(f"  -> Flow {icmp_id}: too few hops captured, skipped.")
            continue

        steps = classify(leg, localsid_table)
        output_path = OUTPUT_DIR / f"{journey_id}_id{icmp_id}_execution_path.png"
        plot_execution_path(steps, journey_id, icmp_id, srv6_nodes, output_path)

        sids = [s["dst"] for s in steps if USID_MARKER in s["dst"]]
        observed = len({s["node"] for s in steps})
        print(f"  -> Flow {icmp_id}: {len(steps)} steps across {observed} node(s), "
              f"{len(sids)} uSID destinations -> {output_path.name}")
        written += 1

    return written


def main():
    if not INPUT_DIR.is_dir():
        print(f"Error: {INPUT_DIR} not found. Run overhead.py first.",
              file=sys.stderr)
        return 1

    csv_files = sorted(INPUT_DIR.glob("*_raw.csv"))
    if not csv_files:
        print(f"Error: no *_raw.csv observations in {INPUT_DIR}. "
              "Run overhead.py first.", file=sys.stderr)
        return 1

    srv6_nodes = srv6_node_order()
    localsid_table = load_localsid_table()
    if srv6_nodes:
        print(f"SRv6-capable nodes on the axis ({len(srv6_nodes)}): "
              f"{', '.join(srv6_nodes)}")
    else:
        print(f"Warning: no SRv6 inventory in {COLLECTED_DIR}; "
              "the axis will show traversed nodes only.", file=sys.stderr)

    total = 0
    for csv_path in csv_files:
        print(f"\nProcessing observations: {csv_path.name}")
        try:
            total += process_csv(csv_path, srv6_nodes, localsid_table)
        except OSError as exc:
            print(f"Error reading {csv_path.name}: {exc}", file=sys.stderr)
            return 1

    if not total:
        print("\nError: no execution paths could be reconstructed.",
              file=sys.stderr)
        return 1

    print(f"\n{total} figure(s) written to {OUTPUT_DIR}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
