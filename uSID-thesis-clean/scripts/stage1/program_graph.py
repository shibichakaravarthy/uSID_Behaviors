#!/usr/bin/env python3
# =============================================================================
#  SRv6 Network Program Graph
# -----------------------------------------------------------------------------
#  Reads a Stage-1 observation plan (YAML) and draws, for each experiment,
#  the ordered "program" a packet executes: which node it visits and which
#  SRv6 behaviour that node performs.
#
#  Everything is read from the file, nothing is hardcoded:
#    - node names            -> environment.topology.nodes
#    - node locator prefix   -> environment.routing.routers[node].locator.prefix
#    - node real behaviour   -> environment.srv6.localsids[node]...behaviour
#    - the policy / SID list -> experiments[i].policy.segment_list
#
#  Run:   python3 program_graph.py  [plan.yaml]  [output.png]
#
#  With no arguments it reads the Observation Plan that sits next to this
#  script and writes the picture to scripts/stage1/output/program_graph.png.
# =============================================================================

import sys
from pathlib import Path

import yaml
import matplotlib.pyplot as plt
from matplotlib.patches import FancyArrowPatch

# ----- 1. command-line arguments (with sensible defaults) --------------------
# Defaults are anchored to this file, so the script works from any directory.
STAGE1_DIR = Path(__file__).resolve().parent
PLAN_FILE  = STAGE1_DIR / "observation_plan.yaml"
OUTPUT_DIR = STAGE1_DIR / "output"

plan_path = Path(sys.argv[1]) if len(sys.argv) > 1 else PLAN_FILE
out_path  = Path(sys.argv[2]) if len(sys.argv) > 2 else OUTPUT_DIR / "program_graph.png"

if not plan_path.is_file():
    sys.exit(f"Observation Plan not found: {plan_path}\n"
             f"Run info_collector.py first, or pass the plan path as argument 1.")

# the output folder is created on demand, so a fresh checkout just works
out_path.parent.mkdir(parents=True, exist_ok=True)

# ----- 2. load the YAML file into a normal Python dictionary ------------------
with plan_path.open() as f:
    data = yaml.safe_load(f)

topology    = data["environment"]["topology"]
routers     = data["environment"]["routing"]["routers"]
localsids   = data["environment"]["srv6"]["localsids"]
experiments = data["experiments"]

all_nodes = list(topology["nodes"].keys())      # every node, routers + hosts


# ----- 3. build two lookup tables from the file ------------------------------
# The locator block (e.g. "fcbb:3000") is common to every SID. We find it once.
locator_block_parts = ["fcbb", "3000"]          # fallback
for r in routers.values():
    prefix = (r.get("locator") or {}).get("prefix")
    if prefix:
        locator_block_parts = prefix.split("/")[0].split(":")[:2]
        break

# Table A: locator hextet  ->  node name.
#   A locator "fcbb:3000:7::/48" means "the 7 hextet belongs to this node".
hextet_to_node = {}
for node, r in routers.items():
    prefix = (r.get("locator") or {}).get("prefix")
    if prefix:
        head = prefix.split("/")[0].rstrip(":")     # "fcbb:3000:7"
        hextet = head.split(":")[2]                 # "7"
        hextet_to_node[hextet] = node

# Table B: node name  ->  the SRv6 behaviour it actually performs (declared).
node_behaviour = {}
for node, entry in localsids.items():
    sids = entry.get("localsids") or []
    if sids:
        node_behaviour[node] = sids[0].get("behaviour", "")


# ----- 4. helper: turn one experiment into an ordered list of steps ----------
# Each step is a small dict describing ONE hop of the packet's journey:
#   node   -> the router/host that acts here
#   beh    -> the SRv6 behaviour it performs (from localsids)
#   usid   -> the uSID (locator hextet) in the Destination Address that
#             steered the packet to this node, e.g. "1", "7", "8"
# The uSID is the "instruction" the packet is currently executing, so putting
# it on the X-axis shows *why* each hop happened.
def path_of(exp):
    policy   = exp.get("policy") or {}
    headend  = policy.get("headend")

    steps = []
    # The headend is where the policy is applied and the SID list is pushed;
    # it is not itself selected by a uSID, so we mark its instruction as "push".
    if headend:
        steps.append({"node": headend, "beh": "H.Encaps", "usid": "push SID list"})

    # Walk the SID list. Each ":hextet" after the locator block is one uSID.
    for sid in policy.get("segment_list") or []:
        head  = sid.split("/")[0].rstrip(":")               # drop mask + tail "::"
        parts = [p for p in head.split(":") if p != ""]     # ['fcbb','3000','1','7','8','10','100']
        carriers = parts[len(locator_block_parts):]         # ['1','7','8','10','100']

        for hextet in carriers:
            node = hextet_to_node.get(hextet)               # resolve hextet -> node
            if node and (not steps or steps[-1]["node"] != node):
                beh = node_behaviour.get(node, "")          # its real behaviour
                steps.append({"node": node, "beh": beh, "usid": hextet})
    return steps


# ----- 5. lay out the Y axis: EVERY node gets a row --------------------------
# We order nodes by their PHYSICAL position in the topology (left -> right in
# the Containerlab diagram), so the picture reads like the real network:
# clients at the top, then edge/ids, the router core, then the far edge and
# servers at the bottom.
#
# We work this out generically with a breadth-first search (BFS): starting from
# the host(s) that look like clients, we measure how many links away every other
# node is. That "distance from the client side" becomes the row order - no node
# names are hardcoded.

# 5a. build an adjacency map (which node connects to which) from the links.
#     a link looks like "client1:eth1 <-> sw1:eth1".
neighbours = {n: set() for n in all_nodes}
for link in topology.get("links", []):
    left, right = link.split("<->")
    a = left.split(":")[0].strip()
    b = right.split(":")[0].strip()
    if a in neighbours and b in neighbours:
        neighbours[a].add(b)
        neighbours[b].add(a)

# 5b. pick a starting point: prefer a host whose name contains "client",
#     otherwise just fall back to the first host, otherwise the first node.
def is_host(n):
    return topology["nodes"][n].get("role") == "host"

start_nodes = [n for n in all_nodes if is_host(n) and "client" in n.lower()]
if not start_nodes:
    start_nodes = [n for n in all_nodes if is_host(n)][:1] or all_nodes[:1]

# 5c. BFS: distance of every node from the client side.
distance = {n: None for n in all_nodes}
queue = list(start_nodes)
for n in start_nodes:
    distance[n] = 0
while queue:
    current = queue.pop(0)
    for nb in neighbours[current]:
        if distance[nb] is None:
            distance[nb] = distance[current] + 1
            queue.append(nb)

# any node the BFS never reached (isolated) goes to the very end
far = max([d for d in distance.values() if d is not None], default=0) + 1
for n in all_nodes:
    if distance[n] is None:
        distance[n] = far

# 5d. order: closest-to-client first. Ties broken by name so it's stable.
#     We reverse so clients end up at the TOP of the chart (matplotlib's y=0
#     is the bottom), matching the left-to-right reading of the diagram.
ordered_nodes = sorted(all_nodes, key=lambda n: (distance[n], n), reverse=True)
y_of = {node: i for i, node in enumerate(ordered_nodes)}


# ----- 6. draw ----------------------------------------------------------------
fig, ax = plt.subplots(figsize=(12, max(6, len(all_nodes) * 0.45)))

colours = ["#1f77b4", "#d62728", "#2ca02c", "#9467bd", "#ff7f0e", "#17becf"]

# We remember, for every X column, which uSID drove the hop there, so we can
# label the X-axis underneath. Different experiments may put different uSIDs in
# the same column, so we keep a set per column and join them for the label.
column_usids = {}          # x position -> set of uSID strings
max_len = 0                # widest path, decides how many X columns we need

for i, exp in enumerate(experiments):
    steps = path_of(exp)
    if not steps:
        continue
    colour = colours[i % len(colours)]
    max_len = max(max_len, len(steps))

    xs = list(range(len(steps)))
    ys = [y_of[s["node"]] for s in steps]

    # arrows connecting consecutive hops
    for k in range(len(steps) - 1):
        ax.add_patch(FancyArrowPatch(
            (xs[k], ys[k]), (xs[k + 1], ys[k + 1]),
            arrowstyle="-|>", mutation_scale=16,
            color=colour, lw=2, alpha=0.85,
            shrinkA=16, shrinkB=16,
        ))

    # a dot at each hop, the behaviour name above it, and record the uSID below
    for x, s in zip(xs, steps):
        y = y_of[s["node"]]
        ax.scatter(x, y, s=300, color=colour, zorder=3,
                   edgecolors="white", linewidths=1.5)
        if s["beh"]:
            ax.annotate(s["beh"], (x, y), textcoords="offset points",
                        xytext=(0, 13), ha="center",
                        fontsize=9, fontweight="bold", color=colour)
        column_usids.setdefault(x, set()).add(s["usid"])

    # legend entry: experiment id, intent, and the actual segment list steered
    policy = exp.get("policy") or {}
    intent = policy.get("intent", "")
    sids   = ", ".join(policy.get("segment_list") or [])
    ax.plot([], [], color=colour, lw=3,
            label=f"{exp.get('id','')}:  {intent}\n     SID list: {sids}")

# --- axis cosmetics ----------------------------------------------------------
ax.set_yticks(range(len(ordered_nodes)))
ax.set_yticklabels(
    [f"{n}  ({topology['nodes'][n].get('role','')})" for n in ordered_nodes],
    fontsize=9,
)
# X-axis: one column per hop, labelled with the uSID that steered that hop.
# The label reads like  "hop 1\nuSID :1"  so the reader sees both the order and
# the exact instruction from the Destination Address.
xtick_pos = list(range(max_len))
xtick_lab = []
for x in xtick_pos:
    usids = column_usids.get(x, set())
    # "push SID list" is the headend column; show it plainly, others as ":hextet"
    if usids == {"push SID list"}:
        label = "hop 0\n(push\nSID list)"
    else:
        shown = " / ".join(f":{u}" for u in sorted(usids) if u != "push SID list")
        label = f"hop {x}\nuSID {shown}"
    xtick_lab.append(label)

ax.set_xticks(xtick_pos)
ax.set_xticklabels(xtick_lab, fontsize=8)
ax.set_xlabel("Program execution order  (headend \u2192 egress)   \u2014   "
              "each column is the active uSID in the packet's Destination Address",
              fontsize=10)
ax.set_ylabel("Network node   (physical order: clients \u2192 core \u2192 servers)",
              fontsize=10)
fig.suptitle(f"SRv6 Network Program Graph  \u2014  {topology.get('name','')}",
             fontsize=14, fontweight="bold", y=1.06)

# faint horizontal guide line for every node row, so it's easy to read across
for y in range(len(ordered_nodes)):
    ax.axhline(y, color="#dddddd", lw=0.6, zorder=0)

ax.legend(loc="lower center", bbox_to_anchor=(0.5, 1.02),
          ncol=len(experiments), fontsize=9, frameon=False)
ax.margins(x=0.10, y=0.03)

for spine in ["top", "right"]:
    ax.spines[spine].set_visible(False)

# --- "how to read this" caption + uSID->node key -----------------------------
# A short, plain-language explanation so the figure stands on its own in the
# thesis, plus a key translating each uSID hextet to the node it identifies.
key_pairs = sorted(
    ((hx, node) for hx, node in hextet_to_node.items() if node in
     {s["node"] for e in experiments for s in path_of(e)}),
    key=lambda p: p[1],
)
key_text = "   ".join(f":{hx}\u2192{node}" for hx, node in key_pairs)

caption = (
    "How to read: each coloured line is one SR Policy. A dot is a hop; the label "
    "above it is the SRv6 behaviour that node performs (from localsids). "
    "The column shows the active uSID steering that hop.\n"
    f"uSID key:   {key_text}"
)
fig.text(0.5, -0.02, caption, ha="center", va="top", fontsize=8,
         color="#333333", wrap=True)

fig.tight_layout()
fig.savefig(out_path, dpi=170, bbox_inches="tight")
print(f"Saved {out_path}  ({len(experiments)} experiments, {len(all_nodes)} nodes)")
print(f"  plan: {plan_path}")