"""
SRv6 SRH Overhead Evaluation and Visualisation
==============================================

Thesis: "Observation of IPv6 Segment Routing (SRv6) Network Routing in
         Simulated Lab Environments"
Part of the Performance Evaluation component.

WHAT THIS SCRIPT DOES
---------------------
It reads existing experiment result files (CSV or plain text) produced by the
laboratory, extracts the information needed to describe SRH overhead, and draws
a heatmap:

    X-axis = number of SIDs
    Y-axis = node
    colour = SRH overhead in bytes

It never invents measurements. If something needed is missing from the input
file, the script says so and skips that row.

HOW OVERHEAD IS OBTAINED
------------------------
1. If the input file records the SRH size explicitly, that recorded value is
   used as-is (it is a measurement, so it already includes any TLVs that were
   actually present on the wire).
2. Otherwise, if the number of SIDs is known, the SRH base overhead is computed
   from the RFC 8754 header structure:

       SRH overhead = 8 bytes (fixed part) + (number of SIDs x 16 bytes)

   The 8-byte fixed part is Next Header (1) + Hdr Ext Len (1) + Routing Type (1)
   + Segments Left (1) + Last Entry (1) + Flags (1) + Tag (2).  Each segment in
   the segment list is one full IPv6 address, i.e. 16 bytes.

   A value computed this way is the BASE overhead and does NOT include optional
   TLVs.  The script labels such rows so the distinction stays visible.

HOW TO USE
----------
Edit INPUT_FILES below, then run:

    python3 srh_overhead_heatmap.py

You may also pass files on the command line, which overrides INPUT_FILES:

    python3 srh_overhead_heatmap.py path/to/results.csv
"""

import csv
import os
import re
import sys

import matplotlib

# Use a non-interactive backend so the script also works over SSH / headless.
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np


# ---------------------------------------------------------------------------
# 1. SETTINGS  --  change these to point at your own data
# ---------------------------------------------------------------------------

# One or more input files.  Listing several files is useful because a single
# laboratory run usually contains only ONE SID count; combining runs is what
# gives the heatmap more than one column on the X-axis.
INPUT_FILES = [
    "../../runs/2026-08-09_043-usid/overhead/OBS-001_raw.csv",
]

# Where the figures are written.  One PNG is produced per policy.
OUTPUT_DIR = "."
OUTPUT_PREFIX = "srh_overhead"

# Some result files measure the header at a single point and therefore have no
# node column at all (scalability_results.csv is one example: the SR policy is
# imposed at the ingress PE and the header is measured there).
#
# Leave this as None and such rows are SKIPPED with a warning -- the script will
# not invent a node name.  If YOU know which node the file describes, put its
# name here and it will be used as the Y-axis label for those rows.
#     NODE_WHEN_NOT_RECORDED = "edge1"
NODE_WHEN_NOT_RECORDED = None

# SRH structure constants from RFC 8754.  Do not change these.
SRH_FIXED_BYTES = 8      # fixed part of the Segment Routing Header
BYTES_PER_SID = 16       # one IPv6 address per segment-list entry


# ---------------------------------------------------------------------------
# 2. COLUMN NAMES THIS SCRIPT UNDERSTANDS
# ---------------------------------------------------------------------------
# Different result files use different column names for the same thing, so we
# look for any of these.  Order matters: the first match wins.

NODE_COLUMNS = ["node", "node_name", "router", "hop", "observation_point"]

POLICY_COLUMNS = ["policy", "policy_name", "policy_id", "journey", "type",
                  "program", "experiment", "mode"]

# "sids_on_wire" is preferred over "segments" because the SRH overhead formula
# depends on how many SIDs are actually carried in the header, which for uSID
# is smaller than the number of programmed segments.
SID_COUNT_COLUMNS = ["sids_on_wire", "sid_count", "num_sids", "sids",
                     "segment_count", "segments"]

OVERHEAD_COLUMNS = ["srh_bytes", "srh_size", "srh_size_bytes",
                    "srh_overhead_bytes", "srh_overhead", "overhead_bytes"]

# Some files record whether an SRH was present at all.
SRH_PRESENT_COLUMNS = ["srh_present", "has_srh"]


def normalise(name):
    """Turn a column heading into a simple comparable form."""
    return re.sub(r"[^a-z0-9]+", "_", str(name).strip().lower()).strip("_")


def find_column(fieldnames, candidates):
    """Return the real column name matching one of `candidates`, else None."""
    lookup = {normalise(f): f for f in fieldnames if f is not None}
    for candidate in candidates:
        if candidate in lookup:
            return lookup[candidate]
    return None


# ---------------------------------------------------------------------------
# 3. READING THE INPUT FILES
# ---------------------------------------------------------------------------
# Every reader below returns a list of plain dictionaries with these keys:
#     node, policy, sid_count, overhead
# A value may be None when the file simply does not record it.  Deciding what
# to do about a missing value happens later, in one place.


def read_csv_file(path, warnings):
    """Read a CSV results file (for example an overhead OBS-xxx_raw.csv)."""
    rows = []
    with open(path, newline="", encoding="utf-8", errors="replace") as handle:
        reader = csv.DictReader(handle)

        if not reader.fieldnames:
            warnings.append("%s: file has no header row, skipped." % path)
            return rows

        node_col = find_column(reader.fieldnames, NODE_COLUMNS)
        policy_col = find_column(reader.fieldnames, POLICY_COLUMNS)
        sid_col = find_column(reader.fieldnames, SID_COUNT_COLUMNS)
        overhead_col = find_column(reader.fieldnames, OVERHEAD_COLUMNS)
        present_col = find_column(reader.fieldnames, SRH_PRESENT_COLUMNS)

        # Report once per file what was and was not found.
        print("  columns found -> node: %s | policy: %s | sid count: %s | overhead: %s"
              % (node_col or "MISSING", policy_col or "MISSING",
                 sid_col or "MISSING", overhead_col or "MISSING"))

        if sid_col is None and overhead_col is None:
            warnings.append(
                "%s: neither a SID-count column nor an SRH-size column was found, "
                "so no overhead can be determined. Skipped." % path)
            return rows

        for line_number, raw in enumerate(reader, start=2):
            # Skip packets that carried no SRH at all; they are not an SRH
            # overhead measurement.
            if present_col is not None:
                present = str(raw.get(present_col, "")).strip().lower()
                if present in ("no", "false", "0", ""):
                    continue

            rows.append({
                "node": (raw.get(node_col) or "").strip() if node_col else None,
                "policy": (raw.get(policy_col) or "").strip() if policy_col else None,
                "sid_count": raw.get(sid_col) if sid_col else None,
                "overhead": raw.get(overhead_col) if overhead_col else None,
                "where": "%s line %d" % (os.path.basename(path), line_number),
            })
    return rows


# Patterns used for plain-text result files, e.g. OBS-001_raw.txt which looks
# like:   Node: R1 | Interface: eth1 | Direction: BOTH
#         SRH Present      : Yes
#         SRH Size         : 40 Bytes
TEXT_NODE_RE = re.compile(r"\bnode\s*[:=]\s*([^\s|,]+)", re.IGNORECASE)
TEXT_POLICY_RE = re.compile(r"\b(?:policy|journey|experiment)\s*[:=]\s*([^\s|,]+)",
                            re.IGNORECASE)
TEXT_SID_RE = re.compile(r"\b(?:sid count|sids|number of sids|segments)\s*[:=]\s*(\d+)",
                         re.IGNORECASE)
TEXT_OVERHEAD_RE = re.compile(r"\bsrh\s*(?:size|bytes|overhead)\s*[:=]\s*(\d+)",
                              re.IGNORECASE)
TEXT_PRESENT_RE = re.compile(r"\bsrh\s*present\s*[:=]\s*(\w+)", re.IGNORECASE)


def read_text_file(path, warnings):
    """Read a plain-text results file made of 'Key : Value' lines."""
    rows = []
    current_node = None
    current_policy = None
    srh_present = True          # assume present unless the file says otherwise
    pending_sids = None

    with open(path, encoding="utf-8", errors="replace") as handle:
        for line_number, line in enumerate(handle, start=1):

            # A line naming the node starts a new block of measurements.
            match = TEXT_NODE_RE.search(line)
            if match:
                current_node = match.group(1)

            match = TEXT_POLICY_RE.search(line)
            if match:
                current_policy = match.group(1)

            match = TEXT_PRESENT_RE.search(line)
            if match:
                srh_present = match.group(1).strip().lower() in ("yes", "true", "1")

            match = TEXT_SID_RE.search(line)
            if match:
                pending_sids = match.group(1)

            # The SRH size line is what completes one record.
            match = TEXT_OVERHEAD_RE.search(line)
            if match:
                if srh_present:
                    rows.append({
                        "node": current_node,
                        "policy": current_policy,
                        "sid_count": pending_sids,
                        "overhead": match.group(1),
                        "where": "%s line %d" % (os.path.basename(path), line_number),
                    })
                pending_sids = None

    if not rows:
        warnings.append(
            "%s: no 'SRH Size' style entries were recognised in this text file." % path)
    return rows


def read_any_file(path, warnings):
    """Pick a reader based on the file extension."""
    print("Reading %s" % path)
    if path.lower().endswith(".csv"):
        return read_csv_file(path, warnings)
    return read_text_file(path, warnings)


# ---------------------------------------------------------------------------
# 4. VALIDATING AND COMPLETING THE RECORDS
# ---------------------------------------------------------------------------


def to_int(value):
    """Convert a value such as '40' or '40 Bytes' to an int, or None if it is
    not a number.  Returning None (instead of guessing) is deliberate."""
    if value is None:
        return None
    text = str(value).strip()
    if text == "":
        return None
    match = re.search(r"-?\d+", text)
    if not match:
        return None
    return int(match.group(0))


def build_records(raw_rows, warnings):
    """Turn raw rows into validated records with a known overhead value."""
    records = []
    skipped_no_node = 0
    skipped_bad_numbers = 0
    skipped_no_basis = 0

    for raw in raw_rows:
        node = raw["node"] or None
        policy = raw["policy"] or None

        sid_count = to_int(raw["sid_count"])
        overhead = to_int(raw["overhead"])

        # Validation: a non-numeric value where a number was expected.
        if raw["sid_count"] not in (None, "") and sid_count is None:
            skipped_bad_numbers += 1
            continue
        if raw["overhead"] not in (None, "") and overhead is None:
            skipped_bad_numbers += 1
            continue

        # An SRH size of 0 means there was no SRH, so it is not a data point.
        if overhead is not None and overhead <= 0:
            continue
        if sid_count is not None and sid_count < 0:
            skipped_bad_numbers += 1
            continue

        # Decide where the overhead value comes from.
        if overhead is not None:
            basis = "measured"
        elif sid_count is not None:
            overhead = SRH_FIXED_BYTES + sid_count * BYTES_PER_SID
            basis = "computed (base, no TLVs)"
        else:
            skipped_no_basis += 1
            continue

        # If the SID count was not recorded but the SRH size was measured, the
        # SID count follows directly from the header structure.  This is the
        # RFC 8754 formula rearranged, not a guess -- and it is only accepted
        # when it divides exactly.
        if sid_count is None:
            remainder = overhead - SRH_FIXED_BYTES
            if remainder >= 0 and remainder % BYTES_PER_SID == 0:
                sid_count = remainder // BYTES_PER_SID
            else:
                warnings.append(
                    "%s: SRH size %d bytes does not fit the RFC 8754 structure "
                    "(8 + 16n), so the SID count could not be derived."
                    % (raw["where"], overhead))
                skipped_no_basis += 1
                continue

        # No node recorded.  Only use a substitute name if the user supplied
        # one in the settings; otherwise skip the row rather than guess.
        if not node:
            if NODE_WHEN_NOT_RECORDED:
                node = NODE_WHEN_NOT_RECORDED
            else:
                skipped_no_node += 1
                continue

        records.append({
            "node": node,
            "policy": policy or "(policy not recorded)",
            "sid_count": sid_count,
            "overhead": overhead,
            "basis": basis,
        })

    if skipped_bad_numbers:
        warnings.append("%d row(s) skipped: a SID count or SRH size was not numeric."
                        % skipped_bad_numbers)
    if skipped_no_basis:
        warnings.append("%d row(s) skipped: no SID count and no SRH size recorded."
                        % skipped_no_basis)
    if skipped_no_node:
        warnings.append(
            "%d row(s) skipped: no node name recorded. This input file does not "
            "carry per-node information, so it cannot fill the Y-axis of the "
            "heatmap. If you know which node it describes, set "
            "NODE_WHEN_NOT_RECORDED at the top of this script."
            % skipped_no_node)

    return records


def summarise(records, warnings):
    """Collapse many packet rows into one value per node/policy/SID count.

    A capture contains hundreds of packets that all describe the same header,
    so they are grouped.  If two packets in the same group disagree about the
    overhead, that is reported rather than averaged away.
    """
    grouped = {}
    for record in records:
        key = (record["policy"], record["node"], record["sid_count"])
        grouped.setdefault(key, []).append(record)

    summary = []
    for key in grouped:
        policy, node, sid_count = key
        values = sorted({item["overhead"] for item in grouped[key]})
        bases = sorted({item["basis"] for item in grouped[key]})

        if len(values) > 1:
            warnings.append(
                "Policy %s / node %s / %d SIDs: found differing SRH sizes %s. "
                "The smallest is plotted; please check the source data."
                % (policy, node, sid_count, values))

        summary.append({
            "policy": policy,
            "node": node,
            "sid_count": sid_count,
            "overhead": values[0],
            "basis": ", ".join(bases),
            "samples": len(grouped[key]),
        })
    return summary


# ---------------------------------------------------------------------------
# 5. ORDERING AND PRINTING
# ---------------------------------------------------------------------------


def node_sort_key(name):
    """Sort node names so that R2 comes before R10, and keep it stable."""
    parts = re.split(r"(\d+)", name)
    return [int(p) if p.isdigit() else p.lower() for p in parts]


def print_table(summary):
    """Print the extracted values so they can be checked by eye."""
    print("")
    print("Extracted / calculated values")
    print("-" * 88)
    print("%-22s %-12s %10s %14s  %s"
          % ("Policy", "Node", "SID count", "Overhead (B)", "Source"))
    print("-" * 88)

    ordered = sorted(summary, key=lambda r: (r["policy"],
                                             node_sort_key(r["node"]),
                                             r["sid_count"]))
    for row in ordered:
        print("%-22s %-12s %10d %14d  %s"
              % (row["policy"][:22], row["node"][:12], row["sid_count"],
                 row["overhead"], row["basis"]))
    print("-" * 88)
    print("%d value(s) in total." % len(ordered))


# ---------------------------------------------------------------------------
# 6. PLOTTING
# ---------------------------------------------------------------------------


def plot_policy(policy, rows, output_path):
    """Draw one heatmap: nodes down the side, SID counts along the bottom."""

    # Axis values, sorted the way a reader expects.
    sid_counts = sorted({row["sid_count"] for row in rows})
    nodes = sorted({row["node"] for row in rows}, key=node_sort_key)

    # Build the grid.  NaN marks a combination that was not measured, so an
    # absent measurement never looks like a zero-byte header.
    grid = np.full((len(nodes), len(sid_counts)), np.nan)
    for row in rows:
        r = nodes.index(row["node"])
        c = sid_counts.index(row["sid_count"])
        grid[r][c] = row["overhead"]

    figure_width = max(5.0, 1.3 * len(sid_counts) + 3.0)
    figure_height = max(3.0, 0.45 * len(nodes) + 2.0)
    fig, ax = plt.subplots(figsize=(figure_width, figure_height))

    image = ax.imshow(grid, cmap="viridis", aspect="auto")

    ax.set_xticks(range(len(sid_counts)))
    ax.set_xticklabels(sid_counts)
    ax.set_yticks(range(len(nodes)))
    ax.set_yticklabels(nodes)

    ax.set_xlabel("Number of SIDs")
    ax.set_ylabel("Node")
    ax.set_title("SRv6 SRH Overhead Across Nodes and SID Counts\nPolicy: %s" % policy)

    colourbar = fig.colorbar(image, ax=ax)
    colourbar.set_label("SRH Overhead (bytes)")

    # Write the number inside each cell so the figure is readable in print.
    finite = grid[np.isfinite(grid)]
    midpoint = (finite.min() + finite.max()) / 2.0 if finite.size else 0.0
    for r in range(len(nodes)):
        for c in range(len(sid_counts)):
            value = grid[r][c]
            if np.isnan(value):
                ax.text(c, r, "-", ha="center", va="center", color="grey")
            else:
                colour = "white" if value <= midpoint else "black"
                ax.text(c, r, "%d" % value, ha="center", va="center",
                        color=colour, fontsize=8)

    fig.tight_layout()
    fig.savefig(output_path, dpi=200)
    plt.close(fig)
    print("Saved figure: %s" % output_path)


def safe_name(text):
    """Make a string safe to use inside a filename."""
    return re.sub(r"[^A-Za-z0-9._-]+", "_", text).strip("_") or "policy"


# ---------------------------------------------------------------------------
# 7. MAIN PROGRAM
# ---------------------------------------------------------------------------


def main():
    warnings = []

    # Command-line files override the list at the top of the script.
    input_files = sys.argv[1:] if len(sys.argv) > 1 else INPUT_FILES

    if not input_files:
        print("ERROR: no input files configured. Edit INPUT_FILES at the top "
              "of this script.")
        return 1

    # Validation: every configured file must actually exist.
    existing = []
    for path in input_files:
        if os.path.isfile(path):
            existing.append(path)
        else:
            warnings.append("Input file not found, skipped: %s" % path)

    if not existing:
        print("ERROR: none of the configured input files exist:")
        for path in input_files:
            print("   %s" % path)
        return 1

    # Read everything, then validate in one place.
    raw_rows = []
    for path in existing:
        raw_rows.extend(read_any_file(path, warnings))

    if not raw_rows:
        print("ERROR: the input file(s) contained no usable SRH records.")
        show_warnings(warnings)
        return 1

    records = build_records(raw_rows, warnings)
    if not records:
        print("ERROR: no complete records could be built. Nothing can be plotted.")
        show_warnings(warnings)
        return 1

    summary = summarise(records, warnings)
    print_table(summary)

    # Say plainly whether any plotted number is a base calculation.
    computed = [row for row in summary if row["basis"].startswith("computed")]
    if computed:
        print("")
        print("NOTE: %d value(s) were calculated as SRH base overhead using "
              "8 + (SIDs x 16) bytes from RFC 8754." % len(computed))
        print("      These represent the SRH base overhead WITHOUT optional TLVs, "
              "because no explicit TLV size was present in the input data.")

    # One simple plot per policy, rather than one complicated combined plot.
    policies = sorted({row["policy"] for row in summary})
    print("")
    for policy in policies:
        rows = [row for row in summary if row["policy"] == policy]
        sid_counts = sorted({row["sid_count"] for row in rows})
        if len(sid_counts) == 1:
            warnings.append(
                "Policy %s contains only one SID count (%d), so its heatmap has a "
                "single column. Add result files from runs with other SID counts "
                "to compare across SID counts." % (policy, sid_counts[0]))

        filename = "%s_%s.png" % (OUTPUT_PREFIX, safe_name(policy))
        plot_policy(policy, rows, os.path.join(OUTPUT_DIR, filename))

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
