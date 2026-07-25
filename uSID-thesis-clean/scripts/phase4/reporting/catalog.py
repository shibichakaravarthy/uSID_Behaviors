"""reporting/catalog.py — the metric catalog: every reported metric, its
research dimension, its recommended figure form, and the files it owns.

The catalog is the single contract behind the results/ layout: every
metric gets a JSON artifact, a CSV table, and (data permitting) a
publication figure inside its dimension directory. exports.py and
graphs.py register the files they write here; report.py and the
generated results/README.md render the catalog, so the documentation can
never drift from what was actually produced.
"""

# research-dimension directories under results/
DIMENSION_DIRS = {
    "behavior": "behavior_characteristics",
    "packet": "packet_characteristics",
    "execution": "execution_characteristics",
    "network": "network_characteristics",
    "execution_cost": "execution_cost",
    "overall_network_performance": "overall_network_performance",
}

# metric key → dimension, thesis title, chosen figure form, one-line
# rationale for that form (the visualization recommendation, recorded)
METRICS = {
    "behavior_count": (
        "behavior", "Behavior Count",
        "Grouped bar chart",
        "small count per journey compared against the programmed "
        "expectation — paired bars make the observed-vs-expected match "
        "immediate"),
    "behavior_diversity": (
        "behavior", "Behavior Diversity",
        "Frequency bar chart",
        "how often each behavior type appears, bars colored by behavior "
        "type — readers recognize End/uN/End.DX6 faster than journey "
        "names"),
    "behavior_sequence": (
        "behavior", "Behavior Sequence",
        "Timeline",
        "ordered execution steps per journey on a common step axis — "
        "order is the finding, so position encodes it; PASS/FAIL "
        "against the expected chain in the table"),
    "execution_timeline": (
        "behavior", "Execution Timeline",
        "Timeline (time × router)",
        "when every operation occurred: relative capture time on X, "
        "router on Y, behaviors as colored markers — the packet's "
        "execution schedule at a glance"),
    "execution_order": (
        "behavior", "Execution Order Match",
        "Percentage bar",
        "a share of probes in [0,100]% — a filled track bar reads the "
        "share at a glance"),
    "da_evolution": (
        "packet", "Destination Address Evolution",
        "Ladder diagram (per journey)",
        "the outer IPv6 DA rewritten hop by hop is the signature uSID "
        "mechanism — a top-to-bottom ladder shows the shift in place"),
    "sid_evolution": (
        "packet", "SID (uSID Container) Evolution",
        "Ladder diagram (per journey)",
        "the remaining uSID list shrinking one 16-bit ID per uN hop is "
        "consumption over hops — a ladder of the container contents"),
    "segments_left_evolution": (
        "packet", "Segments Left Evolution",
        "Step plot",
        "a per-hop counter that (for one-container uSID) never moves — "
        "the flat step line is the evidence"),
    "srh_lifetime": (
        "packet", "SRH Lifetime",
        "Binary presence bars + bar (hops) + bar with IQR whiskers (time)",
        "where the SRH exists and where it disappears (1/0 per hop), "
        "plus encapsulated hops and headend→decap time as median with "
        "IQR"),
    "header_overhead": (
        "execution", "Header Overhead",
        "Grouped bar chart",
        "observed uSID encapsulation bytes vs the classic uncompressed "
        "SRv6 equivalent — the compression saving is the gap between "
        "paired bars"),
    "sid_shift_count": (
        "execution", "SID Shift Count",
        "Grouped bar chart",
        "observed uN shifts per journey against the arithmetic "
        "expectation"),
    "execution_complexity": (
        "execution", "Execution Complexity",
        "Bar chart",
        "one weighted score per journey; the weights are stated in the "
        "JSON artifact"),
    "relative_forwarding_latency": (
        "execution", "Relative Forwarding Latency",
        "Box plot (per router)",
        "inter-hop delay distributions per router (min/Q1/median/Q3/max "
        "with sample counts), SRv6-executing routers colored vs gray "
        "transit routers — a Containerlab approximation, never router "
        "processing time"),
    "policy_complexity": (
        "execution", "Policy Complexity",
        "Grouped bar chart",
        "programmed segments / micro-SIDs / behaviors are small counts "
        "on one scale; SRH bytes stay in the table (different unit)"),
    "rtt": (
        "network", "Round-Trip Time",
        "Line chart (per-probe series) + box plot",
        "the series shows stability over the probe run; the box plot "
        "summarizes the distribution for cross-journey comparison"),
    "one_way_delay": (
        "network", "One-Way Delay",
        "Histogram",
        "30 per-probe origin→delivery delays per journey — the "
        "distribution shape is the point"),
    "jitter": (
        "network", "Jitter",
        "Line chart",
        "RFC3550-style |ΔRTT| between consecutive probes over the run"),
    "throughput": (
        "network", "Throughput",
        "Bar chart",
        "one iperf3 figure per journey (generated when the run used "
        "--iperf; otherwise the JSON/CSV record the absence)"),
    "packet_loss": (
        "network", "Packet Loss",
        "Bar chart",
        "one percentage per journey with direct labels — zero must be "
        "visibly zero"),
    "hop_count": (
        "network", "Hop Count",
        "Grouped bar chart",
        "observed router hops vs the unconstrained IGP shortest path; "
        "the detour cost is the gap"),
    "determinism": (
        "network", "Determinism",
        "Percentage bar",
        "share of probes on the modal path"),
    "path_stability": (
        "network", "Path Stability",
        "Percentage bar",
        "share of probe windows whose modal path equals the run modal"),
    "forwarding_consistency": (
        "network", "Forwarding Consistency",
        "Percentage bar",
        "share of probes on an acceptable expected path"),
    "packet_size_rtt": (
        "network", "RTT vs Packet Size",
        "Line chart",
        "average RTT (ms) plotted against ICMPv6 packet size (bytes)"),
    "execution_cost": (
        "execution_cost", "Execution Cost (composite)",
        "Horizontal bar + component breakdown",
        "the composite alone hides its recipe, so the breakdown of "
        "normalized components is always published beside it"),
    "overall_network_performance": (
        "overall_network_performance",
        "Overall Network Performance (composite)",
        "Horizontal bar + component breakdown",
        "horizontal bars chosen over a radar chart: radar axis order is "
        "arbitrary and enclosed area misleads; bars keep every component "
        "readable against one scale"),
}


def new_catalog() -> dict:
    """Fresh catalog for one run: metadata + empty file registries."""
    return {key: {"dimension": DIMENSION_DIRS[dim], "title": title,
                  "graph_type": form, "rationale": why,
                  "json": None, "tables": [], "graphs": [], "notes": []}
            for key, (dim, title, form, why) in METRICS.items()}
