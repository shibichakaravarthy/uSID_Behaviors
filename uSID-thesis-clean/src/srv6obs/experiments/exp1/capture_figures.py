"""Experiment 1 — capture-evidence figures (§20, §21).

Presentation only. Every value drawn is read from ``derived/`` — the
completeness record and the observed journey — and nothing here recomputes a
quantity the pipeline owns.

Two rules govern these figures specifically, and they follow from the capture
scope now being the whole SRv6 domain rather than the predicted path:

*An empty interface is not a failure.* On a domain-wide scope most interfaces
carry no probe, and that is the expected result, not a defect. The coverage
figure therefore distinguishes four states with four marks — probe observed,
frames but no probe, zero frames, and no capture at all — and only the last is
drawn as a gap. Rendering "captured, saw nothing" and "never captured" the same
colour would be the whole problem this scope exists to remove.

*The flow figure draws the OBSERVED path, not the configured one.* Its nodes
and edges come from the reconstructed wire crossings; the derived path appears
beside it for comparison and is never substituted for it. Where the two differ,
the figure shows the difference rather than the topology.
"""

from __future__ import annotations

import json
import textwrap
from pathlib import Path
from typing import Any

import matplotlib
matplotlib.use("Agg")
import matplotlib.patches as mpatches
import matplotlib.pyplot as plt

from srv6obs.journey import (
    COVERAGE_CAPTURED_EMPTY,
    COVERAGE_CAPTURED_NO_PROBES,
    COVERAGE_CAPTURED_PROBES,
    COVERAGE_MISSING,
    COVERAGE_UNREADABLE,
)

#: Checked against the data-visualisation contrast rules on a white surface:
#: each pair separates by more than Delta-E 20 under normal vision and under
#: protanopia, and none falls below the chroma floor into grey.
COVERAGE_COLOURS = {
    COVERAGE_CAPTURED_PROBES: "#1b6b3a",     # green: capture ran, probe seen
    COVERAGE_CAPTURED_NO_PROBES: "#8fbcd4",  # pale blue: ran, frames, no probe
    COVERAGE_CAPTURED_EMPTY: "#e8e2d0",      # sand: ran, zero frames
    COVERAGE_MISSING: "#a01c2e",             # red: planned, no capture file
    COVERAGE_UNREADABLE: "#4a3aa7",          # violet: file present, unreadable
}
NOT_SELECTED_COLOUR = "#ffffff"

COVERAGE_LABELS = {
    COVERAGE_CAPTURED_PROBES: "capture available, probe observed",
    COVERAGE_CAPTURED_NO_PROBES: "capture available, frames but no probe",
    COVERAGE_CAPTURED_EMPTY: "capture available, zero packets",
    COVERAGE_MISSING: "capture MISSING (gap in the instrument)",
    COVERAGE_UNREADABLE: "capture unreadable",
}


def _read(path: Path) -> dict[str, Any] | None:
    return json.loads(path.read_text()) if path.is_file() else None


# ---------------------------------------------------------------------------
# §20 — capture coverage
# ---------------------------------------------------------------------------

def capture_coverage_figure(completeness: dict[str, Any], out_path: Path) -> Path:
    """The node x interface coverage grid for one run."""
    matrix = completeness["coverage_matrix"]
    nodes = sorted(matrix)
    interfaces = sorted({name for row in matrix.values() for name in row})
    if not nodes or not interfaces:
        raise ValueError("the completeness record carries no coverage matrix")

    figure, axes = plt.subplots(
        figsize=(1.15 * len(interfaces) + 5.5, 0.46 * len(nodes) + 3.4))
    for y, node in enumerate(nodes):
        for x, interface in enumerate(interfaces):
            state = matrix[node].get(interface)
            colour = COVERAGE_COLOURS.get(state, NOT_SELECTED_COLOUR)
            axes.add_patch(mpatches.Rectangle(
                (x, y), 1, 1, facecolor=colour,
                edgecolor="#4a4a4a", linewidth=0.6))
            if state is None:
                # Not "no evidence" — this node has no such interface at all.
                axes.text(x + 0.5, y + 0.5, "–", ha="center", va="center",
                          fontsize=10, color="#8a8a8a")

    axes.set_xlim(0, len(interfaces))
    axes.set_ylim(0, len(nodes))
    axes.set_xticks([x + 0.5 for x in range(len(interfaces))])
    axes.set_xticklabels(interfaces)
    axes.set_yticks([y + 0.5 for y in range(len(nodes))])
    axes.set_yticklabels(nodes)
    axes.invert_yaxis()
    axes.set_xlabel("interface")
    axes.set_ylabel("SRv6-capable node")
    axes.tick_params(length=0)
    for spine in axes.spines.values():
        spine.set_visible(False)

    selected = completeness["interfaces_selected"]
    produced = completeness["capture_files_produced"]
    axes.set_title(
        f"Capture coverage — {completeness['policy_id']} "
        f"[{completeness['representation']}] {completeness['run_id']}\n"
        f"{completeness['srv6_capable_nodes_count']} SRv6-capable node(s), "
        f"{selected} interface(s) selected, {produced} capture file(s) produced",
        fontsize=11, loc="left")

    handles = [mpatches.Patch(facecolor=COVERAGE_COLOURS[state], edgecolor="#4a4a4a",
                              label=COVERAGE_LABELS[state])
               for state in (COVERAGE_CAPTURED_PROBES, COVERAGE_CAPTURED_NO_PROBES,
                             COVERAGE_CAPTURED_EMPTY, COVERAGE_MISSING,
                             COVERAGE_UNREADABLE)]
    handles.append(mpatches.Patch(facecolor=NOT_SELECTED_COLOUR, edgecolor="#4a4a4a",
                                  label="node has no such interface"))
    axes.legend(handles=handles, loc="upper left", bbox_to_anchor=(1.01, 1.0),
                frameon=False, fontsize=8)

    figure.text(0.01, 0.01, textwrap.fill(
        "An interface with no probe, or with no packets at all, is a recorded observation "
        "and not a failure: on a domain-wide capture scope most interfaces are expected to "
        "carry no probe. Only a MISSING or unreadable capture is a gap in the instrument.",
        130), fontsize=7, color="#4a4a4a")

    out_path.parent.mkdir(parents=True, exist_ok=True)
    figure.tight_layout(rect=(0, 0.045, 1, 1))
    figure.savefig(out_path, dpi=200)
    plt.close(figure)
    return out_path


# ---------------------------------------------------------------------------
# §20b — per-interface observation counts
# ---------------------------------------------------------------------------

def interface_observation_matrix_figure(completeness: dict[str, Any], out_path: Path) -> Path:
    """How many probe observations each captured interface actually carried."""
    entries = sorted(
        completeness["coverage"].values(),
        key=lambda e: (-e["probe_observations"], e["node"], e["interface"]),
    )
    labels = [f"{e['node']}:{e['interface']}" for e in entries]
    counts = [e["probe_observations"] for e in entries]
    colours = [COVERAGE_COLOURS.get(e["coverage_state"], NOT_SELECTED_COLOUR)
               for e in entries]

    figure, axes = plt.subplots(figsize=(11, 0.24 * len(labels) + 2.6))
    axes.barh(range(len(labels)), counts, color=colours, edgecolor="#4a4a4a", linewidth=0.4)
    axes.set_yticks(range(len(labels)))
    axes.set_yticklabels(labels, fontsize=7)
    axes.invert_yaxis()
    axes.set_xlabel("probe observations (frames carrying the declared probe's ICMPv6 identity)")
    axes.set_title(
        f"Interface observation matrix — {completeness['policy_id']} "
        f"[{completeness['representation']}] {completeness['run_id']}",
        fontsize=11, loc="left")
    axes.spines["top"].set_visible(False)
    axes.spines["right"].set_visible(False)

    zero = sum(1 for c in counts if c == 0)
    figure.text(0.01, 0.01, textwrap.fill(
        f"{zero} of {len(labels)} captured interface(s) carried no probe. Bar colour is the "
        "coverage state, so a zero-length bar on a captured interface is distinguishable "
        "from an interface with no capture at all.", 140), fontsize=7, color="#4a4a4a")

    out_path.parent.mkdir(parents=True, exist_ok=True)
    figure.tight_layout(rect=(0, 0.035, 1, 1))
    figure.savefig(out_path, dpi=200)
    plt.close(figure)
    return out_path


# ---------------------------------------------------------------------------
# §21 — the observed packet flow
# ---------------------------------------------------------------------------

def _modal_representative(journey: dict[str, Any]) -> dict[str, Any] | None:
    """One forward packet whose observed sequence is the run's modal sequence.

    The figure annotates real observed values, so it needs one real packet to
    read them from rather than an average of several. Which packet is chosen
    changes nothing about the drawn path — every packet supporting the modal
    sequence crossed the same wires.
    """
    modal = journey["observed_path_modal"]
    for packet in journey["packets"]:
        if (packet["traffic_direction"] == "forward"
                and packet["correlation"] == "unique"
                and packet["observed_node_sequence"] == modal):
            return packet
    return None


def observed_packet_flow_figure(journey: dict[str, Any], out_path: Path) -> Path:
    """The observed node-level journey, annotated with the observed transitions."""
    packet = _modal_representative(journey)
    sequence = journey["observed_path_modal"]
    if not sequence:
        raise ValueError("no forward packet was uniquely correlated in this run")

    crossings = (packet or {}).get("observed_wire_crossings") or []
    transitions = {t["node"]: t for t in (packet or {}).get("node_transitions") or []}

    figure, axes = plt.subplots(figsize=(7.6, 1.45 * len(sequence) + 2.6))
    axes.set_xlim(0, 10)
    axes.set_ylim(0, len(sequence))
    axes.axis("off")

    sr_domain = set(journey.get("observed_path_modal_srv6_domain") or [])
    for index, node in enumerate(sequence):
        y = len(sequence) - index - 0.5
        inside = node in sr_domain
        axes.add_patch(mpatches.FancyBboxPatch(
            (0.4, y - 0.24), 2.5, 0.48, boxstyle="round,pad=0.06",
            facecolor="#1b6b3a" if inside else "#e8e2d0",
            edgecolor="#2f2f2f", linewidth=0.9))
        axes.text(1.65, y, node, ha="center", va="center", fontsize=11,
                  color="white" if inside else "#2f2f2f", fontweight="bold")
        if not inside:
            axes.text(3.05, y, "outside the SRv6 domain — no capture on this node",
                      ha="left", va="center", fontsize=7, color="#6a6a6a", style="italic")

        transition = transitions.get(node)
        if transition is None:
            continue
        fields = transition["fields"]

        def moved(name: str, label: str) -> str | None:
            """One ``before → after`` line, or the reason there isn't one.

            The two reasons a field has no transition are kept apart. Across an
            encapsulation the field WAS observed on both sides, of two different
            headers, and differencing it would be meaningless. Absent from both
            observations, it was never carried — which is the ordinary state of
            the SRH fields on a native packet and of the carrier fields under
            Classic SRv6, and is not a gap in the evidence.
            """
            entry = fields.get(name) or {}
            reason = entry.get("incomparable_reason")
            if reason == "layer_boundary":
                return f"{label}: not comparable — the node changed the packet layer"
            if reason == "field_absent_from_both_observations":
                return f"{label}: not carried by this packet"
            if reason is not None:
                return f"{label}: not comparable"
            before, after = entry.get("before"), entry.get("after")
            if before is None and after is None:
                return None
            return (f"{label}: {before} → {after}"
                    + ("" if before != after else "  (unchanged)"))

        lines = [
            text for text in (
                moved("transport.destination_address", "DA"),
                moved("srh.segments_left", "SL"),
                moved("srh.size_bytes", "SRH"),
                moved("usid.active_microsid", "uSID"),
                moved("transport.hop_limit", "HL"),
                moved("transport.packet_length", "Len"),
            ) if text is not None
        ]
        axes.text(3.05, y, "\n".join(lines), ha="left", va="center", fontsize=6.6,
                  family="monospace", color="#2f2f2f")

    for index in range(len(sequence) - 1):
        y_top = len(sequence) - index - 0.5
        axes.annotate("", xy=(1.65, y_top - 0.76), xytext=(1.65, y_top - 0.26),
                      arrowprops={"arrowstyle": "-|>", "color": "#2f2f2f", "linewidth": 1.1})
        if index < len(crossings):
            crossing = crossings[index]
            axes.text(1.85, y_top - 0.51,
                      f"{crossing['ends_observed']} end(s) observed",
                      ha="left", va="center", fontsize=6, color="#6a6a6a")

    derived = journey.get("derived_path_for_comparison") or []
    domain = journey.get("observed_path_modal_srv6_domain") or []
    agreement = ("the observed path within the SRv6 domain matches the derived path"
                 if domain == derived else
                 "the observed path within the SRv6 domain DIFFERS from the derived path")
    support = journey["observed_path_support"]
    axes.set_title(
        f"Observed packet flow — {journey['policy_id']} [{journey['representation']}] "
        f"{journey['run_id']}\n"
        f"{support['packets_supporting']} of {support['packets_forward_correlated']} "
        f"forward packet(s) took this path",
        fontsize=11, loc="left")

    figure.text(0.01, 0.012, textwrap.fill(
        "Reconstructed from the observed wire crossings, not drawn from the topology. Each "
        "hop is a frame witnessed on a wire, with its direction read from the frame's own "
        "Ethernet addresses. Derived path for comparison: "
        + (" -> ".join(derived) or "none") + ". " + agreement + ".", 118),
        fontsize=7, color="#4a4a4a")

    out_path.parent.mkdir(parents=True, exist_ok=True)
    figure.tight_layout(rect=(0, 0.055, 1, 1))
    figure.savefig(out_path, dpi=200)
    plt.close(figure)
    return out_path


# ---------------------------------------------------------------------------
# The stage
# ---------------------------------------------------------------------------

def generate_capture_figures(run_dir: Path, out_dir: Path | None = None) -> list[str]:
    """The three §20/§21 figures for one run."""
    run_dir = Path(run_dir).resolve()
    out_dir = out_dir or (run_dir / "figures")
    completeness = _read(run_dir / "derived" / "capture_completeness.json")
    journey = _read(run_dir / "derived" / "observed_path.json")
    written: list[str] = []
    if completeness is not None:
        written.append(str(capture_coverage_figure(
            completeness, out_dir / "capture_coverage.png")))
        written.append(str(interface_observation_matrix_figure(
            completeness, out_dir / "interface_observation_matrix.png")))
    if journey is not None and journey["observed_path_modal"]:
        written.append(str(observed_packet_flow_figure(
            journey, out_dir / "observed_packet_flow.png")))
    return written
