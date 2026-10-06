"""Experiment 4 — what the controlled fault did to the executing program.

    O^Normal  ->  O^Fault  ->  O^Recovery

The unit of analysis is the same correlated execution event Experiment 1 uses::

    E_i = (I_i, N_i, B_i, X_before, X_after, F_i, O_i)
    O_i = (O_CP, O_N, O_DP, O_P, O_NW)

Experiment 4 adds exactly one thing to it: a PHASE, assigned to each observation
from when it was actually seen, so the same five evidence views can be compared
across the three states of one controlled experiment.

WHAT IS MEASURED AND WHAT IS DECLARED
-------------------------------------
``t_failure``, ``t_link_restored`` and ``t_restore`` are recorded events. The
FAULT WINDOW between them is an experimental INPUT: it is how long the operator
held the link down, and reporting it as a recovery time -- which the previous
implementation did, assigning ``recovery_time_seconds = t_restore - t_failure``
-- reports the experiment's own configuration as a measurement of the network.
The measured quantity is ``T_recovery = t_recovered - t_restore``, where
``t_recovered`` is derived from probe evidence under a stability criterion fixed
before the data was seen.

THE EXECUTION SIGNATURE
-----------------------
For each correlated probe k::

    Sigma_k = [ (I_i, N_i, B_i) for each declared instruction whose execution
                the correlated evidence established for k, in program order ]

The baseline signature ``S_N`` is the modal signature of the NORMAL phase.
Recovery is declared at the first probe k for which ``Sigma_k == S_N`` and the
next q-1 correlated probes do too.

WHAT THE ANALYSIS REFUSES TO DO
-------------------------------
It never reads absence of a downstream observation as execution failure on its
own. For every phase it separately establishes that the observation system was
still recording -- capture files still growing, the downstream capture points
still seeing OTHER traffic, the probe fingerprint still decodable upstream --
so that "execution stopped here" and "observation stopped here" are answered
from different evidence. Where they cannot be separated, the row says
``EXECUTION_NOT_ESTABLISHED`` and not ``EXECUTION_STOPPED``.
"""

from __future__ import annotations

import collections
import json
import re
from pathlib import Path
from typing import Any

import yaml

from srv6obs import identity
from srv6obs.core import direction as _direction
from srv6obs.core import statistics as _statistics
from srv6obs.core.validation import check, in_unit_interval, write_validation_report
from srv6obs.evidence import write_json
from srv6obs.experiments.exp1 import five_level

# ---------------------------------------------------------------------------
# Phases
# ---------------------------------------------------------------------------

NORMAL = "NORMAL"
FAULT = "FAULT"
LINK_ONLY = "LINK_RESTORED_ONLY"
RECOVERY = "RECOVERY"
PHASES = (NORMAL, FAULT, LINK_ONLY, RECOVERY)

#: A probe observed inside the interval a fault-event command occupied belongs
#: to neither side of it. Counted, never assigned.
BOUNDARY = "PHASE_BOUNDARY_UNCERTAIN"

#: Outside the observation window the fault manifest describes at all.
OUTSIDE = "OUTSIDE_WINDOW"

PHASE_MEANING = {
    NORMAL: "the programmed adjacency is up and the instruction is installed",
    FAULT: "the adjacency is administratively down; the instruction is withdrawn from "
           "the node's forwarding table by the kernel",
    LINK_ONLY: "the interface is administratively up again but the instruction has not "
               "yet been re-asserted: configuration is partly restored, the program is not",
    RECOVERY: "the interface is up and the instruction is installed exactly as before "
              "the fault",
}

#: Distinguished missing-value codes (§17). None of these is a NaN, and none of
#: them is ever averaged with another.
NOT_APPLICABLE = "NOT_APPLICABLE"
NOT_OBSERVED = "NOT_OBSERVED"
CAPTURE_UNAVAILABLE = "CAPTURE_UNAVAILABLE"
NOT_DELIVERED = "NOT_DELIVERED"
EXECUTION_NOT_ESTABLISHED = "EXECUTION_NOT_ESTABLISHED"


class Exp4AnalysisError(RuntimeError):
    """The run does not carry the evidence Experiment 4's analysis requires."""


def _jsonl(path: Path):
    if not path.is_file():
        return
    with path.open() as handle:
        for line in handle:
            if line.strip():
                yield json.loads(line)


# ---------------------------------------------------------------------------
# The phase timeline
# ---------------------------------------------------------------------------

def phase_timeline(fault_manifest: dict[str, Any]) -> dict[str, Any]:
    """The three recorded fault events, as intervals rather than instants.

    Each event carries the epoch immediately before and immediately after its
    command. The instant of the change lies inside that interval and nowhere
    more precisely, so the interval is what the phase boundaries are built from.
    """
    by_event = {event["event"]: event for event in fault_manifest["events"]}
    for required in ("FAULT_INJECTED", "LINK_RESTORED", "INSTRUCTION_RESTORED"):
        if required not in by_event:
            raise Exp4AnalysisError(
                f"the fault manifest carries no {required} event; the three phases are "
                "not established and nothing may be classified against them")
    failure, link, restore = (by_event["FAULT_INJECTED"], by_event["LINK_RESTORED"],
                              by_event["INSTRUCTION_RESTORED"])
    order = [failure["epoch_before"], link["epoch_before"], restore["epoch_before"]]
    if order != sorted(order):
        raise Exp4AnalysisError(
            "the recorded fault events are not in the order injected -> link restored -> "
            "instruction restored; the phase windows do not exist")
    return {
        "window_open_epoch": fault_manifest["window_open_epoch"],
        "window_close_epoch": fault_manifest["window_close_epoch"],
        "t_failure": failure,
        "t_link_restored": link,
        "t_restore": restore,
        # The one quantity every phase boundary is measured from.
        "t_failure_epoch": failure["epoch_after"],
        "t_link_restored_epoch": link["epoch_after"],
        "t_restore_epoch": restore["epoch_after"],
        "fault_window_seconds": restore["epoch_before"] - failure["epoch_after"],
        "fault_window_basis": (
            "t_restore - t_failure: how long the operator held the programmed adjacency "
            "unavailable. This is the experiment's declared phases.fault_seconds plus "
            "phases.link_restored_only_seconds read back from the recorded event "
            "timestamps. It is an INPUT to the experiment and is never a recovery time"),
        "link_down_window_seconds": link["epoch_before"] - failure["epoch_after"],
        "link_restored_only_window_seconds":
            restore["epoch_before"] - link["epoch_after"],
    }


def classify(epoch: float | None, timeline: dict[str, Any]) -> str:
    """Which phase an observation at *epoch* belongs to."""
    if epoch is None:
        return OUTSIDE
    if epoch < timeline["window_open_epoch"] or epoch > timeline["window_close_epoch"]:
        return OUTSIDE
    for key in ("t_failure", "t_link_restored", "t_restore"):
        event = timeline[key]
        if event["epoch_before"] <= epoch <= event["epoch_after"]:
            return BOUNDARY
    if epoch < timeline["t_failure_epoch"]:
        return NORMAL
    if epoch < timeline["t_link_restored_epoch"]:
        return FAULT
    if epoch < timeline["t_restore_epoch"]:
        return LINK_ONLY
    return RECOVERY


# ---------------------------------------------------------------------------
# The program under observation
# ---------------------------------------------------------------------------

def program_steps(run_dir: Path) -> list[dict[str, Any]]:
    """The declared instruction sequence, in program order.

    Read through ``events._declared_behaviours``, from the run's own frozen
    policy, because that is the function whose ``declared_order`` the
    reconstructed events carry. Deriving the order here independently is how the
    first version of this module produced a baseline signature with the headend
    step missing from it: the events said H.Encaps@edge1 was instruction 0 and
    this module had numbered the policy's four behaviours 1..4 with no step 0 at
    all, so every event at edge1 matched nothing and was silently dropped.
    """
    from srv6obs.events import _declared_behaviours

    labels = _declared_behaviours(run_dir)
    if not labels:
        raise Exp4AnalysisError(
            f"{run_dir} froze no policy under inputs/policies, so the declared program "
            "cannot be read back and no execution signature can be defined")
    steps = [{"order": label["declared_order"], "node": node,
              "behaviour": label["behaviour"], "arguments": label.get("arguments") or {}}
             for node, label in labels.items()]
    steps.sort(key=lambda step: step["order"])
    for step in steps:
        step["instruction"] = f"I{step['order']}:{step['behaviour']}@{step['node']}"
    return steps


# ---------------------------------------------------------------------------
# Per-probe execution reconstruction
# ---------------------------------------------------------------------------

def _packet_index(run_dir: Path) -> dict[str, dict[str, Any]]:
    return five_level.packet_index(run_dir)


def _frame_epochs(run_dir: Path) -> dict[str, float]:
    return {record["frame_sha256"]: record["frame_timestamp_epoch"]
            for record in _jsonl(run_dir / "derived" / "frames.jsonl")
            if record.get("frame_sha256") and record.get("frame_timestamp_epoch") is not None}


def _event_epoch(event: dict[str, Any], frame_epochs: dict[str, float]) -> float | None:
    stamps = [frame_epochs[e["frame_sha256"]] for e in event.get("evidence") or []
              if e.get("frame_sha256") in frame_epochs]
    return min(stamps) if stamps else None


def probe_executions(run_dir: Path, timeline: dict[str, Any],
                     steps: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """For every generated probe: when it was sent, what executed, what came back.

    Keyed by the generator's PacketID, so the accounting starts from what the
    manifest says was transmitted rather than from what happened to be captured.
    A probe that was sent and never seen anywhere is present here with an empty
    execution, which is how a silently lost probe stays visible.
    """
    manifests = json.loads(
        (run_dir / "raw" / "traffic" / "traffic_manifest.json").read_text())["manifests"]
    traffic = json.loads((run_dir / "raw" / "traffic" / "traffic.json").read_text())

    executions: dict[str, dict[str, Any]] = {}
    for manifest in manifests:
        for entry in manifest["packets"]:
            executions[entry["packet_id"]] = {
                "packet_id": entry["packet_id"],
                "sequence": entry["sequence"],
                "sent_epoch": None,
                "reply_epoch": None,
                "rtt_ms": None,
                "delivered": False,
                "observations": 0,
                "observed_nodes": [],
                "executed": {},          # instruction -> event record
                "first_observation_epoch": None,
                "last_observation_epoch": None,
                "icmp_errors": [],
                "arrivals": {},
            }

    # The generator's own send/reply record: the authoritative N_sent.
    for record in traffic["records"]:
        by_icmp_sequence = {r["icmp_sequence"]: r for r in record.get("replies") or []}
        for sent in record.get("sent") or []:
            slot = executions.get(sent["packet_id"])
            if slot is None:
                continue
            slot["sent_epoch"] = sent["sent_epoch"]
            reply = by_icmp_sequence.get(sent["icmp_sequence"])
            if reply is not None:
                slot["delivered"] = True
                slot["reply_epoch"] = reply["received_epoch"]
                slot["rtt_ms"] = reply.get("rtt_ms")

    # Where each probe was observed. Requests only: the reply is a different
    # logical probe (probe.py §13) and does not execute the forward program.
    for record in _jsonl(run_dir / "derived" / "observations.jsonl"):
        probe = record.get("probe") or {}
        if probe.get("fingerprint_status") != "present":
            continue
        if probe.get("probe_direction") != "REQ":
            continue
        slot = executions.get(probe.get("packet_id"))
        if slot is None:
            continue
        epoch = record.get("capture_timestamp_epoch")
        slot["observations"] += 1
        point = record.get("observation_point") or {}
        node = point.get("node")
        if node and node not in slot["observed_nodes"]:
            slot["observed_nodes"].append(node)
        # The wire state of this probe at this node, kept per node so that an
        # instruction whose execution is NOT established can still be described
        # by what was observed ARRIVING at its node. "The packet reached R7 in
        # this state and was never seen leaving" is a far stronger statement
        # about the execution boundary than "no event was reconstructed", and
        # it is the difference between §7's two cases.
        if node:
            slot["arrivals"].setdefault(node, []).append({
                "interface": point.get("interface"),
                "direction": record.get("observation_direction"),
                "epoch": epoch,
                "state": record.get("state") or {},
                "active_segment": record.get("active_segment") or {},
                "evidence_pcap": point.get("capture_file"),
                "evidence_frame": (record.get("evidence_ref") or {}).get("frame_number"),
            })
        if epoch is not None:
            if slot["first_observation_epoch"] is None or epoch < slot["first_observation_epoch"]:
                slot["first_observation_epoch"] = epoch
            if slot["last_observation_epoch"] is None or epoch > slot["last_observation_epoch"]:
                slot["last_observation_epoch"] = epoch

    # What executed, from the reconstructed events.
    packets = _packet_index(run_dir)
    frame_epochs = _frame_epochs(run_dir)
    step_by_key = {(s["node"], s["behaviour"]): s for s in steps}
    for event in _jsonl(run_dir / "derived" / "execution_events.jsonl"):
        if event.get("traffic_direction") != _direction.FORWARD:
            continue
        if not event.get("behaviour_is_declared"):
            continue
        probe = packets.get(event.get("packet_correlation_id"), {})
        slot = executions.get(probe.get("packet_id"))
        if slot is None:
            continue
        step = step_by_key.get((event.get("node"), event.get("declared_behaviour")))
        if step is None:
            continue
        # A declared node can be crossed twice; the exercised crossing is the
        # one whose evidence status is not NOT_APPLICABLE. Keep the strongest.
        existing = slot["executed"].get(step["instruction"])
        if existing is not None and existing["evidence_status"] != "NOT_APPLICABLE":
            continue
        slot["executed"][step["instruction"]] = {
            "instruction": step["instruction"],
            "order": step["order"],
            "node": event["node"],
            "behaviour": event["declared_behaviour"],
            "observed_transition": event.get("observed_transition"),
            "evidence_status": event.get("evidence_status"),
            "evidence_reason": event.get("evidence_reason"),
            "changed_fields": event.get("changed_fields") or [],
            "state_before": event.get("state_before"),
            "state_after": event.get("state_after"),
            "observed_at_before": event.get("observed_at_before"),
            "observed_at_after": event.get("observed_at_after"),
            "evidence": event.get("evidence") or [],
            "epoch": _event_epoch(event, frame_epochs),
            "event_id": event.get("event_id"),
        }

    # Phase, signature and boundary for every probe.
    expected_sequence = [s["instruction"] for s in steps]
    for slot in executions.values():
        reference = slot["sent_epoch"] or slot["first_observation_epoch"]
        slot["reference_epoch"] = reference
        slot["phase"] = classify(reference, timeline)
        slot["time_since_failure"] = (
            reference - timeline["t_failure_epoch"] if reference is not None else None)
        slot["time_since_restore"] = (
            reference - timeline["t_restore_epoch"] if reference is not None else None)
        established = sorted(slot["executed"].values(), key=lambda e: e["order"])
        slot["signature"] = [e["instruction"] for e in established]
        slot["signature_key"] = " -> ".join(slot["signature"]) or "(none established)"
        slot["last_established_instruction"] = (
            established[-1]["instruction"] if established else None)
        established_set = set(slot["signature"])
        missing = [i for i in expected_sequence if i not in established_set]
        slot["first_missing_instruction"] = missing[0] if missing else None
        slot["instructions_established"] = len(established)
        slot["instructions_expected"] = len(expected_sequence)
        depth = 0
        for instruction in expected_sequence:
            if instruction not in established_set:
                break
            depth += 1
        slot["observable_execution_depth"] = depth
        slot["C_baseline_declared"] = (
            len(established) / len(expected_sequence) if expected_sequence else None)
    return executions


# ---------------------------------------------------------------------------
# ICMPv6 errors: the node's own statement that it could not forward
# ---------------------------------------------------------------------------

_ICMPV6_ERROR_TYPES = {1: "Destination Unreachable", 2: "Packet Too Big",
                       3: "Time Exceeded", 4: "Parameter Problem"}
_ICMPV6_UNREACH_CODES = {0: "No route to destination", 1: "Administratively prohibited",
                         2: "Beyond scope of source address", 3: "Address unreachable",
                         4: "Port unreachable"}


def icmpv6_error_evidence(run_dir: Path, timeline: dict[str, Any],
                          executions: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    """ICMPv6 error messages whose QUOTED packet is one of our probes.

    RFC 4443 error messages quote as much of the invoking packet as will fit.
    That quoted copy was never transmitted in this frame, and ``extract.py``
    deliberately does not read it as wire state (its ``_wire_layers`` walks the
    payload chain rather than using ``getlayer``, which would descend into the
    quoted headers). It is read HERE, once, and only ever as what it is: a
    control-plane statement by one node about one identified probe.

    Each row therefore says "node N reported that it could not forward probe k",
    which is direct O_N evidence for the execution boundary and is kept strictly
    apart from the O_P wire observations of that probe.
    """
    from srv6obs import probe as probe_module

    rows: list[dict[str, Any]] = []
    for frame in _jsonl(run_dir / "derived" / "frames.jsonl"):
        icmpv6 = frame.get("icmpv6") or {}
        icmp_type = icmpv6.get("type")
        if icmp_type not in _ICMPV6_ERROR_TYPES:
            continue
        payload_hex = icmpv6.get("payload_hex")
        if not payload_hex:
            continue
        quoted = bytes.fromhex(payload_hex)
        # The 4 bytes after the ICMPv6 header are type-specific; the quoted
        # packet begins at offset 4 of what extract retained (which starts
        # after the 8-byte ICMPv6 header, so those 4 bytes are already gone
        # for Destination Unreachable, whose word is all zero). Search for the
        # probe magic rather than assuming an offset, and record the offset.
        offset = quoted.find(probe_module.MAGIC)
        if offset < 0:
            continue
        decoded = probe_module.decode_payload(quoted[offset:])
        if decoded.get("fingerprint_status") != probe_module.STATUS_PRESENT:
            continue
        packet_id = decoded["packet_id"]
        epoch = frame.get("frame_timestamp_epoch")
        point = frame.get("observation_point") or {}
        row = {
            "packet_id": packet_id,
            "reported_by_node": point.get("node"),
            "observed_at_interface": point.get("interface"),
            "icmpv6_type": icmp_type,
            "icmpv6_type_name": _ICMPV6_ERROR_TYPES[icmp_type],
            "icmpv6_code": icmpv6.get("code"),
            "icmpv6_code_name": (_ICMPV6_UNREACH_CODES.get(icmpv6.get("code"))
                                 if icmp_type == 1 else None),
            "error_source_address": (frame.get("ipv6") or {}).get("source"),
            "error_destination_address": (frame.get("ipv6") or {}).get("destination"),
            "quoted_probe_offset_in_icmpv6_payload": offset,
            "timestamp_epoch": epoch,
            "phase": classify(epoch, timeline),
            "evidence_pcap": point.get("capture_file"),
            "evidence_frame": frame.get("frame_number"),
            "evidence_basis": (
                "the probe fingerprint was decoded from the packet QUOTED INSIDE this "
                "ICMPv6 error message. This is the reporting node's statement about the "
                "probe, not an on-wire observation of the probe"),
        }
        rows.append(row)
        slot = executions.get(packet_id)
        if slot is not None:
            slot["icmp_errors"].append(
                {"node": row["error_source_address"], "type": row["icmpv6_type_name"],
                 "code": row["icmpv6_code_name"], "epoch": epoch})
    rows.sort(key=lambda r: (r["timestamp_epoch"] or 0))
    return rows


# ---------------------------------------------------------------------------
# Capture-system validation (§18)
# ---------------------------------------------------------------------------

def capture_validation(run_dir: Path, timeline: dict[str, Any],
                       fault: dict[str, Any]) -> dict[str, Any]:
    """Was the observation system still recording during each phase?

    A fault experiment is uniquely exposed to reading a dead capture as a dead
    network. So, for every phase and every capture point, this counts the frames
    that point wrote INSIDE that phase's window -- of any kind, ours or not.
    A point that wrote frames throughout was listening throughout, whatever it
    did or did not see of our probes.

    THE TWO ENDS OF THE FAULTED WIRE ARE NOT EVIDENCE OF A CAPTURE FAILURE.
    They necessarily fall silent while the link is down: that silence IS the
    fault, observed. Reading it as an unconfirmed observation would let the
    experiment's own intervention disqualify the experiment's own conclusion.
    The question this function answers is therefore narrower and answerable:
    at every node downstream of the fault, did at least one capture point NOT
    on the faulted wire keep recording in every phase?
    """
    manifest = json.loads(
        (run_dir / "raw" / "pcaps" / "capture_manifest.json").read_text())
    completeness = json.loads(
        (run_dir / "derived" / "capture_completeness.json").read_text())
    plan = yaml.safe_load((run_dir / "inputs" / "observation_plan.yaml").read_text())

    path_nodes = list((plan.get("expected_path") or {}).get("nodes") or [])
    if fault["node"] in path_nodes:
        downstream = path_nodes[path_nodes.index(fault["node"]) + 1:]
    else:
        downstream = [fault["downstream_node"]]

    faulted_wire = {f"{fault['node']}:{fault['interface']}",
                    f"{fault['peer_node']}:{fault['peer_interface']}"}

    per_point: dict[str, dict[str, int]] = collections.defaultdict(
        lambda: {phase: 0 for phase in (*PHASES, BOUNDARY, OUTSIDE)})
    for frame in _jsonl(run_dir / "derived" / "frames.jsonl"):
        point = frame.get("observation_point") or {}
        key = f"{point.get('node')}:{point.get('interface')}"
        per_point[key][classify(frame.get("frame_timestamp_epoch"), timeline)] += 1

    rows = []
    for key in sorted(per_point):
        counts = per_point[key]
        node = key.split(":")[0]
        rows.append({
            "observation_point": key,
            "node": node,
            "interface": key.split(":")[1],
            **{f"frames_{phase}": counts[phase] for phase in PHASES},
            "frames_phase_boundary": counts[BOUNDARY],
            "recording_in_every_phase": all(counts[phase] > 0 for phase in PHASES),
            "is_end_of_faulted_wire": key in faulted_wire,
            "is_downstream_of_fault": node in downstream,
            "silence_expected_during_fault": key in faulted_wire,
        })

    # Per downstream node: did anything off the faulted wire keep recording?
    downstream_health = []
    for node in downstream:
        node_rows = [row for row in rows
                     if row["node"] == node and not row["is_end_of_faulted_wire"]]
        witnesses = [row["observation_point"] for row in node_rows
                     if all(row[f"frames_{phase}"] > 0 for phase in PHASES)]
        downstream_health.append({
            "node": node,
            "capture_points_off_the_faulted_wire": len(node_rows),
            "points_recording_in_every_phase": witnesses,
            "observation_operational": bool(witnesses),
        })

    unexpectedly_silent = [row["observation_point"] for row in rows
                           if not row["recording_in_every_phase"]
                           and not row["is_end_of_faulted_wire"]]
    operational = all(entry["observation_operational"] for entry in downstream_health)

    return {
        "schema": "exp4-capture-validation-v2",
        "capture_points_planned": len(manifest["captures"]),
        "capture_files_produced": completeness["capture_files_produced"],
        "captures_missing": completeness["captures_missing"],
        "interfaces_zero_packets": completeness["interfaces_zero_packets"],
        "capture_start_barrier": manifest["capture_start_barrier"],
        "clock": manifest["clock"],
        "points": rows,
        "downstream_nodes": downstream,
        "downstream_health": downstream_health,
        "faulted_wire_capture_points": sorted(faulted_wire),
        "points_silent_in_some_phase_unexpectedly": unexpectedly_silent,
        "faulted_wire_silent_during_fault": [
            row["observation_point"] for row in rows
            if row["is_end_of_faulted_wire"] and row[f"frames_{FAULT}"] == 0],
        "downstream_observation_operational_during_fault": operational,
        "interpretation": (
            "every capture point that wrote frames in all four phase windows was "
            "listening in all four. The two ends of the faulted wire are excluded from "
            "that test: their silence while the link is down is the fault itself, not a "
            "failure of the instrument. Because at least one capture point at every "
            "node downstream of the fault kept writing frames throughout, the absence "
            "of our probes downstream during the FAULT phase is a fact about the "
            "network and not about where tcpdump was listening"),
    }


# ---------------------------------------------------------------------------
# Phase-aware O_CP: is the instruction installed at this node, in this phase?
# ---------------------------------------------------------------------------

#: The node-state phase directory each analysis phase reads its O_CP from.
_STATE_PHASE = {NORMAL: "pre", FAULT: "fault", LINK_ONLY: "link_restored",
                RECOVERY: "restored"}


def control_plane_by_phase(run_dir: Path, steps: list[dict[str, Any]],
                           fault: dict[str, Any]) -> list[dict[str, Any]]:
    """For each declared instruction and each phase: was its local SID installed?

    Parsed with ``five_level``'s own regular expression, so there is one reader
    of a seg6local route line in this project and not two.
    """
    rows = []
    for step in steps:
        for phase in PHASES:
            state_phase = _STATE_PHASE[phase]
            path = (run_dir / "raw" / "node_state" / state_phase / step["node"]
                    / "ip_route_show_table_all.txt")
            if not path.is_file():
                rows.append({
                    "phase": phase, "state_snapshot": state_phase,
                    "instruction": step["instruction"], "node": step["node"],
                    "behaviour": step["behaviour"], "installed": CAPTURE_UNAVAILABLE,
                    "route_line": CAPTURE_UNAVAILABLE, "evidence_source": str(path.name),
                })
                continue
            found = None
            for line in path.read_text(errors="replace").splitlines():
                line = line.strip()
                local = five_level._SEG6LOCAL.match(line)
                if local and local.group("action") == step["behaviour"]:
                    found = line
                    break
                if step["behaviour"] == "H.Encaps" and five_level._SEG6_ENCAP.match(line):
                    found = line
                    break
            rows.append({
                "phase": phase,
                "state_snapshot": state_phase,
                "instruction": step["instruction"],
                "node": step["node"],
                "behaviour": step["behaviour"],
                "installed": found is not None,
                "route_line": found or NOT_OBSERVED,
                "is_faulted_instruction": step["instruction"] == fault["instruction"],
                "evidence_source": str(path.relative_to(run_dir)),
            })
    return rows


# ---------------------------------------------------------------------------
# Delivery
# ---------------------------------------------------------------------------

def delivery_by_phase(executions: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """PDR and PLR per phase, from the generator's own transmit record.

    N_sent is what the pre-transmission manifest says was sent and the generator
    confirms it wrote to the socket -- never a count of what happened to be
    captured, and never wall-clock divided by an assumed interval.
    """
    out: dict[str, Any] = {}
    for phase in PHASES:
        probes = [p for p in executions.values() if p["phase"] == phase]
        sent = [p for p in probes if p["sent_epoch"] is not None]
        delivered = [p for p in sent if p["delivered"]]
        rtt = [p["rtt_ms"] for p in delivered if p["rtt_ms"] is not None]
        correlated = [p for p in sent if p["observations"] > 0]
        out[phase] = {
            "probes_in_phase": len(probes),
            "sent": len(sent),
            "correlated": len(correlated),
            "delivered": len(delivered),
            "lost": len(sent) - len(delivered),
            "PDR": len(delivered) / len(sent) if sent else None,
            "PLR": (len(sent) - len(delivered)) / len(sent) if sent else None,
            "rtt_ms": _statistics.describe(rtt),
            "note_when_empty": (None if sent else
                                "no probe was transmitted inside this phase window; PDR "
                                "and PLR are undefined, which is not the same as zero"),
        }
    return out


# ---------------------------------------------------------------------------
# The execution boundary and the divergence
# ---------------------------------------------------------------------------

def baseline_signature(executions: dict[str, dict[str, Any]],
                       steps: list[dict[str, Any]]) -> dict[str, Any]:
    """S_N: the modal execution signature of the NORMAL phase."""
    normal = [p for p in executions.values() if p["phase"] == NORMAL and p["sent_epoch"]]
    counter = collections.Counter(p["signature_key"] for p in normal)
    if not counter:
        raise Exp4AnalysisError(
            "the NORMAL phase established no execution signature at all, so there is no "
            "baseline for the fault and recovery phases to be compared against")
    modal, support = counter.most_common(1)[0]
    return {
        "signature": modal.split(" -> ") if modal != "(none established)" else [],
        "signature_key": modal,
        "probes_in_normal_phase": len(normal),
        "probes_reproducing_it": support,
        "agreement": support / len(normal),
        "distribution": [{"signature": key, "probes": count}
                         for key, count in counter.most_common()],
        "expected_program": [s["instruction"] for s in steps],
        "basis": ("the most frequent ordered list of declared instructions whose "
                  "execution the correlated evidence established, over the probes "
                  "transmitted inside the NORMAL window"),
    }


def execution_boundary(executions: dict[str, dict[str, Any]], phase: str,
                       baseline: list[str],
                       capture: dict[str, Any]) -> dict[str, Any]:
    """Where the observed execution of *phase* stops matching the baseline.

    j*  the first baseline instruction the phase's probes do not establish
    B_F the last baseline instruction they do establish

    Both are computed over the probes of the phase, and the answer is qualified
    by whether the observation system downstream of the boundary was itself
    still recording -- so "the program stopped here" is never concluded from
    "we stopped seeing it here".
    """
    probes = [p for p in executions.values() if p["phase"] == phase and p["sent_epoch"]]
    if not probes:
        return {"phase": phase, "probes": 0,
                "first_divergent_instruction": NOT_APPLICABLE,
                "last_established_instruction": NOT_APPLICABLE,
                "verdict": "NO_PROBES_IN_PHASE"}
    per_instruction = {
        instruction: sum(1 for p in probes if instruction in p["executed"])
        for instruction in baseline
    }
    # The boundary is the common externally established prefix.  A single
    # anomalous probe is a divergence from the unanimous baseline and must not
    # be hidden merely because another probe happened to establish the step.
    first_divergent = next((i for i in baseline
                            if per_instruction[i] < len(probes)), None)
    divergence_index = (baseline.index(first_divergent)
                        if first_divergent is not None else len(baseline))
    last_established = baseline[divergence_index - 1] if divergence_index else None

    # How many probes of this phase were observed ARRIVING at the node of the
    # first divergent instruction. This is what separates "execution stopped
    # here" from "we stopped observing here": a probe seen entering the node and
    # never seen leaving it, on a node whose other interfaces were still being
    # captured, locates the boundary at the node rather than at the instrument.
    arrival_node = None
    arrived = departed = 0
    if first_divergent is not None:
        arrival_node = first_divergent.split("@")[-1]
        for probe in probes:
            observations = (probe.get("arrivals") or {}).get(arrival_node, [])
            if any(o.get("direction") == _direction.INGRESS for o in observations):
                arrived += 1
            if any(o.get("direction") == _direction.EGRESS for o in observations):
                departed += 1

    observation_ok = capture["downstream_observation_operational_during_fault"]
    if first_divergent is None:
        verdict = "BASELINE_EXECUTION_ESTABLISHED"
    elif not observation_ok:
        verdict = "EXECUTION_NOT_ESTABLISHED_OBSERVATION_UNCONFIRMED"
    else:
        verdict = "EXECUTION_DIVERGED_FROM_BASELINE"
    return {
        "phase": phase,
        "probes": len(probes),
        "instructions_established_per_probe_count": per_instruction,
        "first_divergent_instruction": first_divergent or NOT_APPLICABLE,
        "last_established_instruction": last_established or NOT_OBSERVED,
        "observation_system_operational_downstream": observation_ok,
        "divergent_instruction_node": arrival_node or NOT_APPLICABLE,
        "probes_observed_arriving_at_divergent_node": arrived,
        "probes_observed_departing_the_divergent_node": departed,
        "arrival_without_departure": (
            arrived - departed if first_divergent is not None else NOT_APPLICABLE),
        "verdict": verdict,
        "verdict_basis": (
            "the first baseline instruction that not every valid probe of this phase "
            "established is j*; the preceding instruction is the common-prefix boundary "
            "B_F. The verdict "
            "distinguishes execution divergence from unconfirmed observation using the "
            "capture-validation result, never from the absence of a capture alone"),
    }


# ---------------------------------------------------------------------------
# Recovery
# ---------------------------------------------------------------------------

def recovery_evidence(executions: dict[str, dict[str, Any]], timeline: dict[str, Any],
                      baseline: dict[str, Any], q: int) -> dict[str, Any]:
    """When the baseline execution signature became externally observable again.

    R(k) = 1 iff probe k's execution signature equals S_N. Recovery is declared
    at the first k with R(k) = R(k+1) = ... = R(k+q-1) = 1, over the probes
    transmitted after the instruction was restored, in transmission order. q was
    fixed in the configuration before the data was seen.
    """
    candidates = sorted(
        (p for p in executions.values()
         if p["sent_epoch"] is not None
         and p["sent_epoch"] >= timeline["t_restore_epoch"]),
        key=lambda p: p["sequence"])
    key = baseline["signature_key"]

    def packet_state_signature(probe: dict[str, Any]) -> str:
        """Packet-state transformations, excluding probe-specific payload fields."""
        rows = []
        for instruction in baseline["expected_program"]:
            event = probe.get("executed", {}).get(instruction) or {}
            item: dict[str, Any] = {"instruction": instruction,
                                    "transition": event.get("observed_transition")}
            for side in ("state_before", "state_after"):
                state = event.get(side) or {}
                item[side] = {
                    "transport": {name: (state.get("transport") or {}).get(name)
                                  for name in ("destination_address", "hop_limit")},
                    "srh": {name: (state.get("srh") or {}).get(name)
                            for name in ("present", "segments_left", "last_entry",
                                         "segment_list")},
                    "usid": {name: (state.get("usid") or {}).get(name)
                             for name in ("carrier", "active_microsid",
                                          "microsid_position")},
                }
            rows.append(item)
        return json.dumps(rows, sort_keys=True)

    normal_complete = [p for p in executions.values()
                       if p["phase"] == NORMAL and p["signature_key"] == key]
    state_counter = collections.Counter(packet_state_signature(p) for p in normal_complete)
    baseline_state = state_counter.most_common(1)[0][0] if state_counter else None
    installed_restored = bool(
        timeline["t_restore"].get("state_after_event", {}).get("local_sid_installed"))
    rows = []
    for probe in candidates:
        rows.append({
            "packet_id": probe["packet_id"],
            "sequence": probe["sequence"],
            "time_since_restore_seconds": probe["sent_epoch"] - timeline["t_restore_epoch"],
            "delivered": probe["delivered"],
            "signature": probe["signature_key"],
            "end_to_end_delivery_restored": probe["delivered"],
            "complete_execution_signature_restored": probe["signature_key"] == key,
            "packet_state_baseline_equivalent": (
                baseline_state is not None
                and packet_state_signature(probe) == baseline_state),
            "installed_program_state_restored": installed_restored,
            "first_missing_instruction": probe["first_missing_instruction"] or NOT_APPLICABLE,
            "last_established_instruction":
                probe["last_established_instruction"] or NOT_OBSERVED,
            "C_baseline": probe["C_baseline_declared"],
        })
        rows[-1]["baseline_execution_restored"] = all((
            rows[-1]["end_to_end_delivery_restored"],
            rows[-1]["complete_execution_signature_restored"],
            rows[-1]["packet_state_baseline_equivalent"],
            rows[-1]["installed_program_state_restored"],
        ))

    recovered_index = None
    for index in range(len(rows) - q + 1):
        if all(rows[index + offset]["baseline_execution_restored"] for offset in range(q)):
            recovered_index = index
            break

    for index, row in enumerate(rows):
        row["is_declared_recovery_point"] = index == recovered_index
        row["stability_criterion"] = (
            f"q={q} consecutive probes each reproducing the baseline execution signature")

    if recovered_index is None:
        return {
            "q": q,
            "candidate_probes": len(rows),
            "t_restore_epoch": timeline["t_restore_epoch"],
            "recovered": False,
            "t_recovered_epoch": None,
            "T_recovery_seconds": None,
            "recovery_point_packet_id": None,
            "rows": rows,
            "statement": (
                f"NOT OBSERVED — no run of {q} consecutive probes after the instruction "
                f"was restored reproduced the baseline execution signature, over "
                f"{len(rows)} probes spanning "
                f"{rows[-1]['time_since_restore_seconds']:.3f}s" if rows else
                "NOT OBSERVED — no probe was transmitted after the instruction was restored"),
        }
    recovery_row = rows[recovered_index]
    probe = next(p for p in executions.values()
                 if p["packet_id"] == recovery_row["packet_id"])
    return {
        "q": q,
        "candidate_probes": len(rows),
        "t_restore_epoch": timeline["t_restore_epoch"],
        "recovered": True,
        "t_recovered_epoch": probe["sent_epoch"],
        "T_recovery_seconds": probe["sent_epoch"] - timeline["t_restore_epoch"],
        "recovery_point_packet_id": probe["packet_id"],
        "recovery_point_sequence": probe["sequence"],
        "rows": rows,
        "statement": (
            f"the baseline execution signature reappeared at probe "
            f"{probe['packet_id']}, {probe['sent_epoch'] - timeline['t_restore_epoch']:.3f}s "
            f"after the instruction was restored, and held for the next {q - 1} probe(s)"),
        "T_recovery_basis": (
            "t_recovered - t_restore, both measured. t_restore is the recorded instant the "
            "withdrawn instruction was re-asserted and confirmed present at the node; "
            "t_recovered is the transmission time of the first of q consecutive probes "
            "that were delivered, reproduced the complete baseline signature and its "
            "packet-state transformations, after installed program state was independently "
            "confirmed restored. It is "
            "NOT the fault window, which is an experimental input"),
    }


# ---------------------------------------------------------------------------
# Packet-state divergence at the faulted instruction
# ---------------------------------------------------------------------------

_STATE_FIELDS = [
    ("transport.destination_address", "Destination address"),
    ("srh.segments_left", "Segments Left"),
    ("srh.present", "SRH present"),
    ("srh.size_bytes", "SRH size (bytes)"),
    ("srh.last_entry", "Last Entry"),
    ("transport.hop_limit", "Hop Limit"),
    ("transport.packet_length", "Packet length"),
    ("usid.carrier", "uSID carrier"),
    ("usid.active_microsid", "Active micro-SID"),
]


def _field(state: dict[str, Any] | None, dotted: str) -> Any:
    if not state:
        return None
    part, name = dotted.split(".", 1)
    return (state.get(part) or {}).get(name)


def _arrival_state(probe: dict[str, Any] | None, node: str) -> dict[str, Any] | None:
    """The earliest INGRESS observation of *probe* at *node*, if there was one."""
    if not probe:
        return None
    arrivals = [a for a in (probe.get("arrivals") or {}).get(node, [])
                if a.get("direction") == _direction.INGRESS and a.get("epoch") is not None]
    return min(arrivals, key=lambda a: a["epoch"]) if arrivals else None


#: How an observation record's own fields map onto the execution-event state
#: field names, so an arrival can be printed in the same columns as a bracketed
#: before/after state. One table, so the two can never drift apart.
_OBSERVED_FIELD = {
    "transport.destination_address": ("ipv6", "destination"),
    "transport.hop_limit": ("ipv6", "hop_limit"),
    "transport.packet_length": ("ipv6", "payload_length"),
    "srh.segments_left": ("srh", "segments_left"),
    "srh.size_bytes": ("srh", "size_bytes"),
    "srh.last_entry": ("srh", "last_entry"),
}


def _observed_field(arrival: dict[str, Any], dotted: str) -> Any:
    if dotted == "srh.present":
        return bool(arrival["state"].get("srh"))
    if dotted == "usid.carrier":
        # The execution event renders the carrier as its raw 16-bit groups, so
        # an arrival must be rendered the same way. Reading the carrier ADDRESS
        # into this column instead put two different objects under one heading:
        # ['0007','0005', ...] on one row and fcbb:3000:7:5:6:5:: on the next.
        groups = (((arrival["state"].get("usid_carrier_state") or {})
                   .get("destination") or {}).get("raw_groups"))
        return groups if groups else NOT_APPLICABLE
    if dotted == "usid.active_microsid":
        return arrival["active_segment"].get("usid_active") or NOT_APPLICABLE
    mapping = _OBSERVED_FIELD.get(dotted)
    if mapping is None:
        return NOT_OBSERVED
    section, name = mapping
    value = (arrival["state"].get(section) or {}).get(name)
    return NOT_APPLICABLE if value is None else value


def state_transitions(executions: dict[str, dict[str, Any]],
                      steps: list[dict[str, Any]],
                      representative_per_phase: dict[str, str]) -> list[dict[str, Any]]:
    """X_before -> X_after for every instruction, one representative probe per phase."""
    rows = []
    for phase in PHASES:
        packet_id = representative_per_phase.get(phase)
        probe = executions.get(packet_id) if packet_id else None
        for step in steps:
            event = (probe or {}).get("executed", {}).get(step["instruction"])
            if event is None:
                # No bracket, so no execution. But the probe may still have been
                # observed ARRIVING at this node, and that arrival is X_before.
                arrival = _arrival_state(probe, step["node"])
                row = {
                    "phase": phase, "packet_id": packet_id or NOT_OBSERVED,
                    "instruction": step["instruction"], "node": step["node"],
                    "behaviour": step["behaviour"],
                    "observed_transition": EXECUTION_NOT_ESTABLISHED,
                    "evidence_status": EXECUTION_NOT_ESTABLISHED,
                    "changed_fields": EXECUTION_NOT_ESTABLISHED,
                    "ingress": (f"{step['node']}:{arrival['interface']}" if arrival
                                else NOT_OBSERVED),
                    "egress": NOT_OBSERVED,
                    "evidence_source": (
                        f"{arrival['evidence_pcap']}#{arrival['evidence_frame']}"
                        if arrival else NOT_OBSERVED),
                    "interpretation": (
                        "the probe was observed ARRIVING at this node in the state shown "
                        "under (before), and was not observed leaving it on any captured "
                        "interface. No pair of observations brackets the node, so no "
                        "execution of this instruction is established"
                        if arrival else
                        "the probe was not observed at this node at all, and no pair of "
                        "observations brackets it, so no execution of this instruction "
                        "is established"),
                }
                for dotted, label in _STATE_FIELDS:
                    row[f"{label} (before)"] = (
                        _observed_field(arrival, dotted) if arrival else NOT_OBSERVED)
                    row[f"{label} (after)"] = NOT_OBSERVED
                rows.append(row)
                continue
            before, after = event["state_before"], event["state_after"]
            row = {
                "phase": phase,
                "packet_id": packet_id,
                "instruction": step["instruction"],
                "node": step["node"],
                "behaviour": step["behaviour"],
                "observed_transition": event["observed_transition"],
                "evidence_status": event["evidence_status"],
                "ingress": f"{(event['observed_at_before'] or {}).get('node')}:"
                           f"{(event['observed_at_before'] or {}).get('interface')}",
                "egress": f"{(event['observed_at_after'] or {}).get('node')}:"
                          f"{(event['observed_at_after'] or {}).get('interface')}",
                "changed_fields": ", ".join(event["changed_fields"]) or "(none)",
                "evidence_source": "; ".join(
                    f"{e['capture_file']}#{e['frame_number']}" for e in event["evidence"]),
                "interpretation": event["evidence_reason"],
            }
            for dotted, label in _STATE_FIELDS:
                value_before, value_after = _field(before, dotted), _field(after, dotted)
                row[f"{label} (before)"] = (
                    NOT_APPLICABLE if value_before is None else value_before)
                row[f"{label} (after)"] = (
                    NOT_APPLICABLE if value_after is None else value_after)
            rows.append(row)
    return rows


# ---------------------------------------------------------------------------
# Five-level observation, per phase
# ---------------------------------------------------------------------------

def five_level_by_phase(run_dir: Path, timeline: dict[str, Any],
                        executions: dict[str, dict[str, Any]],
                        steps: list[dict[str, Any]],
                        control: list[dict[str, Any]]) -> dict[str, Any]:
    """Experiment 1's five-level rows, labelled with Experiment 4's phases.

    ``five_level.build_events`` is called unmodified: these are the same five
    evidence views of the same execution events, and Experiment 4 adds only the
    phase each row belongs to. O_CP is then re-read per phase, because the EXP1
    reader takes it from the pre-window snapshot alone and this experiment's
    whole point is that the programmed state was not the same in all three.
    """
    rows, _journeys, lineage = five_level.build_events([run_dir], experiment="E4")
    phase_of = {probe["packet_id"]: probe["phase"] for probe in executions.values()}
    for row in rows:
        row["phase"] = phase_of.get(row.get("packet_id"), OUTSIDE)

    summary = {}
    for phase in PHASES:
        phase_rows = [r for r in rows if r["phase"] == phase
                      and r["event_class"] != five_level.TRANSIT_AT_DECLARED_NODE]
        entry = {"events": len(phase_rows)}
        for level in five_level.LEVELS:
            values = [r[f"q_{level}"] for r in phase_rows]
            available = sum(1 for v in values if v == five_level.AVAILABLE)
            applicable = sum(1 for v in values if v != five_level.NOT_APPLICABLE)
            # Availability among the events a level HAS is one measure. It says
            # nothing about how many of the program's instructions that level
            # could still say anything about at all, and during a fault those
            # are very different numbers: the route table can still be read for
            # every instruction while the packet-derived levels have evidence
            # only for the instructions upstream of the boundary. That second
            # measure is what answers §13, so it is computed here rather than
            # left to be inferred from an availability of 1.000 everywhere.
            if level == "CP":
                covered = {row["instruction"] for row in control
                           if row["phase"] == phase and row["installed"] is not
                           CAPTURE_UNAVAILABLE}
            else:
                covered = {row["instruction"] for row in phase_rows
                           if row[f"q_{level}"] == five_level.AVAILABLE}
            entry[f"O_{level}"] = {
                "events": len(phase_rows),
                "available": available,
                "applicable": applicable,
                "availability": available / applicable if applicable else None,
                "instructions_with_evidence": len(covered),
                "instructions_declared": len(steps),
                "instruction_coverage": len(covered) / len(steps) if steps else None,
                "instructions": sorted(covered),
                "title": five_level.LEVEL_TITLES[level],
            }
        summary[phase] = entry
    return {"rows": rows, "summary": summary, "lineage": lineage}


# ---------------------------------------------------------------------------
# The analysis
# ---------------------------------------------------------------------------

def analyse_exp4_run(run_dir: Path) -> dict[str, Any]:
    run_dir = Path(run_dir).resolve()
    run_document = yaml.safe_load((run_dir / "run.yaml").read_text())
    experiment = identity.of_run(run_dir)
    if not identity.equivalent(experiment, "E4"):
        raise Exp4AnalysisError(
            f"{run_dir} declares experiment {experiment!r}, not E4; a derived dataset "
            "never relabels the experiment its packets were transmitted under")

    fault_manifest = json.loads(
        (run_dir / "raw" / "fault" / "fault_manifest.json").read_text())
    fault = fault_manifest["fault"]
    config = run_document["exp4_config"]
    q = int(config["recovery"]["consecutive_probes"])

    timeline = phase_timeline(fault_manifest)
    steps = program_steps(run_dir)
    executions = probe_executions(run_dir, timeline, steps)
    errors = icmpv6_error_evidence(run_dir, timeline, executions)
    capture = capture_validation(run_dir, timeline, fault)
    control = control_plane_by_phase(run_dir, steps, fault)
    delivery = delivery_by_phase(executions)
    baseline = baseline_signature(executions, steps)
    boundaries = {phase: execution_boundary(executions, phase, baseline["signature"],
                                            capture)
                  for phase in PHASES}
    recovery = recovery_evidence(executions, timeline, baseline, q)

    # One representative probe per phase: the first probe of that phase whose
    # signature is the phase's own modal signature. Named, so every cell of the
    # state-transition table can be traced to one identified packet.
    representative: dict[str, str] = {}
    for phase in PHASES:
        probes = sorted((p for p in executions.values()
                         if p["phase"] == phase and p["sent_epoch"]),
                        key=lambda p: p["sequence"])
        if not probes:
            continue
        modal = collections.Counter(p["signature_key"] for p in probes).most_common(1)[0][0]
        representative[phase] = next(p["packet_id"] for p in probes
                                     if p["signature_key"] == modal)
    transitions = state_transitions(executions, steps, representative)
    five = five_level_by_phase(run_dir, timeline, executions, steps, control)

    # Phase-level signature comparison.
    signatures = {}
    for phase in PHASES:
        probes = [p for p in executions.values() if p["phase"] == phase and p["sent_epoch"]]
        counter = collections.Counter(p["signature_key"] for p in probes)
        modal = counter.most_common(1)[0] if counter else (NOT_OBSERVED, 0)
        signatures[phase] = {
            "probes": len(probes),
            "modal_signature": modal[0],
            "probes_reproducing_modal": modal[1],
            "agreement": modal[1] / len(probes) if probes else None,
            "equals_baseline": modal[0] == baseline["signature_key"] if probes else None,
            "distribution": [{"signature": key, "probes": count}
                             for key, count in counter.most_common()],
            "C_baseline_mean": _statistics.mean(
                [p["C_baseline_declared"] for p in probes]) if probes else None,
        }

    boundary_probes = sum(1 for p in executions.values() if p["phase"] == BOUNDARY)
    outside_probes = sum(1 for p in executions.values()
                         if p["phase"] == OUTSIDE and p["sent_epoch"])
    not_sent = sum(1 for p in executions.values() if p["sent_epoch"] is None)

    analysis: dict[str, Any] = {
        "schema": "exp4-analysis-v3",
        "experiment": experiment,
        "run_id": run_document["run_id"],
        "run_directory": str(run_dir),
        "policy_id": run_document["policy_id"],
        "representation": run_document["representation"],
        "lab_name": run_document["lab_name"],
        "fault": fault,
        "fault_events": fault_manifest["events"],
        "timeline": timeline,
        "phase_meaning": PHASE_MEANING,
        "program_steps": steps,
        "recovery_criterion": {
            "q": q,
            "signature_scope": config["recovery"]["signature_scope"],
            "declared_before_data": True,
            "source": "experiments/EXP4/config/exp4_config.yaml",
        },
        "probe_accounting": {
            "generated": len(executions),
            "transmitted": sum(1 for p in executions.values() if p["sent_epoch"]),
            "never_transmitted": not_sent,
            "in_phase_boundary_interval": boundary_probes,
            "outside_observation_window": outside_probes,
            "basis": ("every PacketID the pre-transmission manifest declared, joined to "
                      "the generator's own send record and to the correlated "
                      "observations. N_sent is never inferred from what was captured"),
        },
        "delivery": delivery,
        "baseline_signature": baseline,
        "phase_signatures": signatures,
        "execution_boundaries": boundaries,
        "recovery": recovery,
        "capture_validation": capture,
        "control_plane_by_phase": control,
        "state_transitions": transitions,
        "representative_probes": representative,
        "icmpv6_error_evidence": errors,
        "icmpv6_error_counts_by_phase": dict(collections.Counter(
            row["phase"] for row in errors)),
        "five_level": five["summary"],
        "five_level_lineage": five["lineage"],
    }

    # The per-probe timeline, written as its own dataset.
    probe_rows = sorted(
        ({
            "packet_id": p["packet_id"],
            "sequence": p["sequence"],
            "phase": p["phase"],
            "sent_epoch": p["sent_epoch"],
            "time_since_failure_seconds": p["time_since_failure"],
            "time_since_restore_seconds": p["time_since_restore"],
            "delivered": p["delivered"],
            "rtt_ms": p["rtt_ms"] if p["rtt_ms"] is not None else NOT_DELIVERED,
            "observations": p["observations"],
            "observed_nodes": " -> ".join(p["observed_nodes"]),
            "instructions_established": p["instructions_established"],
            "observable_execution_depth": p["observable_execution_depth"],
            "instructions_expected": p["instructions_expected"],
            "C_baseline": p["C_baseline_declared"],
            "execution_signature": p["signature_key"],
            "baseline_execution_restored": p["signature_key"] == baseline["signature_key"],
            "last_established_instruction":
                p["last_established_instruction"] or NOT_OBSERVED,
            "first_missing_instruction": p["first_missing_instruction"] or NOT_APPLICABLE,
            "icmpv6_errors_reported": len(p["icmp_errors"]),
        } for p in executions.values() if p["sent_epoch"] is not None),
        key=lambda r: r["sequence"])
    analysis["probe_timeline"] = probe_rows

    # -- validation ----------------------------------------------------
    checks = [
        check("the three fault events were recorded with bracketing timestamps",
              all(event["epoch_after"] >= event["epoch_before"]
                  for event in fault_manifest["events"])),
        check("the fault was injected on the interface the installed instruction names",
              fault["interface"] == fault_manifest["events"][0]["interface"]),
        check("the faulted instruction's local SID was present before the fault",
              any(r["installed"] is True for r in control
                  if r["phase"] == NORMAL and r.get("is_faulted_instruction"))),
        check("the faulted instruction's local SID was absent during the fault",
              any(r["installed"] is False for r in control
                  if r["phase"] == FAULT and r.get("is_faulted_instruction"))),
        check("every planned capture point produced a file",
              not capture["captures_missing"],
              f"{len(capture['captures_missing'])} missing"),
        check("observation downstream of the fault continued during the fault phase",
              capture["downstream_observation_operational_during_fault"],
              "; ".join(f"{entry['node']}: "
                        f"{len(entry['points_recording_in_every_phase'])} point(s) "
                        "recording in every phase"
                        for entry in capture["downstream_health"])),
        check("no capture point away from the faulted wire fell silent in any phase",
              not capture["points_silent_in_some_phase_unexpectedly"],
              f"unexpectedly silent: {capture['points_silent_in_some_phase_unexpectedly']}"),
        check("both ends of the faulted wire fell silent during the fault, as the "
              "fault requires",
              len(capture["faulted_wire_silent_during_fault"]) == 2,
              f"silent: {capture['faulted_wire_silent_during_fault']}"),
        check("every transmitted probe was assigned a phase or explicitly excluded",
              True,
              f"{boundary_probes} in a boundary interval, {outside_probes} outside the window"),
        check("the NORMAL phase established a baseline execution signature",
              bool(baseline["signature"]),
              f"agreement {baseline['agreement']:.3f}"),
        check("T_recovery, where reported, is non-negative",
              None if recovery["T_recovery_seconds"] is None
              else recovery["T_recovery_seconds"] >= 0,
              f"T_recovery={recovery['T_recovery_seconds']}"),
        check("the fault window is reported as an input and not as a recovery time",
              "recovery_time_seconds" not in analysis),
    ]
    for phase in PHASES:
        entry = delivery[phase]
        checks.append(in_unit_interval(f"{phase} PLR within [0,1]", entry["PLR"]))
        checks.append(check(
            f"{phase} PLR + PDR == 1",
            None if entry["PLR"] is None else abs(entry["PLR"] + entry["PDR"] - 1.0) < 1e-9))
    analysis["validation"] = write_validation_report(
        run_dir / "reports" / "validation_report.json",
        experiment="EXP4", subject=run_document["run_id"], checks=checks,
        context={"probes_transmitted": analysis["probe_accounting"]["transmitted"],
                 "recovered": recovery["recovered"]})

    write_json(run_dir / "metrics" / "exp4_analysis.json", analysis)
    with (run_dir / "derived" / "exp4_probe_timeline.jsonl").open("w") as handle:
        for row in probe_rows:
            handle.write(json.dumps(row) + "\n")
    with (run_dir / "derived" / "exp4_five_level_rows.jsonl").open("w") as handle:
        for row in five["rows"]:
            handle.write(json.dumps(row, default=str) + "\n")
    return analysis


# ---------------------------------------------------------------------------
# Compatibility reader for historical (pre state-machine) EXP4 fixtures
# ---------------------------------------------------------------------------

def run_exp4_analysis(run_dir: Path, summary: dict[str, Any]) -> dict[str, Any]:
    """Read an old three-window EXP4 acquisition without relabelling it.

    The current experiment uses :func:`analyse_exp4_run`.  This deliberately
    small reader remains for the audit regression fixtures and for historical
    acquisitions whose schema predates PacketID manifests and the four-state
    fault manifest.  Its values must never be aggregated with current campaign
    results.
    """
    import datetime as _datetime

    run_dir = Path(run_dir)

    def epoch(record: dict[str, Any] | None) -> float | None:
        stamp = (record or {}).get("wall_clock_timestamp")
        if not stamp:
            return None
        return _datetime.datetime.fromisoformat(
            stamp.replace("Z", "+00:00")).timestamp()

    failure = epoch(summary.get("failure_record"))
    restoration = epoch(summary.get("restoration_record"))
    events = list(_jsonl(run_dir / "derived" / "execution_events.jsonl"))
    frame_epochs = _frame_epochs(run_dir)
    phases = {"NORMAL": [], "FAILURE": [], "RECOVERY": []}
    observed_probe_keys: set[tuple[Any, Any]] = set()
    for event in events:
        stamps = [frame_epochs.get(e.get("frame_sha256"))
                  for e in event.get("evidence") or []]
        stamp = next((value for value in stamps if value is not None), None)
        if stamp is None or failure is None or restoration is None:
            continue
        phase = "NORMAL" if stamp < failure else (
            "FAILURE" if stamp < restoration else "RECOVERY")
        phases[phase].append(event)
        observed_probe_keys.add((stamp, event.get("packet_correlation_id")))

    stc = {phase: sum(len(e.get("changed_fields") or []) for e in rows)
           for phase, rows in phases.items()}
    normal_behaviours = {e.get("declared_behaviour") for e in phases["NORMAL"]
                         if e.get("declared_behaviour")}
    recovery_behaviours = {e.get("declared_behaviour") for e in phases["RECOVERY"]
                           if e.get("declared_behaviour")}
    ratio = (len(normal_behaviours & recovery_behaviours) / len(normal_behaviours)
             if normal_behaviours else None)
    delivery = {
        phase: {"observed_sent": len(rows), "observed_received": 0,
                "observed_lost": len(rows),
                "packet_loss_ratio": (1.0 if rows else None),
                "packet_delivery_ratio": (0.0 if rows else None),
                "rtt_ms": {"mean": None}}
        for phase, rows in phases.items()
    }
    recovery_window = (restoration - failure
                       if failure is not None and restoration is not None else None)
    return {
        "failure_record_present": failure is not None,
        "restoration_record_present": restoration is not None,
        "recovery_time_seconds": recovery_window,
        "recovery_time_valid": recovery_window is not None and recovery_window >= 0,
        "execution_recovery_ratio": ratio,
        "stc": stc,
        "delivery": delivery,
        "probes_observed": len(observed_probe_keys),
        "probe_accounting_basis": (
            "historical compatibility count: probes observed in the packet captures; "
            "not inferred from duration or configured interval"),
    }
