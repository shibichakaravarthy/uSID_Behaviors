"""Canonical result datasets — the single authoritative computation.

Everything downstream (figures, workbooks, the manifest) reads what this module
writes. Nothing downstream re-opens a capture, re-grades an event or
recalculates a metric.

Sources, and only these:

    results/P01|P02|P03/run_*      every complete run: 3 logical programs x 2
                                   representations, repeated as each policy
                                   declares, 100 fingerprinted probes each
    results/EXP4/**/run_*          the controlled-failure run

Both are frozen run directories: ``raw/`` is never read for interpretation
here, only ``derived/`` (which ``srv6obs.rederive`` can rebuild from ``raw/``
at any time) plus the run's own frozen ``inputs/``, ``expected/`` and
``run_summary.json``.

Undefined stays undefined. A ratio with an empty denominator is ``None`` and is
written to CSV as an empty cell, never as 0.
"""

from __future__ import annotations

import collections
import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Iterator

import yaml

from srv6obs import identity as _identity
from srv6obs.core import direction as _direction
from srv6obs.core import evidence as _evidence
from srv6obs.core import metrics as _metrics
from srv6obs.core import statistics as _statistics
from srv6obs.core.packet_state import ALL_FIELDS, PAYLOAD_FIELDS, TRANSPORT_FIELDS

ROOT = Path(__file__).resolve().parents[3]
RESULTS = ROOT / "results"
FINAL = RESULTS / "FINAL"

POLICIES = ("P01", "P02", "P03")

#: Ordered for every figure and every sheet, so a reader meets the same order
#: everywhere. Program order: headend, transit, terminal.
BEHAVIOUR_ORDER = ("H.Encaps", "End", "End.X", "End.DX6", "End.DT6")

TRANSITION_ORDER = (_evidence.ENCAPSULATION, _evidence.SEGMENT_ADVANCE,
                    _evidence.CARRIER_ADVANCE, _evidence.DECAPSULATION,
                    _evidence.PLAIN_FORWARD, _evidence.NO_OBSERVED_CHANGE,
                    _evidence.UNCLASSIFIED)

#: The fields a reader of a thesis figure can name. The full comparable set is
#: in the workbook; the figure shows the subset that carries SRv6 semantics.
FIGURE_FIELDS = (
    "transport.destination_address",
    "transport.hop_limit",
    "transport.packet_length",
    "srh.present",
    "srh.segments_left",
    "srh.size_bytes",
    "usid.carrier",
    "usid.carrier_groups_16bit_remaining",
    "usid.logical_instruction_index",
    "usid.logical_program_instructions_remaining",
    "payload.hop_limit",
    "payload.destination_address",
)


# ---------------------------------------------------------------------------
# Run discovery
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Run:
    policy_id: str
    representation: str
    run_id: str
    run_number: int
    directory: Path

    @property
    def condition(self) -> str:
        return f"{self.policy_id}-{self.representation}"

    @property
    def relative(self) -> str:
        return str(self.directory.relative_to(ROOT))


def _yaml(path: Path) -> dict[str, Any]:
    return yaml.safe_load(path.read_text()) or {} if path.is_file() else {}


def discover_runs(experiment: str | None = _identity.DEFAULT_EXPERIMENT) -> list[Run]:
    """Every complete run of the policy corpus that declares *experiment*.

    A run whose ``run.yaml`` does not say ``status: complete`` is not admitted;
    it is listed by :func:`rejected_runs` so the exclusion is visible rather
    than silent.

    The experiment filter is the admission gate. The results tree holds runs of
    more than one experiment, and a run that declared a different experiment
    before transmitting is not evidence about this one. Pass ``None`` only to
    inspect the tree as a whole, never to build a result.
    """
    runs: list[Run] = []
    for policy in POLICIES:
        for directory in sorted((RESULTS / policy).glob("run_*")):
            document = _yaml(directory / "run.yaml")
            if document.get("status") != "complete":
                continue
            if not (directory / "derived" / "execution_event_rows.jsonl").is_file():
                continue
            if experiment is not None and not _identity.equivalent(
                    _identity.of_run(directory), experiment):
                continue
            runs.append(Run(policy_id=document["policy_id"],
                            representation=document["representation"],
                            run_id=document["run_id"],
                            run_number=int(document.get("run_number") or 0),
                            directory=directory))
    return runs


def rejected_runs(experiment: str | None = _identity.DEFAULT_EXPERIMENT
                  ) -> list[dict[str, Any]]:
    """Run directories in the corpus tree that were NOT admitted, with why."""
    rejected = []
    for policy in POLICIES:
        for directory in sorted((RESULTS / policy).glob("run_*")):
            document = _yaml(directory / "run.yaml")
            declared = _identity.of_run(directory)
            reason = None
            if not document:
                reason = "no run.yaml"
            elif document.get("status") != "complete":
                reason = f"run status is {document.get('status')!r}, not 'complete'"
            elif not (directory / "derived" / "execution_event_rows.jsonl").is_file():
                reason = "no reconstructed execution events"
            elif experiment is not None and not _identity.equivalent(declared, experiment):
                reason = (f"declares experiment {declared!r}, not {experiment!r}; "
                          "evidence of another experiment is never relabelled into this "
                          "one")
            if reason:
                rejected.append({"run_directory": str(directory.relative_to(ROOT)),
                                 "declared_experiment": declared, "reason": reason})
    return rejected


def discover_failure_runs() -> list[Path]:
    """Controlled-failure runs that produced reconstructed execution events."""
    return sorted(path.parents[1] for path in
                  (RESULTS / "EXP4").rglob("derived/execution_events.jsonl"))


def discover_repeatability_runs() -> list[Run]:
    """The independently acquired Experiment 5 corpus.

    Experiment 5 is not a second label for Experiment 1's frozen 60-run
    campaign.  Its runs live under ``results/EXP5/runs`` and declare E5 before
    transmission; keeping discovery separate prevents cross-experiment reuse.
    """
    runs: list[Run] = []
    for run_file in sorted((RESULTS / "EXP5" / "runs").rglob("run.yaml")):
        directory = run_file.parent
        document = _yaml(run_file)
        if document.get("status") != "complete":
            continue
        if not _identity.equivalent(_identity.of_run(directory), "E5"):
            continue
        if not (directory / "derived" / "execution_event_rows.jsonl").is_file():
            continue
        runs.append(Run(
            policy_id=document["policy_id"],
            representation=document["representation"],
            run_id=document["run_id"],
            run_number=int(document.get("repetition") or
                           document.get("run_number") or
                           directory.name.lstrip("R") or 0),
            directory=directory,
        ))
    return runs


# ---------------------------------------------------------------------------
# Reading a run
# ---------------------------------------------------------------------------

def jsonl(path: Path) -> Iterator[dict[str, Any]]:
    with path.open(errors="strict") as handle:
        for line in handle:
            if line.strip():
                yield json.loads(line)


def probe_index(run: Run | Path) -> dict[str, dict[str, Any]]:
    """``correlation id -> the generator's probe identity``.

    The correlation id an execution event carries is the ICMPv6 echo key. The
    probe fingerprint that ties the frame to a PacketID listed BEFORE
    transmission lives on the observation record. This is the join that gives
    every derived row its packet-level lineage, and it is taken from the
    observations rather than reconstructed from anything observed.
    """
    directory = run.directory if isinstance(run, Run) else run
    path = directory / "derived" / "observations.jsonl"
    index: dict[str, dict[str, Any]] = {}
    if not path.is_file():
        return index
    for record in jsonl(path):
        key = record.get("packet_id")
        if not key or key in index:
            continue
        probe = record.get("probe") or {}
        if probe.get("fingerprint_status") != "present":
            continue
        index[key] = {
            "probe_packet_id": probe.get("packet_id"),
            "logical_probe_id": probe.get("logical_probe_id"),
            "probe_sequence": probe.get("packet_sequence"),
            "probe_payload_intact": probe.get("payload_intact"),
        }
    return index


def capture_files(run: Run | Path) -> dict[str, str]:
    """``raw/pcaps/<file> -> sha256``, from the run's own capture manifest."""
    directory = run.directory if isinstance(run, Run) else run
    path = directory / "raw" / "pcaps" / "capture_manifest.json"
    if not path.is_file():
        return {}
    document = json.loads(path.read_text())
    entries = document.get("captures") or document.get("entries") or []
    files = {}
    for entry in entries:
        name = entry.get("path") or entry.get("file") or entry.get("capture_file")
        if name:
            files[str(name)] = entry.get("sha256") or entry.get("file_sha256") or ""
    return files


def program(policy_id: str) -> list[dict[str, Any]]:
    """The declared logical program, from the policy file. Declaration only —
    never used as evidence that anything executed."""
    document = _yaml(ROOT / "policies" / f"{policy_id}.yaml")
    instructions = [{"order": 1, "node": document.get("headend"),
                     "behaviour": "H.Encaps", "arguments": {}}]
    for index, entry in enumerate(document.get("behaviours") or [], 2):
        instructions.append({"order": index, "node": entry.get("node"),
                             "behaviour": entry.get("behaviour"),
                             "arguments": entry.get("arguments") or {}})
    return instructions


def policy_metadata(policy_id: str) -> dict[str, Any]:
    document = _yaml(ROOT / "policies" / f"{policy_id}.yaml")
    return {
        "policy_id": policy_id,
        "application": document.get("application"),
        "description": " ".join((document.get("description") or "").split()),
        "source_node": document.get("source_node"),
        "destination_node": document.get("destination_node"),
        "headend": document.get("headend"),
        "declared_probes": (document.get("traffic") or [{}])[0].get("count"),
        "declared_payload_bytes": (document.get("traffic") or [{}])[0].get("payload_bytes"),
        "capture_mode": (document.get("capture") or {}).get("mode"),
    }


def _get(state: dict[str, Any] | None, dotted: str) -> Any:
    value: Any = state
    for part in dotted.split("."):
        value = value.get(part) if isinstance(value, dict) else None
    return value


# ---------------------------------------------------------------------------
# The canonical execution-event table
# ---------------------------------------------------------------------------

EVENT_COLUMNS = [
    "experiment", "policy_id", "representation", "run_id", "run_number",
    "probe_packet_id", "logical_probe_id", "packet_correlation_id",
    "event_id", "execution_order", "node", "node_role", "sr_capable",
    "traffic_direction", "declared_behaviour", "declared_order",
    "observed_transition", "expected_transition_rfc", "transition_matches_rfc",
    "evidence_status", "evidence_reason",
    "ingress_interface", "egress_interface", "bracket_status", "correlation_status",
    "layer_comparable",
    "before_encapsulation_depth", "after_encapsulation_depth",
    "before_transport_da", "after_transport_da",
    "before_transport_hop_limit", "after_transport_hop_limit",
    "before_transport_packet_length", "after_transport_packet_length",
    "before_srh_present", "after_srh_present",
    "before_srh_size_bytes", "after_srh_size_bytes",
    "before_segments_left", "after_segments_left",
    "before_segment_list_length", "after_segment_list_length",
    "before_usid_carrier", "after_usid_carrier",
    "before_active_carrier_group_16bit", "after_active_carrier_group_16bit",
    "before_carrier_groups_16bit_remaining", "after_carrier_groups_16bit_remaining",
    "before_logical_instruction", "after_logical_instruction",
    "before_logical_instruction_index", "after_logical_instruction_index",
    "before_logical_instructions_remaining_in_active_da",
    "after_logical_instructions_remaining_in_active_da",
    "before_logical_program_instructions_remaining",
    "after_logical_program_instructions_remaining",
    "before_active_da_carrier_bits_used", "after_active_da_carrier_bits_used",
    "before_active_da_carrier_bits_remaining", "after_active_da_carrier_bits_remaining",
    "before_carrier_index", "after_carrier_index",
    # Deprecated compatibility aliases; these count 16-bit storage groups.
    "before_usid_microsid_position", "after_usid_microsid_position",
    "before_remaining_microsids", "after_remaining_microsids",
    "before_encapsulation_overhead_bytes", "after_encapsulation_overhead_bytes",
    "delta_hop_limit", "delta_packet_length_bytes", "delta_segments_left",
    "delta_srh_size_bytes", "delta_microsid_position",
    "changed_field_count", "unchanged_field_count", "incomparable_field_count",
    "packet_transformation_density", "state_transition_count",
    "changed_fields",
    "evidence_capture_file_before", "evidence_frame_number_before",
    "evidence_frame_sha256_before",
    "evidence_capture_file_after", "evidence_frame_number_after",
    "evidence_frame_sha256_after",
    "run_directory",
]


def _length(value: Any) -> int | None:
    return len(value) if isinstance(value, (list, tuple)) else None


def execution_events(runs: Iterable[Run], experiment: str = "E1"
                     ) -> Iterator[dict[str, Any]]:
    """One row per reconstructed execution event, with packet-level lineage.

    ``expected_transition_rfc`` is the externally observable signature the
    declared behaviour must present, taken from the behaviour catalogue's
    RFC 8986 / NEXT-CSID mapping (``core.evidence.BEHAVIOUR_EXPECTS``). It is
    the declaration, held beside the observation; the two are never merged.
    """
    for run in runs:
        probes = probe_index(run)
        events = {event["event_id"]: event
                  for event in jsonl(run.directory / "derived" / "execution_events.jsonl")}
        for row in jsonl(run.directory / "derived" / "execution_event_rows.jsonl"):
            event = events.get(row["event_id"], {})
            probe = probes.get(row.get("packet_correlation_id"), {})
            evidence_entries = event.get("evidence") or []
            before_ev = evidence_entries[0] if len(evidence_entries) > 0 else {}
            after_ev = evidence_entries[1] if len(evidence_entries) > 1 else {}
            behaviour = row.get("declared_behaviour")
            expected = _evidence.BEHAVIOUR_EXPECTS.get(behaviour) if behaviour else None
            observed = row.get("observed_transition")
            # Undefined, not False, where the behaviour declares no externally
            # observable signature or where no instruction was addressed here.
            matches = (observed in expected) if expected else None
            changed = row.get("changed_fields") or []
            yield {
                "experiment": experiment,
                "policy_id": row.get("policy_id"),
                "representation": row.get("representation"),
                "run_id": row.get("run_id"),
                "run_number": run.run_number,
                "probe_packet_id": probe.get("probe_packet_id"),
                "logical_probe_id": probe.get("logical_probe_id"),
                "packet_correlation_id": row.get("packet_correlation_id"),
                "event_id": row.get("event_id"),
                "execution_order": row.get("execution_order"),
                "node": row.get("node"),
                "node_role": row.get("node_role"),
                "sr_capable": row.get("sr_capable"),
                "traffic_direction": row.get("traffic_direction"),
                "declared_behaviour": behaviour,
                "declared_order": event.get("declared_order"),
                "observed_transition": observed,
                "expected_transition_rfc": " or ".join(expected) if expected else None,
                "transition_matches_rfc": matches,
                "evidence_status": row.get("evidence_status"),
                "evidence_reason": event.get("evidence_reason"),
                "ingress_interface": row.get("ingress_interface"),
                "egress_interface": row.get("egress_interface"),
                "bracket_status": row.get("bracket_status"),
                "correlation_status": row.get("correlation_status"),
                "layer_comparable": row.get("layer_comparable"),
                "before_encapsulation_depth": row.get("before_encapsulation_depth"),
                "after_encapsulation_depth": row.get("after_encapsulation_depth"),
                "before_transport_da": row.get("before_transport_da"),
                "after_transport_da": row.get("after_transport_da"),
                "before_transport_hop_limit": row.get("before_transport_hop_limit"),
                "after_transport_hop_limit": row.get("after_transport_hop_limit"),
                "before_transport_packet_length": row.get("before_transport_packet_length"),
                "after_transport_packet_length": row.get("after_transport_packet_length"),
                "before_srh_present": row.get("before_srh_present"),
                "after_srh_present": row.get("after_srh_present"),
                "before_srh_size_bytes": row.get("before_srh_size"),
                "after_srh_size_bytes": row.get("after_srh_size"),
                "before_segments_left": row.get("before_segments_left"),
                "after_segments_left": row.get("after_segments_left"),
                "before_segment_list_length": _length(row.get("before_segment_list")),
                "after_segment_list_length": _length(row.get("after_segment_list")),
                "before_usid_carrier": row.get("before_usid_carrier"),
                "after_usid_carrier": row.get("after_usid_carrier"),
                "before_active_carrier_group_16bit":
                    row.get("before_active_carrier_group_16bit"),
                "after_active_carrier_group_16bit":
                    row.get("after_active_carrier_group_16bit"),
                "before_carrier_groups_16bit_remaining":
                    row.get("before_carrier_groups_16bit_remaining"),
                "after_carrier_groups_16bit_remaining":
                    row.get("after_carrier_groups_16bit_remaining"),
                "before_logical_instruction": row.get("before_logical_instruction"),
                "after_logical_instruction": row.get("after_logical_instruction"),
                "before_logical_instruction_index":
                    row.get("before_logical_instruction_index"),
                "after_logical_instruction_index":
                    row.get("after_logical_instruction_index"),
                "before_logical_instructions_remaining_in_active_da":
                    row.get("before_logical_instructions_remaining"),
                "after_logical_instructions_remaining_in_active_da":
                    row.get("after_logical_instructions_remaining"),
                "before_logical_program_instructions_remaining":
                    row.get("before_logical_program_instructions_remaining"),
                "after_logical_program_instructions_remaining":
                    row.get("after_logical_program_instructions_remaining"),
                "before_active_da_carrier_bits_used":
                    row.get("before_active_da_carrier_bits_used"),
                "after_active_da_carrier_bits_used":
                    row.get("after_active_da_carrier_bits_used"),
                "before_active_da_carrier_bits_remaining":
                    row.get("before_active_da_carrier_bits_remaining"),
                "after_active_da_carrier_bits_remaining":
                    row.get("after_active_da_carrier_bits_remaining"),
                "before_carrier_index": row.get("before_carrier_index"),
                "after_carrier_index": row.get("after_carrier_index"),
                "before_usid_microsid_position": row.get("before_microsid_position"),
                "after_usid_microsid_position": row.get("after_microsid_position"),
                "before_remaining_microsids": row.get("before_remaining_microsids"),
                "after_remaining_microsids": row.get("after_remaining_microsids"),
                "before_encapsulation_overhead_bytes":
                    row.get("before_encapsulation_overhead_bytes"),
                "after_encapsulation_overhead_bytes":
                    row.get("after_encapsulation_overhead_bytes"),
                "delta_hop_limit": row.get("delta_transport_hop_limit"),
                "delta_packet_length_bytes": row.get("delta_transport_packet_length"),
                "delta_segments_left": row.get("delta_sl"),
                "delta_srh_size_bytes": row.get("delta_srh_size_bytes"),
                "delta_microsid_position": row.get("delta_microsid_position"),
                "changed_field_count": row.get("changed_field_count"),
                "unchanged_field_count": row.get("unchanged_field_count"),
                "incomparable_field_count": row.get("incomparable_field_count"),
                "packet_transformation_density": row.get("packet_transformation_density"),
                "state_transition_count": _metrics.state_transition_count(changed),
                "changed_fields": ";".join(changed),
                "evidence_capture_file_before": before_ev.get("capture_file"),
                "evidence_frame_number_before": before_ev.get("frame_number"),
                "evidence_frame_sha256_before": before_ev.get("frame_sha256"),
                "evidence_capture_file_after": after_ev.get("capture_file"),
                "evidence_frame_number_after": after_ev.get("frame_number"),
                "evidence_frame_sha256_after": after_ev.get("frame_sha256"),
                "run_directory": run.relative,
            }


# ---------------------------------------------------------------------------
# Small helpers used by every derived table
# ---------------------------------------------------------------------------

def _modal(values: list[Any]) -> tuple[Any, float | None, int]:
    """The most common value, the share of the sample carrying it, and N.

    ``(None, None, 0)`` for an empty sample — never a default value with an
    agreement of 1.0, which would read as perfect consistency of nothing.
    """
    present = [v for v in values if v is not None]
    if not present:
        return None, None, 0
    counts = collections.Counter(map(_hashable, present))
    modal, count = counts.most_common(1)[0]
    return modal, count / len(present), len(present)


def _hashable(value: Any) -> Any:
    return tuple(value) if isinstance(value, list) else value


def _ratio(numerator: int, denominator: int) -> float | None:
    """Undefined where nothing was observed. Never 0/0 -> 0."""
    return numerator / denominator if denominator else None


# ---------------------------------------------------------------------------
# E1 — what the packet state does when a behaviour executes
# ---------------------------------------------------------------------------

TRACE_VARIABLES = (
    ("segments_left", "segments_left", "segments"),
    ("srh_present", "srh_present", "boolean"),
    ("srh_size_bytes", "srh_size_bytes", "bytes"),
    ("segment_list_length", "segment_list_length", "segments"),
    ("transport_packet_length_bytes", "transport_packet_length", "bytes"),
    ("transport_hop_limit", "transport_hop_limit", "hops"),
    ("transport_destination_address", "transport_da", "IPv6 address"),
    ("carrier_groups_16bit_remaining", "carrier_groups_16bit_remaining",
     "16-bit storage groups"),
    ("logical_instructions_remaining_in_active_da",
     "logical_instructions_remaining_in_active_da", "logical instructions"),
    ("logical_program_instructions_remaining",
     "logical_program_instructions_remaining", "logical instructions"),
    ("usid_microsid_position", "usid_microsid_position",
     "deprecated 16-bit storage-group index"),
    ("encapsulation_overhead_bytes", "encapsulation_overhead_bytes", "bytes"),
)


def program_trace(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The observed execution trace of each program, state by state.

    A state is an OBSERVED packet state on the wire: state 0 is what was seen
    entering the first executing node, state k is what was seen leaving the
    k-th. Each value is the modal observation across every probe of every run
    in that condition, reported with N and the share of probes that agreed, so
    a figure drawn from this table can never present a value more firmly than
    the evidence does.
    """
    grouped: dict[tuple, list[dict[str, Any]]] = collections.defaultdict(list)
    for event in events:
        if event["traffic_direction"] != _direction.FORWARD:
            continue
        if event["execution_order"] is None:
            continue
        grouped[(event["policy_id"], event["representation"],
                 event["execution_order"])].append(event)

    rows: list[dict[str, Any]] = []
    conditions = sorted({(key[0], key[1]) for key in grouped})
    for policy_id, representation in conditions:
        steps = sorted(order for (p, r, order) in grouped
                       if p == policy_id and r == representation)
        for position, order in enumerate(steps):
            group = grouped[(policy_id, representation, order)]
            node, node_agreement, _ = _modal([e["node"] for e in group])
            # The behaviour of a STEP, not of the node. A node the programme
            # addresses can also be crossed while some other segment is active;
            # _modal drops None, so taking it over the raw list would label that
            # traversal with an instruction that did not run there.
            behaviour = _step_behaviour(group)
            transition, transition_agreement, _ = _modal(
                [e["observed_transition"] for e in group])
            # State 0 exists only once: the state entering the first step.
            if position == 0:
                rows.append(_trace_row(policy_id, representation, 0, "before",
                                       group, node=None, behaviour=None,
                                       transition=None, entering_node=node))
            rows.append(_trace_row(policy_id, representation, position + 1, "after",
                                   group, node=node, behaviour=behaviour,
                                   transition=transition,
                                   entering_node=None,
                                   node_agreement=node_agreement,
                                   transition_agreement=transition_agreement))
    return rows


def _step_behaviour(group: list[dict[str, Any]]) -> str | None:
    """The instruction this step exercised, or ``None`` where the packet merely
    transited the node."""
    exercised = collections.Counter(
        event["declared_behaviour"] for event in group
        if event["declared_behaviour"]
        and event["evidence_status"] != _evidence.NOT_APPLICABLE)
    if exercised:
        return exercised.most_common(1)[0][0]
    return None


def _trace_row(policy_id: str, representation: str, state_index: int, side: str,
               group: list[dict[str, Any]], *, node, behaviour, transition,
               entering_node, node_agreement=None, transition_agreement=None
               ) -> dict[str, Any]:
    row: dict[str, Any] = {
        "policy_id": policy_id,
        "representation": representation,
        "state_index": state_index,
        "observed_at": ("entering " + entering_node) if entering_node else ("leaving " + str(node)),
        "executing_node": node,
        "declared_behaviour": behaviour,
        "observed_transition": transition,
        "observations_N": len(group),
        "node_agreement": node_agreement,
        "transition_agreement": transition_agreement,
    }
    for name, column, unit in TRACE_VARIABLES:
        value, agreement, count = _modal([e[f"{side}_{column}"] for e in group])
        row[name] = value
        row[f"{name}_unit"] = unit
        row[f"{name}_N"] = count
        row[f"{name}_agreement"] = agreement
        # An SRv6 field that is not in the packet at this point is NOT ZERO. It
        # is recorded as not present, and the figure leaves a gap.
        row[f"{name}_state"] = ("OBSERVED" if count else "NOT_PRESENT_IN_PACKET")
    return row


def comparable_exemplar(trace: list[dict[str, Any]]) -> str:
    """The programme whose two representations can share one x axis.

    Panel-by-panel comparison of Classic against uSID along ordered execution
    steps is only honest where both representations were observed crossing the
    SAME nodes in the same order. Where the representation changes the transit
    path — it does for two of the three programmes here, because the compressed
    destination address routes differently — step 4 of one arm is not step 4 of
    the other, and putting them on one axis would invent a comparison.

    Among the programmes that qualify, the one exercising the most distinct
    behaviours is chosen. Raises where none qualifies rather than drawing a
    misleading axis.
    """
    sequences: dict[tuple[str, str], list[str]] = collections.defaultdict(list)
    for row in sorted(trace, key=lambda r: r["state_index"]):
        if row["executing_node"]:
            sequences[(row["policy_id"], row["representation"])].append(
                row["executing_node"])
    qualifying = [policy for policy in POLICIES
                  if sequences.get((policy, "classic"))
                  and sequences.get((policy, "classic")) == sequences.get((policy, "usid"))]
    if not qualifying:
        raise ValueError(
            "no programme was observed taking the same node sequence under both "
            "representations, so no shared-axis execution trace can be drawn")
    return max(qualifying,
               key=lambda policy: len({instruction["behaviour"]
                                       for instruction in program(policy)}))


def behaviour_field_matrix(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """For each declared behaviour, how often each observable field changed.

    Three counts per cell, never collapsed into one:

        changed      the field was comparable across the node and differed
        unchanged    the field was comparable and did not differ
        incomparable the two observations are of different header layers, so
                     the field HAS no before/after pair (an encapsulation or a
                     decapsulation happened here)

    ``change_rate = changed / (changed + unchanged)``, undefined where nothing
    was comparable. A behaviour that creates or removes the header a field
    lives in therefore reports NOT COMPARABLE, not 0 % changed.
    """
    counts: dict[tuple, dict[str, int]] = collections.defaultdict(
        lambda: {"changed": 0, "unchanged": 0, "incomparable": 0})
    exercised: dict[tuple, int] = collections.Counter()
    for event in events:
        if event["traffic_direction"] != _direction.FORWARD:
            continue
        behaviour = event["declared_behaviour"]
        if not behaviour or event["evidence_status"] == _evidence.NOT_APPLICABLE:
            continue
        key0 = (behaviour, event["representation"])
        exercised[key0] += 1
        changed = set((event["changed_fields"] or "").split(";")) - {""}
        comparable = event["layer_comparable"]
        for field_name in ALL_FIELDS:
            key = (behaviour, event["representation"], field_name)
            if field_name in TRANSPORT_FIELDS and not comparable:
                counts[key]["incomparable"] += 1
            elif field_name in changed:
                counts[key]["changed"] += 1
            else:
                counts[key]["unchanged"] += 1

    rows = []
    for behaviour in BEHAVIOUR_ORDER:
        for representation in ("classic", "usid"):
            for field_name in ALL_FIELDS:
                cell = counts.get((behaviour, representation, field_name))
                if cell is None:
                    continue
                comparable = cell["changed"] + cell["unchanged"]
                rows.append({
                    "declared_behaviour": behaviour,
                    "representation": representation,
                    "field": field_name,
                    "executions_N": exercised[(behaviour, representation)],
                    "changed_N": cell["changed"],
                    "unchanged_N": cell["unchanged"],
                    "not_comparable_N": cell["incomparable"],
                    "comparable_N": comparable,
                    "change_rate": _ratio(cell["changed"], comparable),
                    "field_state": ("COMPARABLE" if comparable
                                    else "NOT_COMPARABLE_AT_THIS_BEHAVIOUR"),
                })
    return rows


def behaviour_profile(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Per (behaviour, representation): the observed transition mix, the
    evidence-status mix, and PTD / STC over the executions that exercised it."""
    grouped: dict[tuple, list[dict[str, Any]]] = collections.defaultdict(list)
    for event in events:
        if event["traffic_direction"] != _direction.FORWARD:
            continue
        if not event["declared_behaviour"]:
            continue
        grouped[(event["declared_behaviour"], event["representation"])].append(event)

    rows = []
    for behaviour in BEHAVIOUR_ORDER:
        for representation in ("classic", "usid"):
            group = grouped.get((behaviour, representation))
            if not group:
                continue
            exercised = [e for e in group
                         if e["evidence_status"] != _evidence.NOT_APPLICABLE]
            transitions = collections.Counter(e["observed_transition"] for e in exercised)
            statuses = collections.Counter(e["evidence_status"] for e in group)
            densities = [e["packet_transformation_density"] for e in exercised
                         if e["packet_transformation_density"] is not None]
            ptd = _statistics.describe(densities)
            stc = [e["state_transition_count"] for e in exercised]
            rows.append({
                "declared_behaviour": behaviour,
                "representation": representation,
                "expected_transition_rfc":
                    " or ".join(_evidence.BEHAVIOUR_EXPECTS.get(behaviour, ())) or None,
                "events_addressed_to_node_N": len(group),
                "instruction_exercised_N": len(exercised),
                "node_transited_without_exercising_N": len(group) - len(exercised),
                "observed_transitions": "; ".join(
                    f"{name}={count}" for name, count in transitions.most_common()),
                "evidence_statuses": "; ".join(
                    f"{name}={count}" for name, count in statuses.most_common()),
                "ptd_N": ptd["N"], "ptd_mean": ptd["mean"], "ptd_stddev": ptd["stddev"],
                "ptd_min": ptd["min"], "ptd_max": ptd["max"], "ptd_cv": ptd["CV"],
                "stc_total": sum(stc),
                "stc_mean_per_execution": _statistics.describe(stc)["mean"],
            })
    return rows


# ---------------------------------------------------------------------------
# E2 — does the observed transition match the RFC semantics of the declared
#      instruction, and how strong is the evidence?
# ---------------------------------------------------------------------------

#: Instruction-level conformance vocabulary. Derived from the graded evidence
#: statuses; insufficient evidence is NEVER reported as a failure.
CONFORMANT = "CONFORMANT"
NON_CONFORMANT = "NON_CONFORMANT"
INCONCLUSIVE = "INCONCLUSIVE"
NOT_EXERCISED = "NOT_EXERCISED"


def _conformance(statuses: collections.Counter) -> tuple[str, str]:
    """One verdict per declared instruction, and the sentence that justifies it.

    The verdict is a summary OF the graded evidence, not a second grader: it
    reads the statuses ``core.evidence.grade`` already assigned and never
    re-examines a packet.
    """
    if statuses.get(_evidence.CONTRADICTED):
        return NON_CONFORMANT, (
            f"{statuses[_evidence.CONTRADICTED]} execution(s) contradicted the declared "
            "instruction")
    established = statuses.get(_evidence.CONFIRMED, 0) + statuses.get(_evidence.SUPPORTED, 0)
    undecided = (statuses.get(_evidence.PARTIAL, 0)
                 + statuses.get(_evidence.AMBIGUOUS, 0)
                 + statuses.get(_evidence.INSUFFICIENT_EVIDENCE, 0))
    if established and not undecided:
        return CONFORMANT, (
            f"every one of the {established} execution(s) that exercised this instruction "
            "presented the transition RFC semantics require")
    if established and undecided:
        return INCONCLUSIVE, (
            f"{established} execution(s) established the transition and {undecided} could "
            "not be decided from the available observations")
    if undecided:
        return INCONCLUSIVE, (
            f"none of the {undecided} observation(s) could decide the transition")
    return NOT_EXERCISED, (
        "the packet reached this node but was never addressed to its local SID, so the "
        "declared instruction was not exercised and nothing is claimed about it")


def instruction_conformance(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One row per declared instruction, per representation.

    The declaration comes from the policy file; the observation comes from the
    events. They are two columns of the same row and are never conflated.
    """
    observed: dict[tuple, list[dict[str, Any]]] = collections.defaultdict(list)
    for event in events:
        if event["traffic_direction"] != _direction.FORWARD:
            continue
        if not event["declared_behaviour"]:
            continue
        observed[(event["policy_id"], event["representation"], event["node"],
                  event["declared_behaviour"])].append(event)

    rows = []
    for policy_id in POLICIES:
        instructions = program(policy_id)
        for representation in ("classic", "usid"):
            for instruction in instructions:
                key = (policy_id, representation, instruction["node"],
                       instruction["behaviour"])
                group = observed.get(key, [])
                exercised = [e for e in group
                             if e["evidence_status"] != _evidence.NOT_APPLICABLE]
                statuses = collections.Counter(e["evidence_status"] for e in exercised)
                verdict, reason = _conformance(statuses)
                transitions = collections.Counter(e["observed_transition"] for e in exercised)
                expected = _evidence.BEHAVIOUR_EXPECTS.get(instruction["behaviour"], ())
                runs = sorted({e["run_id"] for e in exercised})
                packets = sorted({e["probe_packet_id"] for e in exercised
                                  if e["probe_packet_id"]})
                rows.append({
                    "policy_id": policy_id,
                    "representation": representation,
                    "instruction_order": instruction["order"],
                    "node": instruction["node"],
                    "declared_behaviour": instruction["behaviour"],
                    "declared_arguments": json.dumps(instruction["arguments"],
                                                     sort_keys=True) or None,
                    "expected_transition_rfc": " or ".join(expected) or None,
                    "observed_transitions": "; ".join(
                        f"{name}={count}" for name, count in transitions.most_common()) or None,
                    "executions_observed_N": len(exercised),
                    "node_transited_without_exercising_N": len(group) - len(exercised),
                    "runs_N": len(runs),
                    "probes_N": len(packets),
                    "CONFIRMED": statuses.get(_evidence.CONFIRMED, 0),
                    "SUPPORTED": statuses.get(_evidence.SUPPORTED, 0),
                    "PARTIAL": statuses.get(_evidence.PARTIAL, 0),
                    "AMBIGUOUS": statuses.get(_evidence.AMBIGUOUS, 0),
                    "INSUFFICIENT_EVIDENCE": statuses.get(_evidence.INSUFFICIENT_EVIDENCE, 0),
                    "CONTRADICTED": statuses.get(_evidence.CONTRADICTED, 0),
                    "conformance": verdict,
                    "conformance_basis": reason,
                    "example_probe_packet_id": packets[0] if packets else None,
                    "example_event_id": exercised[0]["event_id"] if exercised else None,
                })
    return rows


def transition_matrix(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Declared behaviour x observed transition, per representation.

    The cell is a count of executions that exercised the instruction. The
    ``rfc_expected`` column states whether that cell is one the behaviour's RFC
    semantics allow, so a reader sees the expectation and the observation in
    the same table.
    """
    counts: collections.Counter = collections.Counter()
    for event in events:
        if event["traffic_direction"] != _direction.FORWARD:
            continue
        behaviour = event["declared_behaviour"]
        if not behaviour or event["evidence_status"] == _evidence.NOT_APPLICABLE:
            continue
        counts[(behaviour, event["representation"], event["observed_transition"])] += 1

    rows = []
    for behaviour in BEHAVIOUR_ORDER:
        expected = _evidence.BEHAVIOUR_EXPECTS.get(behaviour, ())
        for representation in ("classic", "usid"):
            total = sum(count for (b, r, _), count in counts.items()
                        if b == behaviour and r == representation)
            if not total:
                continue
            for transition in TRANSITION_ORDER:
                count = counts.get((behaviour, representation, transition), 0)
                rows.append({
                    "declared_behaviour": behaviour,
                    "representation": representation,
                    "observed_transition": transition,
                    "executions_N": count,
                    "executions_total_N": total,
                    "share_of_executions": _ratio(count, total),
                    "rfc_expected": transition in expected,
                })
    return rows


# ---------------------------------------------------------------------------
# E3 — what the representation changes about what can be observed
# ---------------------------------------------------------------------------

#: The execution-state variables an observer may hope to recover from one
#: captured frame, and what each one is.
STATE_VARIABLES = (
    ("transport_da", "IPv6 Destination Address",
     "the active SRv6 SID or NEXT-CSID carrier state", "DIRECT_WIRE_FIELD"),
    ("segments_left", "Segments Left",
     "the SRH Segment List entry pointer, only where an SRH exists",
     "DIRECT_WIRE_FIELD"),
    ("segment_list_length", "SRH segment list",
     "the number of 128-bit SRH Segment List entries", "DIRECT_WIRE_FIELD"),
    ("usid_carrier", "uSID carrier",
     "the 128-bit Destination Address groups carrying NEXT-CSID state",
     "DIRECT_WIRE_FIELD"),
    ("carrier_groups_16bit_remaining", "Non-zero 16-bit carrier groups",
     "storage occupancy below the Locator-Block; not a logical SID count",
     "DIRECT_WIRE_FIELD"),
    ("logical_program_instructions_remaining",
     "Logical instructions still encoded",
     "the unexecuted logical suffix after decoding DA/SRH with configured SID widths",
     "DERIVED_CONFIGURATION_AIDED"),
)


def representation_observations(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One row per ENCAPSULATED observation of a packet inside the SR domain.

    A packet under SRv6 encapsulation is observed twice per node (entering and
    leaving); each of those two observations is one measurement of what the
    representation costs and of what it exposes. Observations of the packet
    before encapsulation and after decapsulation are not measurements of the
    representation and are excluded, with the count of exclusions reported.
    """
    rows = []
    for event in events:
        if event["traffic_direction"] != _direction.FORWARD:
            continue
        for side, point in (("before", "entering"), ("after", "leaving")):
            if (event[f"{side}_encapsulation_depth"] or 0) < 1:
                continue
            segment_list_length = event[f"{side}_segment_list_length"]
            rows.append({
                "policy_id": event["policy_id"],
                "representation": event["representation"],
                "run_id": event["run_id"],
                "probe_packet_id": event["probe_packet_id"],
                "event_id": event["event_id"],
                "observation_point": f"{point} {event['node']}",
                "node": event["node"],
                "execution_order": event["execution_order"],
                "encapsulation_overhead_bytes":
                    event[f"{side}_encapsulation_overhead_bytes"],
                "outer_packet_length_bytes": event[f"{side}_transport_packet_length"],
                "srh_size_bytes": event[f"{side}_srh_size_bytes"],
                "srh_present": event[f"{side}_srh_present"],
                "segments_left": event[f"{side}_segments_left"],
                "segment_list_length": segment_list_length,
                "usid_carrier": event[f"{side}_usid_carrier"],
                "carrier_groups_16bit_remaining":
                    event[f"{side}_carrier_groups_16bit_remaining"],
                "logical_instruction": event[f"{side}_logical_instruction"],
                "logical_instruction_index":
                    event[f"{side}_logical_instruction_index"],
                "logical_instructions_remaining_in_active_da":
                    event[f"{side}_logical_instructions_remaining_in_active_da"],
                "logical_program_instructions_remaining":
                    event[f"{side}_logical_program_instructions_remaining"],
                "active_da_carrier_bits_used":
                    event[f"{side}_active_da_carrier_bits_used"],
                "active_da_carrier_bits_remaining":
                    event[f"{side}_active_da_carrier_bits_remaining"],
                "carrier_index": event[f"{side}_carrier_index"],
                # Compatibility aliases remain explicit storage-group fields.
                "remaining_microsids": event[f"{side}_remaining_microsids"],
                "usid_microsid_position": event[f"{side}_usid_microsid_position"],
                "transport_da": event[f"{side}_transport_da"],
                "instructions_recoverable_from_this_frame":
                    _recoverable(event["representation"], segment_list_length,
                                 event[f"{side}_logical_program_instructions_remaining"]),
                "instruction_count_derivation": (
                    "DERIVED from wire DA/SRH plus declared policy and authoritative SID geometry"
                    if event["representation"] == "usid" else
                    "DIRECT from full Classic SRH Segment List length"),
                "evidence_capture_file": event[f"evidence_capture_file_{side}"],
                "evidence_frame_number": event[f"evidence_frame_number_{side}"],
                "evidence_frame_sha256": event[f"evidence_frame_sha256_{side}"],
            })
    return rows


def _recoverable(representation: str, segment_list_length: int | None,
                 logical_program_instructions_remaining: int | None) -> int | None:
    """How many program instructions this ONE frame still carries.

    Classic SRv6 keeps the whole segment list in the SRH for the life of the
    packet, so any single frame yields the complete instruction list. A
    NEXT-CSID frame yields the logical suffix still encoded in its DA and any
    remaining carrier entries in the SRH. Decoding that suffix is explicitly a
    configuration-aided derivation because instruction widths may be 16 or 32
    bits. Undefined where the DA cannot be resolved against the declared model.
    """
    if representation == "classic":
        return segment_list_length
    return logical_program_instructions_remaining


def observability_coverage(observations: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """For each execution-state variable, the share of encapsulated
    observations in which it was directly recoverable from the frame.

    The denominator is stated on every row. A variable that is absent from the
    packet is NOT_RECOVERABLE, which is a fact about the representation, not a
    measurement of zero.
    """
    totals: collections.Counter = collections.Counter()
    present: collections.Counter = collections.Counter()
    for observation in observations:
        representation = observation["representation"]
        totals[representation] += 1
        for column, _label, _meaning, _classification in STATE_VARIABLES:
            # Recoverable means the frame carries the variable at all. A field
            # the representation never puts on the wire is not recoverable; it
            # is not a measurement of zero either, and the denominator on the
            # row says so.
            if observation[column] is not None:
                present[(representation, column)] += 1

    rows = []
    for representation in ("classic", "usid"):
        for column, label, meaning, classification in STATE_VARIABLES:
            total = totals[representation]
            count = present[(representation, column)]
            rows.append({
                "representation": representation,
                "state_variable": column,
                "state_variable_label": label,
                "what_it_tells_the_observer": meaning,
                "observation_class": classification,
                "observations_N": total,
                "directly_recoverable_N": count,
                "not_recoverable_N": total - count,
                "recoverable_share": _ratio(count, total),
            })
    return rows


def instruction_visibility(observations: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Instructions recoverable from one frame, by execution step.

    This is the observational asymmetry itself: a Classic frame carries the
    whole program at every step; a NEXT-CSID frame carries only the remainder.
    """
    grouped: dict[tuple, list[dict[str, Any]]] = collections.defaultdict(list)
    for observation in observations:
        if observation["execution_order"] is None:
            continue
        grouped[(observation["policy_id"], observation["representation"],
                 observation["execution_order"])].append(observation)

    rows = []
    for (policy_id, representation, order) in sorted(grouped):
        group = grouped[(policy_id, representation, order)]
        leaving = [o for o in group if o["observation_point"].startswith("leaving")]
        sample = leaving or group
        values = [o["instructions_recoverable_from_this_frame"] for o in sample]
        described = _statistics.describe([v for v in values if v is not None])
        node, _, _ = _modal([o["node"] for o in sample])
        rows.append({
            "policy_id": policy_id,
            "representation": representation,
            "execution_order": order,
            "node": node,
            "observations_N": len(sample),
            "instructions_recoverable_N": described["N"],
            "instructions_recoverable_mean": described["mean"],
            "instructions_recoverable_min": described["min"],
            "instructions_recoverable_max": described["max"],
            "unit": ("full 128-bit SIDs in Classic SRH" if representation == "classic"
                     else "logical instructions after policy-aware decode"),
        })
    return rows


def overhead_summary(observations: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Encapsulation overhead, split into the parts a reader can attribute.

    ``encapsulation_overhead_bytes`` is measured directly at one observation
    point as outer packet length minus the inner packet it carries, so it needs
    no baseline run and no cross-run subtraction. The SRH part is measured on
    the same frame; the remainder is the outer IPv6 header.
    """
    grouped: dict[tuple, list[dict[str, Any]]] = collections.defaultdict(list)
    for observation in observations:
        grouped[(observation["policy_id"], observation["representation"])].append(observation)

    rows = []
    for policy_id in POLICIES:
        for representation in ("classic", "usid"):
            group = grouped.get((policy_id, representation), [])
            if not group:
                continue
            overhead = _statistics.describe(
                [o["encapsulation_overhead_bytes"] for o in group
                 if o["encapsulation_overhead_bytes"] is not None])
            srh = _statistics.describe(
                [o["srh_size_bytes"] for o in group if o["srh_size_bytes"] is not None])
            outer = _statistics.describe(
                [o["outer_packet_length_bytes"] for o in group
                 if o["outer_packet_length_bytes"] is not None])
            srh_present = sum(1 for o in group if o["srh_present"])
            remainder = (overhead["mean"] - srh["mean"]
                         if overhead["mean"] is not None and srh["mean"] is not None else None)
            rows.append({
                "policy_id": policy_id,
                "representation": representation,
                "observations_N": len(group),
                "encapsulation_overhead_bytes_mean": overhead["mean"],
                "encapsulation_overhead_bytes_min": overhead["min"],
                "encapsulation_overhead_bytes_max": overhead["max"],
                "encapsulation_overhead_bytes_stddev": overhead["stddev"],
                "srh_size_bytes_mean": srh["mean"],
                "srh_size_bytes_min": srh["min"],
                "srh_size_bytes_max": srh["max"],
                "outer_ipv6_header_bytes_mean": remainder,
                "outer_packet_length_bytes_mean": outer["mean"],
                "observations_with_srh_N": srh_present,
                "observations_with_srh_share": _ratio(srh_present, len(group)),
            })
    return rows


# ---------------------------------------------------------------------------
# E5 — is the reconstructed execution reproducible?
# ---------------------------------------------------------------------------

def _signature_text(signature: list[dict[str, Any]] | None) -> str | None:
    if not signature:
        return None
    return " -> ".join(f"{step['node']}:{step['observed_transition']}"
                       for step in signature)


def packet_signatures(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One row per probe per run: the ordered execution the probe was seen to
    undergo. This is the unit repeatability is measured over."""
    grouped: dict[tuple, list[dict[str, Any]]] = collections.defaultdict(list)
    for event in events:
        if event["traffic_direction"] != _direction.FORWARD:
            continue
        grouped[(event["run_id"], event["packet_correlation_id"])].append(event)

    rows = []
    for (run_id, correlation_id) in sorted(grouped):
        group = sorted(grouped[(run_id, correlation_id)],
                       key=lambda e: e["execution_order"] or 0)
        first = group[0]
        rows.append({
            "policy_id": first["policy_id"],
            "representation": first["representation"],
            "run_id": run_id,
            "run_number": first["run_number"],
            "probe_packet_id": first["probe_packet_id"],
            "packet_correlation_id": correlation_id,
            "execution_steps_N": len(group),
            "execution_signature": " -> ".join(
                f"{e['node']}:{e['observed_transition']}" for e in group),
            "instruction_sequence": " -> ".join(
                f"{e['node']}:{e['declared_behaviour']}" for e in group
                if e["declared_behaviour"]),
            "state_transition_count": sum(e["state_transition_count"] for e in group),
            "evidence_statuses": "; ".join(
                f"{name}={count}" for name, count in
                collections.Counter(e["evidence_status"] for e in group).most_common()),
        })
    return rows


def run_signatures(events: list[dict[str, Any]], signatures: list[dict[str, Any]]
                   ) -> list[dict[str, Any]]:
    """One row per run: its execution signature and how many of its probes
    carried it, plus the run's own PTD and STC."""
    by_run: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
    for row in signatures:
        by_run[row["run_id"]].append(row)
    events_by_run: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
    for event in events:
        if event["traffic_direction"] == _direction.FORWARD:
            events_by_run[event["run_id"]].append(event)

    rows = []
    for run_id in sorted(by_run):
        group = by_run[run_id]
        counts = collections.Counter(row["execution_signature"] for row in group)
        modal, modal_count = counts.most_common(1)[0]
        run_events = events_by_run[run_id]
        densities = [e["packet_transformation_density"] for e in run_events
                     if e["packet_transformation_density"] is not None]
        ptd = _statistics.describe(densities)
        statuses = collections.Counter(e["evidence_status"] for e in run_events)
        rows.append({
            "policy_id": group[0]["policy_id"],
            "representation": group[0]["representation"],
            "condition": f"{group[0]['policy_id']} {group[0]['representation']}",
            "run_id": run_id,
            "run_number": group[0]["run_number"],
            "probes_with_reconstructed_execution_N": len(group),
            "distinct_execution_signatures_N": len(counts),
            "modal_signature_probe_share": _ratio(modal_count, len(group)),
            "execution_signature": modal,
            "execution_steps_N": len(modal.split(" -> ")),
            "state_transition_count_total": sum(row["state_transition_count"]
                                                for row in group),
            "state_transition_count_per_probe":
                _statistics.describe([row["state_transition_count"] for row in group])["mean"],
            "ptd_mean": ptd["mean"],
            "ptd_stddev": ptd["stddev"],
            "ptd_cv": ptd["CV"],
            "execution_events_N": len(run_events),
            "evidence_CONFIRMED": statuses.get(_evidence.CONFIRMED, 0),
            "evidence_SUPPORTED": statuses.get(_evidence.SUPPORTED, 0),
            "evidence_NOT_APPLICABLE": statuses.get(_evidence.NOT_APPLICABLE, 0),
            "evidence_other": sum(count for status, count in statuses.items()
                                  if status not in (_evidence.CONFIRMED,
                                                    _evidence.SUPPORTED,
                                                    _evidence.NOT_APPLICABLE)),
        })
    return rows


def condition_agreement(run_rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Per condition: do independent runs reproduce the same execution?

    Agreement is the share of the condition's runs carrying the modal
    signature. A standard deviation over a single run is undefined, not zero;
    a condition with one run says so rather than reporting perfect stability.
    """
    grouped: dict[tuple, list[dict[str, Any]]] = collections.defaultdict(list)
    for row in run_rows:
        grouped[(row["policy_id"], row["representation"])].append(row)

    rows = []
    for policy_id in POLICIES:
        for representation in ("classic", "usid"):
            group = sorted(grouped.get((policy_id, representation), []),
                           key=lambda r: r["run_number"])
            if not group:
                continue
            counts = collections.Counter(row["execution_signature"] for row in group)
            modal, modal_count = counts.most_common(1)[0]
            stc = [row["state_transition_count_total"] for row in group]
            ptd = [row["ptd_mean"] for row in group if row["ptd_mean"] is not None]
            stc_stats = _statistics.describe(stc)
            ptd_stats = _statistics.describe(ptd)
            rows.append({
                "policy_id": policy_id,
                "representation": representation,
                "condition": f"{policy_id} {representation}",
                "runs_N": len(group),
                "probes_N": sum(row["probes_with_reconstructed_execution_N"]
                                for row in group),
                "distinct_execution_signatures_across_runs_N": len(counts),
                "runs_carrying_modal_signature_N": modal_count,
                "cross_run_signature_agreement": _ratio(modal_count, len(group)),
                "probes_carrying_modal_signature_share": _statistics.describe(
                    [row["modal_signature_probe_share"] for row in group])["mean"],
                "modal_execution_signature": modal,
                "stc_per_run_mean": stc_stats["mean"],
                "stc_per_run_stddev": stc_stats["stddev"],
                "stc_per_run_cv": stc_stats["CV"],
                "stc_per_run_min": stc_stats["min"],
                "stc_per_run_max": stc_stats["max"],
                "ptd_across_runs_mean": ptd_stats["mean"],
                "ptd_across_runs_stddev": ptd_stats["stddev"],
                "ptd_across_runs_cv": ptd_stats["CV"],
                # A CV computed over identical values is a floating-point
                # residue, not variation. State it as the identity it is.
                "stc_per_run_identical": (stc_stats["min"] == stc_stats["max"]
                                          if stc_stats["N"] else None),
                "ptd_across_runs_identical": (ptd_stats["min"] == ptd_stats["max"]
                                              if ptd_stats["N"] else None),
                "run_ids": "; ".join(row["run_id"] for row in group),
            })
    return rows


# ---------------------------------------------------------------------------
# E4 — the controlled failure
# ---------------------------------------------------------------------------

def failure_analysis(run_dir: Path) -> dict[str, Any]:
    """Delegate to the experiment's own analysis engine.

    Phase classification, probe accounting from the captures, T_recovery and
    the path comparison are defined once, in
    ``srv6obs.experiments.exp4.analysis``. This module reshapes that output for
    publication; it does not recompute any of it.
    """
    from srv6obs.experiments.exp4.analysis import run_exp4_analysis
    summary = json.loads((run_dir / "run_summary.json").read_text())
    return run_exp4_analysis(run_dir, summary)


def failure_probe_timeline(run_dir: Path, analysis: dict[str, Any]
                           ) -> list[dict[str, Any]]:
    """One row per probe of the failure run: when it was seen, in which phase,
    and whether its reply came back.

    A probe with no reply is an observed loss and its RTT is undefined — it is
    never written as 0 ms, which would enter the RTT distribution as a fast
    probe.
    """
    from srv6obs.experiments.exp4.analysis import classify_phase, parse_iso, probe_timeline
    failure = analysis.get("t_failure")
    restore = analysis.get("t_restore")
    t_fail = parse_iso(failure) if failure else None
    t_restore = parse_iso(restore) if restore else None
    timeline = probe_timeline(run_dir)
    origin = min((slot["request_seen"] for slot in timeline.values()
                  if slot["request_seen"] is not None), default=None)

    rows = []
    for sequence, slot in sorted(timeline.items()):
        reference = slot["request_seen"] or slot["reply_seen"]
        phase = classify_phase(reference, t_fail, t_restore) if reference is not None else None
        rows.append({
            "icmpv6_sequence": sequence,
            "phase": phase or "OUTSIDE_ANY_WINDOW",
            "request_observed": slot["request_seen"] is not None,
            "reply_observed": slot["reply_seen"] is not None,
            "delivered": (slot["request_seen"] is not None
                          and slot["reply_seen"] is not None),
            "observed_loss": (slot["request_seen"] is not None
                              and slot["reply_seen"] is None),
            "time_since_first_probe_s": (reference - origin
                                         if reference is not None and origin is not None
                                         else None),
            "time_relative_to_failure_s": (reference - t_fail
                                           if reference is not None and t_fail is not None
                                           else None),
            "rtt_ms": slot["rtt_ms"],
        })
    return rows


def failure_phase_summary(analysis: dict[str, Any]) -> list[dict[str, Any]]:
    """One row per phase: delivery, RTT and reconstructed execution."""
    from srv6obs.experiments.exp4.analysis import PHASES
    rows = []
    for phase in PHASES:
        delivery = analysis["delivery"][phase]
        rtt = delivery["rtt_ms"]
        path = analysis["paths"][phase]
        rows.append({
            "phase": phase,
            "probes_observed_sent_N": delivery["observed_sent"],
            "probes_observed_received_N": delivery["observed_received"],
            "probes_observed_lost_N": delivery["observed_lost"],
            "packet_delivery_ratio": delivery["packet_delivery_ratio"],
            "packet_loss_ratio": delivery["packet_loss_ratio"],
            "rtt_ms_N": rtt["N"],
            "rtt_ms_mean": rtt["mean"],
            "rtt_ms_median": rtt["median"],
            "rtt_ms_stddev": rtt["stddev"],
            "rtt_ms_min": rtt["min"],
            "rtt_ms_max": rtt["max"],
            "execution_events_N": analysis["events_by_phase_counts"][phase],
            "state_transition_count_total": analysis["stc"][phase],
            "observed_execution_path": " -> ".join(path) if path else None,
            "observed_execution_path_state": ("OBSERVED" if path
                                              else "NO_EXECUTION_OBSERVED_IN_THIS_WINDOW"),
        })
    return rows


# ---------------------------------------------------------------------------
# Writing
# ---------------------------------------------------------------------------

def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _cell(value: Any) -> str:
    """CSV rendering. ``None`` is an EMPTY cell, never ``0`` and never the
    string ``nan`` — a reader and a spreadsheet must both see 'no value'."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "TRUE" if value else "FALSE"
    if isinstance(value, float):
        if value != value:            # NaN never reaches a result file
            return ""
        return repr(value)
    return str(value)


def write_csv(path: Path, rows: list[dict[str, Any]],
              columns: list[str] | None = None) -> Path:
    import csv
    path.parent.mkdir(parents=True, exist_ok=True)
    columns = columns or (list(rows[0].keys()) if rows else [])
    with path.open("w", newline="") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(columns)
        for row in rows:
            writer.writerow([_cell(row.get(column)) for column in columns])
    return path


def stream_csv(path: Path, rows: Iterable[dict[str, Any]],
               columns: list[str]) -> tuple[Path, int]:
    """Write without holding the table in memory. Returns the row count."""
    import csv
    path.parent.mkdir(parents=True, exist_ok=True)
    written = 0
    with path.open("w", newline="") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(columns)
        for row in rows:
            writer.writerow([_cell(row.get(column)) for column in columns])
            written += 1
    return path, written
