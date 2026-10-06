"""The Experiment 1 packet-observation report: fingerprints, journeys, coverage.

Answers one question, per packet: *is the frame observed at node/interface X
the same experimental packet that was generated at the source?* — and reports
how far that could be established, run by run and condition by condition.

It is a **view**, not a second analysis. Every value here is read from what the
pipeline already wrote: the generator's traffic manifest (the only place a
PacketID is ever created), the correlated observations, and the observed
journeys ``journey.py`` reconstructed from wire crossings. Nothing re-parses a
pcap, re-derives a packet state, or recomputes a journey; that engine is
``srv6obs`` and this arranges its output for reading.

**Identity and execution stay apart.** The fingerprint says *which* packet an
observation is. What that packet DID is the transformation evidence — DA,
Segments Left, SRH presence and size, uSID carrier state, hop limit, length —
carried alongside in the journey sheet because a journey without it is unreadable,
but never derived from the fingerprint. And there is no verdict: a coverage cell
states what evidence exists, not whether the run passed.

Counting vocabulary
-------------------
The words below are defined on evidence alone. In particular, "fully correlated"
is NOT "observed everywhere the prediction expects" — the prediction is not
consulted here, and a packet's observation extent is reported as counts of
interfaces, nodes and wire crossings rather than as a fraction of a predicted
path (§18: the order comes from observations, never from the configured path).

``generated``           the traffic manifest lists this PacketID; it was sent.
``observed``            at least one capture carries a frame with this fingerprint.
``fully_correlated``    observed, and EVERY observation of it was uniquely
                        correlated, with an intact payload and no duplicate.
``partially_correlated`` observed, some observations uniquely correlated and
                        some not (ambiguous, duplicated, or payload altered).
``not_correlated``      observed, and no observation could be uniquely correlated.
``not_observed``        generated, and no capture carries it. Recorded as an
                        absence; never filled in from the expected path.
``unmanifested``        observed with a valid fingerprint that the manifest does
                        not list. Should be empty; if it is not, the generator
                        and the wire disagree and that is worth seeing.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

import pandas as pd
import yaml

REPO_ROOT = Path(__file__).resolve().parents[4]
if str(REPO_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "src"))

from srv6obs import probe  # noqa: E402

#: Per-packet correlation states. Named as data so the workbook, the CSVs and
#: the figures all count the same set and cannot drift apart.
FULLY_CORRELATED = "fully_correlated"
PARTIALLY_CORRELATED = "partially_correlated"
NOT_CORRELATED = "not_correlated"
NOT_OBSERVED = "not_observed"
CORRELATION_STATES = (FULLY_CORRELATED, PARTIALLY_CORRELATED, NOT_CORRELATED, NOT_OBSERVED)

DEFINITIONS = [
    {"Term": "PacketID",
     "Definition": "EXP:POLICY:REPRESENTATION:RUN:SEQUENCE, e.g. EXP1:P03:CLASSIC:R001:0042. "
                   "Created by the generator before transmission and carried in the ICMPv6 "
                   "payload. Never reconstructed from observed data."},
    {"Term": "LogicalProbeID",
     "Definition": "PacketID plus :REQ or :REP. A reply carries the same fingerprint as its "
                   "request because the responder echoes the payload back; only the ICMPv6 "
                   "type separates them, and forward-direction evidence uses :REQ."},
    {"Term": FULLY_CORRELATED,
     "Definition": "observed, and every observation of it was uniquely correlated, with an "
                   "intact payload and no duplicated fingerprint."},
    {"Term": PARTIALLY_CORRELATED,
     "Definition": "observed; some observations uniquely correlated and some not."},
    {"Term": NOT_CORRELATED,
     "Definition": "observed, but no observation could be uniquely correlated."},
    {"Term": NOT_OBSERVED,
     "Definition": "generated and present in the manifest; no capture carries it. An absence, "
                   "recorded as an absence."},
    {"Term": "observation extent",
     "Definition": "how many interfaces, nodes and wire crossings carried this packet. Counts "
                   "of what was observed. NOT a fraction of a predicted path -- the prediction "
                   "is not consulted in this report."},
    {"Term": "payload_intact",
     "Definition": "the observed ICMPv6 payload equals the bytes the identity encodes to. A "
                   "difference is reported with its offset and never repaired (§12)."},
    {"Term": "verdict",
     "Definition": "none. These are observation statistics. Whether the observations match the "
                   "declared program is answered by the verification stage, in its own workbook."},
]


# ---------------------------------------------------------------------------
# Reading
# ---------------------------------------------------------------------------

def _read_json(path: Path) -> Any:
    return json.loads(path.read_text()) if path.is_file() else None


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def declared_conditions(repo_root: Path) -> list[tuple[str, str]]:
    """Every (policy, representation) the policy files declare.

    The policy directory is the authoritative experiment definition and is
    enumerated, never listed in code: a policy added tomorrow appears in this
    report without an edit here, and one that is declared but never run is
    reported as having no evidence rather than omitted (§22).
    """
    declared: list[tuple[str, str]] = []
    for path in sorted((Path(repo_root) / "policies").glob("*.yaml")):
        document = yaml.safe_load(path.read_text()) or {}
        policy = document.get("policy_id", path.stem)
        for representation in document.get("representations", []):
            declared.append((policy, representation))
    return declared


def collect_runs(experiment_dir: Path) -> list[dict[str, Any]]:
    """Every run under *experiment_dir*, with the artefacts this report reads."""
    runs: list[dict[str, Any]] = []
    for run_yaml in sorted(Path(experiment_dir).rglob("run.yaml")):
        run_dir = run_yaml.parent
        derived = run_dir / "derived"
        runs.append({
            "run_dir": run_dir,
            "run": yaml.safe_load(run_yaml.read_text()) or {},
            "manifests": _read_json(run_dir / "raw" / "traffic" / "traffic_manifest.json"),
            "traffic": _read_json(run_dir / "raw" / "traffic" / "traffic.json"),
            "observations": _read_jsonl(derived / "observations.jsonl"),
            "journey": _read_json(derived / "observed_path.json"),
            "correlation_summary": _read_json(derived / "correlation_summary.json"),
        })
    return runs


def manifest_entries(run: dict[str, Any]) -> list[dict[str, Any]]:
    """Every PacketID this run declares it generated, from its own manifest.

    A run archived before the fingerprinted generator existed has no manifest.
    It contributes no generated packets rather than an invented count, and is
    reported as such in the coverage sheet.
    """
    document = run.get("manifests") or {}
    entries: list[dict[str, Any]] = []
    for manifest in document.get("manifests") or []:
        for packet in manifest.get("packets") or []:
            entries.append({**packet, "manifest": manifest})
    return entries


def _label(run: dict[str, Any]) -> dict[str, Any]:
    document = run["run"]
    return {
        "Run_ID": document.get("run_id"),
        "Policy": document.get("policy_id"),
        "Representation": document.get("representation"),
    }


# ---------------------------------------------------------------------------
# Per-packet assembly
# ---------------------------------------------------------------------------

def probe_observations(run: dict[str, Any]) -> list[dict[str, Any]]:
    """Every observation carrying an intact fingerprint, in capture-time order."""
    rows = [record for record in run["observations"]
            if ((record.get("probe") or {}).get("logical_probe_id"))]
    rows.sort(key=lambda record: (record["probe"]["logical_probe_id"],
                                  record.get("capture_timestamp_epoch") or 0.0))
    return rows


def _journeys_by_packet(run: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """``observed_path.json``'s per-packet journeys, keyed by correlation key.

    ``journey.py`` keys its journeys on the Eq. 4.9 correlation key, which is
    what the wire-crossing reconstruction works from. They are looked up here by
    that key and reported under the fingerprint's PacketID; the two are the same
    packet whenever the fingerprint is present, and where they are not, the
    duplicate-fingerprint check has already said so.
    """
    journey = run.get("journey") or {}
    return {entry["packet_id"]: entry for entry in (journey.get("journeys") or [])}


def packet_records(run: dict[str, Any]) -> list[dict[str, Any]]:
    """One record per LogicalProbeID this run generated or observed.

    Built by outer-joining the manifest (what was sent) with the observations
    (what was seen), so a generated packet with no observation and an observed
    packet with no manifest entry are both visible.
    """
    label = _label(run)
    observations = probe_observations(run)
    journeys = _journeys_by_packet(run)

    by_probe: dict[str, list[dict[str, Any]]] = {}
    for record in observations:
        by_probe.setdefault(record["probe"]["logical_probe_id"], []).append(record)

    generated = {
        probe.logical_probe_id(entry["packet_id"], probe.REQUEST): entry
        for entry in manifest_entries(run)
    }

    records: list[dict[str, Any]] = []
    for logical in sorted(set(generated) | set(by_probe)):
        seen = by_probe.get(logical, [])
        pid = logical.rsplit(":", 1)[0]
        direction_marker = logical.rsplit(":", 1)[1]
        correlations = Counter(record["correlation"] for record in seen)
        payload_states = {record["probe"]["payload_intact"] for record in seen}
        points = sorted({(record["observation_point"]["node"],
                          record["observation_point"]["interface"]) for record in seen})
        nodes = sorted({node for node, _ in points})
        # The wire-crossing journey ``journey.py`` reconstructed for the
        # correlation key these observations share.
        keys = {record.get("packet_id") for record in seen}
        journey = journeys.get(next(iter(keys))) if len(keys) == 1 else None

        if not seen:
            state = NOT_OBSERVED
        elif (correlations.get("unique", 0) == len(seen)
              and payload_states <= {True}
              and not any(record.get("duplicate_fingerprint_keys") for record in seen)):
            state = FULLY_CORRELATED
        elif correlations.get("unique", 0):
            state = PARTIALLY_CORRELATED
        else:
            state = NOT_CORRELATED

        records.append({
            **label,
            "Logical_Probe_ID": logical,
            "Packet_ID": pid,
            "Direction": direction_marker,
            "Generated": logical in generated,
            "Sequence": (generated.get(logical) or {}).get("sequence"),
            "Observed": bool(seen),
            "Correlation_State": state,
            "Observation_Count": len(seen),
            "Interfaces_Observed": len(points),
            "Nodes_Observed": len(nodes),
            "Node_Sequence": " > ".join(journey["observed_node_sequence"]) if journey else "",
            "Wire_Crossings": (journey or {}).get("wire_crossings_observed"),
            "Unique_Observations": correlations.get("unique", 0),
            "Ambiguous_Observations": correlations.get("ambiguous", 0),
            "Duplicate_ID_Observations": correlations.get("duplicate_id", 0),
            "Payload_Intact_Everywhere": (
                None if not seen else payload_states <= {True}),
            "Payload_Altered_Observations": sum(
                1 for record in seen if record["probe"]["payload_intact"] is False),
            "First_Observed": seen[0].get("capture_timestamp") if seen else None,
            "Last_Observed": seen[-1].get("capture_timestamp") if seen else None,
            "Correlation_Basis": (
                seen[0].get("packet_identity_basis") if seen else "not observed"),
        })
    return records


# ---------------------------------------------------------------------------
# Sheets
# ---------------------------------------------------------------------------

def sheet_traffic_manifest(runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """§26's manifest, one row per generator invocation."""
    rows = []
    for run in runs:
        document = run.get("manifests") or {}
        for manifest in document.get("manifests") or []:
            base = manifest.get("base_probe_length_bytes") or {}
            rows.append({
                **_label(run),
                "Experiment": manifest.get("experiment"),
                "Source_Node": manifest.get("source_node"),
                "Source_Address": manifest.get("source_address"),
                "Destination": manifest.get("destination_address"),
                "Protocol": manifest.get("protocol"),
                "Packet_Count": manifest.get("packet_count"),
                "Payload_Size_Bytes": manifest.get("payload_size_bytes"),
                "Packet_Interval_s": manifest.get("packet_interval_seconds"),
                "ICMP_Identifier": manifest.get("icmp_identifier"),
                "First_Sequence": manifest.get("first_sequence"),
                "Last_Sequence": manifest.get("last_sequence"),
                "Generation_Start": manifest.get("generation_start"),
                "Generation_End": manifest.get("generation_end"),
                "Fingerprint_Format": manifest.get("fingerprint_format"),
                "Fingerprint_Version": manifest.get("fingerprint_version"),
                "Fingerprint_Header_Bytes": manifest.get("fingerprint_header_bytes"),
                # §15: the probe as generated, so the fingerprint is never read
                # as part of the SRv6 overhead measured later.
                "Base_Probe_IPv6_Bytes": base.get("ipv6_packet"),
                "PacketIDs_Listed": len(manifest.get("packets") or []),
            })
        if not (document.get("manifests") if document else None):
            rows.append({
                **_label(run),
                "Experiment": run["run"].get("experiment"),
                "Packet_Count": None,
                "Fingerprint_Format": "NONE",
                "Generation_Start": None,
                "PacketIDs_Listed": 0,
                "Note": "this run carries no traffic manifest: it predates the "
                        "fingerprinted generator and its packets have no declared PacketID",
            })
    return rows


def sheet_packet_fingerprint(runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Every PacketID generated, from the manifest alone (§30)."""
    rows = []
    for run in runs:
        label = _label(run)
        for entry in manifest_entries(run):
            manifest = entry["manifest"]
            rows.append({
                **label,
                "Packet_ID": entry["packet_id"],
                "Logical_Probe_ID": probe.logical_probe_id(entry["packet_id"], probe.REQUEST),
                "Sequence": entry["sequence"],
                "Experiment": manifest.get("experiment"),
                "ICMP_Identifier": manifest.get("icmp_identifier"),
                "Payload_Size_Bytes": manifest.get("payload_size_bytes"),
                "Fingerprint_Format": manifest.get("fingerprint_format"),
                "Fingerprint_Version": manifest.get("fingerprint_version"),
            })
    return rows


def sheet_packet_observations(runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """§17's observation record, one row per observation of a fingerprinted probe.

    Identity fields and packet-state fields sit in one row because that is what
    makes an observation readable — but they are separate kinds of fact, and
    only the state fields are evidence about execution.
    """
    rows = []
    for run in runs:
        label = _label(run)
        for record in probe_observations(run):
            block = record["probe"]
            point = record.get("observation_point") or {}
            state = record.get("state") or {}
            ipv6 = state.get("ipv6") or {}
            srh = state.get("srh") or {}
            active = record.get("active_segment") or {}
            evidence = record.get("evidence_ref") or {}
            rows.append({
                **label,
                "Packet_ID": block["packet_id"],
                "Logical_Probe_ID": block["logical_probe_id"],
                "Packet_Sequence": block["packet_sequence"],
                "Probe_Direction": block["probe_direction"],
                "Traffic_Direction": record.get("traffic_direction"),
                "Node": point.get("node"),
                "Interface": point.get("interface"),
                "Interface_Role": record.get("interface_role"),
                "Observation_Direction": record.get("observation_direction"),
                "Timestamp": record.get("capture_timestamp"),
                "Frame_Number": evidence.get("frame_number"),
                # -- packet state: the transformation evidence -----------------
                "IPv6_Src": ipv6.get("source"),
                "IPv6_Dst": ipv6.get("destination"),
                "Hop_Limit": ipv6.get("hop_limit"),
                "Next_Header": ipv6.get("next_header_name"),
                "IPv6_Payload_Length": ipv6.get("payload_length"),
                "SRH_Present": state.get("srh_present"),
                "SRH_Size_Bytes": srh.get("size_bytes"),
                "Segments_Left": srh.get("segments_left"),
                "Last_Entry": srh.get("last_entry"),
                "Segment_List": ", ".join(srh.get("segment_list") or []),
                "uSID_Carrier": active.get("usid_carrier"),
                "Active_uSID": active.get("usid_active"),
                "uSID_Carrier_Slots_Used": active.get("usid_carrier_slots_used"),
                "Remaining_Carrier": ", ".join(active.get("usid_trailing_groups") or []),
                "Frame_Length_On_Wire": state.get("frame_length_on_wire"),
                # -- probe identity: correlation only --------------------------
                "ICMP_Type": record.get("icmpv6_type_name"),
                "ICMP_Identifier": record.get("icmpv6_identifier"),
                "ICMP_Sequence": record.get("icmpv6_sequence"),
                "Payload_Magic": (
                    probe.MAGIC.decode()
                    if block.get("fingerprint_status") == probe.STATUS_PRESENT
                    else block.get("fingerprint_status")),
                "Payload_Length": block.get("payload_length_observed"),
                "Payload_Intact": block.get("payload_intact"),
                "Payload_First_Difference_Offset": block.get(
                    "payload_first_difference_offset"),
                "ICMP_Sequence_Matches_Fingerprint": block.get(
                    "icmpv6_sequence_matches_fingerprint"),
                "Payload_SHA256": record.get("icmpv6_payload_sha256"),
                # -- evidence --------------------------------------------------
                "Evidence_PCAP": evidence.get("capture_file"),
                "Evidence_Frame_SHA256": evidence.get("frame_sha256"),
                "Correlation": record.get("correlation"),
                "Correlation_Confidence": record.get("correlation_confidence"),
            })
    return rows


def sheet_packet_correlation(runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One row per LogicalProbeID: generated, observed, and how well correlated."""
    rows = []
    for run in runs:
        rows.extend(packet_records(run))
    return rows


def _probe_order(logical_probe_id: str) -> tuple[int, str]:
    """Sort key putting the forward direction first.

    A policy programs one direction, and it is the request that exercises it
    (§13). Where only some packets are shown -- the workbook's journey sheet,
    the journey figure -- the request is the one that should be shown, so it
    sorts ahead of its reply rather than behind it alphabetically.
    """
    return (0 if logical_probe_id.endswith(f":{probe.REQUEST}") else 1, logical_probe_id)


def sheet_packet_journey(runs: list[dict[str, Any]], packets: int | None = None
                          ) -> list[dict[str, Any]]:
    """§18's journey table: one ordered row per observation, per PacketID.

    The order is the order the observations were made — capture timestamp within
    a packet — and the node sequence beside it comes from ``journey.py``'s wire
    crossings. Neither is taken from the configured path.

    *packets* caps how many PacketIDs per run are written out. A hundred probes
    across fifty interfaces is tens of thousands of rows, and the journey sheet
    exists to be READ; the complete set is always in ``packet_observations.csv``.
    """
    rows = []
    for run in runs:
        label = _label(run)
        by_probe: dict[str, list[dict[str, Any]]] = {}
        for record in probe_observations(run):
            by_probe.setdefault(record["probe"]["logical_probe_id"], []).append(record)
        chosen = sorted(by_probe, key=_probe_order)
        if packets is not None:
            chosen = chosen[:packets]
        for logical in chosen:
            for order, record in enumerate(by_probe[logical], start=1):
                point = record.get("observation_point") or {}
                state = record.get("state") or {}
                ipv6 = state.get("ipv6") or {}
                srh = state.get("srh") or {}
                active = record.get("active_segment") or {}
                evidence = record.get("evidence_ref") or {}
                rows.append({
                    **label,
                    "Logical_Probe_ID": logical,
                    "Order": order,
                    "Node": point.get("node"),
                    "Interface": point.get("interface"),
                    "Direction": record.get("observation_direction"),
                    "DA": ipv6.get("destination"),
                    "SL": srh.get("segments_left"),
                    "SRH": "present" if state.get("srh_present") else "absent",
                    "SRH_Size_Bytes": srh.get("size_bytes"),
                    "HL": ipv6.get("hop_limit"),
                    "Length": state.get("frame_length_on_wire"),
                    "Active_uSID": active.get("usid_active"),
                    "uSID_Carrier": active.get("usid_carrier"),
                    "Timestamp": record.get("capture_timestamp"),
                    "Evidence": f"{evidence.get('capture_file')} frame "
                                f"{evidence.get('frame_number')}",
                })
    return rows


def coverage_rows(runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """§21's statistics, per run. Counts only; no PASS/FAIL is derived."""
    rows = []
    for run in runs:
        records = packet_records(run)
        requests = [record for record in records if record["Direction"] == probe.REQUEST]
        states = Counter(record["Correlation_State"] for record in requests)
        summary = run.get("correlation_summary") or {}
        observations = probe_observations(run)
        rows.append({
            **_label(run),
            "Generated": sum(1 for record in requests if record["Generated"]),
            "Observed": sum(1 for record in requests if record["Observed"]),
            "Fully_Correlated": states.get(FULLY_CORRELATED, 0),
            "Partially_Correlated": states.get(PARTIALLY_CORRELATED, 0),
            "Not_Correlated": states.get(NOT_CORRELATED, 0),
            "Not_Observed": states.get(NOT_OBSERVED, 0),
            "Unmanifested_Observed": sum(
                1 for record in requests if record["Observed"] and not record["Generated"]),
            "Duplicate_Fingerprints": summary.get("duplicate_fingerprint_count", 0),
            "Ambiguous_Observations": sum(
                record["Ambiguous_Observations"] for record in requests),
            "Payload_Altered_Observations": summary.get("payload_altered_count", 0),
            "Replies_Observed": sum(
                1 for record in records if record["Direction"] == probe.REPLY),
            "Probe_Observations_Total": len(observations),
            "Interfaces_With_Probe": len({
                (record["observation_point"]["node"], record["observation_point"]["interface"])
                for record in observations}),
            "Nodes_With_Probe": len({
                record["observation_point"]["node"] for record in observations}),
            "Fingerprint_Statuses": json.dumps(
                summary.get("frames_by_fingerprint_status") or {}, sort_keys=True),
        })
    return rows


def policy_summary_rows(runs: list[dict[str, Any]], repo_root: Path) -> list[dict[str, Any]]:
    """§22's per-condition summary, over every condition the policies declare.

    The condition list comes from ``policies/*.yaml``. A declared condition with
    no run appears with zeroes and a note, rather than being left out.
    """
    per_condition: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for row in coverage_rows(runs):
        per_condition.setdefault((row["Policy"], row["Representation"]), []).append(row)

    rows = []
    for policy_id, representation in declared_conditions(repo_root):
        condition = per_condition.pop((policy_id, representation), [])
        if not condition:
            rows.append({
                "Policy": policy_id, "Representation": representation, "Runs": 0,
                "Generated": 0, "Observed": 0, "Fully_Correlated": 0,
                "Partially_Correlated": 0, "Not_Correlated": 0, "Not_Observed": 0,
                "Duplicate_Fingerprints": 0, "Ambiguous_Observations": 0,
                "Payload_Altered_Observations": 0,
                "Note": "declared in policies/ and no run under this experiment carries "
                        "evidence for it",
            })
            continue
        rows.append({
            "Policy": policy_id, "Representation": representation,
            "Runs": len(condition),
            **{field: sum(row[field] for row in condition) for field in (
                "Generated", "Observed", "Fully_Correlated", "Partially_Correlated",
                "Not_Correlated", "Not_Observed", "Duplicate_Fingerprints",
                "Ambiguous_Observations", "Payload_Altered_Observations")},
            "Note": "",
        })
    # A run whose condition no policy declares is still reported, never dropped.
    for (policy_id, representation), condition in sorted(per_condition.items()):
        rows.append({
            "Policy": policy_id, "Representation": representation, "Runs": len(condition),
            **{field: sum(row[field] for row in condition) for field in (
                "Generated", "Observed", "Fully_Correlated", "Partially_Correlated",
                "Not_Correlated", "Not_Observed", "Duplicate_Fingerprints",
                "Ambiguous_Observations", "Payload_Altered_Observations")},
            "Note": "this condition has runs but is not declared in policies/",
        })
    return rows


def provenance_rows(runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows = []
    for run in runs:
        document = run["run"]
        traffic = (run.get("traffic") or {}).get("records") or []
        summary = run.get("correlation_summary") or {}
        rows.append({
            **_label(run),
            "Run_Directory": str(run["run_dir"]),
            "Started": document.get("started"),
            "Capture_Mode": document.get("capture_mode"),
            "Capture_Points_Planned": document.get("capture_points_planned"),
            "Generator": traffic[0].get("generator") if traffic else None,
            "Generator_Source_SHA256": (
                traffic[0].get("generator_source_sha256") if traffic else None),
            "Traffic_Record_Schema": traffic[0].get("schema") if traffic else None,
            "Observation_Schema": "observation-record-v4",
            "Correlation_Summary_Schema": summary.get("schema"),
            "Fingerprint_Key": summary.get("fingerprint_key"),
            "Total_Frames": summary.get("total_frames"),
            "Distinct_Logical_Probe_IDs": summary.get("distinct_logical_probe_ids"),
        })
    return rows


# ---------------------------------------------------------------------------
# §19 — the single-packet monitoring view
# ---------------------------------------------------------------------------

def render_packet_view(runs: list[dict[str, Any]], wanted: str) -> str:
    """A one-packet inspection view: where it was seen, and where it was not.

    *wanted* is a PacketID or a LogicalProbeID; a bare PacketID shows the
    request and, separately, the reply, because they are two packets (§13).

    Every capture point the run planned is listed, so an absence is visible as
    an absence rather than as a shorter list. A point with no observation is
    marked and never filled in from the expected path (§16).
    """
    out: list[str] = []
    for run in runs:
        matching = [record for record in probe_observations(run)
                    if record["probe"]["logical_probe_id"] == wanted
                    or record["probe"]["packet_id"] == wanted]
        generated = {entry["packet_id"] for entry in manifest_entries(run)}
        if not matching and wanted.rsplit(":", 1)[0] not in generated and wanted not in generated:
            continue

        document = run["run"]
        out.append(f"Run:    {document.get('run_id')}  "
                   f"({document.get('policy_id')} · {document.get('representation')})")
        out.append(f"Packet: {wanted}")
        in_manifest = wanted in generated or wanted.rsplit(":", 1)[0] in generated
        out.append("        " + ("listed in the traffic manifest" if in_manifest
                                  else "NOT listed in the traffic manifest of this run"))

        by_probe: dict[str, list[dict[str, Any]]] = {}
        for record in matching:
            by_probe.setdefault(record["probe"]["logical_probe_id"], []).append(record)
        if not by_probe:
            out.append("        observed: nowhere. Recorded as an absence.")
            out.append("")
            continue
        for logical in sorted(by_probe):
            out.append(f"  {logical}")
            for record in by_probe[logical]:
                point = record["observation_point"]
                state = record.get("state") or {}
                ipv6 = state.get("ipv6") or {}
                srh = state.get("srh") or {}
                intact = record["probe"]["payload_intact"]
                mark = "OK " if record["correlation"] == "unique" else "?  "
                where = f"{point['node']}/{point['interface']}"
                out.append(
                    f"    [{mark}] {where:<16s} "
                    f"{record['observation_direction']:<9s} "
                    f"DA={ipv6.get('destination')} SL={srh.get('segments_left')} "
                    f"SRH={'y' if state.get('srh_present') else 'n'} "
                    f"HL={ipv6.get('hop_limit')} len={state.get('frame_length_on_wire')} "
                    f"payload={'intact' if intact else 'ALTERED'}"
                )
        out.append("")
    if not out:
        return (f"no run under this experiment generated or observed {wanted}.\n"
                "Nothing is inferred from that: it is recorded as an absence.")
    return "\n".join(out)


# ---------------------------------------------------------------------------
# Writing
# ---------------------------------------------------------------------------

def _write_csv(path: Path, rows: list[dict[str, Any]]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    if not rows:
        path.write_text("status,detail\nNO DATA,no rows were produced\n")
        return path
    fieldnames: list[str] = []
    for row in rows:
        for key in row:
            if key not in fieldnames:
                fieldnames.append(key)
    with path.open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)
    return path


def _write_sheet(writer, name: str, rows: list[dict[str, Any]]) -> None:
    frame = pd.DataFrame(rows) if rows else pd.DataFrame(
        [{"status": "NO DATA", "detail": f"no rows were produced for {name}"}])
    frame.to_excel(writer, sheet_name=name[:31], index=False)


def generate_packet_report(experiment_dir: Path, repo_root: Path = REPO_ROOT,
                           journey_packets: int = 5) -> dict[str, Any]:
    """Write the packet-observation datasets and workbook for one experiment."""
    experiment_dir = Path(experiment_dir)
    runs = collect_runs(experiment_dir)
    if not runs:
        raise FileNotFoundError(f"no run directories under {experiment_dir}")

    output = experiment_dir / "packet_observation"
    output.mkdir(parents=True, exist_ok=True)

    sheets = {
        "Traffic_Manifest": sheet_traffic_manifest(runs),
        "Packet_Fingerprint": sheet_packet_fingerprint(runs),
        "Packet_Observations": sheet_packet_observations(runs),
        "Packet_Correlation": sheet_packet_correlation(runs),
        "Packet_Journey": sheet_packet_journey(runs, packets=journey_packets),
        "Packet_Coverage": coverage_rows(runs),
        "Policy_Summary": policy_summary_rows(runs, repo_root),
        "Provenance": provenance_rows(runs),
        "Definitions": DEFINITIONS,
    }

    csv_paths = {
        "packet_fingerprints": _write_csv(
            output / "packet_fingerprints.csv", sheets["Packet_Fingerprint"]),
        "packet_observations": _write_csv(
            output / "packet_observations.csv", sheets["Packet_Observations"]),
        # The complete journey dataset, uncapped -- the workbook sheet is the
        # readable extract of it.
        "packet_journey": _write_csv(
            output / "packet_journey.csv", sheet_packet_journey(runs, packets=None)),
        "packet_correlation": _write_csv(
            output / "packet_correlation.csv", sheets["Packet_Correlation"]),
        "packet_coverage": _write_csv(
            output / "packet_coverage.csv", sheets["Packet_Coverage"]),
        "policy_packet_summary": _write_csv(
            output / "policy_packet_summary.csv", sheets["Policy_Summary"]),
    }

    workbook = output / "EXP1_Packet_Observation.xlsx"
    with pd.ExcelWriter(workbook, engine="openpyxl") as writer:
        for name, rows in sheets.items():
            _write_sheet(writer, name, rows)

    report = {
        "schema": "packet-observation-report-v1",
        "experiment_dir": str(experiment_dir),
        "runs": len(runs),
        "workbook": str(workbook),
        "csv": {name: str(path) for name, path in csv_paths.items()},
        "sheets": {name: len(rows) for name, rows in sheets.items()},
        "coverage": sheets["Packet_Coverage"],
        "policy_summary": sheets["Policy_Summary"],
        "conditions_declared": [list(c) for c in declared_conditions(repo_root)],
        "correlation_states": list(CORRELATION_STATES),
        "correlation_hierarchy": list(probe.CORRELATION_HIERARCHY),
        "fingerprint_format": probe.FINGERPRINT_FORMAT,
        "note": (
            "observation statistics. No cell here is a PASS/FAIL verdict, and no "
            "count is derived from the expected path"
        ),
    }
    report_path = output / "packet_observation_report.json"
    report_path.write_text(json.dumps(report, indent=2, default=str) + "\n")
    report["report_json"] = str(report_path)
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("experiment_dir", type=Path, nargs="?",
                        default=REPO_ROOT / "results" / "EXP1")
    parser.add_argument("--journey-packets", type=int, default=5,
                        help="how many PacketIDs per run to write into the workbook's "
                             "journey sheet (the CSV always holds every one)")
    args = parser.parse_args()
    result = generate_packet_report(args.experiment_dir, journey_packets=args.journey_packets)
    print(json.dumps({k: v for k, v in result.items()
                      if k not in ("coverage", "policy_summary")}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
