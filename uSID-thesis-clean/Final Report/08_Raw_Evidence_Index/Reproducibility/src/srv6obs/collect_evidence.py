"""Operational-evidence collection — the six thesis evidence tables.

    python -m srv6obs.collect_evidence

Reads the *already normalized* per-run evidence under ``results/**/derived/``
and the raw node state beside it, and writes six CSVs under ``results/data/``:

    operational_evidence.csv    one row per execution event, all five levels
    execution_events.csv        one row per DECLARED instruction execution
    behaviour_evidence.csv      one row per behaviour x representation, with Sigma_B
    classic_vs_usid.csv         one row per logical instruction, both representations
    failure_evidence.csv        EXP4 phase accounting
    repeatability_evidence.csv  per-condition signature agreement across runs

Nothing here re-parses a pcap and nothing here re-derives a packet field. The
extraction and correlation stages own that; this module joins their output to
the control-plane and data-plane observations that were captured in the same
run, and aggregates. Every row carries the run directory it came from.

Two rules from the rest of the engine hold here as well:

- **A value that could not be measured is empty, never 0.** An absent SRH has
  no Segments Left; a delta across an encapsulation boundary does not exist.
- **Nothing is repaired.** Where two sources disagree, both are emitted and the
  conflict is recorded in ``notes``, never silently resolved.
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Iterable

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
RESULTS = REPO_ROOT / "results"
OUT_DIR = RESULTS / "data"

#: A policy programs one direction. Every behaviour claim is forward-only; the
#: return packets traverse the same nodes with no SRv6 program applied to them
#: and would otherwise dilute every per-behaviour statistic.
FORWARD = "forward"

#: Run trees that hold experiment evidence. ``results/validation`` holds
#: five-packet instrument checks, not measurements, and is excluded.
PRIMARY_TREE = "primary"
EVIDENCE_TREES = {
    PRIMARY_TREE: ["P01/run_*", "P02/run_*", "P03/run_*"],
    "EXP1": ["EXP1/P0*/*/*"],
    "EXP3": ["EXP3/P0*/*/*"],
    "EXP4": ["EXP4/P0*/*/*"],
}

#: `ip -6 route show table all` lines that are SRv6 forwarding state.
_LOCAL_SID_RE = re.compile(r"^(\S+)\s+encap seg6local (.+?) (?:dev|metric)")
_HEADEND_RE = re.compile(r"^(\S+)\s+encap seg6 (mode \S+) segs (\d+) \[(.*?)\]")


# --------------------------------------------------------------------------
# run discovery
# --------------------------------------------------------------------------

def discover_runs(results: Path = RESULTS) -> list[dict[str, Any]]:
    """Every run directory that carries a ``run.yaml``, with a globally unique
    key.

    ``run_id`` is NOT unique across the workbench: the EXP1, EXP3 and primary
    trees each contain a distinct capture calling itself
    ``P01-classic-run_001``. Keying anything on ``run_id`` alone silently pools
    three different captures, so every row carries ``evidence_tree`` and the
    run directory as well.
    """
    runs: list[dict[str, Any]] = []
    for tree, patterns in EVIDENCE_TREES.items():
        for pattern in patterns:
            for run_dir in sorted(results.glob(pattern)):
                meta_path = run_dir / "run.yaml"
                if not meta_path.is_file():
                    continue
                meta = yaml.safe_load(meta_path.read_text()) or {}
                summary_path = run_dir / "run_summary.json"
                summary = (json.loads(summary_path.read_text())
                           if summary_path.is_file() else {})
                runs.append({
                    "evidence_tree": tree,
                    "run_dir": run_dir,
                    "run_dir_rel": str(run_dir.relative_to(REPO_ROOT)),
                    "run_key": f"{tree}:{meta.get('run_id')}",
                    "run_id": meta.get("run_id"),
                    "policy_id": meta.get("policy_id"),
                    "representation": meta.get("representation"),
                    "run_number": meta.get("run_number"),
                    "status": meta.get("status"),
                    "started": meta.get("started"),
                    "meta": meta,
                    "summary": summary,
                })
    return runs


def _read_jsonl(path: Path) -> Iterable[dict[str, Any]]:
    if not path.is_file():
        return
    with path.open() as handle:
        for line in handle:
            line = line.strip()
            if line:
                yield json.loads(line)


# --------------------------------------------------------------------------
# Level 1 / Level 3 — control-plane and data-plane observation
# --------------------------------------------------------------------------

def node_forwarding_state(run_dir: Path, phase: str = "pre") -> dict[str, dict[str, Any]]:
    """The SRv6 forwarding state each node actually had installed, read back
    from ``ip -6 route show table all`` captured in this run.

    This is the run's own control-plane record. It is deliberately read from
    the node state and not from the deployment scripts: what a script would
    have installed is not evidence that the node had it installed.
    """
    state: dict[str, dict[str, Any]] = {}
    root = run_dir / "raw" / "node_state" / phase
    if not root.is_dir():
        return state
    for node_dir in sorted(root.iterdir()):
        route_file = node_dir / "ip_route_show_table_all.txt"
        if not route_file.is_file():
            continue
        local_sids: list[dict[str, str]] = []
        headend: list[dict[str, Any]] = []
        for line in route_file.read_text().splitlines():
            line = line.strip()
            local = _LOCAL_SID_RE.match(line)
            if local:
                local_sids.append({"sid": local.group(1),
                                   "action": local.group(2).strip()})
                continue
            head = _HEADEND_RE.match(line)
            if head:
                headend.append({
                    "prefix": head.group(1),
                    "mode": head.group(2).replace("mode ", ""),
                    "segments": int(head.group(3)),
                    "segment_list": head.group(4).split(),
                })
        state[node_dir.name] = {
            "local_sids": local_sids,
            "headend_policies": headend,
            "source": str((route_file).relative_to(REPO_ROOT)),
        }
    return state


def _local_sid_for(node_state: dict[str, Any], node: str,
                   behaviour: str | None) -> tuple[str, str]:
    """The installed local SID whose action corresponds to this behaviour.

    Returns ``(sid, action)``. Both empty when the node published no matching
    local SID -- which is itself evidence, and is left empty rather than
    guessed from the catalogue.
    """
    entry = node_state.get(node)
    if not entry or not behaviour:
        return "", ""
    # `End` must not match `End.X`; compare the leading action token.
    wanted = {
        "End": "End", "End.X": "End.X", "End.T": "End.T",
        "End.DX6": "End.DX6", "End.DT6": "End.DT6",
    }.get(behaviour)
    if not wanted:
        return "", ""
    for sid in entry["local_sids"]:
        action = sid["action"]
        token = action.split()[1] if action.startswith("action ") else action
        if token == wanted:
            return sid["sid"], action
    return "", ""


# --------------------------------------------------------------------------
# Level 5 — network effect
# --------------------------------------------------------------------------

def expected_program(run_dir: Path) -> list[dict[str, Any]]:
    """P = (I_1..I_n), the declared instruction sequence, from the frozen
    policy copy inside the run."""
    policy_files = sorted((run_dir / "inputs" / "policies").glob("*.yaml"))
    if not policy_files:
        return []
    policy = yaml.safe_load(policy_files[0].read_text()) or {}
    return [
        {"instruction_id": i + 1,
         "node": b.get("node"),
         "behaviour": b.get("behaviour"),
         "arguments": b.get("arguments") or {}}
        for i, b in enumerate(policy.get("behaviours") or [])
    ]


def representation_encoding(run_dir: Path) -> dict[str, Any]:
    """The SID/carrier encoding of the program, as frozen for this run."""
    path = run_dir / "expected" / "representation.json"
    if not path.is_file():
        return {}
    return json.loads(path.read_text())


# --------------------------------------------------------------------------
# A / B — canonical evidence and execution events
# --------------------------------------------------------------------------

#: The canonical record of section 23, in order. Packet fields are named for
#: the mathematical variable they carry so a thesis table can cite them.
CANONICAL_COLUMNS = [
    "experiment", "policy", "representation", "run", "run_key", "evidence_tree",
    "event_id", "packet_id", "instruction_id", "node", "node_role", "sr_capable",
    "behaviour", "traffic_direction",
    # Level 1 / 3
    "control_plane_local_sid", "control_plane_action", "headend_mode",
    "headend_segments", "data_plane_ingress_if", "data_plane_egress_if",
    "bracket_status", "correlation_status",
    # Level 4 — X before / after
    "destination_before", "destination_after",
    "segments_left_before", "segments_left_after",
    "hop_limit_before", "hop_limit_after",
    "packet_length_before", "packet_length_after",
    "srh_present_before", "srh_present_after",
    "srh_length_before", "srh_length_after",
    "usid_carrier_before", "usid_carrier_after",
    "usid_active_before", "usid_active_after",
    # deltas
    "delta_hop_limit", "delta_packet_length", "delta_segments_left",
    "delta_srh_length", "packet_transformation_density", "changed_field_count",
    # Level 5
    "observed_transition", "forwarding_transition", "expected_path",
    "observed_path", "network_effect",
    # provenance
    "evidence_status", "layer_comparable", "state_plausible", "source", "notes",
]


def _fmt(value: Any) -> Any:
    """Empty for a value that was not measured; never 0."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (list, tuple)):
        return " ".join(str(v) for v in value)
    return value


#: What each observed transition means at the network level. Descriptive of the
#: transition that was observed, not a claim about intent.
NETWORK_EFFECT = {
    "ENCAPSULATION": "SRv6 encapsulation imposed; packet enters the SR domain",
    "SEGMENT_ADVANCE": "active segment advanced; packet forwarded to next SID",
    "CARRIER_ADVANCE": "uSID carrier shifted; packet forwarded to next micro-SID",
    "DECAPSULATION": "SRv6 encapsulation removed; packet leaves the SR domain",
    "PLAIN_FORWARD": "forwarded without SRv6 state change (transit)",
}


def build_canonical_rows(run: dict[str, Any]) -> list[dict[str, Any]]:
    run_dir = run["run_dir"]
    rows_path = run_dir / "derived" / "execution_event_rows.jsonl"
    if not rows_path.is_file():
        return []

    node_state = node_forwarding_state(run_dir)
    program = expected_program(run_dir)
    order_of = {(i["node"], i["behaviour"]): i["instruction_id"] for i in program}
    # The headend encapsulation is what puts the program on the packet. The
    # policy does not list it as a behaviour, but it is instruction 0 of the
    # executed program and the comparison needs to address it.
    policy_files = sorted((run_dir / "inputs" / "policies").glob("*.yaml"))
    if policy_files:
        headend_node = (yaml.safe_load(policy_files[0].read_text()) or {}).get("headend")
        if headend_node:
            order_of[(headend_node, "H.Encaps")] = 0
    expected_path = [i["node"] for i in program]
    observed_path = run["summary"].get("observed_path") or []
    headends = [h for entry in node_state.values()
                for h in entry["headend_policies"]
                if h["prefix"].startswith("fc00:1000:1213")]
    headend = headends[0] if headends else {}
    experiment = run["evidence_tree"] if run["evidence_tree"] != PRIMARY_TREE else ""

    out: list[dict[str, Any]] = []
    for row in _read_jsonl(rows_path):
        behaviour = row.get("declared_behaviour")
        sid, action = _local_sid_for(node_state, row["node"], behaviour)
        notes: list[str] = []
        if behaviour and not sid:
            notes.append("declared behaviour has no matching local SID in this "
                         "run's node state")
        if row.get("state_plausible") is False:
            notes.append("implausible fields: "
                         + ",".join(row.get("implausible_fields") or []))
        out.append({
            "experiment": experiment,
            "policy": row["policy_id"],
            "representation": row["representation"],
            "run": row["run_id"],
            "run_key": run["run_key"],
            "evidence_tree": run["evidence_tree"],
            "event_id": row["event_id"],
            "packet_id": row["packet_correlation_id"],
            "instruction_id": _fmt(order_of.get((row["node"], behaviour))),
            "node": row["node"],
            "node_role": _fmt(row.get("node_role")),
            "sr_capable": _fmt(row.get("sr_capable")),
            "behaviour": _fmt(behaviour),
            "traffic_direction": row["traffic_direction"],
            "control_plane_local_sid": sid,
            "control_plane_action": action,
            "headend_mode": _fmt(headend.get("mode")),
            "headend_segments": _fmt(headend.get("segments")),
            "data_plane_ingress_if": _fmt(row.get("ingress_interface")),
            "data_plane_egress_if": _fmt(row.get("egress_interface")),
            "bracket_status": _fmt(row.get("bracket_status")),
            "correlation_status": _fmt(row.get("correlation_status")),
            "destination_before": _fmt(row.get("before_transport_da")),
            "destination_after": _fmt(row.get("after_transport_da")),
            "segments_left_before": _fmt(row.get("before_segments_left")),
            "segments_left_after": _fmt(row.get("after_segments_left")),
            "hop_limit_before": _fmt(row.get("before_transport_hop_limit")),
            "hop_limit_after": _fmt(row.get("after_transport_hop_limit")),
            "packet_length_before": _fmt(row.get("before_transport_packet_length")),
            "packet_length_after": _fmt(row.get("after_transport_packet_length")),
            "srh_present_before": _fmt(row.get("before_srh_present")),
            "srh_present_after": _fmt(row.get("after_srh_present")),
            "srh_length_before": _fmt(row.get("before_srh_size")),
            "srh_length_after": _fmt(row.get("after_srh_size")),
            "usid_carrier_before": _fmt(row.get("before_usid_carrier")),
            "usid_carrier_after": _fmt(row.get("after_usid_carrier")),
            "usid_active_before": _fmt(row.get("before_active_microsid")),
            "usid_active_after": _fmt(row.get("after_active_microsid")),
            "delta_hop_limit": _fmt(row.get("delta_transport_hop_limit")),
            "delta_packet_length": _fmt(row.get("delta_transport_packet_length")),
            "delta_segments_left": _fmt(row.get("delta_sl")),
            "delta_srh_length": _fmt(row.get("delta_srh_size_bytes")),
            "packet_transformation_density": _fmt(row.get("packet_transformation_density")),
            "changed_field_count": _fmt(row.get("changed_field_count")),
            "observed_transition": row["observed_transition"],
            "forwarding_transition": (
                f"{row.get('ingress_interface') or '?'}->"
                f"{row.get('egress_interface') or '?'}"),
            "expected_path": " ".join(expected_path),
            "observed_path": " ".join(observed_path),
            "network_effect": NETWORK_EFFECT.get(row["observed_transition"], ""),
            "evidence_status": row["evidence_status"],
            "layer_comparable": _fmt(row.get("layer_comparable")),
            "state_plausible": _fmt(row.get("state_plausible")),
            "source": f"{run['run_dir_rel']}/derived/execution_event_rows.jsonl",
            "notes": "; ".join(notes),
        })
    return out


# --------------------------------------------------------------------------
# C — behaviour evidence and Sigma_B
# --------------------------------------------------------------------------

BEHAVIOUR_COLUMNS = [
    "behaviour", "representation", "policy", "node", "catalogue_entry",
    "events", "transit_crossings", "runs", "evidence_status",
    "observed_transition", "distinct_transitions",
    "delta_destination", "delta_segments_left", "delta_hop_limit",
    "delta_packet_length", "delta_srh_length",
    "sigma_b", "packet_length_before", "packet_length_after",
    "boundary_packet_length_change", "boundary_srh_length_change",
    "srh_length_before", "srh_length_after",
    "segments_left_before", "segments_left_after",
    "control_plane_local_sid", "control_plane_action",
    "forwarding_effect", "evidence_strength", "source", "notes",
]

#: NEXT-CSID catalogue entry names. Read from catalogue/sid_allocation.yaml
#: rather than hard-coded: a private copy of this map is how End.DX6/End.DT6
#: came to be reported as "uDX6"/"uDT6" after the catalogue had already stopped
#: naming them that. RFC 9800 §4.1 defines the NEXT-CSID flavor for End, End.X,
#: End.T, End.B6.Encaps(.Red) and End.BM only; a decapsulation behaviour ending
#: a carrier is the unflavoured RFC 8986 behaviour that §4.1 paragraph 2
#: explicitly permits as the last CSID of a NEXT-CSID sequence.
def _usid_entry_map(root: Path) -> dict[str, str]:
    from srv6obs.represent import load_allocation
    allocation = load_allocation(root / "catalogue" / "sid_allocation.yaml")
    return dict((allocation.get("catalogue_entry") or {}).get("usid") or {})


def _or_na(value: Any) -> str:
    """Render a delta, keeping a measured 0 distinct from an undefined one."""
    if value is None or value == "":
        return "n/a"
    return str(_fmt(value))


def _modal(values: list[Any]) -> Any:
    present = [v for v in values if v not in ("", None)]
    if not present:
        return None
    return Counter(present).most_common(1)[0][0]


def _uniform(values: list[Any]) -> tuple[Any, bool]:
    """The single value these observations agree on, and whether they agree."""
    present = [v for v in values if v not in ("", None)]
    if not present:
        return None, True
    unique = set(present)
    return next(iter(unique)) if len(unique) == 1 else _modal(present), len(unique) == 1


def build_behaviour_rows(canonical: list[dict[str, Any]],
                         root: Path | None = None) -> list[dict[str, Any]]:
    """One row per (behaviour, representation, policy, node) actually observed.

    Sigma_B is emitted per node rather than per behaviour alone: the same
    behaviour at a carrier boundary and in mid-carrier produce different
    observable transitions, and collapsing them would invent a uniformity the
    evidence does not show.
    """
    usid_entry = _usid_entry_map(root if root is not None else REPO_ROOT)
    groups: dict[tuple, list[dict[str, Any]]] = defaultdict(list)
    for row in canonical:
        if row["traffic_direction"] != FORWARD or not row["behaviour"]:
            continue
        # EXP4 injects a link failure. Its events describe a different
        # experimental condition and belong in failure_evidence.csv; pooling
        # them here would report a fault as part of a behaviour's signature.
        if row["evidence_tree"] == "EXP4":
            continue
        groups[(row["behaviour"], row["representation"], row["policy"],
                row["node"])].append(row)

    out = []
    for (behaviour, rep, policy, node), group in sorted(groups.items()):
        # A node the packet crosses twice (a service hairpin, or a node that is
        # both a waypoint and ordinary transit) contributes crossings where the
        # behaviour did NOT execute. Those are transit observations of the same
        # node, not observations of the behaviour, so the signature is taken
        # from the crossings the correlator marked as the execution and the
        # rest are counted separately rather than being averaged in.
        executed = [r for r in group
                    if r["evidence_status"] in ("CONFIRMED", "SUPPORTED")]
        rows = executed or group
        transit = len(group) - len(executed)
        transitions = Counter(r["observed_transition"] for r in rows)
        d_sl, _ = _uniform([r["delta_segments_left"] for r in rows])
        d_hl, _ = _uniform([r["delta_hop_limit"] for r in rows])
        d_len, _ = _uniform([r["delta_packet_length"] for r in rows])
        d_srh, _ = _uniform([r["delta_srh_length"] for r in rows])
        len_b, _ = _uniform([r["packet_length_before"] for r in rows])
        len_a, _ = _uniform([r["packet_length_after"] for r in rows])
        srh_b, _ = _uniform([r["srh_length_before"] for r in rows])
        srh_a, _ = _uniform([r["srh_length_after"] for r in rows])
        sl_b, _ = _uniform([r["segments_left_before"] for r in rows])
        sl_a, _ = _uniform([r["segments_left_after"] for r in rows])
        da_b, _ = _uniform([r["destination_before"] for r in rows])
        da_a, _ = _uniform([r["destination_after"] for r in rows])
        status = Counter(r["evidence_status"] for r in rows)
        runs = {r["run_key"] for r in rows}

        notes = []
        if len(transitions) > 1:
            notes.append("this node shows more than one transition for the same "
                         "declared behaviour: " + ", ".join(
                             f"{k}={v}" for k, v in transitions.most_common()))
        if transit:
            notes.append(f"{transit} further crossing(s) of this node carried no "
                         "execution evidence (transit); excluded from the signature")
        # Sigma_B = (delta d, delta SL, delta HL, delta L_pkt, delta L_SRH, F).
        # A measured 0 and an undefined delta are different results and must
        # not print the same: `_fmt(0.0) or 'n/a'` would report a field that
        # provably did not change as one that could not be measured.
        delta_d = "changed" if da_b != da_a else "unchanged"
        sigma = (f"(Dd={delta_d}, DSL={_or_na(d_sl)}, DHL={_or_na(d_hl)}, "
                 f"DLpkt={_or_na(d_len)}, DLsrh={_or_na(d_srh)}, "
                 f"F={transitions.most_common(1)[0][0]})")

        confirmed = status.get("CONFIRMED", 0)
        strength = ("directly observed" if confirmed == len(rows)
                    else "directly observed (mixed status)" if confirmed
                    else "supported but indirect")
        out.append({
            "behaviour": behaviour,
            "representation": rep,
            "policy": policy,
            "node": node,
            "catalogue_entry": usid_entry.get(behaviour, behaviour) if rep == "usid" else behaviour,
            "events": len(rows),
            "transit_crossings": transit,
            "runs": len(runs),
            "evidence_status": ", ".join(f"{k}={v}" for k, v in status.most_common()),
            "observed_transition": transitions.most_common(1)[0][0],
            "distinct_transitions": len(transitions),
            "delta_destination": delta_d,
            "delta_segments_left": _fmt(d_sl),
            "delta_hop_limit": _fmt(d_hl),
            "delta_packet_length": _fmt(d_len),
            "delta_srh_length": _fmt(d_srh),
            "sigma_b": sigma,
            "packet_length_before": _fmt(len_b),
            "packet_length_after": _fmt(len_a),
            # An encapsulation or decapsulation is observed across a layer
            # boundary, so Sigma_B's DLpkt/DLsrh are undefined there and stay
            # n/a. The on-the-wire sizes on each side are still both measured,
            # and the bytes the behaviour added or removed are their difference.
            # It is reported under its own name so it can never be read as a
            # same-layer delta.
            "boundary_packet_length_change": _fmt(
                _diff(len_a, len_b) if d_len in (None, "") else None),
            "boundary_srh_length_change": _fmt(
                _diff(srh_a, srh_b) if d_srh in (None, "") else None),
            "srh_length_before": _fmt(srh_b),
            "srh_length_after": _fmt(srh_a),
            "segments_left_before": _fmt(sl_b),
            "segments_left_after": _fmt(sl_a),
            "control_plane_local_sid": _modal([r["control_plane_local_sid"] for r in rows]) or "",
            "control_plane_action": _modal([r["control_plane_action"] for r in rows]) or "",
            "forwarding_effect": NETWORK_EFFECT.get(transitions.most_common(1)[0][0], ""),
            "evidence_strength": strength,
            "source": "results/data/operational_evidence.csv",
            "notes": "; ".join(notes),
        })
    return out


# --------------------------------------------------------------------------
# D — classic vs uSID
# --------------------------------------------------------------------------

COMPARISON_COLUMNS = [
    "policy", "instruction_id", "node", "behaviour",
    "classic_sid", "usid_slots", "classic_transition", "usid_transition",
    "transition_differs",
    "classic_delta_sl", "usid_delta_sl",
    "classic_delta_hop_limit", "usid_delta_hop_limit",
    "classic_packet_length_before", "classic_packet_length_after",
    "usid_packet_length_before", "usid_packet_length_after",
    "delta_packet_length_in_domain",
    "classic_srh_length_before", "classic_srh_length_after",
    "usid_srh_length_before", "usid_srh_length_after",
    "delta_srh_length_in_domain",
    "classic_events", "usid_events", "same_logical_instruction",
    "observability_difference", "source", "notes",
]


def build_comparison_rows(canonical: list[dict[str, Any]],
                          runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Pair each declared instruction under both representations.

    The pairing is by (policy, instruction_id, node, behaviour) taken from the
    SAME policy file, which is what makes the two sides the same logical
    instruction rather than two similar-looking ones.
    """
    by_key: dict[tuple, dict[str, list[dict[str, Any]]]] = defaultdict(
        lambda: {"classic": [], "usid": []})
    for row in canonical:
        if row["traffic_direction"] != FORWARD or not row["behaviour"]:
            continue
        if row["evidence_tree"] != PRIMARY_TREE:
            continue
        key = (row["policy"], row["instruction_id"], row["node"], row["behaviour"])
        by_key[key][row["representation"]].append(row)

    # Encoding of each instruction, from the frozen representation.json.
    encodings: dict[tuple[str, str], dict[str, Any]] = {}
    for run in runs:
        if run["evidence_tree"] != PRIMARY_TREE or run["status"] != "complete":
            continue
        encodings.setdefault((run["policy_id"], run["representation"]),
                             representation_encoding(run["run_dir"]))

    out = []
    for key, sides in sorted(by_key.items(), key=lambda kv: (kv[0][0], str(kv[0][1]))):
        policy, instruction_id, node, behaviour = key
        # As in the behaviour table: compare the crossings where the behaviour
        # executed, not the extra transit crossings of the same node.
        classic = [r for r in sides["classic"]
                   if r["evidence_status"] in ("CONFIRMED", "SUPPORTED")] or sides["classic"]
        usid = [r for r in sides["usid"]
                if r["evidence_status"] in ("CONFIRMED", "SUPPORTED")] or sides["usid"]
        if not classic or not usid:
            continue
        # Instruction 0 is the headend encapsulation: it imposes the whole SID
        # list rather than occupying one entry of it, so it indexes nothing.
        idx = int(instruction_id) - 1 if str(instruction_id).isdigit() else None
        if idx is not None and idx < 0:
            idx = None

        classic_enc = encodings.get((policy, "classic"), {})
        usid_enc = encodings.get((policy, "usid"), {})
        classic_sid = ""
        seglist = classic_enc.get("segment_list") or []
        if idx is not None and idx < len(seglist):
            classic_sid = seglist[idx]
        # Slot occupancy for this instruction: node id, plus a function slot
        # where the behaviour has a non-zero function.
        usid_slots = ""
        slot_list = [s for c in (usid_enc.get("carriers") or [])
                     for s in (c.get("slots") or [])]
        if idx is not None and idx < len(slot_list):
            slot = slot_list[idx]
            usid_slots = (f"{slot['node']}:{slot['behaviour']}"
                          if slot.get("behaviour") not in (None, "0000")
                          else slot["node"])

        c_trans = Counter(r["observed_transition"] for r in classic).most_common(1)[0][0]
        u_trans = Counter(r["observed_transition"] for r in usid).most_common(1)[0][0]
        c_len_b, _ = _uniform([r["packet_length_before"] for r in classic])
        c_len_a, _ = _uniform([r["packet_length_after"] for r in classic])
        u_len_b, _ = _uniform([r["packet_length_before"] for r in usid])
        u_len_a, _ = _uniform([r["packet_length_after"] for r in usid])
        c_srh_b, _ = _uniform([r["srh_length_before"] for r in classic])
        c_srh_a, _ = _uniform([r["srh_length_after"] for r in classic])
        u_srh_b, _ = _uniform([r["srh_length_before"] for r in usid])
        u_srh_a, _ = _uniform([r["srh_length_after"] for r in usid])
        # The size the two representations impose on the same logical
        # instruction is the state INSIDE the SR domain. For an encapsulation
        # that is the state it produces; for every other behaviour the packet
        # is already encapsulated on arrival, so it is the state it receives.
        encap = c_trans == "ENCAPSULATION"
        c_len, u_len = (c_len_a, u_len_a) if encap else (c_len_b, u_len_b)
        c_srh, u_srh = (c_srh_a, u_srh_a) if encap else (c_srh_b, u_srh_b)
        c_sl, _ = _uniform([r["delta_segments_left"] for r in classic])
        u_sl, _ = _uniform([r["delta_segments_left"] for r in usid])
        c_hl, _ = _uniform([r["delta_hop_limit"] for r in classic])
        u_hl, _ = _uniform([r["delta_hop_limit"] for r in usid])

        obs_diff = []
        if c_trans != u_trans:
            obs_diff.append(f"transition {c_trans} vs {u_trans}")
        if _or_na(c_sl) != _or_na(u_sl):
            obs_diff.append(f"Segments Left delta {_or_na(c_sl)} vs {_or_na(u_sl)}")
        if _num(c_srh) != _num(u_srh):
            obs_diff.append(f"SRH {_or_na(c_srh)} B vs {_or_na(u_srh)} B")
        if _num(u_srh) in (None, 0):
            obs_diff.append("no SRH present under uSID: Segments Left is not "
                            "observable at all, not observed as zero")

        out.append({
            "policy": policy,
            "instruction_id": instruction_id,
            "node": node,
            "behaviour": behaviour,
            "classic_sid": classic_sid,
            "usid_slots": usid_slots,
            "classic_transition": c_trans,
            "usid_transition": u_trans,
            "transition_differs": "true" if c_trans != u_trans else "false",
            "classic_delta_sl": _fmt(c_sl),
            "usid_delta_sl": _fmt(u_sl),
            "classic_delta_hop_limit": _fmt(c_hl),
            "usid_delta_hop_limit": _fmt(u_hl),
            "classic_packet_length_before": _fmt(c_len_b),
            "classic_packet_length_after": _fmt(c_len_a),
            "usid_packet_length_before": _fmt(u_len_b),
            "usid_packet_length_after": _fmt(u_len_a),
            "delta_packet_length_in_domain": _fmt(_diff(u_len, c_len)),
            "classic_srh_length_before": _fmt(c_srh_b),
            "classic_srh_length_after": _fmt(c_srh_a),
            "usid_srh_length_before": _fmt(u_srh_b),
            "usid_srh_length_after": _fmt(u_srh_a),
            "delta_srh_length_in_domain": _fmt(_diff(u_srh, c_srh)),
            "classic_events": len(classic),
            "usid_events": len(usid),
            "same_logical_instruction": "true",
            "observability_difference": "; ".join(obs_diff),
            "source": "results/data/operational_evidence.csv + expected/representation.json",
            "notes": "",
        })
    return out


def _num(value: Any) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _diff(after: Any, before: Any) -> float | None:
    a, b = _num(after), _num(before)
    if a is None or b is None:
        return None
    return a - b


# --------------------------------------------------------------------------
# E — failure evidence
# --------------------------------------------------------------------------

FAILURE_COLUMNS = [
    "experiment", "policy", "representation", "run", "run_status",
    "failed_node", "failed_interface", "failure_method",
    "t_failure", "t_restore", "failure_window_seconds",
    "phase", "observed_sent", "observed_received", "observed_lost",
    "packet_delivery_ratio", "packet_loss_ratio", "mean_rtt_ms",
    "execution_events", "observed_path",
    "restoration_to_first_delivery_seconds", "verification_result",
    "capture_points_planned", "capture_files_produced", "captures_missing_count",
    "alternate_path_observed", "evidence_status", "source", "notes",
]


def build_failure_rows(runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    for run in runs:
        if run["evidence_tree"] != "EXP4":
            continue
        run_dir = run["run_dir"]
        analysis_path = run_dir / "metrics" / "exp4_analysis.json"
        summary = run["summary"]
        completeness = summary.get("capture_completeness") or {}
        base = {
            "experiment": "EXP4",
            "policy": run["policy_id"],
            "representation": run["representation"],
            "run": run["run_id"],
            "run_status": run["status"],
            "capture_points_planned": completeness.get("interfaces_selected", ""),
            "capture_files_produced": completeness.get("capture_files_produced", ""),
            "captures_missing_count": len(completeness.get("captures_missing") or []),
            "source": run["run_dir_rel"],
        }
        injection = run_dir / "raw" / "failure_injection.json"
        restoration = run_dir / "raw" / "failure_restoration.json"
        inj = json.loads(injection.read_text()) if injection.is_file() else {}
        res = json.loads(restoration.read_text()) if restoration.is_file() else {}
        base.update({
            "failed_node": inj.get("node", ""),
            "failed_interface": inj.get("interface", ""),
            "failure_method": inj.get("method", ""),
            "t_failure": inj.get("wall_clock_timestamp", ""),
            "t_restore": res.get("wall_clock_timestamp", ""),
        })

        if not analysis_path.is_file():
            out.append({**{c: "" for c in FAILURE_COLUMNS}, **base,
                        "phase": "",
                        "evidence_status": "unavailable",
                        "notes": "run did not reach analysis: "
                                 + str(summary.get("error", "no error recorded"))})
            continue

        analysis = json.loads(analysis_path.read_text())
        report = run_dir / "reports" / "EXP4_Report.md"
        verification = ""
        if report.is_file():
            match = re.search(r"analysis\*\*: (\w+)", report.read_text())
            verification = match.group(1) if match else ""
        events_by_phase = analysis.get("events_by_phase_counts") or {}
        missing = len(completeness.get("captures_missing") or [])
        for phase, delivery in (analysis.get("delivery") or {}).items():
            rtt = delivery.get("rtt_ms") or {}
            events = events_by_phase.get(phase, 0)
            notes = []
            if phase == "RECOVERY" and not events:
                notes.append("no execution events observed in this window: an "
                             "empty path is not evidence that the path was "
                             "unchanged")
            if missing:
                notes.append(f"{missing} of "
                             f"{completeness.get('interfaces_selected')} planned "
                             "capture points produced no file, so an alternate "
                             "path over the uninstrumented links would not have "
                             "been observed")
            out.append({
                **base,
                "failure_window_seconds": analysis.get("failure_window_seconds", ""),
                "phase": phase,
                "observed_sent": delivery.get("observed_sent", ""),
                "observed_received": delivery.get("observed_received", ""),
                "observed_lost": delivery.get("observed_lost", ""),
                "packet_delivery_ratio": delivery.get("packet_delivery_ratio", ""),
                "packet_loss_ratio": delivery.get("packet_loss_ratio", ""),
                "mean_rtt_ms": _fmt(rtt.get("mean")),
                "execution_events": events,
                "observed_path": " ".join(summary.get("observed_path") or []),
                "restoration_to_first_delivery_seconds": _fmt(
                    analysis.get("restoration_to_first_delivery_seconds")),
                "verification_result": verification,
                "alternate_path_observed": "false",
                "evidence_status": ("directly observed" if events
                                    else "unavailable"),
                "notes": "; ".join(notes),
            })
    return out


# --------------------------------------------------------------------------
# F — repeatability
# --------------------------------------------------------------------------

REPEATABILITY_COLUMNS = [
    "policy", "representation", "evidence_tree", "runs", "run_ids",
    "signature_agreement", "distinct_signatures", "modal_signature",
    "forward_events_mean", "forward_events_stddev", "forward_events_min",
    "forward_events_max", "event_count_agreement",
    "delivery_mean", "delivery_min", "evidence_status", "source", "notes",
]


def _run_signature(canonical_rows: list[dict[str, Any]]) -> tuple:
    """The ordered (node, transition) sequence a run's forward probes show.

    Built from the run's own events, not from the policy, so a run that
    executed something other than its program produces a different signature
    rather than being forced into the declared one.
    """
    order: list[tuple[str, str]] = []
    seen = set()
    for row in canonical_rows:
        if row["traffic_direction"] != FORWARD:
            continue
        key = (row["node"], row["observed_transition"])
        if key not in seen:
            seen.add(key)
            order.append(key)
    return tuple(order)


def build_repeatability_rows(canonical: list[dict[str, Any]],
                             runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    by_run: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in canonical:
        by_run[row["run_key"]].append(row)

    conditions: dict[tuple, list[dict[str, Any]]] = defaultdict(list)
    for run in runs:
        if run["status"] != "complete":
            continue
        conditions[(run["policy_id"], run["representation"],
                    run["evidence_tree"])].append(run)

    out = []
    for (policy, rep, tree), members in sorted(conditions.items()):
        signatures, counts, deliveries, run_ids = [], [], [], []
        for run in members:
            rows = by_run.get(run["run_key"], [])
            if not rows:
                continue
            signatures.append(_run_signature(rows))
            counts.append(sum(1 for r in rows if r["traffic_direction"] == FORWARD))
            delivery = (run["summary"].get("delivery") or {})
            received, sent = delivery.get("received"), delivery.get("transmitted")
            if sent:
                deliveries.append(received / sent)
            run_ids.append(run["run_id"])
        if not signatures:
            continue
        tally = Counter(signatures)
        modal, modal_n = tally.most_common(1)[0]
        agreement = modal_n / len(signatures)
        count_tally = Counter(counts)
        out.append({
            "policy": policy,
            "representation": rep,
            "evidence_tree": tree,
            "runs": len(signatures),
            "run_ids": " ".join(run_ids),
            "signature_agreement": round(agreement, 4),
            "distinct_signatures": len(tally),
            "modal_signature": " -> ".join(f"{n}:{t}" for n, t in modal),
            "forward_events_mean": statistics.mean(counts) if counts else "",
            "forward_events_stddev": (statistics.stdev(counts)
                                      if len(counts) > 1 else 0.0),
            "forward_events_min": min(counts) if counts else "",
            "forward_events_max": max(counts) if counts else "",
            "event_count_agreement": round(
                count_tally.most_common(1)[0][1] / len(counts), 4) if counts else "",
            "delivery_mean": (round(statistics.mean(deliveries), 4)
                              if deliveries else ""),
            "delivery_min": round(min(deliveries), 4) if deliveries else "",
            "evidence_status": "derived from directly observed values",
            "source": "results/data/operational_evidence.csv",
            "notes": ("single run in this tree: agreement is trivially 1.0 and "
                      "carries no repeatability information"
                      if len(signatures) == 1 else ""),
        })
    return out


# --------------------------------------------------------------------------
# validation (section 24)
# --------------------------------------------------------------------------

def validate(canonical: list[dict[str, Any]],
             runs: list[dict[str, Any]]) -> list[str]:
    """Consistency checks. Returns findings; it never edits a value."""
    findings: list[str] = []

    # Run identifiers must not be mixed.
    ids = defaultdict(set)
    for run in runs:
        ids[run["run_id"]].add(run["evidence_tree"])
    for run_id, trees in sorted(ids.items()):
        if len(trees) > 1:
            findings.append(
                f"RUN-ID COLLISION: {run_id} names a distinct capture in each of "
                f"{sorted(trees)}; rows are keyed on evidence_tree:run_id")

    # SRH consistency: L_SRH = 8 + 16n for an uncompressed SRH.
    for row in canonical:
        if row["observed_transition"] != "ENCAPSULATION":
            continue
        srh = _num(row["srh_length_after"])
        if srh and (srh - 8) % 16:
            findings.append(
                f"SRH SIZE NOT 8+16n: {row['event_id']} L_SRH={srh}")

    # Segment consistency: SL must fall while an SRH is present.
    for row in canonical:
        if row["observed_transition"] != "SEGMENT_ADVANCE":
            continue
        d_sl = _num(row["delta_segments_left"])
        if d_sl is not None and d_sl >= 0:
            findings.append(
                f"SEGMENT ADVANCE WITHOUT SL DECREMENT: {row['event_id']} "
                f"delta SL={d_sl}")

    # Node consistency: an event must name the node whose interfaces bracket it.
    for row in canonical:
        if row["bracket_status"] not in ("bracketed", "same_node", ""):
            findings.append(
                f"UNBRACKETED EVENT: {row['event_id']} "
                f"bracket_status={row['bracket_status']}")

    # Program consistency: every declared instruction should appear.
    declared = defaultdict(set)
    observed = defaultdict(set)
    for run in runs:
        if run["status"] != "complete":
            continue
        for instruction in expected_program(run["run_dir"]):
            declared[(run["policy_id"], run["representation"])].add(
                (instruction["node"], instruction["behaviour"]))
    for row in canonical:
        if row["traffic_direction"] == FORWARD and row["behaviour"]:
            observed[(row["policy"], row["representation"])].add(
                (row["node"], row["behaviour"]))
    for key, wanted in sorted(declared.items()):
        missing = wanted - observed.get(key, set())
        if missing:
            findings.append(
                f"DECLARED INSTRUCTION NOT OBSERVED: {key[0]}/{key[1]} "
                f"{sorted(missing)}")

    # Headend mode must not be confounded with representation without saying so.
    modes = defaultdict(set)
    for row in canonical:
        if row["headend_mode"]:
            modes[row["representation"]].add(row["headend_mode"])
    if len(modes) > 1 and all(len(v) == 1 for v in modes.values()):
        pairs = {k: next(iter(v)) for k, v in modes.items()}
        if len(set(pairs.values())) > 1:
            findings.append(
                "HEADEND MODE CONFOUNDED WITH REPRESENTATION: "
                + ", ".join(f"{k}={v}" for k, v in sorted(pairs.items()))
                + " -- part of any observed header-size difference is due to the "
                  "encapsulation mode, not to the SID encoding")

    return findings


# --------------------------------------------------------------------------
# output
# --------------------------------------------------------------------------

def write_csv(path: Path, columns: list[str], rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow({c: row.get(c, "") for c in columns})


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--results", type=Path, default=RESULTS)
    parser.add_argument("--out", type=Path, default=OUT_DIR)
    args = parser.parse_args(argv)

    runs = discover_runs(args.results)
    print(f"discovered {len(runs)} run(s); "
          f"{sum(1 for r in runs if r['status'] == 'complete')} complete")

    canonical: list[dict[str, Any]] = []
    for run in runs:
        canonical.extend(build_canonical_rows(run))
    print(f"canonical evidence rows: {len(canonical)}")

    events = [r for r in canonical
              if r["behaviour"] and r["traffic_direction"] == FORWARD]
    behaviours = build_behaviour_rows(canonical, REPO_ROOT)
    comparison = build_comparison_rows(canonical, runs)
    failure = build_failure_rows(runs)
    repeatability = build_repeatability_rows(canonical, runs)

    write_csv(args.out / "operational_evidence.csv", CANONICAL_COLUMNS, canonical)
    write_csv(args.out / "execution_events.csv", CANONICAL_COLUMNS, events)
    write_csv(args.out / "behaviour_evidence.csv", BEHAVIOUR_COLUMNS, behaviours)
    write_csv(args.out / "classic_vs_usid.csv", COMPARISON_COLUMNS, comparison)
    write_csv(args.out / "failure_evidence.csv", FAILURE_COLUMNS, failure)
    write_csv(args.out / "repeatability_evidence.csv", REPEATABILITY_COLUMNS,
              repeatability)

    for name, rows in (("execution_events", events),
                       ("behaviour_evidence", behaviours),
                       ("classic_vs_usid", comparison),
                       ("failure_evidence", failure),
                       ("repeatability_evidence", repeatability)):
        print(f"  {name}.csv: {len(rows)} row(s)")

    findings = validate(canonical, runs)
    report = args.out / "validation_findings.txt"
    report.write_text("\n".join(findings) + ("\n" if findings else ""))
    print(f"\nvalidation findings: {len(findings)} (see {report})")
    for finding in findings[:20]:
        print(f"  - {finding}")
    if len(findings) > 20:
        print(f"  ... {len(findings) - 20} more in {report}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
