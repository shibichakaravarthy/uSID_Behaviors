"""Tests for the domain-wide capture scope, completeness and journey stages.

Two properties matter more than any other here and are tested directly.

**The scope must not depend on the prediction.** If a policy could change which
interfaces are captured, then "nothing was observed at R8" would be partly a
statement about the policy, and the whole point of the wider scope is that it
is not. So the scope is asserted to be identical across every policy.

**An absence must be attributable.** A capture that was never taken and a
capture that recorded nothing are different facts, and the completeness record
must never collapse them into one. Several tests below exist only to hold that
line.
"""

import json
import sys
from dataclasses import replace
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from srv6obs.capture_plan import (  # noqa: E402
    INTERFACE_ROLES,
    POLICY_RELATIONS,
    build_capture_plan,
    capture_scope,
    classify_interface_role,
    derive_path,
)
from srv6obs.journey import (  # noqa: E402
    COVERAGE_CAPTURED_EMPTY,
    COVERAGE_CAPTURED_NO_PROBES,
    COVERAGE_CAPTURED_PROBES,
    COVERAGE_MISSING,
    _node_sequence,
    _wire_crossings,
    capture_completeness,
)
from srv6obs.observe import pcap_packet_count  # noqa: E402
from srv6obs.policy import CAPTURE_MODES, load_policy  # noqa: E402
from srv6obs.topology import load_topology  # noqa: E402

POLICIES = sorted(p.stem for p in (ROOT / "policies").glob("P*.yaml"))
REPRESENTATIONS = ("classic", "usid")

MODE = "all_srv6_interfaces"


def _scope(policy_id: str, representation: str):
    topology = load_topology(representation, ROOT)
    policy = replace(load_policy(ROOT / "policies" / f"{policy_id}.yaml"), capture_mode=MODE)
    return topology, capture_scope(policy, topology, derive_path(policy, topology))


# ---------------------------------------------------------------------------
# Interface discovery
# ---------------------------------------------------------------------------

def test_the_new_mode_is_a_declarable_capture_mode():
    assert MODE in CAPTURE_MODES


@pytest.mark.parametrize("policy_id", POLICIES)
@pytest.mark.parametrize("representation", REPRESENTATIONS)
def test_every_srv6_capable_node_has_every_interface_captured(policy_id, representation):
    """The requirement, stated as an assertion.

    Every SR-capable node, every declared interface of it, no exceptions.
    """
    topology, scope = _scope(policy_id, representation)
    captured = {(p["node"], p["interface"]) for p in scope["points"]}
    for node in topology.sr_capable_nodes():
        for interface in topology.nodes[node].interfaces:
            assert (node, interface.name) in captured, (
                f"{policy_id}/{representation}: {node}:{interface.name} is an interface of an "
                "SR-capable node and is not captured")


@pytest.mark.parametrize("representation", REPRESENTATIONS)
def test_no_interface_of_a_non_srv6_node_is_captured(representation):
    """Hosts, bridges and CE routers are outside the program and are not captured."""
    topology, scope = _scope(POLICIES[0], representation)
    for point in scope["points"]:
        assert topology.nodes[point["node"]].sr_capable, (
            f"{point['node']} is not SR-capable but was selected for capture")


@pytest.mark.parametrize("representation", REPRESENTATIONS)
def test_both_ends_of_every_internal_wire_are_captured(representation):
    """The property the path-driven modes deliberately do NOT have.

    Capturing both ends is what lets a node be bracketed between two of its own
    interfaces, including a node the prediction never named.
    """
    topology, scope = _scope(POLICIES[0], representation)
    captured = {(p["node"], p["interface"]) for p in scope["points"]}
    for node in topology.sr_capable_nodes():
        for interface in topology.nodes[node].interfaces:
            peer = interface.connects_to
            if not topology.nodes[peer].sr_capable:
                continue
            assert (peer, topology.interface_toward(peer, node)) in captured, (
                f"{node}:{interface.name} is captured but the far end at {peer} is not")


@pytest.mark.parametrize("representation", REPRESENTATIONS)
def test_management_and_loopback_are_excluded_and_say_why(representation):
    """eth0 and lo are named as excluded, not merely absent.

    An exclusion nobody wrote down is indistinguishable from an oversight.
    """
    _, scope = _scope(POLICIES[0], representation)
    for node, excluded in scope["interfaces_excluded_per_node"].items():
        names = {entry["interface"]: entry for entry in excluded}
        assert "eth0" in names and names["eth0"]["role"] == "management"
        assert "lo" in names and names["lo"]["role"] == "loopback"
        for entry in excluded:
            assert entry["excluded_because"].strip()
    captured_interfaces = {p["interface"] for p in scope["points"]}
    assert "eth0" not in captured_interfaces
    assert "lo" not in captured_interfaces


@pytest.mark.parametrize("representation", REPRESENTATIONS)
def test_the_scope_is_identical_for_every_policy(representation):
    """RULE 10, as a test.

    If the expected model could change the scope, a missing observation would
    be partly an artefact of the prediction. The interface set must therefore be
    a function of the laboratory alone.
    """
    baseline = None
    for policy_id in POLICIES:
        _, scope = _scope(policy_id, representation)
        selected = sorted((p["node"], p["interface"]) for p in scope["points"])
        if baseline is None:
            baseline = selected
        assert selected == baseline, (
            f"{policy_id} produced a different capture scope; the scope must not depend on "
            "the policy")


@pytest.mark.parametrize("representation", REPRESENTATIONS)
def test_every_selected_interface_states_a_role_and_a_reason(representation):
    """§2's vocabulary, and §30.4's "show why each interface was selected"."""
    _, scope = _scope(POLICIES[0], representation)
    for point in scope["points"]:
        assert point["interface_role"] in INTERFACE_ROLES
        assert point["interface_role_reason"].strip()
        assert point["policy_relation"] in POLICY_RELATIONS
        assert point["rationale"].strip()
        assert point["selected_by"] == "capture-scope-v1"


def test_interface_roles_follow_the_far_end_of_the_wire():
    """The role is a property of the laboratory, not of any policy."""
    topology = load_topology("classic", ROOT)
    assert classify_interface_role(topology, "edge1", "eth1")[0] == "host-facing"   # ce1
    assert classify_interface_role(topology, "edge1", "eth2")[0] == "service-facing"  # ids1
    assert classify_interface_role(topology, "R4", "eth4")[0] == "transit"          # R7
    assert classify_interface_role(topology, "R4", "eth9")[0] == "other"            # no such wire


@pytest.mark.parametrize("representation", REPRESENTATIONS)
def test_the_selection_rule_is_recorded_with_the_scope(representation):
    """§2: the selection rule must be documented and reproducible."""
    _, scope = _scope(POLICIES[0], representation)
    rule = scope["selection_rule"]
    assert "sr_capable" in rule.lower().replace("-", "_") or "SR-capable" in rule
    assert "eth0" in rule and "lo" in rule
    for entry in scope["nodes_considered"]:
        assert entry["reason"].strip()
        assert entry["selected"] is entry["sr_capable"]


@pytest.mark.parametrize("representation", REPRESENTATIONS)
def test_every_srv6_node_is_bracketed_by_its_own_interfaces(representation):
    """The payoff of capturing both ends: no node depends on a neighbour."""
    topology = load_topology(representation, ROOT)
    policy = replace(load_policy(ROOT / "policies" / f"{POLICIES[0]}.yaml"),
                     capture_mode=MODE)
    plan = build_capture_plan(policy, topology, derive_path(policy, topology))
    for node in topology.sr_capable_nodes():
        assert node in plan["bracketed_nodes"], f"{node} is not bracketed"


# ---------------------------------------------------------------------------
# Reading a capture file back
# ---------------------------------------------------------------------------

def test_pcap_packet_count_rejects_a_file_that_is_not_a_pcap(tmp_path):
    path = tmp_path / "not.pcap"
    path.write_bytes(b"this is not a pcap file at all, not even close")
    report = pcap_packet_count(path)
    assert report["readable"] is False
    assert report["packet_count"] is None
    assert report["error"]


def test_pcap_packet_count_reads_an_empty_capture_as_zero(tmp_path):
    """A capture with a valid header and no records saw zero packets.

    Zero is an observation. It must not be reported as unreadable, and it must
    not be reported as unknown.
    """
    import struct
    path = tmp_path / "empty.pcap"
    path.write_bytes(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1))
    report = pcap_packet_count(path)
    assert report["readable"] is True
    assert report["packet_count"] == 0
    assert report["byte_order"] == "little"


# ---------------------------------------------------------------------------
# Wire crossings
# ---------------------------------------------------------------------------

ADJACENCY = {("R4", "eth4"): "R7", ("R7", "eth2"): "R4", ("R7", "eth4"): "R6",
             ("R6", "eth3"): "R7"}


def _row(node, interface, direction, sha, epoch):
    return {"node": node, "interface": interface, "observation_direction": direction,
            "evidence_frame_sha256": sha, "timestamp_epoch": epoch,
            "timestamp": f"t{epoch}", "evidence_pcap": f"{node}_{interface}.pcap",
            "evidence_frame": 1, "hop_limit": 60, "dst_ipv6": "fcbb::1",
            "segments_left": 2, "active_sid": "fcbb::1", "usid_active": None}


def test_both_ends_of_one_wire_are_one_crossing_not_two_hops():
    """The defect this reconstruction exists to prevent.

    Capturing both ends writes the same frame twice, microseconds apart and
    sometimes with equal timestamps. Read as a flat node list that is
    ``R4, R7, R4, R7`` — indistinguishable from a loop.
    """
    rows = [
        _row("R4", "eth4", "egress", "aaa", 1.000000),
        _row("R7", "eth2", "ingress", "aaa", 1.000001),
        _row("R7", "eth4", "egress", "bbb", 1.000002),
        _row("R6", "eth3", "ingress", "bbb", 1.000002),
    ]
    crossings = _wire_crossings(rows, ADJACENCY)
    assert len(crossings) == 2
    assert [(c["from_node"], c["to_node"]) for c in crossings] == [("R4", "R7"), ("R7", "R6")]
    assert all(c["direction_basis"] == "both_ends" for c in crossings)
    assert _node_sequence(crossings) == ["R4", "R7", "R6"]


def test_a_crossing_seen_at_one_end_still_yields_a_hop():
    """A wire whose far end hosts no capture is still a witnessed crossing."""
    rows = [_row("R4", "eth4", "egress", "aaa", 1.0)]
    crossings = _wire_crossings(rows, ADJACENCY)
    assert crossings[0]["from_node"] == "R4"
    assert crossings[0]["to_node"] == "R7"
    assert crossings[0]["direction_basis"] == "egress_end_only"


def test_a_crossing_with_no_settled_direction_contributes_no_hop():
    """Direction comes from the Ethernet addresses or not at all."""
    rows = [_row("R4", "eth4", "indeterminate", "aaa", 1.0)]
    crossings = _wire_crossings(rows, ADJACENCY)
    assert crossings[0]["direction_basis"] == "indeterminate"
    assert _node_sequence(crossings) == []


def test_a_genuine_revisit_survives_the_crossing_reconstruction():
    """Collapsing duplicates must not also collapse a real loop.

    The frames differ (a forwarding node alters the packet), so these are three
    crossings and R7 really is reached twice.
    """
    rows = [
        _row("R4", "eth4", "egress", "aaa", 1.0),
        _row("R7", "eth2", "ingress", "aaa", 1.1),
        _row("R7", "eth4", "egress", "bbb", 1.2),
        _row("R6", "eth3", "ingress", "bbb", 1.3),
        _row("R6", "eth3", "egress", "ccc", 1.4),
        _row("R7", "eth4", "ingress", "ccc", 1.5),
    ]
    assert _node_sequence(_wire_crossings(rows, ADJACENCY)) == ["R4", "R7", "R6", "R7"]


# ---------------------------------------------------------------------------
# Capture completeness
# ---------------------------------------------------------------------------

def _fixture_run(tmp_path: Path, captures, observations) -> Path:
    run_dir = tmp_path / "run_001"
    (run_dir / "raw" / "pcaps").mkdir(parents=True)
    (run_dir / "inputs").mkdir(parents=True)
    (run_dir / "derived").mkdir(parents=True)
    (run_dir / "run.yaml").write_text(yaml.safe_dump({
        "run_id": "P01-classic-run_001", "policy_id": "P01", "representation": "classic",
        "capture_mode": MODE, "sr_capable_nodes": ["R4", "R7"],
    }))
    (run_dir / "inputs" / "observation_plan.yaml").write_text(yaml.safe_dump({
        "mode": MODE,
        "points": [
            {"node": "R4", "interface": "eth4", "interface_role": "transit",
             "policy_relation": "expected-path", "peer_node": "R7"},
            {"node": "R7", "interface": "eth2", "interface_role": "transit",
             "policy_relation": "expected-path", "peer_node": "R4"},
            {"node": "R7", "interface": "eth4", "interface_role": "transit",
             "policy_relation": "off-expected-path", "peer_node": "R6"},
        ],
        "expected_path": {"nodes": ["R4", "R7"]},
    }))
    (run_dir / "raw" / "pcaps" / "capture_manifest.json").write_text(json.dumps({
        "schema": "capture-manifest-v1", "experiment": "EXP1",
        "capture_start_barrier": {"points_planned": 3, "points_confirmed_running": 3},
        "captures": captures,
    }))
    (run_dir / "derived" / "observations.jsonl").write_text(
        "".join(json.dumps(o) + "\n" for o in observations))
    return run_dir


def _capture(node, interface, packet_count, readable=True):
    return {"node": node, "interface": interface, "packet_count": packet_count,
            "file_readable": readable, "file": f"raw/pcaps/{node}_{interface}.pcap",
            "file_sha256": "0" * 64, "tcpdump_counts": {"packets_dropped_by_kernel": 0}}


def _observation(node, interface, packet_id, correlation="unique"):
    return {"observation_point": {"node": node, "interface": interface},
            "packet_id": packet_id, "correlation": correlation}


def test_completeness_separates_a_missing_capture_from_an_empty_one(tmp_path):
    """RULE 8, as a test.

    ``R7:eth4`` was captured and saw nothing. ``R7:eth2`` was planned and never
    captured. Only the second is a gap in the instrument, and the record must
    keep them apart.
    """
    run_dir = _fixture_run(
        tmp_path,
        captures=[_capture("R4", "eth4", 12), _capture("R7", "eth4", 0)],
        observations=[_observation("R4", "eth4", "probe-1")],
    )
    report = capture_completeness(run_dir)

    assert report["interfaces_selected"] == 3
    assert report["capture_files_produced"] == 2
    assert report["captures_missing"] == ["R7:eth2"]
    assert report["interfaces_zero_packets"] == ["R7:eth4"]
    assert report["coverage"]["R4:eth4"]["coverage_state"] == COVERAGE_CAPTURED_PROBES
    assert report["coverage"]["R7:eth4"]["coverage_state"] == COVERAGE_CAPTURED_EMPTY
    assert report["coverage"]["R7:eth2"]["coverage_state"] == COVERAGE_MISSING


def test_frames_without_a_probe_are_not_reported_as_zero_packets(tmp_path):
    """The ordinary case on a domain-wide scope, and not a failure."""
    run_dir = _fixture_run(
        tmp_path,
        captures=[_capture("R4", "eth4", 40), _capture("R7", "eth2", 40),
                  _capture("R7", "eth4", 40)],
        observations=[_observation("R4", "eth4", "probe-1")],
    )
    report = capture_completeness(run_dir)
    assert report["interfaces_zero_packets"] == []
    assert report["coverage"]["R7:eth4"]["coverage_state"] == COVERAGE_CAPTURED_NO_PROBES
    assert report["interfaces_without_probe_observations"] == ["R7:eth2", "R7:eth4"]


def test_an_unrecorded_frame_count_is_not_reported_as_zero(tmp_path):
    """A run archived before counts were recorded must not read as empty."""
    run_dir = _fixture_run(
        tmp_path,
        captures=[_capture("R4", "eth4", None), _capture("R7", "eth2", None),
                  _capture("R7", "eth4", None)],
        observations=[_observation("R4", "eth4", "probe-1")],
    )
    report = capture_completeness(run_dir)
    assert report["interfaces_zero_packets"] == []
    assert report["total_frames_captured"] is None
    assert "R7:eth4" in report["interfaces_frame_count_not_recorded"]


def test_completeness_carries_no_verdict(tmp_path):
    """§24: the capture stage never says PASS, FAIL or INCONCLUSIVE."""
    run_dir = _fixture_run(
        tmp_path,
        captures=[_capture("R4", "eth4", 12)],
        observations=[_observation("R4", "eth4", "probe-1")],
    )
    report = capture_completeness(run_dir)
    # The two prose fields whose whole job is to say that no verdict is given
    # are the one place those words may legitimately appear.
    data = {k: v for k, v in report.items() if k not in ("note", "no_verdict")}
    text = json.dumps(data).upper()
    for verdict in ("PASS", "FAIL", "INCONCLUSIVE", "VERDICT", "CORRECT"):
        assert verdict not in text, f"{verdict} appears in a capture-stage record"
    assert "no PASS, FAIL or INCONCLUSIVE" in report["no_verdict"]
