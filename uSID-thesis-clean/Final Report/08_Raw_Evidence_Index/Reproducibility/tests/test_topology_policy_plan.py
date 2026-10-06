"""Tests for the derived topology, the policy schema and the capture plan.

These need no laboratory and no run directory: everything under test is derived
from declared files in the repository, which is the property that makes the
planning stage reviewable before anything is captured.
"""

import sys
from dataclasses import replace
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from srv6obs.capture_plan import (  # noqa: E402
    bracketed_nodes,
    build_capture_plan,
    derive_path,
)
from srv6obs.expect import load_catalogue  # noqa: E402
from srv6obs.nodes import (  # noqa: E402
    NodeCapabilityError,
    _active_lines,
    check_behaviour_is_installed,
    installed_behaviours,
)
from srv6obs.policy import PolicyError, load_policy, validate_policy  # noqa: E402
from srv6obs.represent import load_allocation  # noqa: E402
from srv6obs.topology import Topology, load_topology  # noqa: E402

REPRESENTATIONS = ("classic", "usid")
POLICIES = ("P01", "P02", "P03")


def _catalogue():
    return load_catalogue(ROOT / "catalogue" / "behaviours.yaml")


def _allocation():
    return load_allocation(ROOT / "catalogue" / "sid_allocation.yaml")


# ---------------------------------------------------------------------------
# Topology
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("representation", REPRESENTATIONS)
def test_topology_reads_every_declared_node(representation):
    topology = load_topology(representation, ROOT)
    declared = yaml.safe_load(
        (ROOT / topology.source_file).read_text()
    )["topology"]["nodes"]
    assert set(topology.all_nodes()) == set(declared)


def test_the_two_labs_describe_the_same_fabric():
    """The paired Classic/uSID comparison rests on one fabric, not two.

    A node that is SR-capable in one lab and not the other, or that carries a
    different role, would make Experiment 3 a comparison of two different
    networks rather than of two encodings of one program.
    """
    classic = load_topology("classic", ROOT)
    usid = load_topology("usid", ROOT)
    assert classic.sr_capable_nodes() == usid.sr_capable_nodes()
    for name in classic.all_nodes():
        assert classic.nodes[name].role == usid.nodes[name].role, name
        assert classic.neighbours(name) == usid.neighbours(name), name


@pytest.mark.parametrize("representation", REPRESENTATIONS)
def test_derived_map_reproduces_the_hand_written_observation_points(representation):
    """The file this derivation replaces must re-derive exactly.

    ``catalogue/observation_points.yaml`` covered 13 of the 23 nodes. Every one
    of its entries must still be produced, or the derivation has lost something
    the pre-refactor runs relied on.
    """
    topology = load_topology(representation, ROOT)
    derived = {
        (node, interface["name"], interface["connects_to"])
        for node, entry in topology.interfaces_map().items()
        for interface in entry["interfaces"]
    }
    declared = yaml.safe_load(
        (ROOT / "catalogue" / "observation_points.yaml").read_text()
    )["points"]
    hand_written = {
        (node, interface["name"], interface["connects_to"])
        for node, entry in declared.items()
        for interface in entry["interfaces"]
    }
    assert hand_written <= derived


def test_sr_capability_is_not_taken_from_sysctls():
    """ce1/ce2 set the seg6 sysctls and run FRR, but install no local SID.

    Reading SR-capability from the sysctls would call them SR-capable and let a
    policy address an instruction to a node that cannot execute one.
    """
    topology = load_topology("usid", ROOT)
    for name in ("ce1", "ce2"):
        assert topology.nodes[name].sr_capable is False
        assert topology.nodes[name].frr_config is not None


# ---------------------------------------------------------------------------
# Installed behaviours
# ---------------------------------------------------------------------------




def test_startup_scripts_do_not_install_local_sids():
    """Local SIDs are controller-owned experiment state, not startup state."""
    topology = load_topology("usid", ROOT)
    for node in ("firewall", "ids1"):
        found = installed_behaviours(topology, node, ROOT)
        assert found == [], node


def test_usid_end_requires_the_next_csid_flavour():
    """`action End` and `action End flavors next-csid` are different behaviours.

    Accepting the uncompressed route as satisfying uN would let a uSID policy
    validate against a Classic provisioning.
    """
    allocation = _allocation()
    classic = load_topology("classic", ROOT)
    # Classic R7 installs plain `action End`, which is not uN.
    assert all(not b.compressed for b in installed_behaviours(classic, "R7", ROOT))
    with pytest.raises(NodeCapabilityError):
        # Ask the classic lab for the uSID form of End by using the uSID map.
        usid_view = Topology(
            representation="usid",
            lab_name=classic.lab_name,
            source_file=classic.source_file,
            deployment_dir=classic.deployment_dir,
            config_dir=classic.config_dir,
            nodes=classic.nodes,
        )
        check_behaviour_is_installed(usid_view, "R7", "End", allocation, ROOT)


@pytest.mark.parametrize("representation", REPRESENTATIONS)
def test_end_dt6_is_installed_for_p03(representation):
    """P03's terminal behaviour is generated by the controller."""
    allocation = _allocation()
    assert allocation["catalogue_entry"][representation]["End.DT6"] in allocation["kernel_local_sid"]


# ---------------------------------------------------------------------------
# Policies
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("policy_id", POLICIES)
@pytest.mark.parametrize("representation", REPRESENTATIONS)
def test_canonical_policies_validate(policy_id, representation):
    policy = load_policy(ROOT / "policies" / f"{policy_id}.yaml")
    topology = load_topology(representation, ROOT)
    notes = validate_policy(policy, topology, _catalogue(), _allocation(), ROOT)
    # Every instruction contributes one line of installation evidence.
    assert len(notes) >= len(policy.instructions)


@pytest.mark.parametrize("policy_id", POLICIES)
def test_policies_declare_no_sids(policy_id):
    """SIDs are derived, never written into a policy file.

    A hand-written SID could disagree with what represent.py encodes, and
    nothing would notice.
    """
    text = (ROOT / "policies" / f"{policy_id}.yaml").read_text()
    for line in text.splitlines():
        if line.lstrip().startswith("#"):
            continue
        assert "fcbb:" not in line, f"{policy_id} declares a SID: {line.strip()}"


def test_policy_id_must_match_the_file_name(tmp_path):
    (tmp_path / "P09.yaml").write_text(
        "schema: policy-v1\npolicy_id: P01\nrepresentations: [usid]\n"
    )
    with pytest.raises(PolicyError, match="does not match the file name"):
        load_policy(tmp_path / "P09.yaml")


def test_policy_needs_an_icmp_probe(tmp_path):
    """The correlation identity and the RTT/loss metrics both rest on it."""
    (tmp_path / "P07.yaml").write_text(
        "schema: policy-v1\npolicy_id: P07\nrepresentations: [usid]\n"
        "source_node: client1\ndestination_node: webserver\n"
        "source_address: fc00:1000:1101::10\ndestination_address: fc00:1000:1213::10\n"
        "headend: edge1\nbehaviours:\n  - {node: R7, behaviour: End}\n"
        "traffic:\n  - {kind: iperf3-tcp, duration_seconds: 5}\n"
    )
    with pytest.raises(PolicyError, match="icmpv6-echo"):
        load_policy(tmp_path / "P07.yaml")





# ---------------------------------------------------------------------------
# Capture plan
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("policy_id", POLICIES)
@pytest.mark.parametrize("representation", REPRESENTATIONS)
def test_path_driven_modes_capture_one_end_per_link(policy_id, representation):
    """Under a path-driven scope, never two captures on the two ends of one wire.

    Both ends would record the same frames and bracket no extra node. This is
    the invariant of ``policy_path`` and ``full_topology`` specifically -- it is
    NOT an invariant of ``all_srv6_interfaces``, which captures both ends by
    design (see the test below).
    """
    policy = replace(load_policy(ROOT / "policies" / f"{policy_id}.yaml"),
                     capture_mode="policy_path")
    topology = load_topology(representation, ROOT)
    plan = build_capture_plan(policy, topology, derive_path(policy, topology))

    seen_links = set()
    for point in plan["points"]:
        neighbour = next(
            i.connects_to for i in topology.nodes[point["node"]].interfaces
            if i.name == point["interface"]
        )
        link = frozenset((point["node"], neighbour))
        assert link not in seen_links, f"{policy_id}/{representation}: {link} captured twice"
        seen_links.add(link)


@pytest.mark.parametrize("policy_id", POLICIES)
@pytest.mark.parametrize("representation", REPRESENTATIONS)
def test_every_instruction_node_is_bracketed(policy_id, representation):
    """A node that is not bracketed can never carry an execution event."""
    policy = load_policy(ROOT / "policies" / f"{policy_id}.yaml")
    topology = load_topology(representation, ROOT)
    plan = build_capture_plan(policy, topology, derive_path(policy, topology))
    for node in policy.behaviour_nodes():
        assert node in plan["bracketed_nodes"], f"{policy_id}/{representation}: {node}"


def test_two_captures_on_one_link_bracket_nothing():
    """The bracketing rule, stated directly.

    A --link-- B captured from both ends is still one link. Bracketing needs
    two *different* links that share exactly one node.
    """
    topology = load_topology("usid", ROOT)
    both_ends_of_one_link = [
        {"node": "R7", "interface": topology.interface_toward("R7", "R6")},
        {"node": "R6", "interface": topology.interface_toward("R6", "R7")},
    ]
    assert bracketed_nodes(both_ends_of_one_link, topology) == []

    two_adjacent_links = [
        {"node": "R7", "interface": topology.interface_toward("R7", "R6")},
        {"node": "R6", "interface": topology.interface_toward("R6", "firewall")},
    ]
    assert bracketed_nodes(two_adjacent_links, topology) == ["R6"]


@pytest.mark.parametrize("policy_id", POLICIES)
def test_ecmp_alternatives_are_instrumented(policy_id):
    """Where IS-IS may choose either route, every branch is captured.

    Instrumenting one branch and finding nothing there would look like a
    network result when it is an instrumentation gap. Both capture models must
    satisfy this, by different means: the path-driven one plans the alternatives
    explicitly, and the domain-wide one captures them because it captures
    everything.
    """
    topology = load_topology("usid", ROOT)
    declared = load_policy(ROOT / "policies" / f"{policy_id}.yaml")
    path = derive_path(declared, topology)
    if path["unique"]:
        pytest.skip("this policy's path has no equal-cost alternatives")

    path_driven = build_capture_plan(
        replace(declared, capture_mode="policy_path"), topology, path)
    assert any(point["role"] == "ecmp_alternative" for point in path_driven["points"])

    domain_wide = build_capture_plan(
        replace(declared, capture_mode="all_srv6_interfaces"), topology, path)
    captured = {(p["node"], p["interface"]) for p in domain_wide["points"]}
    for leg in path["legs"]:
        for alternative in leg["equal_cost_alternatives"]:
            for upstream, downstream in zip(alternative, alternative[1:]):
                if topology.nodes[upstream].sr_capable:
                    assert (upstream, topology.interface_toward(upstream, downstream)) in captured
                if topology.nodes[downstream].sr_capable:
                    assert (downstream, topology.interface_toward(downstream, upstream)) in captured
