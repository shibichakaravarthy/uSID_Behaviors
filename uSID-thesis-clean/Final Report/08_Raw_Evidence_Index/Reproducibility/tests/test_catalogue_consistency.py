"""Consistency checks over the declared data — catalogue, allocation, policies.

These are data checks, not pipeline tests: they need no lab, no run directory and
no stage module, so they can run from the first day of the reconstruction. They
exist because "the YAML parses" is not a check. A behaviour entry written at the
wrong indentation is valid YAML and lands in the wrong section; that is exactly
what happened to `uDX6` and `uDT6`, and nothing caught it for three reviews.

Runs under pytest, or standalone:

    python3 tests/test_catalogue_consistency.py
"""

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent

# The packet-level dependent variables of ARCHITECTURE.md §6 / Thesis Table 4.6
# that *every* exercised entry must say something about. A field no rule mentions
# cannot appear in T_exp, and so can never be verified.
REQUIRED_RULE_FIELDS = {
    "ipv6_destination",
    "segments_left",
    "srh_present",
    "hop_limit",
}

# Every packet-level dependent variable ARCHITECTURE.md §6 produces at stage 7 into
# `derived/frames.jsonl`, against the rule key that predicts it. Unlike the set
# above this is checked over the *union* of the exercised set's rule maps, because
# a variable can legitimately be predicted by some behaviours and not by others --
# a decapsulation says nothing about the carrier it just removed. What may not
# happen is a variable that no rule anywhere predicts: that is the Hop Limit defect
# of Review 004 Finding 7, and this is the check that finding asked for.
PACKET_LEVEL_DEPENDENT_VARIABLES = {
    "d_i (Destination Address), c_i (uSID carrier state)": "ipv6_destination",
    "SL_i (Segments Left)": "segments_left",
    "SRH_i (SRH state and presence), E (representation in use)": "srh_present",
    "L_srh (SRH size)": "segment_list",
    "HL_i (Hop Limit)": "hop_limit",
    "L_pkt (packet length)": "packet_length",
}


def _load(relative):
    return yaml.safe_load((ROOT / relative).read_text())


def _catalogue():
    return _load("catalogue/behaviours.yaml")["catalogue"]


def _policies():
    return {p.stem: yaml.safe_load(p.read_text())
            for p in sorted((ROOT / "policies").glob("*.yaml"))}


def _declared_behaviours():
    """Every behaviour named anywhere in policies/, with where it came from."""
    named = {}
    for name, policy in _policies().items():
        for index, instruction in enumerate(policy.get("behaviours", [])):
            named.setdefault(instruction["behaviour"], []).append(
                f"{name}.behaviours[{index}]")
    for behaviour in _load("catalogue/sid_allocation.yaml")["functions"]:
        named.setdefault(behaviour, []).append("sid_allocation.functions")
    return named


def test_declared_behaviours_resolve_to_catalogue_entries_with_rules():
    """Every behaviour policies/ names must be predictable by stage 3.

    Resolving means: the name is a key of `catalogue`, and its entry carries a
    transition.rules map. Being a key of some *other* top-level section does not
    count -- that is the failure this test exists for.
    """
    catalogue = _catalogue()
    unresolved = []
    for behaviour, sites in sorted(_declared_behaviours().items()):
        entry = catalogue.get(behaviour)
        if entry is None:
            unresolved.append(f"{behaviour}: not an entry in `catalogue` "
                              f"(named by {', '.join(sites)})")
        elif not entry.get("transition", {}).get("rules"):
            unresolved.append(f"{behaviour}: catalogue entry has no "
                              f"transition.rules (named by {', '.join(sites)})")
    assert not unresolved, (
        "behaviours declared in policies/ that stage 3 could not predict:\n  "
        + "\n  ".join(unresolved))


def test_transition_rules_cover_the_required_fields():
    """A rules map that omits a Table 4.6 field silently drops it from T_exp."""
    incomplete = []
    for behaviour, entry in sorted(_catalogue().items()):
        rules = entry.get("transition", {}).get("rules")
        if not rules:
            continue
        missing = REQUIRED_RULE_FIELDS - set(rules)
        if missing:
            incomplete.append(f"{behaviour}: missing {sorted(missing)}")
    assert not incomplete, (
        "transition rules that do not cover every required field:\n  "
        + "\n  ".join(incomplete))


def test_rule_vocabulary_covers_the_packet_level_dependent_variables():
    """No Table 4.6 packet-level variable may go unpredicted by every behaviour.

    Stage 7 extracts each of these from the capture and stage 11 verifies it
    against T_exp. A variable that no transition rule in the exercised set
    predicts is extracted and then compared against nothing.
    """
    predicted = set()
    for entry in _catalogue().values():
        predicted |= set(entry.get("transition", {}).get("rules") or {})
    unpredicted = sorted(
        f"{variable}: no rule in the exercised set carries {key!r}"
        for variable, key in PACKET_LEVEL_DEPENDENT_VARIABLES.items()
        if key not in predicted)
    assert not unpredicted, (
        "ARCHITECTURE.md §6 dependent variables that T_exp cannot predict:\n  "
        + "\n  ".join(unpredicted))


def test_program_nodes_have_a_sid_allocation():
    """rep() cannot encode an instruction whose node has no identifier."""
    allocation = _load("catalogue/sid_allocation.yaml")
    known = set(allocation["nodes"])
    unknown = []
    for name, policy in _policies().items():
        for index, instruction in enumerate(policy.get("behaviours", [])):
            if instruction["node"] not in known:
                unknown.append(f"{name}.behaviours[{index}]: "
                               f"node {instruction['node']!r} has no allocation")
        if policy.get("headend") and policy["headend"] not in known:
            unknown.append(f"{name}.headend: "
                           f"node {policy['headend']!r} has no allocation")
    assert not unknown, "\n  ".join(["nodes with no SID allocation:"] + unknown)


def test_observation_points_match_the_topology():
    """catalogue/observation_points.yaml is derived fact, so it must re-derive.

    Both SRv6 labs are checked: the paired comparison of §4.10.1 rests on them
    being one fabric, so a point that exists in only one of them is a defect.
    """
    points = _load("catalogue/observation_points.yaml")["points"]
    declared = {
        (node, interface["name"], interface["connects_to"])
        for node, entry in points.items()
        for interface in entry["interfaces"]
    }
    for topology_file in ("topology/uSID.yml", "topology/SRv6_lab.yml"):
        wired = set()
        for link in _load(topology_file)["topology"]["links"]:
            (a_node, a_if), (b_node, b_if) = (
                endpoint.split(":") for endpoint in link["endpoints"])
            wired.add((a_node, a_if, b_node))
            wired.add((b_node, b_if, a_node))
        wrong = declared - wired
        assert not wrong, (
            f"observation points not wired that way in {topology_file}:\n  "
            + "\n  ".join(f"{n}:{i} -> {peer}" for n, i, peer in sorted(wrong)))


def test_every_fault_has_a_predicted_verdict():
    """Section 4.8: the predicted verdict is recorded before the run, never after."""
    for name, policy in _policies().items():
        if "failure" in policy:
            failure = policy["failure"]
            assert failure.get("predicted_verdict") in {"PASS", "FAIL", "INCONCLUSIVE"}, (
                f"Policy {name!r} with failure has no valid predicted_verdict. "
                f"Found: {failure.get('predicted_verdict')}")


if __name__ == "__main__":
    failures = 0
    for name, test in sorted(globals().items()):
        if not name.startswith("test_"):
            continue
        try:
            test()
        except AssertionError as error:
            failures += 1
            print(f"FAIL  {name}\n      {error}\n")
        else:
            print(f"ok    {name}")
    raise SystemExit(1 if failures else 0)
