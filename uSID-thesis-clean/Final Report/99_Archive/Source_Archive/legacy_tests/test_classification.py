"""Stage 10/11 checks.

The properties tested here are the ones that, if they silently broke, would let
the instrument report a limitation under study as an apparent success:

- stage 10 must not be able to see an expected *value*;
- a downstream observation consistent with more than one upstream candidate is
  U, never I, even where a plausible reconstruction exists (§4.7);
- a node identifier in a trailing carrier slot is a pending instruction, not
  the destination at that step;
- return-path traffic is excluded from the declared program's evidence on a
  stated basis, not merged into it;
- U yields INCONCLUSIVE and never FAIL (§4.8 rule 3).
"""

from pathlib import Path
import json
import sys
import unittest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from srv6obs.classify import (  # noqa: E402
    ClassifyError,
    _required_parameters_only,
    align_steps,
    destination_evidence,
    observed_active_addresses,
    select_program_packets,
    step_nodes,
)
from srv6obs.policy import Instruction, LogicalProgram  # noqa: E402
from srv6obs.verify import FAIL, INCONCLUSIVE, _compare  # noqa: E402

ALLOCATION = {
    "representations": {
        "usid": {"locator_block": "fcbb:3000::/32", "node_len": 16,
                  "function_len": 16, "encoding": "NEXT-CSID"},
    },
    "nodes": {"R7": "0007", "R6": "0006", "edge4": "0010", "edge1": "0011", "R4": "0004"},
}

PROGRAM = LogicalProgram(
    identifier="P1",
    endpoints={"source": "fc00:1000:1101::10", "destination": "fc00:1000:1213::10"},
    headend="edge1",
    instructions=(
        Instruction(node="R7", behaviour="End", arguments={}),
        Instruction(node="R6", behaviour="End", arguments={}),
        Instruction(node="edge4", behaviour="End.DX6", arguments={}),
    ),
    traffic={"protocol": "icmpv6-echo"},
)

OBSERVATION_POINTS = {
    "R1": {"interfaces": [{"name": "eth4", "connects_to": "R7"}]},
    "R4": {"interfaces": [{"name": "eth4", "connects_to": "R7"}]},
    "R7": {"interfaces": [{"name": "eth1", "connects_to": "R1"}, {"name": "eth4", "connects_to": "R6"}]},
    "R6": {"interfaces": [{"name": "eth3", "connects_to": "R7"}, {"name": "eth4", "connects_to": "edge4"}]},
}


def _state(node, interface, destination, srh=None):
    provenance = {"capture_file": f"raw/captures/{node}_{interface}.pcap", "frame_number": 1}
    elements = {
        "ipv6_destination": {"status": "observed", "value": destination, "provenance": provenance},
        "srh": {"status": "observed",
                 "value": {"present": bool(srh), "segment_list": srh or []},
                 "provenance": provenance},
    }
    return {"observation_point": {"node": node, "interface": interface},
            "capture_timestamp": "t", "elements": elements}


def _packet(packet_id, states, transitions=(), correlation="unique"):
    return {"packet_id": packet_id, "correlation": correlation,
            "observation_count": len(states), "states": states,
            "transitions": list(transitions)}


def _bracketed(node, between):
    return {"is_transition": True, "bracket_basis": "bracketed", "between": between,
            "changed_fields": [], "unchanged_fields": [], "indeterminate_fields": [],
            "executing_node": {"status": "bracketed", "basis": "bracketed",
                                "candidate_node": node, "supporting_evidence": None}}


class ExpectedValueBoundaryTest(unittest.TestCase):
    def test_only_parameter_names_survive_the_load(self):
        texp = {"states": [{
            "step": 2,
            "node": "R7",
            "ipv6_destination": {"status": "declared", "value": "SECRET-EXPECTED-VALUE"},
            "required_parameters": [{"parameter": "ipv6_destination", "meaning": "d_i"}],
        }]}
        stripped = _required_parameters_only(texp)
        self.assertEqual(stripped, [{"step": 2, "required_parameters": ["ipv6_destination"]}])
        self.assertNotIn("SECRET-EXPECTED-VALUE", json.dumps(stripped))

    def test_a_trace_without_the_requirement_list_is_refused_not_guessed(self):
        with self.assertRaises(ClassifyError):
            _required_parameters_only({"states": [{"step": 1, "node": "edge1"}]})


class DestinationEvidenceTest(unittest.TestCase):
    def setUp(self):
        self.nodes_by_step = step_nodes(PROGRAM)

    def _addresses(self, packets):
        return observed_active_addresses(packets, ALLOCATION, "usid")

    def test_the_address_leading_with_the_next_nodes_identifier_establishes_d_i(self):
        # X_i is the state after step i, so d at R7's step (2) is the address
        # addressed to R6.
        packets = [_packet("p", [_state("R7", "eth4", "fcbb:3000:6:10:100::")])]
        result = destination_evidence(2, self.nodes_by_step, self._addresses(packets), ALLOCATION)
        self.assertTrue(result["present"])
        self.assertTrue(result["unique"])

    def test_a_node_identifier_in_a_trailing_slot_does_not_establish_d_i(self):
        # edge4's identifier 0010 is present in this carrier, but as a pending
        # instruction. The destination at R6's step is not in the evidence.
        packets = [_packet("p", [_state("R7", "eth4", "fcbb:3000:6:10:100::")])]
        result = destination_evidence(3, self.nodes_by_step, self._addresses(packets), ALLOCATION)
        self.assertFalse(result["present"])

    def test_two_distinct_candidate_addresses_are_not_unique(self):
        packets = [_packet("p", [
            _state("R7", "eth4", "fcbb:3000:6:10:100::"),
            _state("R6", "eth3", "fcbb:3000:6:11:100::"),
        ])]
        result = destination_evidence(2, self.nodes_by_step, self._addresses(packets), ALLOCATION)
        self.assertTrue(result["present"])
        self.assertFalse(result["unique"])

    def test_the_last_step_has_no_sr_address_to_establish(self):
        packets = [_packet("p", [_state("R7", "eth4", "fcbb:3000:6:10:100::")])]
        result = destination_evidence(4, self.nodes_by_step, self._addresses(packets), ALLOCATION)
        self.assertFalse(result["present"])


class EvidenceScopeTest(unittest.TestCase):
    def test_return_path_traffic_is_excluded_on_a_stated_basis_not_merged(self):
        forward = _packet(
            "Echo Request|1|1|fc00:1000:1101::10|fc00:1000:1213::10",
            [_state("R7", "eth4", "fcbb:3000:6:10:100::")],
        )
        reverse = _packet(
            "Echo Reply|1|1|fc00:1000:1213::10|fc00:1000:1101::10",
            [_state("R7", "eth4", "fcbb:3000:6:7:11:100::")],
        )
        selected, scoping = select_program_packets({"packets": [forward, reverse]}, PROGRAM)
        self.assertEqual([p["packet_id"] for p in selected], [forward["packet_id"]])
        self.assertEqual(scoping["packets_excluded_other_direction"], 1)
        self.assertIn("undeclared reverse program", scoping["basis"])

    def test_ambiguously_correlated_packets_take_no_part(self):
        ambiguous = _packet(
            "Echo Request|1|1|fc00:1000:1101::10|fc00:1000:1213::10",
            [_state("R7", "eth4", "fcbb:3000:6:10:100::")], correlation="ambiguous",
        )
        selected, scoping = select_program_packets({"packets": [ambiguous]}, PROGRAM)
        self.assertEqual(selected, [])
        self.assertEqual(scoping["packets_excluded_ambiguous_correlation"], 1)


class AlignmentTest(unittest.TestCase):
    def test_a_bracketed_transition_places_an_observation_at_the_declared_step(self):
        states = [_state("R1", "eth4", "fcbb:3000:7:6:10:100::"),
                  _state("R7", "eth4", "fcbb:3000:6:10:100::")]
        packet = _packet("p", states, [_bracketed("R7", [
            {"node": "R1", "interface": "eth4"}, {"node": "R7", "interface": "eth4"}])])
        alignment = align_steps([packet], step_nodes(PROGRAM))
        self.assertIn(2, alignment)
        self.assertEqual(alignment[2]["state"]["observation_point"]["node"], "R7")

    def test_an_unbracketed_transition_places_nothing(self):
        states = [_state("R1", "eth4", "fcbb:3000:7:6:10:100::"),
                  _state("R7", "eth4", "fcbb:3000:6:10:100::")]
        unbracketed = {"is_transition": True, "bracket_basis": "not_bracketed",
                        "between": [], "executing_node": {"status": "unestablished",
                                                           "basis": "not_bracketed",
                                                           "candidate_node": None}}
        alignment = align_steps([_packet("p", states, [unbracketed])], step_nodes(PROGRAM))
        self.assertEqual(alignment, {})

    def test_ecmp_ambiguity_leaves_the_executing_node_unestablished(self):
        """A downstream observation consistent with more than one upstream node.

        R7 is reachable over the R1-R7 link and over the R4-R7 link. With a
        capture only downstream of R7, the packet is consistent with having
        arrived over either, and no evidence says which node executed the step
        before it. §4.7 requires U here: classifying it I "would substitute
        assumption for evidence and would report the limitation under study as
        an apparent success". Nothing is placed at any step.
        """
        states = [_state("R7", "eth4", "fcbb:3000:6:10:100::")]
        packet = _packet("p", states)
        self.assertEqual(align_steps([packet], step_nodes(PROGRAM)), {})

    def test_the_bracket_is_decided_on_links_not_on_capturing_nodes(self):
        """Two captures on the two ends of one wire bracket nothing.

        R7:eth4 and R6:eth3 are the same link. A packet seen at both has not
        been processed in between, so naming R6 as the executing node would
        claim a transition the evidence does not contain.
        """
        from srv6obs.reconstruct import intervening_node
        self.assertEqual(
            intervening_node({"node": "R7", "interface": "eth4"},
                              {"node": "R6", "interface": "eth3"}, OBSERVATION_POINTS),
            (None, "same_link"),
        )
        # Two links either side of R7 do bracket it, whichever end each capture
        # is taken from: both ends of a link observe the same wire.
        self.assertEqual(
            intervening_node({"node": "R1", "interface": "eth4"},
                              {"node": "R7", "interface": "eth4"}, OBSERVATION_POINTS),
            ("R7", "bracketed"),
        )
        self.assertEqual(
            intervening_node({"node": "R7", "interface": "eth1"},
                              {"node": "R6", "interface": "eth3"}, OBSERVATION_POINTS),
            ("R7", "bracketed"),
        )


class VerdictTest(unittest.TestCase):
    def test_unestablished_evidence_never_produces_a_contradiction(self):
        result = _compare(
            "ipv6_destination",
            {"status": "declared", "value": "fcbb:3000:6:10:100::"},
            observed_state=None, transition=None, representation="usid",
        )
        self.assertEqual(result["outcome"], "unchecked")
        self.assertNotEqual(result["outcome"], "contradicted")

    def test_an_unpredicted_component_cannot_be_contradicted(self):
        result = _compare(
            "ipv6_destination", {"status": "unconstrained", "reason": "decapsulated"},
            observed_state=_state("edge4", "eth2", "fc00:1000:1213::10"),
            transition=None, representation="usid",
        )
        self.assertEqual(result["outcome"], "no_condition")

    def test_a_wrong_behaviour_association_is_contradicted_not_excused(self):
        transition = {"executing_node": {"supporting_evidence": {"forwarding_entry": {
            "entry": "fcbb:3000:7::/48 encap seg6local action End.DT6 dev eth4",
            "behaviour_association": "End.DT6",
        }}}}
        result = _compare(
            "forwarding_state", {"status": "predicted", "rule": "uN"},
            observed_state=_state("R7", "eth4", "fcbb:3000:6:10:100::"),
            transition=transition, representation="usid",
            kernel_local_sid={"uN": {"action": "End", "flavor": "next-csid"}},
        )
        self.assertEqual(result["outcome"], "contradicted")

    def test_a_matching_behaviour_association_is_supporting_only(self):
        transition = {"executing_node": {"supporting_evidence": {"forwarding_entry": {
            "entry": "fcbb:3000:7::/48 encap seg6local action End flavors next-csid lblen 32 nflen 16 dev eth4",
            "behaviour_association": "End",
        }}}}
        result = _compare(
            "forwarding_state", {"status": "predicted", "rule": "uN"},
            observed_state=_state("R7", "eth4", "fcbb:3000:6:10:100::"),
            transition=transition, representation="usid",
            kernel_local_sid={"uN": {"action": "End", "flavor": "next-csid"}},
        )
        self.assertEqual(result["outcome"], "supported")
        self.assertTrue(result["supporting_only"])


class ReadBoundaryTest(unittest.TestCase):
    """The boundaries of §4.1 held structurally, not by convention.

    Checked against the parsed source rather than by grepping text, so a
    docstring mentioning a path never satisfies the test and a real read never
    escapes it.
    """

    def _string_constants(self, module: str) -> list[str]:
        import ast
        tree = ast.parse((ROOT / "src" / "srv6obs" / module).read_text())
        docstrings = set()
        for node in ast.walk(tree):
            if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                doc = ast.get_docstring(node, clean=False)
                if doc:
                    docstrings.add(doc)
        return [
            node.value for node in ast.walk(tree)
            if isinstance(node, ast.Constant) and isinstance(node.value, str)
            and node.value not in docstrings
        ]

    def test_reconstruction_cannot_reach_the_expected_trace(self):
        for module in ("extract.py", "correlate.py", "reconstruct.py"):
            for value in self._string_constants(module):
                self.assertNotIn("Texp", value, f"{module} names the expected trace in code")
                self.assertNotEqual(value, "expected", f"{module} builds a path into expected/")

    def test_delivery_outcome_is_not_reachable_from_any_interpreting_stage(self):
        for module in ("reconstruct.py", "classify.py", "verify.py"):
            for value in self._string_constants(module):
                self.assertNotEqual(value, "traffic", f"{module} builds a path into raw/traffic/")


class ArchivedRunTest(unittest.TestCase):
    """The properties above, checked against every run actually archived."""

    def _runs(self):
        runs_dir = ROOT / "runs"
        return [d for d in sorted(runs_dir.iterdir())
                if (d / "derived" / "verification.json").is_file()] if runs_dir.is_dir() else []

    def test_no_verdict_is_FAIL_without_a_positive_contradiction(self):
        runs = self._runs()
        if not runs:
            self.skipTest("no archived run with a verification report")
        for run in runs:
            report = json.loads((run / "derived" / "verification.json").read_text())
            for verdict in report["transition_verdicts"]:
                if verdict["v_i"] == FAIL:
                    self.assertTrue(
                        any(c["outcome"] == "contradicted" for c in verdict["conditions"]),
                        f"{run.name} step {verdict['step']}: FAIL with no contradicted condition",
                    )

    def test_a_step_whose_evidence_is_all_U_is_inconclusive(self):
        runs = self._runs()
        if not runs:
            self.skipTest("no archived run with a verification report")
        for run in runs:
            report = json.loads((run / "derived" / "verification.json").read_text())
            observability = json.loads((run / "derived" / "observability.json").read_text())
            by_step = {t["step"]: t for t in observability["transitions"]}
            for verdict in report["transition_verdicts"]:
                classes = {p["class"] for p in by_step[verdict["step"]]["parameters"]}
                if classes == {"U"}:
                    self.assertEqual(
                        verdict["v_i"], INCONCLUSIVE,
                        f"{run.name} step {verdict['step']}: every parameter U but v_i is not INCONCLUSIVE",
                    )

    def test_every_observed_element_resolves_to_a_frame_in_a_capture_file(self):
        runs = self._runs()
        if not runs:
            self.skipTest("no archived run with a verification report")
        total_checked = 0
        runs_without_evidence = []
        for run in runs:
            tobs = json.loads((run / "derived" / "Tobs.json").read_text())
            checked = 0
            for packet in tobs["packets"][:5]:
                for state in packet.get("states", []):
                    for element in state["elements"].values():
                        if element.get("status") != "observed":
                            continue
                        provenance = element["provenance"]
                        self.assertIn("capture_file", provenance)
                        self.assertIn("frame_number", provenance)
                        self.assertTrue(
                            (run / provenance["capture_file"]).is_file(),
                            f"{run.name}: {provenance['capture_file']} does not exist",
                        )
                        checked += 1
            if checked == 0:
                runs_without_evidence.append(run.name)
            total_checked += checked

        # The invariant is "no observed value without resolvable provenance",
        # which the loop above enforces per element. It is NOT "every run
        # observed something": a run whose capture points all sit on equal-cost
        # branches the traffic did not take correlates no packet, and that is a
        # legitimate observability result rather than a defect. Requiring
        # evidence of every run would turn such a finding into a test failure.
        self.assertGreater(
            total_checked, 0,
            "no archived run carried a single observed element with provenance; "
            f"runs without evidence: {runs_without_evidence}",
        )


if __name__ == "__main__":
    unittest.main()
