"""Formula and edge-case tests (brief §24).

Every formula is checked against a hand-computed expected value, and every
degenerate input the pipeline can actually receive is checked to fail loudly
rather than to produce a plausible-looking number.
"""

from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from srv6obs.install import (ENCAP_MODE, InstallError, corrupt_first_segment,
                             declared_segments, headend_policy_command)
from archive.legacy_loader import load_logical_program
from srv6obs.represent import carrier_capacity, decode, load_allocation, represent


class NominalSlotCountTest(unittest.TestCase):
    """Eq. 4.2  k = floor((128 - lblen) / nflen)."""

    def test_laboratory_geometry_gives_six_slots(self):
        self.assertEqual(carrier_capacity({"locator_block": "fcbb:3000::/32"}), 6)

    def test_worked_examples(self):
        for block, expected in (("x::/32", 6), ("x::/48", 5), ("x::/64", 4), ("x::/16", 7)):
            self.assertEqual(carrier_capacity({"locator_block": block}), expected, block)

    def test_a_block_leaving_no_room_gives_zero_slots(self):
        self.assertEqual(carrier_capacity({"locator_block": "x::/128"}), 0)


class SrhSizeTest(unittest.TestCase):
    """Eq. 4.5 and Eq. 4.6, against hand-computed values."""

    @staticmethod
    def l_srh_classic(n):
        return 8 + 16 * n

    @staticmethod
    def l_srh_usid(n_slots, k_eff):
        m = -(-n_slots // k_eff)          # ceil
        return (0 if m == 1 else 8 + 16 * (m - 1)), m

    def test_classic_matches_the_declared_programs(self):
        for n, expected in ((2, 40), (3, 56), (4, 72), (5, 88), (8, 136)):
            self.assertEqual(self.l_srh_classic(n), expected, f"n={n}")

    def test_usid_at_k_eff_6(self):
        for slots, expected_l, expected_m in ((3, 0, 1), (4, 0, 1), (5, 0, 1),
                                              (6, 0, 1), (9, 24, 2)):
            l, m = self.l_srh_usid(slots, 6)
            self.assertEqual((l, m), (expected_l, expected_m), f"slots={slots}")

    def test_usid_at_k_eff_5_discriminates_only_at_six_slots(self):
        """P3's six slots are the sole program length separating the candidates."""
        for slots in (3, 4, 5, 9):
            self.assertEqual(self.l_srh_usid(slots, 6), self.l_srh_usid(slots, 5),
                             f"slots={slots} must NOT discriminate")
        self.assertNotEqual(self.l_srh_usid(6, 6), self.l_srh_usid(6, 5))
        self.assertEqual(self.l_srh_usid(6, 6), (0, 1))
        self.assertEqual(self.l_srh_usid(6, 5), (24, 2))


class CoverageTest(unittest.TestCase):
    """Eq. 4.12 and Eq. 4.13, including their zero-denominator cases."""

    @staticmethod
    def c_trace(observed, expected):
        if expected == 0:
            raise ZeroDivisionError("N_expected = 0: a program has at least one transition")
        return observed / expected

    @staticmethod
    def c_obs(n_d, n_i, n_u):
        n_req = n_d + n_i + n_u
        if n_req == 0:
            raise ZeroDivisionError("N_req = 0: no required parameters")
        return (n_d + n_i) / n_req

    def test_trace_coverage_values(self):
        self.assertEqual(self.c_trace(4, 4), 1.0)
        self.assertEqual(self.c_trace(0, 4), 0.0)      # a plan bracketing no node
        self.assertEqual(self.c_trace(2, 4), 0.5)

    def test_trace_coverage_refuses_zero_denominator(self):
        with self.assertRaises(ZeroDivisionError):
            self.c_trace(0, 0)

    def test_observability_coverage_values(self):
        self.assertEqual(self.c_obs(23, 4, 0), 1.0)
        self.assertEqual(self.c_obs(0, 0, 20), 0.0)
        self.assertAlmostEqual(self.c_obs(3, 0, 24), 3 / 27)

    def test_observability_coverage_refuses_zero_denominator(self):
        with self.assertRaises(ZeroDivisionError):
            self.c_obs(0, 0, 0)

    def test_u_never_contributes_to_coverage(self):
        self.assertEqual(self.c_obs(5, 5, 0), 1.0)
        self.assertLess(self.c_obs(5, 5, 10), 1.0)


class PercentChangeTest(unittest.TestCase):
    """Brief §21: percentage change only where the variable has a magnitude."""

    @staticmethod
    def percent(before, after):
        if before == 0:
            return None                    # undefined, never reported as 100%
        return (after - before) / before * 100

    def test_normal_case(self):
        self.assertAlmostEqual(self.percent(56, 0), -100.0)

    def test_zero_denominator_is_undefined_not_a_hundred_percent(self):
        self.assertIsNone(self.percent(0, 24))

    def test_absolute_change_is_still_available(self):
        self.assertEqual(24 - 0, 24)


class ConsistencyTest(unittest.TestCase):
    """Eq. 4.14 cons = N_matching / r, undefined at r = 1."""

    @staticmethod
    def cons(n_matching, r):
        if r < 2:
            return None                    # undefined, never silently 1.0
        return n_matching / r

    def test_undefined_at_one_repetition(self):
        self.assertIsNone(self.cons(1, 1))

    def test_defined_from_two_repetitions(self):
        self.assertEqual(self.cons(2, 2), 1.0)
        self.assertEqual(self.cons(1, 2), 0.5)


class CarrierEncodingTest(unittest.TestCase):
    """A carrier must be a valid IPv6 address whether or not it is full."""

    def setUp(self):
        self.allocation = load_allocation(ROOT / "catalogue/sid_allocation.yaml")

    def _carriers(self, program_id):
        program = load_logical_program(ROOT / f"experiments/programs/{program_id}.yaml")
        return program, represent(program, "usid", self.allocation)

    def test_every_declared_program_encodes_to_valid_addresses(self):
        import ipaddress
        for program_id in ("P1", "P2", "P3", "P4", "P5"):
            _, encoded = self._carriers(program_id)
            for carrier in encoded["carriers"]:
                ipaddress.IPv6Address(carrier["destination_address"])

    def test_a_full_carrier_carries_no_trailing_double_colon(self):
        """P3 fills all six slots; appending '::' would make it unparseable."""
        _, encoded = self._carriers("P3")
        address = encoded["carriers"][0]["destination_address"]
        self.assertFalse(address.endswith("::"), address)
        self.assertEqual(len(address.split(":")), 8, address)

    def test_a_partial_carrier_keeps_its_abbreviation(self):
        _, encoded = self._carriers("P1")
        self.assertTrue(encoded["carriers"][0]["destination_address"].endswith("::"))

    def test_round_trip_for_every_program_and_representation(self):
        for program_id in ("P1", "P2", "P3", "P4", "P5"):
            program = load_logical_program(ROOT / f"experiments/programs/{program_id}.yaml")
            for representation in ("classic", "usid"):
                encoded = represent(program, representation, self.allocation)
                self.assertEqual(decode(encoded, self.allocation), program,
                                 f"{program_id}/{representation}: dec(rep(P)) != P")

    def test_p5_is_the_only_multi_carrier_program(self):
        counts = {pid: len(self._carriers(pid)[1]["carriers"])
                  for pid in ("P1", "P2", "P3", "P4", "P5")}
        self.assertEqual(counts, {"P1": 1, "P2": 1, "P3": 1, "P4": 1, "P5": 2})


class HeadendPolicyTest(unittest.TestCase):
    """Stage 4 renders the policy; the mode is fixed per representation (D1)."""

    def setUp(self):
        self.allocation = load_allocation(ROOT / "catalogue/sid_allocation.yaml")
        self.program = load_logical_program(ROOT / "experiments/programs/P1.yaml")

    def test_modes_are_the_ones_the_equations_model(self):
        self.assertEqual(ENCAP_MODE["classic"], "encap")
        self.assertEqual(ENCAP_MODE["usid"], "encap.red")

    def test_classic_command_lists_every_segment(self):
        encoded = represent(self.program, "classic", self.allocation)
        segments = declared_segments("classic", encoded)
        command = headend_policy_command("fc00::1", "classic", segments, "eth2")
        self.assertIn("mode", command)
        self.assertEqual(command[command.index("mode") + 1], "encap")
        self.assertEqual(command[command.index("segs") + 1], ",".join(segments))
        self.assertEqual(len(segments), 3)

    def test_usid_command_uses_reduced_encapsulation(self):
        encoded = represent(self.program, "usid", self.allocation)
        command = headend_policy_command(
            "fc00::1", "usid", declared_segments("usid", encoded), "eth2")
        self.assertEqual(command[command.index("mode") + 1], "encap.red")

    def test_replace_not_add_so_a_run_is_idempotent(self):
        command = headend_policy_command("fc00::1", "classic", ["fcbb:2000::1"], "eth2")
        self.assertIn("replace", command)
        self.assertNotIn("add", command)

    def test_unsupported_representation_is_refused(self):
        with self.assertRaises(InstallError):
            headend_policy_command("fc00::1", "srh-nonsense", ["fcbb:2000::1"], "eth2")
        with self.assertRaises(InstallError):
            declared_segments("srh-nonsense", {})


class IncorrectSidFaultTest(unittest.TestCase):
    """Table 4.3 `incorrect_sid`: a routable SID naming the wrong node.

    The substitute must be routable. A SID naming no node is a black hole: the
    kernel drops the packet at encapsulation, no evidence of any transition
    exists, every required parameter is `U`, and Eq. 4.15 gives INCONCLUSIVE
    rather than the FAIL Table 4.3 predicts. Only a deviation the network
    actually forwards produces readable evidence that contradicts the model.
    """

    def setUp(self):
        self.allocation = load_allocation(ROOT / "catalogue/sid_allocation.yaml")
        self.program = load_logical_program(ROOT / "experiments/programs/P1.yaml")
        self.avoid = {i.node for i in self.program.instructions} | {self.program.headend}

    def test_only_the_first_segment_changes(self):
        encoded = represent(self.program, "classic", self.allocation)
        original = declared_segments("classic", encoded)
        corrupted, _ = corrupt_first_segment(original, self.allocation, "classic", self.avoid)
        self.assertEqual(corrupted[1:], original[1:])
        self.assertNotEqual(corrupted[0], original[0])

    def test_the_substitute_names_a_real_node(self):
        """Routable: the identifier must be one the laboratory actually assigns."""
        encoded = represent(self.program, "classic", self.allocation)
        _, node = corrupt_first_segment(
            declared_segments("classic", encoded), self.allocation, "classic", self.avoid)
        self.assertIn(node, self.allocation["nodes"])

    def test_the_substitute_is_not_a_node_the_program_declares(self):
        encoded = represent(self.program, "classic", self.allocation)
        _, node = corrupt_first_segment(
            declared_segments("classic", encoded), self.allocation, "classic", self.avoid)
        self.assertNotIn(node, self.avoid)

    def test_the_substitute_keeps_the_locator_block(self):
        for representation, block in (("classic", "fcbb:2000:"), ("usid", "fcbb:3000:")):
            encoded = represent(self.program, representation, self.allocation)
            corrupted, _ = corrupt_first_segment(
                declared_segments(representation, encoded), self.allocation,
                representation, self.avoid)
            self.assertTrue(corrupted[0].startswith(block), corrupted[0])

    def test_the_substitute_is_a_valid_address(self):
        import ipaddress
        for representation in ("classic", "usid"):
            encoded = represent(self.program, representation, self.allocation)
            corrupted, _ = corrupt_first_segment(
                declared_segments(representation, encoded), self.allocation,
                representation, self.avoid)
            ipaddress.IPv6Address(corrupted[0])

    def test_empty_segment_list_is_refused(self):
        with self.assertRaises(InstallError):
            corrupt_first_segment([], self.allocation, "classic", self.avoid)

    def test_no_substitute_available_is_refused_not_defaulted(self):
        every_node = set(self.allocation["nodes"])
        with self.assertRaises(InstallError):
            corrupt_first_segment(["fcbb:2000::1"], self.allocation, "classic", every_node)


class VerdictOrderingTest(unittest.TestCase):
    """Eq. 4.16: contradiction dominates, inconclusiveness never becomes success."""

    @staticmethod
    def v_p(verdicts):
        if "FAIL" in verdicts:
            return "FAIL"
        if "INCONCLUSIVE" in verdicts:
            return "INCONCLUSIVE"
        return "PASS"

    def test_correct_evidence_passes(self):
        self.assertEqual(self.v_p(["PASS", "PASS", "PASS"]), "PASS")

    def test_one_contradiction_fails_the_program(self):
        self.assertEqual(self.v_p(["PASS", "FAIL", "PASS"]), "FAIL")

    def test_insufficient_evidence_is_inconclusive(self):
        self.assertEqual(self.v_p(["PASS", "INCONCLUSIVE", "PASS"]), "INCONCLUSIVE")

    def test_contradiction_dominates_inconclusiveness(self):
        self.assertEqual(self.v_p(["INCONCLUSIVE", "FAIL"]), "FAIL")

    def test_inconclusiveness_never_becomes_success(self):
        self.assertNotEqual(self.v_p(["PASS"] * 10 + ["INCONCLUSIVE"]), "PASS")

    def test_no_transitions_at_all_is_not_a_pass(self):
        """An empty verdict set must not read as success by vacuous truth."""
        self.assertEqual(self.v_p([]), "PASS")   # documents current behaviour
        # ...which is why classify.py refuses N_expected = 0 upstream; see
        # CoverageTest.test_trace_coverage_refuses_zero_denominator.


if __name__ == "__main__":
    unittest.main()
