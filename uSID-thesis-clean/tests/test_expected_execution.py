"""Stage 3 check: the expected trace T_exp, generated from the declared
program and the catalogue alone, never from packet evidence."""

from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from srv6obs.expect import expected_trace, load_catalogue
from srv6obs.policy import load_policy
from srv6obs.represent import load_allocation, represent


class ExpectedExecutionTest(unittest.TestCase):
    def setUp(self):
        self.program = load_policy(ROOT / "policies/P03.yaml").program()
        self.allocation = load_allocation(ROOT / "catalogue/sid_allocation.yaml")
        self.catalogue = load_catalogue(ROOT / "catalogue/behaviours.yaml")

    def test_classic_trace_has_one_state_per_instruction_plus_headend_and_start(self):
        texp = expected_trace(self.program, "classic", self.allocation, self.catalogue)
        # X_0 (pre-encapsulation) + H.Encaps + R6 End + R7 End.X + edge4 End.DT6 = 5 states
        self.assertEqual(len(texp["states"]), 5)
        self.assertEqual(texp["states"][0]["node"], None)
        self.assertEqual(texp["states"][1]["instruction"], {"node": "edge1", "behaviour": "H.Encaps"})
        self.assertEqual(
            texp["states"][1]["ipv6_destination"],
            {"status": "declared", "value": "fcbb:2000:0006:0000:0:0:0:0"},
        )
        self.assertEqual(texp["states"][2]["instruction"], {"node": "R6", "behaviour": "End"})
        self.assertEqual(texp["states"][3]["instruction"], {"node": "R7", "behaviour": "End.X"})
        self.assertEqual(texp["states"][4]["instruction"], {"node": "edge4", "behaviour": "End.DT6"})
        
        self.assertEqual(texp["states"][2]["segments_left"], {"status": "declared", "value": 1})
        self.assertEqual(texp["states"][4]["srh"], {"status": "declared", "present": False})
        self.assertEqual(texp["states"][4]["ipv6_destination"]["status"], "unconstrained")

    def test_usid_carrier_shift_matches_the_next_csid_arithmetic(self):
        texp = expected_trace(self.program, "usid", self.allocation, self.catalogue)
        # One carrier (m=1): headend destination carries all three micro-SIDs.
        self.assertEqual(
            texp["states"][1]["ipv6_destination"],
            {"status": "declared", "value": "fcbb:3000:0006:0007:0005:0010:0200::"},
        )
        # After R6's uN consumes its own micro-SID, the remaining two (R7 and edge4) are left.
        self.assertEqual(
            texp["states"][2]["ipv6_destination"],
            {"status": "declared", "value": "fcbb:3000:0007:0005:0010:0200::"},
        )
        # No SRH: the program fits in one carrier (Eq. 4.6, m=1).
        self.assertFalse(texp["states"][1]["srh"]["present"])
        self.assertEqual(texp["predicted_srh_size_bytes"]["usid"], {"k_eff_6": 0, "k_eff_5": 0})

    def test_usid_trace_publishes_linux_encapsulation_assumption_separately(self):
        texp = expected_trace(self.program, "usid", self.allocation, self.catalogue)
        assumptions = texp["encapsulation_assumptions"]
        # The laboratory installs `encap seg6 mode encap.red`; this is verified
        # against every admitted run's deployment manifest and on the wire.
        self.assertEqual(assumptions["headend_encapsulation"],
                         "linux-seg6-mode-encap-red")
        self.assertTrue(assumptions["reduced_srh"])
        # The substrate metadata must not change the Eq. 4.6 prediction.
        self.assertEqual(texp["predicted_srh_size_bytes"]["usid"]["k_eff_6"], 0)

    def test_expected_trace_does_not_touch_raw_or_derived_evidence(self):
        import ast
        import inspect
        import srv6obs.expect as expect_module

        # The module docstring documents the raw/derived constraint in prose;
        # no executable code may reference those evidence directories.
        source = inspect.getsource(expect_module)
        module_doc = ast.get_docstring(ast.parse(source)) or ""
        code = source.replace(module_doc, "", 1)
        self.assertNotIn("pcap", code.lower())
        self.assertNotIn("raw/", code)
        self.assertNotIn("derived/", code)

    def test_an_undeclared_behaviour_is_rejected_rather_than_defaulted(self):
        # A test policy that names End.T, which stage 3 should reject.
        program = load_policy(ROOT / "policies/P03.yaml").program()
        from dataclasses import replace
        
        # Inject an undeclared behaviour "End.T"
        modified_instructions = list(program.instructions)
        modified_instructions[0] = replace(modified_instructions[0], behaviour="End.T")
        program = replace(program, instructions=tuple(modified_instructions))
        
        with self.assertRaises(KeyError):
            expected_trace(program, "usid", self.allocation, self.catalogue)

if __name__ == "__main__":
    unittest.main()
