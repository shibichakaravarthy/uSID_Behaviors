"""Focused check for experiment -> logical program -> packet representation."""

from pathlib import Path
import sys
import unittest

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from srv6obs.policy import load_policy
from srv6obs.represent import decode, load_allocation, represent


class ProgramRepresentationTest(unittest.TestCase):
    def test_example_is_equivalent_in_both_representations(self):
        program = load_policy(ROOT / "policies/P03.yaml").program()
        allocation = load_allocation(ROOT / "catalogue/sid_allocation.yaml")

        self.assertEqual(program.instructions[0].behaviour, "End")
        self.assertNotIn("classic", program.__dict__)
        self.assertNotIn("usid", program.__dict__)

        representations = ["classic", "usid"]
        encoded = {
            name: represent(program, name, allocation)
            for name in representations
        }
        self.assertEqual(decode(encoded["classic"], allocation), program)
        self.assertEqual(decode(encoded["usid"], allocation), program)
        self.assertEqual(len(encoded["classic"]["segment_list"]), 3)
        self.assertEqual(len(encoded["usid"]["carriers"]), 1)
        self.assertEqual(
            encoded["usid"]["carriers"][0]["destination_address"],
            "fcbb:3000:0006:0007:0005:0010:0200::",
        )


if __name__ == "__main__":
    unittest.main()