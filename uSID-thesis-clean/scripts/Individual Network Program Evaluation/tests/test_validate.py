import unittest

from srv6observe import validate


LAB = {
    "usid": {
        "block": "fcbb:3000::/32",
        "lbl": 32,
        "lnfl": 16,
        "argument_length": 80,
        "locator_function_bits": 48,
    },
    "inject": {"node": "tester", "iface": "eth1"},
}


def behavior():
    return {
        "id": "T",
        "_dir": ".",
        "locator": "fcbb:3000:1::/48",
        "behavior": {"rfc_name": "End", "flavor": "NEXT-CSID"},
        "program": {
            "objective": "Determine whether the DUT shifts the next CSID.",
            "topology": "four-node rig: tester -> dut -> helper -> sink",
            "source": "tester",
            "destination": "helper",
        },
        "frr": {"installable": True, "alias": "uN"},
        "usid": {"function": "0001"},
        "probes": [{
            "name": "shift",
            "packet": {
                "outer": {"dst": "fcbb:3000:1:2::"},
                "srh": "none",
            },
            "expect": {"next_csid_shift": True},
        }],
    }


class ValidatorTest(unittest.TestCase):
    def test_valid_next_csid_shift(self):
        self.assertEqual(validate.validate_behavior(behavior(), LAB), [])

    def test_rejects_reserved_csid(self):
        b = behavior()
        b["usid"]["function"] = "0000"
        self.assertTrue(any("reserved" in e for e in validate.validate_behavior(b, LAB)))

    def test_rejects_next_csid_on_dt6(self):
        b = behavior()
        b["behavior"] = {"rfc_name": "End.DT6", "flavor": "NEXT-CSID"}
        self.assertTrue(any("no NEXT-CSID" in e for e in validate.validate_behavior(b, LAB)))

    def test_rejects_invalid_segments_left(self):
        b = behavior()
        b["probes"][0]["packet"]["srh"] = {"segments": ["fcbb:3000:2::"], "segments_left": 1}
        self.assertTrue(any("Segments Left" in e for e in validate.validate_behavior(b, LAB)))

    def test_rejects_shift_with_zero_argument(self):
        b = behavior()
        b["probes"][0]["packet"]["outer"]["dst"] = "fcbb:3000:1::"
        self.assertTrue(any("DA.Argument == 0" in e for e in validate.validate_behavior(b, LAB)))

    # ── experiment completeness ──────────────────────────────────────────

    def test_rejects_missing_program_block(self):
        b = behavior()
        del b["program"]
        self.assertTrue(any("no program block" in e
                            for e in validate.validate_behavior(b, LAB)))

    def test_rejects_empty_program_field(self):
        b = behavior()
        b["program"]["destination"] = "  "
        self.assertTrue(any("program.destination is missing or empty" in e
                            for e in validate.validate_behavior(b, LAB)))

    def test_rejects_source_disagreeing_with_inject_node(self):
        b = behavior()
        b["program"]["source"] = "helper"
        self.assertTrue(any("injected from tester" in e
                            for e in validate.validate_behavior(b, LAB)))


if __name__ == "__main__":
    unittest.main()
