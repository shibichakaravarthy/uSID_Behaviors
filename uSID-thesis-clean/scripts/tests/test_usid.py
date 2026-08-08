#!/usr/bin/env python3
"""Tests for the shared NEXT-CSID arithmetic.

These exist because the arithmetic is used on both sides of the framework's only
comparison boundary. Stage 1 uses it to declare what a carrier should look like
at each hop; Stage 3 uses it to check what was observed. If the two ever
disagreed, Stage 3 would confirm its own arithmetic and report a clean PASS, so
the properties below are pinned rather than left to inspection.

Run:  python3 scripts/tests/test_usid.py
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from common.usid import (
    DEFAULT_BLOCK_LEN,
    DEFAULT_NODE_LEN,
    active_usid,
    active_usid_in_block,
    bare_address,
    carrier_progression,
    in_block,
    normalize,
    shift_carrier,
    walk_carrier,
)

# The carrier the lab's OBS-001 policy actually installs, and the progression the
# recorded evidence shows. Taken from deployment/usid/edge1.sh and the observed
# `destination_address` rule in scripts/stage3/verification_report.yaml, so this
# is a real captured result, not a constructed example.
LAB_CARRIER = "fcbb:3000:1:7:8:10:100::"
LAB_PROGRESSION = [
    "fcbb:3000:1:7:8:10:100:0",
    "fcbb:3000:7:8:10:100::",
    "fcbb:3000:8:10:100::",
    "fcbb:3000:10:100::",
    "fcbb:3000:100::",
]


class ShiftCarrier(unittest.TestCase):
    """RFC 9800 4.1.1: copy the argument up, zero-fill the vacated low bits."""

    def test_shifts_one_usid_and_keeps_the_block(self):
        self.assertEqual(
            shift_carrier("fcbb:3000:1:7:8:10:100::", 32, 16),
            "fcbb:3000:7:8:10:100::",
        )

    def test_locator_block_is_never_touched(self):
        shifted = shift_carrier(LAB_CARRIER, 32, 16)
        self.assertTrue(shifted.startswith("fcbb:3000:"))
        self.assertTrue(in_block(shifted, "fcbb:3000::/32"))

    def test_vacated_low_bits_are_zero_filled(self):
        # Every shift must clear the low end; a carrier shifted to exhaustion is
        # the block and nothing else.
        carrier = LAB_CARRIER
        for _ in range(8):
            carrier = shift_carrier(carrier, 32, 16)
        self.assertEqual(carrier, "fcbb:3000::")

    def test_geometry_is_honoured(self):
        # A 48-bit block with 16-bit uSIDs consumes a different slice than the
        # 32/16 default, so the geometry has to come from the SID, not a
        # hardcoded assumption.
        self.assertEqual(
            shift_carrier("fcbb:3000:1:7:8::", 48, 16),
            "fcbb:3000:1:8::",
        )

    def test_rejects_a_non_address(self):
        with self.assertRaises(ValueError):
            shift_carrier("not-an-address", 32, 16)


class ActiveUsid(unittest.TestCase):

    def test_reads_the_usid_after_the_block(self):
        self.assertEqual(active_usid("fcbb:3000:1:7:8:10:100::", 32, 16), "1")
        self.assertEqual(active_usid("fcbb:3000:7:8:10:100::", 32, 16), "7")

    def test_padding_is_opt_in(self):
        self.assertEqual(active_usid("fcbb:3000:7:8::", 32, 16), "7")
        self.assertEqual(active_usid("fcbb:3000:7:8::", 32, 16, pad=True), "0007")

    def test_in_block_form_rejects_a_native_address(self):
        # A decapsulated packet's destination carries no uSID; decoding one from
        # it would be meaningless, so the reader reports None instead.
        block = "fcbb:3000::/32"
        self.assertEqual(active_usid_in_block("fcbb:3000:7:8::", block), "0007")
        self.assertIsNone(active_usid_in_block("fc00:1000:1213::10", block))
        self.assertIsNone(active_usid_in_block(None, block))
        self.assertIsNone(active_usid_in_block("fcbb:3000:7::", None))


class WalkCarrier(unittest.TestCase):

    def test_walks_the_lab_carrier(self):
        self.assertEqual(carrier_progression(LAB_CARRIER, 32, 16), LAB_PROGRESSION)

    def test_stops_at_the_end_of_carrier_marker(self):
        # RFC 9800 Section 2: uSID value 0 is reserved and ends the carrier.
        usids = [usid for usid, _addr in walk_carrier("fcbb:3000:1:7::", 32, 16)]
        self.assertEqual(usids, [0x1, 0x7])

    def test_drops_bits_beyond_the_end_of_carrier_marker(self):
        # Anything after the reserved 0 is not a uSID and must not ride along in
        # the shift. This is the one respect in which walk_carrier is stricter
        # than repeated shift_carrier calls.
        walked = carrier_progression("fcbb:3000:1:0:dead:beef::", 32, 16)
        self.assertEqual(walked, ["fcbb:3000:1::"])

    def test_returns_empty_for_a_non_address(self):
        self.assertEqual(walk_carrier("not-an-address", 32, 16), [])


class PlanningAndVerificationAgree(unittest.TestCase):
    """The property the whole shared module exists to guarantee.

    Stage 1 derives a progression with `walk_carrier`; Stage 3 recomputes each
    step with `shift_carrier` and compares it against the observed address. On a
    well-formed carrier the two must produce the same sequence, or Stage 3 would
    be measuring the distance between two of our own functions.
    """

    def _assert_agree(self, carrier, block_len, node_len):
        walked = carrier_progression(carrier, block_len, node_len)

        shifted = [walked[0]]
        for _ in range(len(walked) - 1):
            shifted.append(shift_carrier(shifted[-1], block_len, node_len))

        self.assertEqual(walked, shifted, "walk_carrier and shift_carrier disagree on " + carrier)

    def test_agree_on_the_lab_carrier(self):
        self._assert_agree(LAB_CARRIER, 32, 16)

    def test_agree_on_the_return_path_carrier(self):
        # OBS-002, from deployment/usid/edge4.sh.
        self._assert_agree("fcbb:3000:8:7:1:11:100::", 32, 16)

    def test_agree_across_carrier_lengths(self):
        for carrier in ("fcbb:3000:1::", "fcbb:3000:1:7::", "fcbb:3000:1:7:8::",
                        "fcbb:3000:1:7:8:10::", "fcbb:3000:1:7:8:10:100::"):
            with self.subTest(carrier=carrier):
                self._assert_agree(carrier, 32, 16)

    def test_agree_across_geometries(self):
        # RFC 9800 requires LBL=32 / LNFL=16; others are permitted, so the two
        # functions must track each other whatever the SID declares.
        for block_len, node_len in ((32, 16), (48, 16), (32, 32), (64, 16)):
            with self.subTest(block_len=block_len, node_len=node_len):
                self._assert_agree("fcbb:3000:1:7:8::", block_len, node_len)


class AddressHelpers(unittest.TestCase):

    def test_normalize_makes_forms_comparable(self):
        # The same address written two ways must compare equal, which is what
        # lets a plan's full-form SID match a capture's compressed DA.
        self.assertEqual(
            normalize("fcbb:3000:0007:0008:0000:0000:0000:0000"),
            normalize("fcbb:3000:7:8::"),
        )

    def test_normalize_passes_through_what_it_cannot_parse(self):
        self.assertIsNone(normalize(None))
        self.assertIsNone(normalize(""))
        self.assertEqual(normalize("End.DX6"), "End.DX6")

    def test_bare_address_drops_a_prefix_length(self):
        self.assertEqual(bare_address("fc00:1000:1213::10/64"), "fc00:1000:1213::10")
        self.assertEqual(bare_address("fc00:1000:1213::10"), "fc00:1000:1213::10")
        self.assertIsNone(bare_address(None))

    def test_in_block(self):
        self.assertTrue(in_block("fcbb:3000:7:8::", "fcbb:3000::/32"))
        self.assertFalse(in_block("fc00:1000:1213::10", "fcbb:3000::/32"))
        self.assertFalse(in_block("fcbb:3000:7:8::", None))
        self.assertFalse(in_block("not-an-address", "fcbb:3000::/32"))


class SharedByEveryStage(unittest.TestCase):
    """Each stage must resolve to this module, not to a copy of its own."""

    def test_every_stage_imports_the_shared_implementation(self):
        import common.usid as shared

        scripts_root = Path(__file__).resolve().parents[1]
        for stage in ("stage1", "stage2", "stage3"):
            sys.path.insert(0, str(scripts_root / stage))

        import info_collector
        import journey_builder
        import plan_loader

        self.assertIs(info_collector.walk_usid_carrier, shared.walk_carrier)
        self.assertIs(journey_builder.usid_shift, shared.shift_carrier)
        self.assertIs(journey_builder.active_usid, shared.active_usid)
        self.assertIs(plan_loader.shift_carrier, shared.shift_carrier)
        self.assertIs(plan_loader.active_usid, shared.active_usid)


if __name__ == "__main__":
    unittest.main(verbosity=2)
