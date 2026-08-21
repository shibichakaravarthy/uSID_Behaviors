#!/usr/bin/env python3
"""Tests for the structural cost model.

The regression test against the campaign's own results is the one that matters:
a model that has drifted from the measurements it claims to explain is worse
than no model, because it looks like corroboration.
"""

import sys
import unittest
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_ROOT / "scripts"))

from metrics.structural import model  # noqa: E402


class TestGeometry(unittest.TestCase):
    def test_six_slots_per_container_at_the_required_geometry(self):
        # RFC 9800 requires LBL=32, LNFL=16 to be supported: (128-32)/16 = 6.
        self.assertEqual(model.slots_per_container(32, 16), 6)

    def test_one_container_holds_five_waypoints_plus_the_function(self):
        self.assertEqual(model.containers(5), 1)

    def test_a_sixth_waypoint_opens_a_second_container(self):
        self.assertEqual(model.containers(6), 2)

    def test_utilisation_peaks_then_collapses_at_the_boundary(self):
        self.assertAlmostEqual(model.utilisation(5), 1.0)
        self.assertLess(model.utilisation(6), 0.6)


class TestSaving(unittest.TestCase):
    def test_saving_is_non_monotone_across_the_carrier_boundary(self):
        # The headline finding: the benefit grows to the boundary and then
        # steps back. A model that reported it as monotone would conceal it.
        self.assertGreater(model.saving(5), model.saving(4))
        self.assertLess(model.saving(6), model.saving(5))

    def test_uncompressed_header_grows_by_one_sid_per_waypoint(self):
        for k in range(2, 8):
            self.assertEqual(model.srh_bytes(k + 1, "uncompressed")
                             - model.srh_bytes(k, "uncompressed"), 16)


class TestAgainstMeasurement(unittest.TestCase):
    """The model must still reproduce the bytes captured on the wire."""

    RESULTS = _ROOT / "scalability" / "output" / "scalability_results.csv"

    def test_zero_residual_on_every_measured_configuration(self):
        if not self.RESULTS.exists():
            self.skipTest("no measured campaign results in this checkout")
        rows = model.validate(self.RESULTS)
        self.assertTrue(rows, "results file produced no comparable rows")
        for row in rows:
            self.assertEqual(row["srh_residual"], 0,
                             f"SRH residual at {row['type']} k={row['waypoints']}")
            self.assertEqual(row["mtu_residual"], 0,
                             f"MTU residual at {row['type']} k={row['waypoints']}")


if __name__ == "__main__":
    unittest.main()
