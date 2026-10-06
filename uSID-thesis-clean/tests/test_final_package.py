"""The final results package holds together.

These are properties of the deliverable, not of the laboratory: every figure
names a dataset that exists and has not changed since the manifest recorded its
digest, every workbook opens and carries no spreadsheet error, no undefined
value has been written as a zero, and the figure-data sheet reproduces the rows
the figure was drawn from.

The checks themselves live in ``srv6obs.final.verify`` so they can be run
directly against a package (``python -m srv6obs.final.verify``); this module
runs them under pytest and skips where no package has been built.
"""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from srv6obs.final import verify
from srv6obs.final.corpus import FINAL

HAVE_PACKAGE = (FINAL / "SUMMARY" / "result_manifest.csv").is_file()


@unittest.skipUnless(HAVE_PACKAGE, "no final results package in this tree")
class FinalPackageTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.report = verify.Report()
        verify.check_workbooks(cls.report)
        verify.check_figures(cls.report)
        verify.check_datasets(cls.report)
        verify.check_no_zero_for_missing(cls.report)
        verify.check_figure_data_matches(cls.report)
        verify.check_metadata(cls.report)

    def _group(self, fragment):
        rows = [row for row in self.report.rows if fragment in row["check"]]
        self.assertTrue(rows, f"no check matched {fragment!r}")
        failures = [row for row in rows if row["result"] == "FAIL"]
        self.assertEqual(failures, [], "\n".join(
            f"{row['group']}: {row['check']} — {row['detail']}" for row in failures))

    def test_every_workbook_opens_with_its_required_sheets(self):
        self._group("workbook opens")
        self._group("required sheet")

    def test_no_workbook_carries_a_spreadsheet_error_or_stray_nan(self):
        self._group("no spreadsheet error")

    def test_every_figure_is_present_as_raster_and_vector(self):
        self._group("figure file present")
        self._group("raster and as vector")

    def test_the_thesis_keeps_to_two_figures_per_experiment_and_ten_in_all(self):
        self._group("at most two final figures")
        self._group("at most ten final figures")

    def test_every_figure_dataset_is_present_and_unchanged(self):
        self._group("dataset unchanged since the manifest")

    def test_no_undefined_value_was_written_as_zero(self):
        self._group("undefined values stay empty")

    def test_the_figure_data_sheet_reproduces_what_was_plotted(self):
        self._group("figure data sheet carries")

    def test_metadata_states_the_question_and_the_limits(self):
        self._group("metadata states")
        self._group("named in the metadata is present and unchanged")


if __name__ == "__main__":
    unittest.main()
