import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from automation.automate_srv6_runs import summarize_results


class Srv6AutomationTests(unittest.TestCase):
    def test_summarize_results_computes_expected_metrics(self):
        runs = [
            {"status": "PASS", "execution_time": 1.0},
            {"status": "PASS", "execution_time": 2.0},
            {"status": "FAIL", "execution_time": 3.0},
        ]

        summary = summarize_results(runs)

        self.assertEqual(summary["total_runs"], 3)
        self.assertEqual(summary["passed_runs"], 2)
        self.assertEqual(summary["failed_runs"], 1)
        self.assertAlmostEqual(summary["pass_percentage"], 66.6666666667)
        self.assertAlmostEqual(summary["failure_percentage"], 33.3333333333)
        self.assertAlmostEqual(summary["consistency_percentage"], 66.6666666667)
        self.assertAlmostEqual(summary["average_execution_time"], 2.0)
        self.assertAlmostEqual(summary["minimum_execution_time"], 1.0)
        self.assertAlmostEqual(summary["maximum_execution_time"], 3.0)

    def test_consistency_is_agreement_not_success(self):
        # A lab that fails every time is perfectly consistent and not passing.
        # The two metrics coincide in the mixed case above, so this is what
        # actually pins the meaning of consistency_percentage.
        runs = [{"status": "FAIL", "execution_time": 1.0} for _ in range(4)]

        summary = summarize_results(runs)

        self.assertEqual(summary["pass_percentage"], 0.0)
        self.assertEqual(summary["failure_percentage"], 100.0)
        self.assertEqual(summary["consistency_percentage"], 100.0)

    def test_an_intermittent_result_is_the_least_consistent(self):
        # An even split is the worst case: the run tells you nothing repeatable.
        runs = [
            {"status": "PASS", "execution_time": 1.0},
            {"status": "FAIL", "execution_time": 1.0},
        ]

        summary = summarize_results(runs)

        self.assertEqual(summary["consistency_percentage"], 50.0)

    def test_a_run_that_produced_no_verdict_still_counts(self):
        # Dropping errored runs would inflate consistency by measuring only the
        # runs that worked.
        runs = [
            {"status": "PASS", "execution_time": 1.0},
            {"status": "PASS", "execution_time": 1.0},
            {"status": "ERROR", "execution_time": 0.5},
        ]

        summary = summarize_results(runs)

        self.assertEqual(summary["total_runs"], 3)
        self.assertEqual(summary["passed_runs"], 2)
        self.assertEqual(summary["failed_runs"], 0)
        self.assertAlmostEqual(summary["consistency_percentage"], 66.6666666667)

    def test_an_empty_batch_does_not_divide_by_zero(self):
        summary = summarize_results([])

        self.assertEqual(summary["total_runs"], 0)
        self.assertEqual(summary["pass_percentage"], 0.0)
        self.assertEqual(summary["consistency_percentage"], 0.0)
        self.assertEqual(summary["average_execution_time"], 0.0)


if __name__ == "__main__":
    unittest.main()
