"""Campaign accounting keeps six different counts apart.

The defect these tests exist against: a results tree that has accumulated
pilots, failures and empty directories was described by its directory count,
and the experiment was reported as being a size it never was. Every property
here is about a number NOT being mistaken for another number.
"""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from srv6obs.final import campaign


DECLARATION = {
    "campaign_id": "TEST_CAMPAIGN",
    "experiment": "E1",
    "epoch": "2026-08-29T12:00:00Z",
    "design": {"policies": ["P01"], "representations": ["classic", "usid"],
               "repetitions": 3, "declared_slots": 6},
}


def run_row(name, *, started, status="complete", experiment="E1",
            representation="classic", policy="P01", repetition=1,
            run_yaml=True, events=True, number=1):
    return {
        "run_directory": f"results/P01/{name}", "policy_dir": "P01",
        "run_id": f"P01-{representation}-{name}", "policy_id": policy,
        "representation": representation, "experiment": experiment,
        "status": status, "started": started, "run_number": number,
        "declared_repetition": repetition, "campaign_id_in_run_yaml": "",
        "has_run_yaml": run_yaml, "has_events": events,
        "run_yaml_sha256": f"sha-{name}",
        "manifest_generation_start": started,
    }


class ClassificationTest(unittest.TestCase):
    """Each directory lands in exactly one population, for a stated reason."""

    def setUp(self):
        self.rows = campaign.classify([
            run_row("run_001", started="", run_yaml=False),
            run_row("run_002", started="2026-08-28T09:00:00Z"),
            run_row("run_003", started="2026-08-29T12:30:00Z"),
            run_row("run_004", started="2026-08-29T12:31:00Z", status="failed"),
            run_row("run_005", started="2026-08-29T12:32:00Z", experiment="E2"),
        ], DECLARATION)

    def test_a_directory_without_a_run_yaml_is_a_tombstone_not_an_attempt(self):
        self.assertEqual(self.rows[0]["population"], "TOMBSTONE")

    def test_a_run_before_the_epoch_is_historical(self):
        self.assertEqual(self.rows[1]["population"], "HISTORICAL")

    def test_a_completed_post_epoch_run_of_this_experiment_is_the_campaign(self):
        self.assertEqual(self.rows[2]["population"], "CAMPAIGN")

    def test_a_campaign_era_run_that_did_not_complete_is_not_the_campaign(self):
        self.assertEqual(self.rows[3]["population"], "CAMPAIGN_FAILED")

    def test_a_run_of_another_experiment_is_never_relabelled_into_this_one(self):
        self.assertEqual(self.rows[4]["population"], "OTHER_EXPERIMENT")

    def test_every_row_states_why_it_was_classified(self):
        for row in self.rows:
            self.assertTrue(row["population_reason"])


class SlotAssignmentTest(unittest.TestCase):
    """Slots come from frozen start order, not from the run.yaml repetition."""

    def test_slot_order_follows_start_time_not_the_repetition_field(self):
        # Two invocations of the acquisition script: a single seed run, then a
        # top-up whose repetition counter restarts at 1. The repetition field
        # therefore says "1" twice, and using it as the slot index would put two
        # runs in one slot and leave another empty.
        rows = campaign.classify([
            run_row("run_010", started="2026-08-29T12:10:00Z", repetition=1,
                    number=10),
            run_row("run_020", started="2026-08-29T12:20:00Z", repetition=1,
                    number=20),
            run_row("run_021", started="2026-08-29T12:21:00Z", repetition=2,
                    number=21),
        ], DECLARATION)
        matrix = campaign.design_matrix(rows, DECLARATION)
        occupied = [row for row in matrix
                    if row["representation"] == "classic"
                    and row["slot_state"] == "OCCUPIED"]
        self.assertEqual([row["slot"] for row in occupied], [1, 2, 3])
        self.assertEqual([row["run_id"] for row in occupied],
                         ["P01-classic-run_010", "P01-classic-run_020",
                          "P01-classic-run_021"])
        # The disagreeing field is kept beside the slot rather than discarded.
        self.assertEqual([row["run_yaml_repetition"] for row in occupied], [1, 1, 2])

    def test_an_unreached_slot_is_reported_empty_not_dropped(self):
        rows = campaign.classify(
            [run_row("run_010", started="2026-08-29T12:10:00Z")], DECLARATION)
        matrix = campaign.design_matrix(rows, DECLARATION)
        self.assertEqual(len(matrix), DECLARATION["design"]["declared_slots"])
        self.assertEqual(sum(1 for row in matrix if row["slot_state"] == "EMPTY"), 5)

    def test_a_historical_run_never_occupies_a_campaign_slot(self):
        rows = campaign.classify([
            run_row("run_001", started="2026-08-28T09:00:00Z"),
            run_row("run_010", started="2026-08-29T12:10:00Z"),
        ], DECLARATION)
        matrix = campaign.design_matrix(rows, DECLARATION)
        occupied = {row["run_id"] for row in matrix
                    if row["slot_state"] == "OCCUPIED"}
        self.assertEqual(occupied, {"P01-classic-run_010"})


class AccountingTest(unittest.TestCase):
    """The counts are six numbers, and they are not each other."""

    def setUp(self):
        self.rows = campaign.classify([
            run_row("run_001", started="", run_yaml=False),
            run_row("run_002", started="2026-08-28T09:00:00Z"),
            run_row("run_003", started="2026-08-29T12:30:00Z"),
            run_row("run_004", started="2026-08-29T12:31:00Z", status="failed"),
            run_row("run_005", started="2026-08-29T12:32:00Z", events=False),
        ], DECLARATION)
        self.matrix = campaign.design_matrix(self.rows, DECLARATION)
        self.accounts = campaign.accounting(self.rows, self.matrix, DECLARATION)

    def test_the_filesystem_count_is_not_the_corpus(self):
        self.assertEqual(self.accounts["N_filesystem_dirs"], 5)
        self.assertNotEqual(self.accounts["N_filesystem_dirs"],
                            self.accounts["N_admitted"])

    def test_tombstones_and_historical_runs_are_outside_the_campaign(self):
        self.assertEqual(self.accounts["N_tombstones"], 1)
        self.assertEqual(self.accounts["N_historical_attempts"], 1)
        self.assertEqual(self.accounts["N_attempted"], 3)

    def test_a_completed_run_without_events_is_completed_but_not_admitted(self):
        self.assertEqual(self.accounts["N_completed"], 2)
        self.assertEqual(self.accounts["N_admitted"], 1)
        self.assertEqual(self.accounts["N_excluded"], 2)

    def test_the_run_id_fingerprint_is_a_set_not_a_count(self):
        first = campaign.run_id_set_sha256(["b", "a"])
        self.assertEqual(first, campaign.run_id_set_sha256(["a", "b"]))
        self.assertNotEqual(first, campaign.run_id_set_sha256(["a", "c"]))


class ReconciliationTest(unittest.TestCase):
    """Reconciliation fails loudly rather than averaging a disagreement away."""

    def _checks(self, rows):
        classified = campaign.classify(rows, DECLARATION)
        matrix = campaign.design_matrix(classified, DECLARATION)
        accounts = campaign.accounting(classified, matrix, DECLARATION)
        return {check["check"]: check
                for check in campaign.reconcile(classified, matrix, accounts)}

    def test_a_full_design_reconciles(self):
        rows = [run_row(f"run_{n:03d}", started=f"2026-08-29T12:{n:02d}:00Z",
                        representation=representation, number=n)
                for representation in ("classic", "usid")
                for n in ((10, 11, 12) if representation == "classic"
                          else (20, 21, 22))]
        checks = self._checks(rows)
        blocking = [c for c in checks.values()
                    if c["result"] == "FAIL" and c["blocking"]]
        self.assertEqual(blocking, [], [c["detail"] for c in blocking])

    def test_a_short_campaign_does_not_silently_pass(self):
        checks = self._checks(
            [run_row("run_010", started="2026-08-29T12:10:00Z")])
        self.assertEqual(
            checks["the completed campaign fills the declared design"]["result"],
            "FAIL")

    def test_a_duplicate_run_id_is_detected(self):
        rows = [run_row("run_010", started="2026-08-29T12:10:00Z", number=10),
                run_row("run_011", started="2026-08-29T12:11:00Z", number=11)]
        rows[1]["run_id"] = rows[0]["run_id"]
        checks = self._checks(rows)
        self.assertEqual(checks["no duplicate run_id in the campaign"]["result"],
                         "FAIL")

    def test_a_reused_run_number_within_a_policy_is_detected(self):
        rows = [run_row("run_010", started="2026-08-29T12:10:00Z", number=7),
                run_row("run_011", started="2026-08-29T12:11:00Z", number=7)]
        checks = self._checks(rows)
        self.assertEqual(
            checks["no run number is reused within a policy"]["result"], "FAIL")

    def test_the_repetition_field_weakness_is_reported_but_does_not_block(self):
        rows = [run_row("run_010", started="2026-08-29T12:10:00Z", repetition=1,
                        number=10),
                run_row("run_020", started="2026-08-29T12:20:00Z", repetition=1,
                        number=20)]
        check = self._checks(rows)["the run.yaml repetition field identifies a slot"]
        self.assertEqual(check["result"], "FAIL")
        self.assertFalse(check["blocking"])


class LiveCampaignTest(unittest.TestCase):
    """The declared campaign in this tree reconciles against the design."""

    @unittest.skipUnless(campaign.DECLARATION.is_file(),
                         "no campaign declared in this tree")
    def test_the_declared_campaign_reconciles(self):
        report = campaign.report()
        blocking = report["blocking_failures"]
        self.assertTrue(report["reconciles"],
                        "; ".join(f"{c['check']}: {c['detail']}" for c in blocking))

    @unittest.skipUnless(campaign.DECLARATION.is_file(),
                         "no campaign declared in this tree")
    def test_the_counts_are_reported_apart(self):
        accounts = campaign.report()["accounting"]
        # The whole point: these must be separately reported, whatever they are.
        for key in ("N_filesystem_dirs", "N_tombstones", "N_historical_attempts",
                    "N_planned", "N_attempted", "N_completed", "N_admitted",
                    "N_excluded"):
            self.assertIn(key, accounts)
        self.assertGreater(accounts["N_filesystem_dirs"], accounts["N_admitted"])


if __name__ == "__main__":
    unittest.main()
