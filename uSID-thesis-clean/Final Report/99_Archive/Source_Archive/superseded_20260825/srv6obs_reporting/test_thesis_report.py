"""Stage 12 reporting: which run answers for a policy, and how D/I/U is counted.

Both properties here were violated at once, and the pair is what made the
failure hard to see: an injected-fault run stood in for the policy it was
meant to be compared against, while the D/I/U columns beside its verdict read
zero, so nothing in the table contradicted the wrong verdict.
"""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from srv6obs.thesis_report import NO_FAULT, build_run_maps, class_counts  # noqa: E402


def _run(program, representation, condition, fault, transitions=()):
    return {
        "run_id": f"{program}-{representation}-{condition}-{fault}",
        "run": {
            "program": program,
            "representation": representation,
            "observation_condition": condition,
            "fault_condition": fault,
        },
        "observability": {"transitions": list(transitions)},
    }


def _transition(*classes):
    return {"parameters": [{"parameter": f"p{i}", "class": c} for i, c in enumerate(classes)]}


class RunSelectionTest(unittest.TestCase):
    """A fault run and the run it perturbs differ only in fault_condition."""

    def setUp(self):
        self.clean = _run("P1", "classic", "multi", "none")
        self.faulty = _run("P1", "classic", "multi", "incorrect_sid")

    def test_a_fault_run_never_answers_for_the_policy(self):
        for order in ([self.clean, self.faulty], [self.faulty, self.clean]):
            _, baseline = build_run_maps(order)
            self.assertIs(
                baseline[("P1", "classic", "multi")], self.clean,
                "the injected-fault run was reported as the policy's result",
            )

    def test_selection_does_not_depend_on_directory_order(self):
        forward, _ = build_run_maps([self.clean, self.faulty])
        reverse, _ = build_run_maps([self.faulty, self.clean])
        self.assertEqual(forward.keys(), reverse.keys())
        self.assertEqual(len(forward), 2, "the two runs collapsed onto one key")

    def test_both_runs_remain_addressable_by_full_identity(self):
        by_identity, _ = build_run_maps([self.clean, self.faulty])
        self.assertIs(by_identity[("P1", "classic", "multi", "none")], self.clean)
        self.assertIs(by_identity[("P1", "classic", "multi", "incorrect_sid")], self.faulty)

    def test_a_missing_fault_field_is_treated_as_no_fault(self):
        bare = {"run_id": "bare", "run": {"program": "P2", "representation": "usid",
                                          "observation_condition": "multi"}}
        _, baseline = build_run_maps([bare])
        self.assertIs(baseline[("P2", "usid", "multi")], bare)

    def test_a_policy_with_only_a_fault_run_has_no_baseline(self):
        _, baseline = build_run_maps([self.faulty])
        self.assertNotIn(("P1", "classic", "multi"), baseline,
                         "a fault run stood in for an absent baseline")

    def test_no_fault_sentinel_matches_the_declared_value(self):
        self.assertEqual(NO_FAULT, "none")


class ClassCountTest(unittest.TestCase):
    """D/I/U is summed from the per-parameter classes actually published."""

    def test_counts_every_parameter_of_every_transition(self):
        run = _run("P1", "classic", "multi", "none",
                   [_transition("D", "D", "I"), _transition("D", "U")])
        self.assertEqual(class_counts(run), (3, 1, 1))

    def test_an_analysed_run_is_never_all_zero(self):
        run = _run("P1", "classic", "multi", "none", [_transition("D")])
        self.assertNotEqual(class_counts(run), (0, 0, 0),
                            "observability was read through keys the schema does not publish")

    def test_absent_or_empty_observability_counts_nothing(self):
        self.assertEqual(class_counts(None), (0, 0, 0))
        self.assertEqual(class_counts({"observability": None}), (0, 0, 0))
        self.assertEqual(class_counts(_run("P1", "classic", "multi", "none")), (0, 0, 0))

    def test_an_unknown_class_is_not_silently_counted(self):
        run = _run("P1", "classic", "multi", "none", [_transition("D", "X", None)])
        self.assertEqual(class_counts(run), (1, 0, 0))


class ArchivedRunTest(unittest.TestCase):
    """The same two properties, against the runs actually archived."""

    def _loaded(self):
        from srv6obs.thesis_report import load_run
        runs_dir = ROOT / "runs"
        if not runs_dir.is_dir():
            return []
        return [load_run(d) for d in sorted(runs_dir.glob("P*/"))
                if (d / "derived" / "observability.json").is_file()]

    def test_every_reported_baseline_is_a_clean_run(self):
        runs = self._loaded()
        if not runs:
            self.skipTest("no analysed run archived")
        _, baseline = build_run_maps(runs)
        for key, run in baseline.items():
            self.assertEqual(
                str(run["run"].get("fault_condition", "none")).lower(), NO_FAULT,
                f"{key}: reported result comes from run {run['run_id']}, which carries a fault",
            )

    def test_every_analysed_run_classifies_at_least_one_parameter(self):
        runs = self._loaded()
        if not runs:
            self.skipTest("no analysed run archived")
        for run in runs:
            self.assertGreater(
                sum(class_counts(run)), 0,
                f"{run['run_id']}: analysed but D/I/U totals zero",
            )

    def test_reported_verdicts_match_the_verification_artefact(self):
        runs = self._loaded()
        if not runs:
            self.skipTest("no analysed run archived")
        _, baseline = build_run_maps(runs)
        for key, run in baseline.items():
            verification = run.get("verification")
            if not verification:
                continue
            self.assertEqual(
                verification["run_id"], run["run_id"],
                f"{key}: verdict read from a different run than the one selected",
            )


if __name__ == "__main__":
    unittest.main()


class SinglePointConditionWithdrawnTest(unittest.TestCase):
    """The one-point observation condition is no longer part of the study.

    It was the control Eq. 4.17 was defined against. Both were withdrawn, and
    a stray re-introduction would silently put an INCONCLUSIVE-by-construction
    run back among the reported policy results.
    """

    def test_multi_is_the_only_reported_condition(self):
        from srv6obs.thesis_report import CONDITIONS
        self.assertEqual(list(CONDITIONS), ["multi"])

    def test_the_declare_stage_refuses_a_single_point_plan(self):
        from srv6obs.run import DeclareError, build_observation_plan
        with self.assertRaises(DeclareError) as raised:
            build_observation_plan(None, {}, "single", {"nodes": [], "legs": []})
        self.assertIn("unknown observation condition", str(raised.exception))

    def test_no_single_condition_experiment_remains_declared(self):
        stray = sorted(p.name for p in (ROOT / "experiments").rglob("*-single.yaml"))
        self.assertEqual(stray, [], f"withdrawn single-point experiments still declared: {stray}")

    def test_no_single_condition_run_is_reported(self):
        runs_dir = ROOT / "runs"
        if not runs_dir.is_dir():
            self.skipTest("no runs directory")
        stray = sorted(d.name for d in runs_dir.glob("P*-single_*"))
        self.assertEqual(stray, [], f"withdrawn single-point runs still archived: {stray}")
