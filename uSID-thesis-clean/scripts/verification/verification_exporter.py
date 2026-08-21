#!/usr/bin/env python3
"""Stage 3 - verification report export.

Writes exactly one thing: `verification_report.yaml`. The report is compact at
the top - one status per rule per experiment - and traceable underneath: every
rule carries the reason it reached its verdict and the evidence it read, so a
status can be followed back to the capture point that produced it.

The report states results, never their significance. It says the declared path
executed; it does not say what that path is good for. That reading belongs to
Stage 4.
"""

import sys
from pathlib import Path

_SCRIPTS_ROOT = Path(__file__).resolve().parents[1]
if str(_SCRIPTS_ROOT) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_ROOT))

from common.documents import (  # noqa: E402  (path bootstrap must precede this)
    provenance,
    relative_to,
    write_yaml,
)


def build_report(plan, evidence, verifications, summary, repo_root):
    """The Verification Report as a plain document, ready to serialise."""
    experiments = []
    for verification in verifications:
        experiment = verification.experiment

        # Build the per-rule verification section for this experiment.
        verification_section = {}
        for result in verification.results:
            rule_block = {
                "status": result.status,
                "reason": result.reason,
            }
            # Only include an "evidence" key when there are details to show.
            if result.details:
                rule_block["evidence"] = result.details
            verification_section[result.rule] = rule_block

        block = {
            "experiment": experiment.id,
            "scenario": experiment.scenario,
            "policy": experiment.policy_name,
            "headend": experiment.headend,
            "behaviours": list(experiment.behaviours),
            "status": verification.status,
            "verification": verification_section,
        }
        if experiment.notes:
            block["plan_notes"] = list(experiment.notes)
        experiments.append(block)

    # The ids of every experiment that was verified.
    verified_ids = set()
    for verification in verifications:
        verified_ids.add(verification.experiment.id)

    # Journeys in the evidence that no declared experiment covered.
    unverified = []
    for journey in evidence.journeys:
        if journey.id not in verified_ids:
            unverified.append(journey.id)

    report = {
        "verification_report": provenance(
            stage="Stage 3 - Evidence Verification",
            produced_by="scripts/verification/verifier.py",
            inputs={
                "observation_plan": relative_to(plan.path, repo_root),
                "evidence_package": relative_to(evidence.path, repo_root),
            },
            note="PASS: the evidence supports the plan. FAIL: the evidence contradicts it. "
                 "INCOMPLETE: the evidence needed to decide was not collected.",
            evidence_collected=evidence.meta.get("generated"),
            question="Did the observed network execution match the intended network program?",
        ),
        "summary": summary,
        "experiments": experiments,
    }
    if unverified:
        report["journeys_without_a_declared_experiment"] = unverified
    return report


def write_report(plan, evidence, verifications, summary, repo_root, output_path):
    report = build_report(plan, evidence, verifications, summary, repo_root)
    return write_yaml(output_path, report)


def print_summary(verifications, summary, report_path):
    """The verification table, in the shape a thesis chapter reports it."""
    print("=" * 78)
    print("Stage 3 - Evidence Verification")
    print("=" * 78)
    print(f"Report            : {report_path}")
    print(f"Experiments       : {summary['experiments']}")
    print(f"Rules executed    : {summary['rules_executed']}")
    print(f"Passed            : {summary['passed']}")
    print(f"Failed            : {summary['failed']}")
    print(f"Incomplete        : {summary['incomplete']}")
    print(f"Overall           : {summary['status']}")

    for verification in verifications:
        experiment = verification.experiment
        print("-" * 78)

        # Join the behaviour names with " + ", or say none were declared.
        if experiment.behaviours:
            behaviour_text = " + ".join(experiment.behaviours)
        else:
            behaviour_text = "no behaviours declared"
        print(f"{experiment.id}  [{experiment.policy_name}]  {behaviour_text}")

        print(f"{'Verification rule':<24}{'Status':<13}Reason")
        for result in verification.results:
            print(f"{result.rule:<24}{result.status:<13}{result.reason}")

    print("=" * 78)