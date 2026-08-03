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

from __future__ import annotations

import datetime
from pathlib import Path

import yaml


def _relative(path: Path, base: Path) -> str:
    try:
        return str(Path(path).resolve().relative_to(base))
    except ValueError:
        return str(path)


def build_report(plan, evidence, verifications, summary, repo_root: Path) -> dict:
    """The Verification Report as a plain document, ready to serialise."""
    experiments = []
    for verification in verifications:
        experiment = verification.experiment
        block = {
            "experiment": experiment.id,
            "scenario": experiment.scenario,
            "policy": experiment.policy_name,
            "headend": experiment.headend,
            "behaviours": list(experiment.behaviours),
            "status": verification.status,
            "verification": {
                result.rule: {
                    "status": result.status,
                    "reason": result.reason,
                    **({"evidence": result.details} if result.details else {}),
                }
                for result in verification.results
            },
        }
        if experiment.notes:
            block["plan_notes"] = list(experiment.notes)
        experiments.append(block)

    verified_ids = {verification.experiment.id for verification in verifications}
    unverified = [journey.id for journey in evidence.journeys if journey.id not in verified_ids]

    report = {
        "verification_report": {
            "stage": "Stage 3 - Evidence Verification",
            "produced_by": "scripts/stage3/verifier.py",
            "inputs": {
                "observation_plan": _relative(plan.path, repo_root),
                "evidence_package": _relative(evidence.path, repo_root),
            },
            "evidence_collected": evidence.meta.get("generated"),
            "generated": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
            "question": "Did the observed network execution match the intended network program?",
            "note": "PASS: the evidence supports the plan. FAIL: the evidence contradicts it. "
                    "INCOMPLETE: the evidence needed to decide was not collected.",
        },
        "summary": summary,
        "experiments": experiments,
    }
    if unverified:
        report["journeys_without_a_declared_experiment"] = unverified
    return report


def write_report(plan, evidence, verifications, summary, repo_root: Path,
                 output_path: Path) -> Path:
    report = build_report(plan, evidence, verifications, summary, repo_root)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        yaml.safe_dump(report, sort_keys=False, default_flow_style=False, width=100),
        encoding="utf-8",
    )
    return output_path


def print_summary(verifications, summary: dict, report_path: Path) -> None:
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
        print(f"{experiment.id}  [{experiment.policy_name}]  "
              f"{' + '.join(experiment.behaviours) or 'no behaviours declared'}")
        print(f"{'Verification rule':<24}{'Status':<13}Reason")
        for result in verification.results:
            print(f"{result.rule:<24}{result.status:<13}{result.reason}")

    print("=" * 78)
