#!/usr/bin/env python3

import argparse
import json
import sys
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from validator import Check, PASS, FAIL, SKIP, ERROR

PHASE = "Phase 1 — Environment Qualification"
QUESTION = ("Is the experimental environment sufficiently qualified to execute "
            "and observe SRv6 network programs while producing reliable and "
            "reproducible evidence?")

# Environment Characterization writes files, not checks; its acceptance is
# established here, against the files. Identifiers are prefixed 'E', as the
# validator's stages are A/B/C and Observation Qualification is 'O'.
CHARACTERIZATION_FILES = ["experiment.json", "topology.json", "routers.json",
                          "localsids.json", "policies.json", "hosts.json"]

PLATFORM_VALIDATION = "platform_validation.json"
OBSERVATION_QUALIFICATION = "observation_qualification.json"


def read_json(path):
    """Parsed JSON, or None when the file is absent or unreadable."""
    try:
        return json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        return None


def tally(checks):
    """PASS/FAIL/SKIP/ERROR counts over a list of check dicts."""
    return {r: sum(1 for c in checks if c["result"] == r)
            for r in (PASS, FAIL, SKIP, ERROR)}


def accepted(summary):
    """An activity is accepted only when nothing failed and nothing errored."""
    return summary[FAIL] == 0 and summary[ERROR] == 0


def describe_check(check):
    """One line naming a check, where it ran, and what it asked."""
    return f"{check['check']} [{check['node']}] {check['description']}"


def activity_failed_reasons(activity):
    """Why an activity was not accepted.

    An activity that read its evidence reports divergences; one that ran its
    own checks is answered by the checks that failed or errored.
    """
    if activity.get("divergences"):
        return activity["divergences"]

    return [describe_check(c) for c in activity.get("checks", [])
            if c["result"] in (FAIL, ERROR)]


# ── Activity 1 — Environment Characterization ───────────────────────────────

def check_characterization(config_dir):
    """Is the environment described completely enough to qualify against?

    Not a re-parse of the configuration: it establishes that the description
    exists, is readable, and is non-empty in the respects the other two
    activities depend on.
    """
    checks = []

    def add(check, node, description, expected, observed, result):
        checks.append(Check("E", check, node, description,
                            str(expected), str(observed), result))

    sections = {}
    for name in CHARACTERIZATION_FILES:
        data = read_json(config_dir / name)
        sections[name] = data
        add("E.1-evidence-present", name,
            "characterization file written and parseable",
            "readable JSON", "present" if data is not None else "missing",
            PASS if data is not None else FAIL)

    topology = sections.get("topology.json") or {}
    nodes = topology.get("nodes") or {}
    links = topology.get("links") or []
    add("E.2-topology-described", "topology.json",
        "topology describes nodes and links",
        "at least one node and one link",
        f"{len(nodes)} nodes, {len(links)} links",
        PASS if nodes and links else FAIL)

    routers = sections.get("routers.json") or {}
    with_locator = [n for n, r in routers.items() if r.get("locator")]
    add("E.3-srv6-domain-described", "routers.json",
        "at least one router declares an SRv6 locator",
        "one or more locators", f"{len(with_locator)} of {len(routers)} routers",
        PASS if with_locator else FAIL)

    localsids = sections.get("localsids.json") or {}
    declared = sum(len(e.get("localsids", [])) for e in localsids.values())
    add("E.4-network-programs-described", "localsids.json",
        "LocalSIDs declared for the SRv6 domain",
        "one or more LocalSIDs", f"{declared} declared",
        PASS if declared else FAIL)

    experiment = sections.get("experiment.json") or {}
    block = experiment.get("locator_block")
    add("E.5-locator-block-derived", "experiment.json",
        "locator block derived from the declared locators",
        "an IPv6 prefix", block or "not derived",
        PASS if block else FAIL)

    summary = tally([asdict(c) for c in checks])
    return {
        "activity": "Environment Characterization",
        "question": "What experimental environment has been prepared?",
        "module": "info_collector.py",
        "evidence": [f"collected/{name}" for name in CHARACTERIZATION_FILES],
        "accepted": accepted(summary),
        "summary": summary,
        "checks": [asdict(c) for c in checks],
    }


# ── Activities 2 and 3 — evidence left by validator.py and observer.py ──────

def load_report(path, name, question, module, evidence, defaults):
    """An activity in its unaccepted default state, paired with its report.

    Neither activity runs checks of its own: each reads what its module left
    behind. Both stay unaccepted — the absent evidence itself recorded as the
    divergence — when the report was never written, and `report` is None.
    """
    activity = {"activity": name, "question": question, "module": module,
                "evidence": evidence, "accepted": False, "summary": None,
                **defaults, "divergences": []}
    report = read_json(path)
    if report is None:
        activity["divergences"] = [
            f"no evidence: {path.name} not found — run {module}"]
    return activity, report


def read_platform_validation(evidence_dir):
    activity, report = load_report(
        evidence_dir / PLATFORM_VALIDATION, "Platform Validation",
        "Does the deployed environment conform to its intended design?",
        "validator.py", [PLATFORM_VALIDATION], {"stages": []})
    if report is None:
        return activity

    stages = report.get("stages", [])
    summary = {r: sum(s["summary"].get(r, 0) for s in stages)
               for r in (PASS, FAIL, SKIP, ERROR)}
    activity.update({
        "evidence": [PLATFORM_VALIDATION] + [s["report"] for s in stages],
        "accepted": bool(report.get("platform_validated")),
        "summary": summary,
        "stages": [{"stage": s["stage"], "objective": s["objective"],
                    "accepted": s["accepted"]} for s in stages],
        "divergences": report.get("divergences", []),
    })
    return activity


def read_observation_qualification(evidence_dir):
    activity, report = load_report(
        evidence_dir / OBSERVATION_QUALIFICATION, "Observation Qualification",
        "Can the observation infrastructure be trusted?", "observer.py",
        [OBSERVATION_QUALIFICATION, "observation_field_audit.csv"],
        {"observation_points": 0})
    if report is None:
        return activity

    activity.update({
        "accepted": bool(report.get("accepted")),
        "summary": report.get("summary"),
        "observation_points": report.get("observation_points", 0),
        "divergences": [describe_check(c) for c in report.get("checks", [])
                        if c["result"] in (FAIL, ERROR)],
    })
    return activity


# ── The verdict ─────────────────────────────────────────────────────────────

def build_verdict(config_dir, evidence_dir):
    activities = [
        check_characterization(config_dir),
        read_platform_validation(evidence_dir),
        read_observation_qualification(evidence_dir),
    ]

    findings = []
    for activity in activities:
        if activity["accepted"]:
            continue
        findings += [f"{activity['activity']}: {reason}"
                     for reason in activity_failed_reasons(activity)]

    qualified = all(a["accepted"] for a in activities)

    return {
        "phase": PHASE,
        "question": QUESTION,
        "environment_qualified": qualified,
        "verdict": "QUALIFIED" if qualified else "NOT QUALIFIED",
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "activities": activities,
        "disqualifying_findings": findings,
        "next_phase": ("Phase 2 — Network Program Execution" if qualified
                       else "blocked: environment is not qualified"),
    }


def print_verdict(verdict, out):
    print("=" * 64)
    print(f"{PHASE.upper()}: {verdict['verdict']}")
    print("=" * 64)
    for activity in verdict["activities"]:
        summary = activity["summary"]
        counts = (f"{summary[PASS]} pass, {summary[FAIL]} fail, "
                  f"{summary[SKIP]} skip, {summary[ERROR]} error"
                  if summary else "no evidence")
        print(f"  {'PASS' if activity['accepted'] else 'FAIL':<5} "
              f"{activity['activity']:<30} {counts}")

    if verdict["disqualifying_findings"]:
        print("\nDisqualifying findings:")
        for finding in verdict["disqualifying_findings"][:10]:
            print(f"  - {finding}")
        extra = len(verdict["disqualifying_findings"]) - 10
        if extra > 0:
            print(f"  ... and {extra} more")

    print("=" * 64)
    print(f"Verdict written to {out}")
    if verdict["environment_qualified"]:
        print("Qualified Experimental Environment — proceed to "
              "Phase 2 (Network Program Execution)")


def main():
    here = Path(__file__).resolve().parent
    ap = argparse.ArgumentParser(
        description="Phase 1, Environment Qualification: consolidate the "
                    "evidence of the three activities into one verdict.")
    ap.add_argument("--config-dir", default=str(here / "collected"),
                    help="Environment Characterization output directory")
    ap.add_argument("--evidence-dir", default=str(here / "results" /
                                                  "qualification"),
                    help="directory holding the qualification evidence")
    args = ap.parse_args()

    evidence_dir = Path(args.evidence_dir)
    verdict = build_verdict(Path(args.config_dir), evidence_dir)

    evidence_dir.mkdir(parents=True, exist_ok=True)
    out = evidence_dir / "qualification_verdict.json"
    out.write_text(json.dumps(verdict, indent=2) + "\n")

    print_verdict(verdict, out)
    return 0 if verdict["environment_qualified"] else 1


if __name__ == "__main__":
    sys.exit(main())
