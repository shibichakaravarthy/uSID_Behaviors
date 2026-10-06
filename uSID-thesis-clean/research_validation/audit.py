"""The complete validation suite.

    python -m research_validation.audit

Runs every check, writes the machine-readable results and the report set under
``research_validation/``, and exits non-zero if any check FAILs — so this
command is itself usable as a gate rather than a document generator.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
import time
from pathlib import Path
from typing import Any

from research_validation import inventory as inventory_writer
from research_validation import reporting
from research_validation.checks import (claims, consistency, correlation, events,
                                        execution, experiments, formulas, health,
                                        integrity, negative)
from research_validation.context import Context
from research_validation.registry import (PACKAGE_DIR, REPORTS_DIR, TEST_RESULTS_DIR,
                                          ensure_output_dirs)
from research_validation.result import Finding, sort_findings, tally


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--skip-execution", action="store_true",
                        help="skip running the tool entry points (faster)")
    arguments = parser.parse_args(argv)

    ensure_output_dirs()
    started = time.time()
    print("Building repository context ...", flush=True)
    context = Context.build()
    print(f"  {len(context.runs)} run directories, {len(context.source_files)} Python files",
          flush=True)

    findings: list[Finding] = []
    data: dict[str, Any] = {}

    stages: list[tuple[str, Any]] = [
        ("python health and tool inventory", health),
        ("raw-data integrity", integrity),
        ("packet correlation", correlation),
        ("execution events", events),
        ("formulas", formulas),
        ("cross-file consistency", consistency),
        ("experiment compliance", experiments),
        ("negative testing", negative),
    ]
    if not arguments.skip_execution:
        stages.insert(1, ("tool execution", execution))

    for label, module in stages:
        print(f"Running {label} ...", flush=True)
        stage_findings, stage_data = module.run(context)
        findings.extend(stage_findings)
        data[module.__name__.rsplit(".", 1)[-1]] = stage_data
        counts = tally(stage_findings)
        print(f"  {counts['PASS']} pass, {counts['WARNING']} warn, {counts['FAIL']} fail",
              flush=True)

    print("Running evidence and claim analysis ...", flush=True)
    claim_findings, claim_data = claims.run(context, data.get("events"))
    findings.extend(claim_findings)
    data["claims"] = claim_data

    inventory_writer.write(data["health"],
                           data.get("execution", {}).get("records", []))

    # Machine-readable results
    (TEST_RESULTS_DIR / "findings.json").write_text(
        json.dumps({"schema": "validation-findings-v1",
                    "generated_epoch": started,
                    "tally": tally(findings),
                    "findings": [f.as_dict() for f in sort_findings(findings)]},
                   indent=2, default=str) + "\n")
    with (TEST_RESULTS_DIR / "findings.csv").open("w", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["rule_id", "area", "status", "rule", "expected", "observed"])
        for finding in sort_findings(findings):
            writer.writerow([finding.rule_id, finding.area, finding.status,
                             finding.rule, finding.expected, finding.observed])
    for name, payload in data.items():
        (TEST_RESULTS_DIR / f"{name}.json").write_text(
            json.dumps(payload, indent=2, default=str) + "\n")

    reporting.write_all(findings, data, context)

    counts = tally(findings)
    elapsed = time.time() - started
    print()
    print("=" * 68)
    print(f"  VALIDATION SUITE COMPLETE in {elapsed:.0f}s")
    print(f"  PASS {counts['PASS']}   WARNING {counts['WARNING']}   FAIL {counts['FAIL']}"
          f"   NOT_TESTED {counts['NOT_TESTED']}   N/A {counts['NOT_APPLICABLE']}")
    print("=" * 68)
    print(f"  Reports : {REPORTS_DIR}")
    print(f"  Results : {TEST_RESULTS_DIR}")
    print(f"  Inventory: {PACKAGE_DIR / 'TOOL_INVENTORY.md'}")
    return 1 if counts["FAIL"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
