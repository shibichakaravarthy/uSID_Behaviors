"""The one record type every check emits.

A check never returns a bare boolean. It returns a ``Finding`` carrying the
rule it evaluated, what was expected, what was observed, and the artefact that
evidences the observation — so that every line of every generated report can
be traced back to a file on disk.
"""

from __future__ import annotations

import dataclasses
from typing import Any, Iterable

#: Ordered worst-first, so a report can sort by severity.
STATUS_ORDER = ["FAIL", "WARNING", "PASS", "NOT_TESTED", "NOT_APPLICABLE"]


@dataclasses.dataclass
class Finding:
    rule_id: str
    area: str                      # tool / experiment / data area
    rule: str                      # what the registry requires
    expected: str
    observed: str
    status: str                    # PASS | WARNING | FAIL | NOT_TESTED | NOT_APPLICABLE
    evidence: list[str] = dataclasses.field(default_factory=list)
    detail: dict[str, Any] = dataclasses.field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.status not in STATUS_ORDER:
            raise ValueError(f"invalid status {self.status!r} for {self.rule_id}")

    def as_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


def tally(findings: Iterable[Finding]) -> dict[str, int]:
    counts = {status: 0 for status in STATUS_ORDER}
    for finding in findings:
        counts[finding.status] += 1
    return counts


def sort_findings(findings: Iterable[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (STATUS_ORDER.index(f.status), f.rule_id))
