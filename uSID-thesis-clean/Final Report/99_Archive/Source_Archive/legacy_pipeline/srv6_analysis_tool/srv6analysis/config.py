"""Configuration, sentinels and vocabulary shared by every stage."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import yaml

# --- Sentinels -------------------------------------------------------------
# These are values, not missing data. The distinction is load-bearing: a
# parameter that does not exist under a representation must never enter a
# denominator, and must never be reported as "unchanged".

NOT_APPLICABLE = "NOT_APPLICABLE"
NOT_OBSERVED = "NOT_OBSERVED"
NOT_AVAILABLE = "NOT_AVAILABLE"
NOT_CAPTURED = "NOT_CAPTURED"
NOT_DECODED = "NOT_DECODED"
NOT_ESTABLISHABLE = "NOT_ESTABLISHABLE"

#: Any of these appearing as a *value* means "no value", for a stated reason.
SENTINELS = frozenset({
    NOT_APPLICABLE, NOT_OBSERVED, NOT_AVAILABLE,
    NOT_CAPTURED, NOT_DECODED, NOT_ESTABLISHABLE,
})

# --- Change-status vocabulary (thesis-facing, section 10 of the brief) ------

CHANGED = "CHANGED"
UNCHANGED = "UNCHANGED"
NA = "NOT_APPLICABLE"
NOT_OBS = "NOT_OBSERVED"
NOT_COMPARABLE = "NOT_COMPARABLE"

#: Only CHANGED and UNCHANGED enter a change-rate denominator.
COMPARABLE_STATUSES = frozenset({CHANGED, UNCHANGED})

# --- Observability vocabulary ---------------------------------------------

DIRECT = "DIRECT"
INDIRECT = "INDIRECT"
NOT_EST = "NOT_ESTABLISHABLE"
CLASSES = (DIRECT, INDIRECT, NOT_EST)

# --- Representation normalisation -----------------------------------------

CLASSIC = "Classic"
NEXT_CSID = "NEXT-CSID"
REPRESENTATIONS = (CLASSIC, NEXT_CSID)

#: Source token -> normalised, thesis-facing name. The original token is always
#: preserved alongside in ``representation_original``.
REPRESENTATION_MAP = {
    "classic": CLASSIC,
    "usid": NEXT_CSID,
    "Classic": CLASSIC,
    "NEXT-CSID": NEXT_CSID,
}

#: The forward direction is the declared program. Return traffic is evidence
#: about an undeclared reverse program and is analysed separately, never
#: silently dropped.
FORWARD_TOKEN = "Echo Request"
REVERSE_TOKEN = "Echo Reply"


@dataclass(frozen=True)
class Parameter:
    """One analysable parameter and where it applies."""

    name: str
    transition_name: str | None
    expected_rule_name: str | None
    kind: str
    group: str
    applicability: dict[str, str]
    description: str
    basis: str | None
    claim_parameter: bool

    def applies_to(self, representation: str) -> bool:
        return self.applicability.get(representation) == "applicable"


@dataclass(frozen=True)
class ClaimType:
    id: str
    title: str
    template: str
    axis: str
    required_evidence: tuple[str, ...]
    max_class: str
    rationale: str


class AnalysisConfig:
    """Loaded parameter applicability matrix and claim inventory."""

    def __init__(self, config_dir: Path):
        self.config_dir = Path(config_dir)
        params = yaml.safe_load((self.config_dir / "parameters.yaml").read_text())
        claims = yaml.safe_load((self.config_dir / "claims.yaml").read_text())

        self.parameters: list[Parameter] = [
            Parameter(
                name=p["name"],
                transition_name=p.get("transition_name"),
                expected_rule_name=p.get("expected_rule_name"),
                kind=p["kind"],
                group=p["group"],
                applicability={CLASSIC: p["classic"], NEXT_CSID: p["next_csid"]},
                description=" ".join(p.get("description", "").split()),
                basis=" ".join(p["basis"].split()) if p.get("basis") else None,
                claim_parameter=bool(p.get("claim_parameter", True)),
            )
            for p in params["parameters"]
        ]
        self.declared_but_not_extracted = params.get("declared_but_not_extracted", [])

        self.claim_types: dict[str, ClaimType] = {
            c["id"]: ClaimType(
                id=c["id"], title=c["title"], template=c["template"], axis=c["axis"],
                required_evidence=tuple(c["required_evidence"]),
                max_class=c["max_class"], rationale=" ".join(c["rationale"].split()),
            )
            for c in claims["claim_types"]
        }
        self.evidence_sources: dict[str, str] = claims["evidence_sources"]

        self._by_transition = {
            p.transition_name: p for p in self.parameters if p.transition_name
        }
        self._by_name = {p.name: p for p in self.parameters}

    def by_transition_name(self, transition_name: str) -> Parameter | None:
        return self._by_transition.get(transition_name)

    def by_name(self, name: str) -> Parameter | None:
        return self._by_name.get(name)

    def applicable(self, representation: str) -> list[Parameter]:
        return [p for p in self.parameters if p.applies_to(representation)]

    def claim_parameters(self, representation: str) -> list[Parameter]:
        """Applicable parameters that are part of the network program, and so
        enter the claim inventory. Capture-medium artefacts are excluded."""
        return [p for p in self.applicable(representation) if p.claim_parameter]

    def common_parameters(self) -> list[Parameter]:
        """Parameters applicable to BOTH representations. Only these may be
        compared side by side; representation-specific ones are reported
        separately (brief section 27)."""
        return [
            p for p in self.parameters
            if p.applies_to(CLASSIC) and p.applies_to(NEXT_CSID)
        ]


def is_sentinel(value) -> bool:
    """True when *value* is a stated absence rather than a measurement."""
    if value is None:
        return True
    text = str(value).strip()
    if text == "" or text.lower() == "nan":
        return True
    return text in SENTINELS


def normalise_representation(token: str) -> str:
    return REPRESENTATION_MAP.get(str(token).strip(), str(token).strip())
