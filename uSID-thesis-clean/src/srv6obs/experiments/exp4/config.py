"""What Experiment 4 declares before it touches the laboratory.

Everything here is an INPUT. Nothing in this file is a result, and the two are
kept apart deliberately: the length of the fault window, the recovery stability
criterion q and the probe interval are settings the experimenter chose, and
reporting any of them back as a measurement -- which the previous
implementation did with ``recovery_time_seconds = t_restore - t_failure`` --
turns the experiment's own configuration into its own finding.

The probe traffic is NOT declared here. It comes from the policy, exactly as it
does for Experiment 1, so the probes that observe the fault are the same probes,
at the same rate, with the same payload and the same fingerprint, as the probes
that established the baseline behaviour the fault is compared against. Only the
COUNT is derived here, from the phase schedule, because the run has to keep
sending for as long as the three phases last.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


class Exp4ConfigError(ValueError):
    """The declared Experiment 4 configuration is not usable."""


@dataclass(frozen=True)
class Exp4Config:
    # -- identity -------------------------------------------------------
    experiment_id: str
    name: str
    policy_id: str
    representations: list[str]

    # -- the controlled fault -------------------------------------------
    #: Which declared instruction of the policy is disturbed. The interface is
    #: derived from the installed local SID for that instruction, never typed.
    fault_instruction_node: str

    # -- the phase schedule (seconds) -----------------------------------
    baseline_duration: float
    fault_duration: float
    link_only_duration: float
    recovery_duration: float

    # -- recovery criterion ---------------------------------------------
    #: q: consecutive correlated probes that must each reproduce the baseline
    #: execution signature before recovery is declared. Chosen BEFORE the data
    #: is seen (§9) and recorded here so it cannot be tuned afterwards.
    recovery_consecutive_probes: int
    recovery_signature_scope: str

    # -- analysis -------------------------------------------------------
    phase_boundary_policy: str

    notes: dict[str, Any] = field(default_factory=dict)

    @property
    def total_traffic_duration(self) -> float:
        return (self.baseline_duration + self.fault_duration
                + self.link_only_duration + self.recovery_duration)


def load_exp4_config(document: dict[str, Any]) -> Exp4Config:
    try:
        experiment = document["experiment"]
        fault = document["fault"]
        phases = document["phases"]
        recovery = document["recovery"]
        analysis = document["analysis"]
    except KeyError as exc:
        raise Exp4ConfigError(f"the EXP4 configuration has no {exc.args[0]!r} section") from exc

    config = Exp4Config(
        experiment_id=experiment["id"],
        name=experiment["name"],
        policy_id=experiment["policy"],
        representations=list(experiment["representations"]),
        fault_instruction_node=fault["instruction_node"],
        baseline_duration=float(phases["baseline_seconds"]),
        fault_duration=float(phases["fault_seconds"]),
        link_only_duration=float(phases["link_restored_only_seconds"]),
        recovery_duration=float(phases["recovery_seconds"]),
        recovery_consecutive_probes=int(recovery["consecutive_probes"]),
        recovery_signature_scope=recovery["signature_scope"],
        phase_boundary_policy=analysis["phase_boundary_policy"],
        notes=document.get("notes", {}),
    )
    if config.recovery_consecutive_probes < 1:
        raise Exp4ConfigError("recovery.consecutive_probes must be at least 1")
    for name, value in (("baseline", config.baseline_duration),
                        ("fault", config.fault_duration),
                        ("link_restored_only", config.link_only_duration),
                        ("recovery", config.recovery_duration)):
        if value <= 0:
            raise Exp4ConfigError(f"phases.{name}_seconds must be positive, got {value}")
    if config.phase_boundary_policy != "exclude_uncertain":
        raise Exp4ConfigError(
            "analysis.phase_boundary_policy: only 'exclude_uncertain' is implemented. It "
            "assigns no phase to a probe whose observation falls inside the interval a "
            "fault-event command occupied, rather than guessing which side it belongs to")
    return config
