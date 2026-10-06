from dataclasses import dataclass
from typing import Optional, List, Literal

VerdictType = Literal["PASS", "FAIL", "INCONCLUSIVE"]
ObservabilityClass = Literal["D", "I", "U"]
RepresentationType = Literal["Classic", "uSID"]
ObservationCondition = Literal["S1", "S2", "S3"]
FaultCondition = Literal["F0", "F1", "F2"]

@dataclass(frozen=True)
class RunMetadata:
    run_id: str
    experiment_id: str
    program_id: str
    representation: RepresentationType
    observation_condition: ObservationCondition
    fault_condition: FaultCondition
    repetition: int

@dataclass
class ObservationRecord:
    run_id: str
    experiment_id: str
    condition: str
    representation: str
    program_id: str
    packet_id: str
    sequence_number: int
    timestamp: float
    observation_point: str
    node: str
    ingress_interface: Optional[str]
    egress_interface: Optional[str]
    source_address: str
    destination_address: str
    hop_limit: int
    segments_left: Optional[int]
    srh_present: bool
    segment_list: List[str]
    active_sid: Optional[str]
    usid_carrier: Optional[str]
    locator_block: Optional[str]
    locator_node: Optional[str]
    function: Optional[str]
    argument: Optional[str]
    packet_length: int
    srh_length: int
    fib_match: Optional[str]

@dataclass
class ExpectedState:
    step: int
    node: str
    instruction: str
    behavior: str
    representation: str
    expected_DA: str
    expected_SL: Optional[int]
    expected_SRH: bool
    expected_carrier: Optional[str]
    expected_hop_limit: Optional[int]
    expected_packet_length: Optional[int]
    expected_egress: Optional[str]
    expected_next_node: Optional[str]

@dataclass
class ObservedState:
    observation_point: str
    node: str
    packet_id: str
    timestamp: float
    observed_DA: str
    observed_SL: Optional[int]
    observed_SRH: bool
    observed_carrier: Optional[str]
    observed_hop_limit: Optional[int]
    observed_packet_length: Optional[int]
    observed_fib: Optional[str]
    observed_egress: Optional[str]

@dataclass
class TransitionRecord:
    run_id: str
    expected: ExpectedState
    observed: Optional[ObservedState]
    transition_verdict: VerdictType
    evidence_class: ObservabilityClass
    confidence_reason: str
