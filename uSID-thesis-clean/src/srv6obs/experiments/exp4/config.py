"""Configuration structures for Experiment 4."""

from dataclasses import dataclass
from typing import Any

@dataclass
class Exp4Config:
    experiment_id: str
    name: str
    baseline_duration: float
    failure_time: float
    failure_duration: float
    recovery_observation_duration: float
    repetitions: int
    
    policy_id: str
    failed_node: str
    failed_interface: str
    
    traffic_source: str
    traffic_destination: str
    traffic_protocol: str
    traffic_packet_size: int
    traffic_packet_rate: float
    
    capture_points: list[dict[str, str]]
    node_state_commands: list[str]
    
    min_consecutive_packets: int
    required_pdr: float
    path_stability_window: int
    
    correlation_window: float
    timestamp_tolerance: float

def load_exp4_config(config_dict: dict[str, Any]) -> Exp4Config:
    exp = config_dict["experiment"]
    top = config_dict["topology"]
    traf = config_dict["traffic"]
    obs = config_dict["observation"]
    rec = config_dict["recovery"]
    ana = config_dict["analysis"]
    
    return Exp4Config(
        experiment_id=exp["id"],
        name=exp["name"],
        baseline_duration=float(exp["baseline_duration"]),
        failure_time=float(exp["failure_time"]),
        failure_duration=float(exp["failure_duration"]),
        recovery_observation_duration=float(exp["recovery_observation_duration"]),
        repetitions=int(exp.get("repetitions", 1)),
        policy_id=top["policy"],
        failed_node=top["failed_node"],
        failed_interface=top["failed_interface"],
        traffic_source=traf["source"],
        traffic_destination=traf["destination"],
        traffic_protocol=traf["protocol"],
        traffic_packet_size=int(traf["packet_size"]),
        traffic_packet_rate=float(traf["packet_rate"]),
        capture_points=obs["capture_points"],
        node_state_commands=obs["node_state_commands"],
        min_consecutive_packets=int(rec["min_consecutive_packets"]),
        required_pdr=float(rec["required_pdr"]),
        path_stability_window=int(rec["path_stability_window"]),
        correlation_window=float(ana["correlation_window"]),
        timestamp_tolerance=float(ana["timestamp_tolerance"])
    )
