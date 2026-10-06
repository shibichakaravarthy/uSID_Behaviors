from __future__ import annotations
import yaml
from pathlib import Path

def check_logical_equivalence(policy: dict, classic_rep: dict, usid_rep: dict) -> dict:
    """Check logical equivalence between two representation models of a policy.
    
    Verifies that the logical structure (nodes, behaviours) remains identical
    across Classic and uSID encodings.
    """
    
    status = "EQUIVALENT"
    reasons = []
    
    c_inst = classic_rep.get("instructions", [])
    u_inst = usid_rep.get("instructions", [])
    
    if len(c_inst) != len(u_inst):
        return {"status": "NOT_EQUIVALENT", "reasons": ["Mismatched instruction count."]}
        
    for i, (c, u) in enumerate(zip(c_inst, u_inst)):
        if c.get("node") != u.get("node"):
            status = "NOT_EQUIVALENT"
            reasons.append(f"Node mismatch at index {i}: {c.get('node')} vs {u.get('node')}")
        if c.get("behaviour") != u.get("behaviour"):
            status = "NOT_EQUIVALENT"
            reasons.append(f"Behaviour mismatch at index {i}: {c.get('behaviour')} vs {u.get('behaviour')}")
            
    if not reasons:
        reasons.append(f"{len(c_inst)} instruction(s) compared; node and behaviour "
                       "match at every position.")
        
    return {
        "status": status,
        "reasons": reasons
    }

def validate_experiment_config(exp3_dir: Path) -> dict:
    logical_path = exp3_dir / "config" / "logical_program.yaml"
    classic_path = exp3_dir / "config" / "classic_representation.yaml"
    usid_path = exp3_dir / "config" / "usid_representation.yaml"
    
    if not (logical_path.exists() and classic_path.exists() and usid_path.exists()):
        return {"status": "NOT READY", "reasons": ["Missing one or more representation YAML files."]}
        
    logical = yaml.safe_load(logical_path.read_text())
    classic = yaml.safe_load(classic_path.read_text())
    usid = yaml.safe_load(usid_path.read_text())
    
    return check_logical_equivalence(logical, classic, usid)
